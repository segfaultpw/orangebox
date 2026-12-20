package daemon

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// rulesFile is what a config_load entry of the rules directory names: the
// directory's place is in the config file's own entry.
const rulesFile = "rules.d"

// detectHook is nil except in tests, which set it to inject a panic into
// the detector, outside the engine's own recovers.
var detectHook func()

// detector is the observer that runs the detection engine on every stored
// event and returns one finding entry for each result.
//
// The engine belongs to the observer goroutine, which is the only one to
// call OnEntry. Rule sets are loaded on the pipeline goroutine, which owns
// the store, and handed over through pending: each takes effect for the
// events stored after the config_load entry that records it, whatever the
// observer still has queued.
type detector struct {
	engine *detect.Engine

	mu      sync.Mutex
	pending []ruleChange
}

// ruleChange is a rule set and the sequence number of the config_load
// entry that records it.
type ruleChange struct {
	after uint64
	rules detect.RuleSet
}

// EnableDetection has the daemon analyse every event it stores and record
// what it finds, with the rules of the configured rules directory, loaded
// at start and on SIGHUP. It must be called before Run.
func (d *Daemon) EnableDetection() {
	if d.det != nil {
		return
	}
	d.det = &detector{engine: detect.New(detect.RuleSet{})}
	d.AddObserver(d.det)
}

// use hands a rule set to the observer goroutine.
func (t *detector) use(after uint64, rs detect.RuleSet) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = append(t.pending, ruleChange{after: after, rules: rs})
}

// due takes the rule sets recorded before the entry seq out of pending and
// returns the latest of them.
func (t *detector) due(seq uint64) (rs detect.RuleSet, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for n < len(t.pending) && t.pending[n].after < seq {
		rs, ok = t.pending[n].rules, true
		n++
	}
	t.pending = t.pending[n:]
	return rs, ok
}

// OnEntry analyses one stored event.
func (t *detector) OnEntry(b entry.Body, ev *event.Event) []store.Draft {
	if rs, ok := t.due(b.Seq); ok {
		t.engine.SetRules(rs)
	}
	if detectHook != nil {
		detectHook()
	}
	fs := t.engine.Analyze(b.Seq, *ev)
	drafts := make([]store.Draft, 0, len(fs))
	for _, f := range fs {
		drafts = append(drafts, findingDraft(f))
	}
	return drafts
}

// findingDraft is the finding entry of f. Its data is the JSON of
// detect.Finding: rule, severity, message, layer, evidence, ref, and
// related when the finding links to other entries.
func findingDraft(f detect.Finding) store.Draft {
	data, _ := json.Marshal(f) // a Finding of a valid severity always encodes
	return store.Draft{Kind: entry.KindFinding, Data: data}
}

// rulesLoad reads the rules directory, records the load, and hands the
// rule set to the detector. A file or an entry that was left out is one
// rules-load-error finding, linked to the config_load entry.
//
// At start the files that load are in force. On a reload a file that was
// left out whole means the rules in force stay as they are, all of them:
// the last rule set that loaded is one the owner has seen work, and half
// of a new one is not.
func (d *Daemon) rulesLoad(reload bool) {
	data := struct {
		File         string `json:"file"`
		SHA256       string `json:"sha256,omitempty"`
		Missing      bool   `json:"missing,omitempty"`
		Kept         bool   `json:"kept,omitempty"`
		Error        string `json:"error,omitempty"`
		Rules        int    `json:"rules"`
		Suppressions int    `json:"suppressions"`
		Indicators   int    `json:"indicators"`
	}{File: rulesFile}
	rs, sum, err := detect.LoadRules(d.cfg.RulesDir)
	var le *detect.LoadError
	switch {
	case errors.As(err, &le):
		data.Error = err.Error()
		data.Kept = reload && le.Skipped()
		d.log.Printf("load rules: %v", err)
	case err != nil:
		// LoadRules has no other kind of error; were there one, nothing of
		// what it returned would be used.
		data.Error, data.Kept = err.Error(), true
		d.log.Printf("load rules: %v", err)
	}
	if data.Kept {
		rs = d.rules
	}
	switch {
	case sum != [32]byte{}:
		data.SHA256 = hex.EncodeToString(sum[:])
	case err == nil:
		data.Missing = true
	}
	data.Rules, data.Suppressions, data.Indicators = len(rs.Rules), len(rs.Suppressions), len(rs.Indicators)
	b, _ := d.appendData(entry.KindConfigLoad, data)
	if le != nil {
		for _, p := range le.Problems {
			what := "an entry of the rules file " + p.File + " was left out: "
			if p.Skipped {
				what = "the rules file " + p.File + " was not loaded: "
			}
			d.append(findingDraft(detect.Finding{
				Rule: detect.RuleRulesLoadError, Severity: detect.High, Message: what + p.Err, Evidence: p.File, Ref: b.Seq,
			}))
		}
	}
	if !data.Kept {
		d.rules = rs
		d.det.use(b.Seq, rs)
	}
}
