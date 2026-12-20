package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// ruleRetentionStalled is the finding of a segment whose age cannot be
	// told, at which retention stops.
	ruleRetentionStalled = "retention-stalled"
	// pruneEvery is how often segments past the retention are looked for,
	// after the look at start, and stalledEvery the least time between two
	// retention-stalled findings.
	pruneEvery   = 6 * time.Hour
	stalledEvery = 24 * time.Hour
)

// pruneReq is a plan the retention goroutine hands the pipeline, and where
// the outcome of recording it goes.
type pruneReq struct {
	plan store.PrunePlan
	done chan error
}

// retain prunes the segments older than retention_days: once at start,
// then every pruneEvery and when a reload changes the setting.
//
// Finding what to prune reads every segment that goes, and removing them
// can take as long, so both happen here; only the prune entry, which must
// be in the log and on disk before a file is removed, is written by the
// pipeline goroutine, which owns the store.
func (d *Daemon) retain(ctx context.Context, dir string) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.pruneNow:
		}
		d.prune(ctx, dir)
		t.Reset(pruneEvery)
	}
}

func (d *Daemon) prune(ctx context.Context, dir string) {
	days := d.retention.Load()
	if days <= 0 {
		return
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	plan, err := store.PlanPrune(ctx, dir, cutoff)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		d.log.Printf("prune: %v", err)
		if errors.Is(err, store.ErrUndatable) {
			d.tellStalled(ctx, plan, err)
		}
	}
	if len(plan.Segments) == 0 {
		return
	}
	req := pruneReq{plan: plan, done: make(chan error, 1)}
	select {
	case d.prunes <- req:
	case <-ctx.Done():
		return
	}
	// The pipeline answers every request it took.
	if err := <-req.done; err != nil {
		d.log.Printf("prune: nothing was removed: %v", err)
		return
	}
	removed, err := store.RemovePruned(dir, plan)
	if err != nil {
		d.log.Printf("prune: %d of %d segments removed, the rest at the next prune: %v", len(removed), len(plan.Segments), err)
		return
	}
	d.log.Printf("pruned %s older than %s, entries %d to %d", segmentsText(len(removed)), cutoff.UTC().Format(time.RFC3339),
		plan.Segments[0].FirstSeq, plan.Segments[len(plan.Segments)-1].LastSeq)
}

func segmentsText(n int) string {
	if n == 1 {
		return "1 segment"
	}
	return fmt.Sprintf("%d segments", n)
}

// recordPrune writes the prune entry of a plan the retention goroutine
// made and tells it the outcome.
func (d *Daemon) recordPrune(p pruneReq) {
	err := d.st.RecordPrune(p.plan)
	if err == nil {
		d.lastAppend = time.Now()
		d.storeNotes()
		d.tellLost()
	}
	p.done <- err
}

// tellStalled raises the finding of a prune that stopped at a segment whose
// age is not known, at most once in stalledEvery: the log outgrows its
// retention from there on until someone has looked at the segment.
func (d *Daemon) tellStalled(ctx context.Context, plan store.PrunePlan, err error) {
	now := time.Now()
	if !d.stalledTold.IsZero() && now.Sub(d.stalledTold) < stalledEvery {
		return
	}
	var un *store.UndatableError
	name := ""
	if errors.As(err, &un) {
		name = un.Segment
	}
	f := detect.Finding{
		Rule: ruleRetentionStalled, Severity: detect.Medium, Evidence: name,
		Message: "retention stopped: " + err.Error() + ". Segments older than retention_days stay until that file has been looked at and repaired or moved out of the state directory",
	}
	if n := len(plan.Segments); n > 0 {
		f.Message += fmt.Sprintf("; the %s before it are still pruned", segmentsText(n))
	}
	select {
	case d.side <- sideDraft{Draft: findingDraft(f)}:
		d.stalledTold = now
	case <-ctx.Done():
	}
}
