// Package config loads /etc/orangebox/config.toml. Every path the daemon
// uses comes from here, so tests can run it in temporary directories.
package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Severities in increasing order, as accepted by the min_severity keys.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Config is the daemon configuration. TOML keys are the snake_case field
// names; Flood, Storage, Desktop, Webhook and HeadCopy are tables.
type Config struct {
	StateDir         string `toml:"state_dir"`
	RunDir           string `toml:"run_dir"`
	RulesDir         string `toml:"rules_dir"`
	SegmentMaxBytes  int64  `toml:"segment_max_bytes"`
	HeartbeatSeconds int    `toml:"heartbeat_seconds"`
	InputMaxBytes    int    `toml:"input_max_bytes"`
	ResponseMaxBytes int    `toml:"response_max_bytes"`
	MessageMaxBytes  int    `toml:"message_max_bytes"`
	// RetentionDays of 0 keeps the log forever.
	RetentionDays int `toml:"retention_days"`
	// RedactSecrets has recognised secrets replaced before an entry is
	// stored.
	RedactSecrets bool     `toml:"redact_secrets"`
	Flood         Flood    `toml:"flood"`
	Storage       Storage  `toml:"storage"`
	Desktop       Desktop  `toml:"desktop"`
	Webhook       Webhook  `toml:"webhook"`
	HeadCopy      HeadCopy `toml:"head_copy"`
	DedupSeconds  int      `toml:"dedup_seconds"`
	// ManagedSettingsPath is the Claude Code managed settings drop-in that
	// registers the hooks; orangebox status checks it.
	ManagedSettingsPath string `toml:"managed_settings_path"`
}

// Flood sets when intake from one uid counts as a flood.
type Flood struct {
	EventsPerSecond int `toml:"events_per_second"`
	SustainSeconds  int `toml:"sustain_seconds"`
	MaxConnsPerUID  int `toml:"max_conns_per_uid"`
}

// Storage sets the free-space floor; the larger of the two applies.
type Storage struct {
	FloorBytes   int64 `toml:"floor_bytes"`
	FloorPercent int   `toml:"floor_percent"`
}

// Desktop configures desktop notifications.
type Desktop struct {
	MinSeverity string `toml:"min_severity"`
}

// Webhook configures the webhook sink; an empty URL disables it.
type Webhook struct {
	URL         string `toml:"url"`
	MinSeverity string `toml:"min_severity"`
}

// HeadCopy configures the copies of where the log stands that the daemon
// posts; an empty URL disables them.
type HeadCopy struct {
	URL          string `toml:"url"`
	EveryMinutes int    `toml:"every_minutes"`
}

// Default returns the configuration used for keys the file leaves out.
func Default() Config {
	return Config{
		StateDir:         defaultStateDir,
		RunDir:           defaultRunDir,
		RulesDir:         defaultRulesDir,
		SegmentMaxBytes:  256 << 20,
		HeartbeatSeconds: 60,
		InputMaxBytes:    1 << 20,
		ResponseMaxBytes: 8 << 10,
		MessageMaxBytes:  4 << 20,
		Flood:            Flood{EventsPerSecond: 200, SustainSeconds: 5, MaxConnsPerUID: 1024},
		Storage:          Storage{FloorBytes: 512 << 20, FloorPercent: 5},
		Desktop:          Desktop{MinSeverity: "high"},
		Webhook:          Webhook{MinSeverity: "high"},
		HeadCopy:         HeadCopy{EveryMinutes: 10},
		DedupSeconds:     60,

		ManagedSettingsPath: defaultManagedSettings,
	}
}

// IngestSocket is the path of the socket hooks send events to.
func (c Config) IngestSocket() string { return filepath.Join(c.RunDir, "ingest.sock") }

// AlertsSocket is the path of the socket that streams findings.
func (c Config) AlertsSocket() string { return filepath.Join(c.RunDir, "alerts.sock") }

// Load reads the file at path over the defaults. A missing file yields the
// defaults and a zero hash; otherwise the hash is the SHA-256 of the file.
// Unknown keys and out-of-range values are errors.
func Load(path string) (Config, [32]byte, error) {
	cfg := Default()
	data, err := os.ReadFile(path) //nolint:gosec // path is the daemon's configuration file
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, [32]byte{}, nil
	}
	if err != nil {
		return Config{}, [32]byte{}, fmt.Errorf("read config: %w", err)
	}
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return Config{}, [32]byte{}, fmt.Errorf("config %s: %w", path, err)
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		keys := make([]string, len(undec))
		for i, k := range undec {
			keys[i] = k.String()
		}
		return Config{}, [32]byte{}, fmt.Errorf("config %s: unknown key %s", path, strings.Join(keys, ", "))
	}
	if err := cfg.validate(); err != nil {
		return Config{}, [32]byte{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, sha256.Sum256(data), nil
}

// MaxMessageBytes is the largest message_max_bytes and input_max_bytes.
const MaxMessageBytes = 32 << 20

func (c Config) validate() error {
	for _, p := range []struct{ key, val string }{
		{"state_dir", c.StateDir}, {"run_dir", c.RunDir}, {"rules_dir", c.RulesDir},
		{"managed_settings_path", c.ManagedSettingsPath},
	} {
		if !filepath.IsAbs(p.val) {
			return fmt.Errorf("%s must be an absolute path, got %q", p.key, p.val)
		}
	}
	for _, p := range []struct {
		key string
		val int64
	}{
		{"segment_max_bytes", c.SegmentMaxBytes},
		{"heartbeat_seconds", int64(c.HeartbeatSeconds)},
		{"input_max_bytes", int64(c.InputMaxBytes)},
		{"response_max_bytes", int64(c.ResponseMaxBytes)},
		{"message_max_bytes", int64(c.MessageMaxBytes)},
		{"flood.events_per_second", int64(c.Flood.EventsPerSecond)},
		{"flood.sustain_seconds", int64(c.Flood.SustainSeconds)},
		{"flood.max_conns_per_uid", int64(c.Flood.MaxConnsPerUID)},
		{"head_copy.every_minutes", int64(c.HeadCopy.EveryMinutes)},
	} {
		if p.val <= 0 {
			return fmt.Errorf("%s must be positive, got %d", p.key, p.val)
		}
	}
	// An entry holds the message and what was read from it, each character
	// of which can take six bytes in JSON, and a reader takes no line over
	// store.MaxLineBytes: a larger message could make an entry the log's
	// own readers refuse.
	for _, p := range []struct {
		key string
		val int
	}{
		{"message_max_bytes", c.MessageMaxBytes}, {"input_max_bytes", c.InputMaxBytes},
	} {
		if p.val > MaxMessageBytes {
			return fmt.Errorf("%s must be at most %d, got %d", p.key, MaxMessageBytes, p.val)
		}
	}
	for _, p := range []struct {
		key string
		val int64
	}{
		{"retention_days", int64(c.RetentionDays)},
		{"dedup_seconds", int64(c.DedupSeconds)},
		{"storage.floor_bytes", c.Storage.FloorBytes},
	} {
		if p.val < 0 {
			return fmt.Errorf("%s must not be negative, got %d", p.key, p.val)
		}
	}
	if c.Storage.FloorPercent < 0 || c.Storage.FloorPercent > 100 {
		return fmt.Errorf("storage.floor_percent must be between 0 and 100, got %d", c.Storage.FloorPercent)
	}
	for _, p := range []struct{ key, val string }{
		{"desktop.min_severity", c.Desktop.MinSeverity}, {"webhook.min_severity", c.Webhook.MinSeverity},
	} {
		if !slices.Contains(Severities, p.val) {
			return fmt.Errorf("%s must be one of %s, got %q", p.key, strings.Join(Severities, ", "), p.val)
		}
	}
	for _, p := range []struct{ key, val string }{{"webhook.url", c.Webhook.URL}, {"head_copy.url", c.HeadCopy.URL}} {
		if p.val == "" {
			continue
		}
		// The URL is left out of the message: config errors are recorded in
		// the log, and webhook URLs often carry a token.
		u, err := url.Parse(p.val)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s must be an http or https URL with a host", p.key)
		}
	}
	return nil
}
