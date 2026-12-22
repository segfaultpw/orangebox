package config

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefaultsMatchSpec(t *testing.T) {
	want := Config{
		StateDir:         wantStateDir,
		RunDir:           wantRunDir,
		RulesDir:         wantRulesDir,
		SegmentMaxBytes:  256 << 20,
		HeartbeatSeconds: 60,
		InputMaxBytes:    1 << 20,
		ResponseMaxBytes: 8 << 10,
		MessageMaxBytes:  4 << 20,
		RetentionDays:    0,
		Flood:            Flood{EventsPerSecond: 200, SustainSeconds: 5, MaxConnsPerUID: 1024},
		Storage:          Storage{FloorBytes: 512 << 20, FloorPercent: 5},
		Desktop:          Desktop{MinSeverity: "high"},
		Webhook:          Webhook{URL: "", MinSeverity: "high"},
		HeadCopy:         HeadCopy{EveryMinutes: 10},
		DedupSeconds:     60,

		ManagedSettingsPath: wantManagedSettings,
	}
	if got := Default(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Default() = %+v\nwant        %+v", got, want)
	}
	d := Default()
	if d.IngestSocket() != wantRunDir+"/ingest.sock" || d.AlertsSocket() != wantRunDir+"/alerts.sock" {
		t.Fatalf("sockets %q %q", d.IngestSocket(), d.AlertsSocket())
	}
	if DefaultPath != wantDefaultPath {
		t.Fatalf("DefaultPath = %q", DefaultPath)
	}
}

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadOverridesAndHashes(t *testing.T) {
	text := `
state_dir = "/srv/obx/state"
run_dir = "/srv/obx/run"
rules_dir = "/srv/obx/rules.d"
segment_max_bytes = 1048576
heartbeat_seconds = 5
input_max_bytes = 2048
response_max_bytes = 512
message_max_bytes = 65536
retention_days = 30
redact_secrets = true
dedup_seconds = 10
managed_settings_path = "/srv/obx/managed/50-orangebox.json"

[flood]
events_per_second = 50
sustain_seconds = 2
max_conns_per_uid = 8

[storage]
floor_bytes = 1024
floor_percent = 10

[desktop]
min_severity = "critical"

[webhook]
url = "https://hooks.example.com/obx"
min_severity = "medium"

[head_copy]
url = "https://heads.example.com/obx"
every_minutes = 3
`
	p := writeConfig(t, text)
	got, sum, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		StateDir:         "/srv/obx/state",
		RunDir:           "/srv/obx/run",
		RulesDir:         "/srv/obx/rules.d",
		SegmentMaxBytes:  1 << 20,
		HeartbeatSeconds: 5,
		InputMaxBytes:    2048,
		ResponseMaxBytes: 512,
		MessageMaxBytes:  65536,
		RetentionDays:    30,
		RedactSecrets:    true,
		HeadCopy:         HeadCopy{URL: "https://heads.example.com/obx", EveryMinutes: 3},
		Flood:            Flood{EventsPerSecond: 50, SustainSeconds: 2, MaxConnsPerUID: 8},
		Storage:          Storage{FloorBytes: 1024, FloorPercent: 10},
		Desktop:          Desktop{MinSeverity: "critical"},
		Webhook:          Webhook{URL: "https://hooks.example.com/obx", MinSeverity: "medium"},
		DedupSeconds:     10,

		ManagedSettingsPath: "/srv/obx/managed/50-orangebox.json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load = %+v\nwant   %+v", got, want)
	}
	if sum != sha256.Sum256([]byte(text)) {
		t.Fatalf("hash %x is not the SHA-256 of the file", sum)
	}

	partial := writeConfig(t, "heartbeat_seconds = 7\n[webhook]\nurl = \"http://127.0.0.1:9/x\"\n")
	got, _, err = Load(partial)
	if err != nil {
		t.Fatal(err)
	}
	want = Default()
	want.HeartbeatSeconds = 7
	want.Webhook.URL = "http://127.0.0.1:9/x"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys left out must keep their defaults: %+v", got)
	}
}

func TestLoadMissingFileGivesDefaults(t *testing.T) {
	got, sum, err := Load(filepath.Join(t.TempDir(), "absent.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, Default()) || sum != [32]byte{} {
		t.Fatalf("Load of a missing file = %+v, %x; want defaults and a zero hash", got, sum)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	for _, text := range []string{
		"heartbeat_second = 5\n",
		"[flood]\nevents_per_sec = 5\n",
		"[webhook]\nurl = \"https://x\"\nheaders = \"a\"\n",
		"[unknown]\nx = 1\n",
	} {
		_, _, err := Load(writeConfig(t, text))
		if err == nil || !strings.Contains(err.Error(), "unknown key") {
			t.Errorf("%q: err = %v, want an unknown key error", text, err)
		}
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	for _, text := range []string{
		"heartbeat_seconds = 0\n",
		"message_max_bytes = -1\n",
		"message_max_bytes = 33554433\n",
		"input_max_bytes = 33554433\n",
		"input_max_bytes = 0\n",
		"response_max_bytes = 0\n",
		"segment_max_bytes = 0\n",
		"retention_days = -1\n",
		"dedup_seconds = -1\n",
		"state_dir = \"relative/state\"\n",
		"run_dir = \"\"\n",
		"managed_settings_path = \"managed/50-orangebox.json\"\n",
		"[flood]\nmax_conns_per_uid = 0\n",
		"[storage]\nfloor_percent = 101\n",
		"[desktop]\nmin_severity = \"urgent\"\n",
		"[head_copy]\nevery_minutes = 0\n",
		"[head_copy]\nurl = \"hooks.example/x\"\n",
		"[webhook]\nmin_severity = \"\"\n",
		"heartbeat_seconds = \"60\"\n",
		"this is not toml\n",
	} {
		if _, _, err := Load(writeConfig(t, text)); err == nil {
			t.Errorf("%q: Load succeeded", text)
		}
	}
}

func TestLoadTakesTheLargestMessageAllowed(t *testing.T) {
	cfg, _, err := Load(writeConfig(t, "message_max_bytes = 33554432\ninput_max_bytes = 33554432\n"))
	if err != nil || cfg.MessageMaxBytes != MaxMessageBytes || cfg.InputMaxBytes != MaxMessageBytes {
		t.Fatalf("Load: %v, %+v", err, cfg)
	}
}

func TestWebhookURLMustBeHTTP(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:9/x", "https://hooks.example/a?token=1", "HTTPS://hooks.example", ""} {
		if _, _, err := Load(writeConfig(t, "[webhook]\nurl = \""+u+"\"\n")); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	for _, u := range []string{
		"ftp://user:secret@hooks.example/x", "file:///etc/passwd", "unix:///run/x.sock", "hooks.example/x",
		"https://", "https:///path", "http://user:secret@[::1", "javascript:alert(1)",
	} {
		_, _, err := Load(writeConfig(t, "[webhook]\nurl = \""+u+"\"\n"))
		if err == nil {
			t.Errorf("%q: Load succeeded", u)
			continue
		}
		// The error is recorded in the log, and webhook URLs often carry
		// a token.
		if !strings.Contains(err.Error(), "webhook.url must be an http or https URL") || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), u) {
			t.Errorf("%q: err = %v", u, err)
		}
	}
}

func TestLoadUnreadableFileIsAnError(t *testing.T) {
	if _, _, err := Load(t.TempDir()); err == nil {
		t.Fatal("Load of a directory succeeded")
	}
}
