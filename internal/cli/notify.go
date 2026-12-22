package cli

import (
	"context"
	"fmt"
	"io"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/notify"
)

// runNotify follows the daemon's alert stream and shows findings as desktop
// notifications until SIGTERM or SIGINT, then exits 0.
func runNotify(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return notifyMain(ctx, args, stdout, stderr, notify.NewDesktopSender)
}

// notifyMain is runNotify until ctx is done, with connect giving the
// notification service.
func notifyMain(ctx context.Context, args []string, stdout, stderr io.Writer, connect func() (notify.Sender, error)) int {
	fs := newFlagSet("notify", stderr)
	configPath := fs.String("config", config.DefaultPath, "configuration file")
	sock := fs.String("socket", "", "the daemon's alerts socket (default: alerts.sock in run_dir from the configuration)")
	minName := fs.String("min-severity", "", "lowest severity shown: info, low, medium, high or critical (default: desktop.min_severity from the configuration)")
	test := fs.Bool("test", false, "show one test notification and exit")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox notify: unexpected argument %q\n", pos[0])
		return 2
	}
	if *test {
		return notifyTest(stdout, stderr, connect)
	}
	logger := log.New(stderr, "orangebox notify: ", 0)
	// The notifier runs as the user, who may not be able to read the
	// daemon's configuration; it works with the defaults then.
	cfg, _, err := config.Load(*configPath)
	if err != nil {
		logger.Printf("cannot read the configuration, using the defaults: %v", err)
		cfg = config.Default()
	}
	if *sock == "" {
		*sock = cfg.AlertsSocket()
	}
	name := *minName
	if name == "" {
		name = cfg.Desktop.MinSeverity
	}
	minSev, err := detect.ParseSeverity(name)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox notify: --min-severity: %v\n", err)
		return 2
	}
	sender, err := connect()
	if err != nil {
		logger.Printf("no desktop notification service yet: %v; trying again as alerts arrive", err)
		sender = notify.Retrying(connect)
	}
	err = notify.RunOptions(ctx, notify.Options{
		Socket: *sock, Min: minSev, Sender: sender, Log: logger,
		Dedup: time.Duration(cfg.DedupSeconds) * time.Second,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox notify: %v\n", err)
		return 1
	}
	return 0
}

// notifyTest shows one notification, to find out whether any appear. What
// the desktop does with it is not told to the sender, so the text says
// what to look at when nothing was seen.
func notifyTest(stdout, stderr io.Writer, connect func() (notify.Sender, error)) int {
	sender, err := connect()
	if err == nil {
		err = sender.Notify("orangebox test", "Notifications work. Findings at desktop.min_severity and above look like this.", false)
	}
	if err != nil {
		return fail(stderr, "no notification was shown: %v", err)
	}
	_, _ = io.WriteString(stdout, "A test notification was handed to the desktop.\n"+notifyUnseen)
	return 0
}
