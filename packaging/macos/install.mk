# make install and make uninstall on macOS, included by the Makefile there.
#
# Everything goes where only root writes. A Mac's usual user is an
# administrator, and Homebrew makes /usr/local/bin (on Intel) and
# /opt/homebrew that user's own: a hook client or a daemon there could be
# replaced by the agent it records. /var/run is emptied at every boot and
# the daemon is not root, so its sockets are in a directory that stays.
#
# Every path is quoted: one of them has a space in it.
#
# init starts the daemon and refuses to run twice, so when a key is there
# already, after an upgrade or an uninstall, install starts the daemon
# itself, on the program and the job it just put in place. launchd takes a
# moment to let go of a job it was told to drop, hence the retries.
# Without a key the job is disabled until init enables it: at a boot in
# between, launchd would hold a socket that no daemon answers on, and every
# hook would wait for its answer in vain.
#
# install ends by running the hook client once. macOS examines a program
# it has not seen when it first runs, which was measured at 0.7 s against
# 35 ms for later runs, and the first hook of a session should not be the
# one to wait for that.

MAC_PREFIX := /opt/orangebox
MAC_BIN := $(MAC_PREFIX)/bin
MAC_RUN := $(MAC_PREFIX)/run
MAC_STATE := /var/db/orangebox
MAC_CONF := /etc/orangebox
MAC_CLAUDE := /Library/Application Support/ClaudeCode
MAC_MANAGED := $(MAC_CLAUDE)/managed-settings.d
MAC_DAEMONS := /Library/LaunchDaemons
MAC_AGENTS := /Library/LaunchAgents
MAC_PATHS := /etc/paths.d
MAC_ACCOUNT := _orangebox
# What the daemon prints. It is created here for the daemon's account,
# which cannot create a file in /var/log itself.
MAC_LOG := /var/log/orangeboxd.log
DAEMON_JOB := pw.segfault.orangeboxd
NOTIFY_JOB := pw.segfault.orangebox.notify

# The directories that are orangebox's own, which install gives their mode
# and uninstall removes when they are empty, deepest first.
MAC_OWN_DIRS := "$(DESTDIR)$(MAC_CONF)/rules.d" "$(DESTDIR)$(MAC_CONF)" "$(DESTDIR)$(MAC_MANAGED)" "$(DESTDIR)$(MAC_CLAUDE)" \
	"$(DESTDIR)$(MAC_BIN)" "$(DESTDIR)$(MAC_PREFIX)"

install:
	@for b in orangebox orangeboxd; do \
		test -x "$(BINARIES_DIR)/$$b" || { echo "$(BINARIES_DIR)/$$b not found, run make build first"; exit 1; }; \
	done
	mkdir -p "$(DESTDIR)$(MAC_DAEMONS)" "$(DESTDIR)$(MAC_AGENTS)" "$(DESTDIR)$(MAC_PATHS)"
	install -d -m 0755 "$(DESTDIR)$(MAC_PREFIX)" "$(DESTDIR)$(MAC_BIN)" "$(DESTDIR)$(MAC_CONF)" "$(DESTDIR)$(MAC_CONF)/rules.d" \
		"$(DESTDIR)$(MAC_CLAUDE)" "$(DESTDIR)$(MAC_MANAGED)"
	install -m 0755 "$(BINARIES_DIR)/orangebox" "$(BINARIES_DIR)/orangeboxd" "$(DESTDIR)$(MAC_BIN)/"
	sed 's,/usr/bin/,$(MAC_BIN)/,g' packaging/claude-code/50-orangebox.json > "$(DESTDIR)$(MAC_MANAGED)/50-orangebox.json"
	chmod 0644 "$(DESTDIR)$(MAC_MANAGED)/50-orangebox.json"
	install -m 0644 "packaging/macos/$(DAEMON_JOB).plist" "$(DESTDIR)$(MAC_DAEMONS)/$(DAEMON_JOB).plist"
	install -m 0644 "packaging/macos/$(NOTIFY_JOB).plist" "$(DESTDIR)$(MAC_AGENTS)/$(NOTIFY_JOB).plist"
	install -m 0644 packaging/macos/paths.d-orangebox "$(DESTDIR)$(MAC_PATHS)/orangebox"
	@conf="$(DESTDIR)$(MAC_CONF)/config.toml"; \
	if [ -e "$$conf" ] && ! cmp -s packaging/macos/config.toml "$$conf"; then \
		echo "keeping the modified $$conf"; \
	else \
		echo "install -m 0644 packaging/macos/config.toml $$conf"; \
		install -m 0644 packaging/macos/config.toml "$$conf"; \
	fi
	@if [ -z "$(DESTDIR)" ]; then \
		chown root:wheel "$(MAC_PREFIX)" "$(MAC_BIN)" "$(MAC_BIN)/orangebox" "$(MAC_BIN)/orangeboxd" \
			"$(MAC_CONF)" "$(MAC_CONF)/rules.d" "$(MAC_CONF)/config.toml" \
			"$(MAC_CLAUDE)" "$(MAC_MANAGED)" "$(MAC_MANAGED)/50-orangebox.json" \
			"$(MAC_DAEMONS)/$(DAEMON_JOB).plist" "$(MAC_AGENTS)/$(NOTIFY_JOB).plist" "$(MAC_PATHS)/orangebox" && \
		sh packaging/macos/create-account.sh && \
		install -d -m 0750 -o $(MAC_ACCOUNT) -g $(MAC_ACCOUNT) "$(MAC_STATE)" && \
		install -d -m 0755 -o $(MAC_ACCOUNT) -g $(MAC_ACCOUNT) "$(MAC_RUN)" && \
		touch "$(MAC_LOG)" && chown $(MAC_ACCOUNT):$(MAC_ACCOUNT) "$(MAC_LOG)" && chmod 0640 "$(MAC_LOG)" && \
		{ "$(MAC_BIN)/orangebox" version >/dev/null 2>&1 || true; } && \
		if [ -e "$(MAC_STATE)/seal.key" ]; then \
			/bin/launchctl bootout "system/$(DAEMON_JOB)" 2>/dev/null || true; \
			/bin/launchctl enable "system/$(DAEMON_JOB)"; \
			n=0; until /bin/launchctl bootstrap system "$(MAC_DAEMONS)/$(DAEMON_JOB).plist" 2>/dev/null; do \
				n=$$((n + 1)); \
				if [ "$$n" -ge 10 ]; then echo "launchd did not take the job $(DAEMON_JOB); start it with: sudo launchctl bootstrap system $(MAC_DAEMONS)/$(DAEMON_JOB).plist"; exit 1; fi; \
				sleep 1; \
			done; \
			echo "This Mac has an orangebox log: orangeboxd was restarted on the installed program. Sessions keep being recorded; do not run init again."; \
		else \
			/bin/launchctl disable "system/$(DAEMON_JOB)"; \
			echo 'Run "sudo $(MAC_BIN)/orangebox init" to finish setup.'; \
		fi; \
	fi

uninstall:
	@if [ -z "$(DESTDIR)" ]; then \
		/bin/launchctl bootout "system/$(DAEMON_JOB)" 2>/dev/null || true; \
		uid=$$(stat -f %u /dev/console 2>/dev/null || true); \
		if [ -n "$$uid" ] && [ "$$uid" != 0 ]; then /bin/launchctl bootout "gui/$$uid/$(NOTIFY_JOB)" 2>/dev/null || true; fi; \
		if [ -x "$(MAC_BIN)/orangebox" ]; then "$(MAC_BIN)/orangebox" harness remove; fi; \
		rm -f "$(MAC_RUN)/ingest.sock" "$(MAC_RUN)/alerts.sock" "$(MAC_LOG)"; \
		if [ -d "$(MAC_RUN)" ]; then rmdir "$(MAC_RUN)" 2>/dev/null || true; fi; \
	fi
	rm -f "$(DESTDIR)$(MAC_BIN)/orangebox" "$(DESTDIR)$(MAC_BIN)/orangeboxd" \
		"$(DESTDIR)$(MAC_DAEMONS)/$(DAEMON_JOB).plist" "$(DESTDIR)$(MAC_AGENTS)/$(NOTIFY_JOB).plist" \
		"$(DESTDIR)$(MAC_PATHS)/orangebox" "$(DESTDIR)$(MAC_MANAGED)/50-orangebox.json"
	@conf="$(DESTDIR)$(MAC_CONF)/config.toml"; \
	if cmp -s packaging/macos/config.toml "$$conf"; then \
		echo "rm -f $$conf"; rm -f "$$conf"; \
	elif [ -e "$$conf" ]; then \
		echo "keeping the modified $$conf"; \
	fi
	@for d in $(MAC_OWN_DIRS); do \
		if [ -d "$$d" ]; then rmdir "$$d" 2>/dev/null || true; fi; \
	done
	@echo "$(MAC_STATE), which holds the log and its key, and the account $(MAC_ACCOUNT) were left in place."
	@echo "To remove them as well: sudo rm -rf $(MAC_STATE); sudo dscl . -delete /Users/$(MAC_ACCOUNT); sudo dscl . -delete /Groups/$(MAC_ACCOUNT)"
