.PHONY: build test test-load fmt lint check vet-darwin

# -trimpath keeps the builder's paths out of the binaries. They are static
# and not position independent on purpose: a Go PIE built without cgo asks
# for the dynamic loader, which reads LD_PRELOAD and LD_LIBRARY_PATH from
# an environment the agent can set, and the hook and verify run in it.
BUILD_FLAGS := -trimpath -ldflags "-s -w"

# The system the Makefile runs on, which decides what install does and
# whether build signs; a test sets it to try the other system's recipes.
UNAME_S ?= $(shell uname -s 2>/dev/null)

# On macOS every program is loaded by dyld, which reads
# DYLD_INSERT_LIBRARIES and its like from the environment: the door
# LD_PRELOAD is on Linux, which the static build closes there. The hardened
# runtime makes dyld ignore those variables. The signature is ad hoc: it
# names nobody, and a program built here was never downloaded, so
# Gatekeeper has nothing to ask about it.
build:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o bin/orangebox ./cmd/orangebox
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o bin/orangeboxd ./cmd/orangeboxd
ifeq ($(UNAME_S),Darwin)
	/usr/bin/codesign -s - -o runtime -f bin/orangebox bin/orangeboxd
endif

# go test stops a package after ten minutes unless told otherwise, and
# internal/detect took nine under the race detector on a GitHub runner.
TEST_TIMEOUT ?= 30m

# The daemon is not built with the race detector, and some tests of
# internal/detect check the time of the analysis against the daemon's
# budgets only without it, so that package runs a second time without it.
#
# The load tests flood a daemon and write gigabytes to the temporary
# directory, which is memory where /tmp is a tmpfs. They are skipped by
# -short, which test passes; test-load runs everything, and wants TMPDIR on
# a disk.
test:
	go test -short -race -timeout $(TEST_TIMEOUT) ./...
	go test -short -timeout $(TEST_TIMEOUT) ./internal/detect/

test-load:
	go test -race -timeout $(TEST_TIMEOUT) ./...

# The directories of the module's packages, which is what go vet, the
# linter and go test read. gofmt on "." would also walk gitignored scratch
# directories such as .superpowers/. Listed by the shell of the recipes
# that format, not when make starts: install and uninstall run as root and
# must not run go, which could download modules into root's cache. Without
# a directory gofmt would read standard input and report nothing.
LIST_GO_DIRS := dirs=$$(go list -f '{{.Dir}}' ./...) && \
	{ test -n "$$dirs" || { echo "go list found no package directories"; exit 1; }; }

fmt:
	@$(LIST_GO_DIRS) && echo gofmt -w $$dirs && gofmt -w $$dirs

lint:
	golangci-lint run

check:
	@$(LIST_GO_DIRS) && unformatted=$$(gofmt -l $$dirs) && \
		{ test -z "$$unformatted" || { echo "gofmt needed on:"; echo "$$unformatted"; exit 1; }; }
	go vet ./...
	$(MAKE) vet-darwin
	$(MAKE) lint
	$(MAKE) test

# Nothing runs on macOS yet. Vetting for it compiles every package and its
# tests there, so that the files a port starts from keep compiling.
vet-darwin:
	GOOS=darwin GOARCH=arm64 go vet ./...
	GOOS=darwin GOARCH=amd64 go vet ./...

.PHONY: install uninstall package-arch

# install and uninstall take PREFIX and DESTDIR. The configuration and the
# Claude Code drop-in always go under /etc, where the binaries and Claude
# Code look for them.
PREFIX ?= /usr
# BINARIES_DIR holds the orangebox and orangeboxd binaries to install.
BINARIES_DIR ?= bin

INSTALL_BIN := $(PREFIX)/bin
INSTALL_UNITS := $(PREFIX)/lib/systemd/system
INSTALL_USER_UNITS := $(PREFIX)/lib/systemd/user
INSTALL_SYSUSERS := $(PREFIX)/lib/sysusers.d
INSTALL_TMPFILES := $(PREFIX)/lib/tmpfiles.d
INSTALL_CONF := /etc/orangebox
INSTALL_MANAGED := /etc/claude-code/managed-settings.d
SYSTEM_UNITS := orangeboxd.service orangeboxd.socket orangeboxd-alerts.socket
USER_UNITS := orangebox-notify.service

# The units and the drop-in name /usr/bin; for another PREFIX the paths are
# rewritten as the files are installed.
REWRITE_BIN := sed 's,/usr/bin/,$(INSTALL_BIN)/,g'

# macOS has its own places, service manager and accounts, and takes neither
# PREFIX nor the variables above.
ifeq ($(UNAME_S),Darwin)
include packaging/macos/install.mk
else

install:
	@for b in orangebox orangeboxd; do \
		test -x "$(BINARIES_DIR)/$$b" || { echo "$(BINARIES_DIR)/$$b not found, run make build first"; exit 1; }; \
	done
	install -d -m 0755 "$(DESTDIR)$(INSTALL_BIN)" "$(DESTDIR)$(INSTALL_UNITS)" "$(DESTDIR)$(INSTALL_USER_UNITS)" \
		"$(DESTDIR)$(INSTALL_SYSUSERS)" "$(DESTDIR)$(INSTALL_TMPFILES)" "$(DESTDIR)$(INSTALL_CONF)" \
		"$(DESTDIR)$(INSTALL_CONF)/rules.d" "$(DESTDIR)$(INSTALL_MANAGED)"
	install -m 0755 "$(BINARIES_DIR)/orangebox" "$(BINARIES_DIR)/orangeboxd" "$(DESTDIR)$(INSTALL_BIN)/"
	for u in $(SYSTEM_UNITS); do \
		$(REWRITE_BIN) "packaging/systemd/$$u" > "$(DESTDIR)$(INSTALL_UNITS)/$$u" && \
		chmod 0644 "$(DESTDIR)$(INSTALL_UNITS)/$$u" || exit 1; \
	done
	for u in $(USER_UNITS); do \
		$(REWRITE_BIN) "packaging/systemd/$$u" > "$(DESTDIR)$(INSTALL_USER_UNITS)/$$u" && \
		chmod 0644 "$(DESTDIR)$(INSTALL_USER_UNITS)/$$u" || exit 1; \
	done
	$(REWRITE_BIN) packaging/claude-code/50-orangebox.json > "$(DESTDIR)$(INSTALL_MANAGED)/50-orangebox.json"
	chmod 0644 "$(DESTDIR)$(INSTALL_MANAGED)/50-orangebox.json"
	install -m 0644 packaging/sysusers.d/orangebox.conf "$(DESTDIR)$(INSTALL_SYSUSERS)/orangebox.conf"
	install -m 0644 packaging/tmpfiles.d/orangebox.conf "$(DESTDIR)$(INSTALL_TMPFILES)/orangebox.conf"
	@conf="$(DESTDIR)$(INSTALL_CONF)/config.toml"; \
	if [ -e "$$conf" ] && ! cmp -s packaging/config.toml "$$conf"; then \
		echo "keeping the modified $$conf"; \
	else \
		echo "install -m 0644 packaging/config.toml $$conf"; \
		install -m 0644 packaging/config.toml "$$conf"; \
	fi
	@if [ -z "$(DESTDIR)" ]; then \
		systemd-sysusers "$(INSTALL_SYSUSERS)/orangebox.conf" && \
		systemd-tmpfiles --create "$(INSTALL_TMPFILES)/orangebox.conf" && \
		if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi && \
		echo 'Run "sudo orangebox init" to finish setup.'; \
	fi

uninstall:
	@echo "Stop and disable the units first: sudo systemctl disable --now $(SYSTEM_UNITS)"
	@if [ -z "$(DESTDIR)" ] && [ -x "$(INSTALL_BIN)/orangebox" ]; then "$(INSTALL_BIN)/orangebox" harness remove; fi
	rm -f "$(DESTDIR)$(INSTALL_BIN)/orangebox" "$(DESTDIR)$(INSTALL_BIN)/orangeboxd" \
		$(foreach u,$(SYSTEM_UNITS),"$(DESTDIR)$(INSTALL_UNITS)/$(u)") \
		$(foreach u,$(USER_UNITS),"$(DESTDIR)$(INSTALL_USER_UNITS)/$(u)") \
		"$(DESTDIR)$(INSTALL_SYSUSERS)/orangebox.conf" "$(DESTDIR)$(INSTALL_TMPFILES)/orangebox.conf" \
		"$(DESTDIR)$(INSTALL_MANAGED)/50-orangebox.json"
	@conf="$(DESTDIR)$(INSTALL_CONF)/config.toml"; \
	if cmp -s packaging/config.toml "$$conf"; then \
		echo "rm -f $$conf"; rm -f "$$conf"; \
	elif [ -e "$$conf" ]; then \
		echo "keeping the modified $$conf"; \
	fi
	@for d in "$(INSTALL_CONF)/rules.d" "$(INSTALL_CONF)" "$(INSTALL_MANAGED)" /etc/claude-code; do \
		if [ -d "$(DESTDIR)$$d" ]; then rmdir --ignore-fail-on-non-empty "$(DESTDIR)$$d"; fi; \
	done
	@if [ -z "$(DESTDIR)" ] && [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
	@echo "/var/lib/orangebox, which holds the log and its key, was left in place."

endif

# package-arch builds the Arch package from the working tree, without a
# release tag or the network, in a temporary directory (ARCH_BUILD_DIR when
# set) and prints the package path. The copied PKGBUILD is pointed at a
# tarball of the tracked and the untracked but not ignored files. The
# PKGBUILD keeps its module cache under $srcdir, so the modules are served
# to it from this machine's module cache.
ARCH_BUILD_DIR ?=

package-arch:
	@command -v makepkg >/dev/null || { echo "makepkg not found, package-arch needs Arch Linux"; exit 1; }
	@set -e; \
	dir="$(ARCH_BUILD_DIR)"; \
	if [ -z "$$dir" ]; then dir=$$(mktemp -d "$${TMPDIR:-/tmp}/orangebox-pkg.XXXXXX"); fi; \
	mkdir -p "$$dir"; \
	base=$$(sed -n 's/^pkgver=//p' packaging/arch/PKGBUILD); \
	ver="$$base.r$$(git rev-list --count HEAD).g$$(git rev-parse --short HEAD)"; \
	git ls-files -z --cached --others --exclude-standard | \
		xargs -0 sh -c 'for f; do if [ -f "$$f" ]; then printf "%s\0" "$$f"; fi; done' sh | \
		tar --null --no-recursion -T - --sort=name --owner=0 --group=0 --numeric-owner \
			--transform 's,^,orangebox/,' -czf "$$dir/orangebox-src.tar.gz"; \
	cp packaging/arch/PKGBUILD packaging/arch/orangebox.install "$$dir/"; \
	sum=$$(sha256sum "$$dir/orangebox-src.tar.gz" | cut -d ' ' -f 1); \
	proxy="file://$$(go env GOMODCACHE)/cache/download"; \
	printf '\n%s\n' "pkgver=$$ver" 'source=("orangebox-src.tar.gz")' "sha256sums=('$$sum')" >> "$$dir/PKGBUILD"; \
	cd "$$dir"; \
	BUILDDIR="$$dir/build" PKGDEST="$$dir" SRCDEST="$$dir" SRCPKGDEST="$$dir" LOGDEST="$$dir" \
		PKGEXT=.pkg.tar.zst GOPROXY="$$proxy" GOTOOLCHAIN=local makepkg --cleanbuild --force; \
	echo "built $$dir/$$(ls orangebox-$$ver-*.pkg.tar.zst)"
