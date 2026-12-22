#!/bin/sh
# Builds what a release holds for Linux, for amd64 and arm64, into the
# directory OUT (default: dist): a .deb, a .rpm and an archive with the
# programs and what make install needs, and their SHA-256 sums.
#
#   scripts/release.sh <version, such as 0.1.0>
#
# macOS is installed from a checkout: a program that was downloaded needs a
# signature Apple knows.
set -eu
NFPM=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2

VERSION=${1:?usage: scripts/release.sh <version>}
case $VERSION in
v* | *[!0-9A-Za-z.~+-]*)
	echo "the version is written without a v, such as 0.1.0" >&2
	exit 2
	;;
esac
cd "$(dirname "$0")/.."
OUT=${OUT:-dist}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/orangebox-release.XXXXXX")
trap 'rm -rf "$work"' EXIT
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export VERSION SOURCE_DATE_EPOCH

for ARCH in amd64 arm64; do
	name=orangebox-$VERSION-linux-$ARCH
	tree=$work/$name
	STAGE=$work/stage-$ARCH
	export ARCH STAGE
	mkdir -p "$tree/bin"
	for program in orangebox orangeboxd; do
		CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath \
			-ldflags "-s -w -X github.com/segfaultpw/orangebox/internal/version.stamped=$VERSION" \
			-o "$tree/bin/$program" "./cmd/$program"
	done
	make -s UNAME_S=Linux DESTDIR="$STAGE" PREFIX=/usr BINARIES_DIR="$tree/bin" install
	for format in deb rpm; do
		go run "$NFPM" package --config packaging/linux/nfpm.yaml --packager "$format" --target "$OUT/$name.$format"
	done
	cp -R Makefile packaging docs README.md LICENSE SECURITY.md "$tree/"
	tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -czf "$OUT/$name.tar.gz" "$name"
done
cd "$OUT"
sha256sum "orangebox-$VERSION-linux-"* >"orangebox-$VERSION-SHA256SUMS"
cat "orangebox-$VERSION-SHA256SUMS"
