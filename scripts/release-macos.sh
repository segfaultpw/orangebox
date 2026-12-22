#!/bin/sh
# Builds what a release holds for macOS into the directory OUT (default:
# dist): one archive with the programs, which run on Intel and on Apple
# Silicon, and what make install needs. It runs on a Mac, and leaves its
# working files in the system's temporary directory.
#
#   scripts/release-macos.sh <version, such as 0.1.0>
#
# The signature is ad hoc, as that of make build: it has the loader ignore
# DYLD_INSERT_LIBRARIES, and names nobody. macOS refuses such a program when
# a browser downloaded it and takes it when curl did.
set -eu

VERSION=${1:?usage: scripts/release-macos.sh <version>}
case $VERSION in
v* | *[!0-9A-Za-z.~+-]*)
	echo "the version is written without a v, such as 0.1.0" >&2
	exit 2
	;;
esac
[ "$(uname -s)" = Darwin ] || {
	echo "this script is for macOS" >&2
	exit 2
}
cd "$(dirname "$0")/.."
OUT=${OUT:-dist}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
work=$(mktemp -d)

name=orangebox-$VERSION-macos
tree=$work/$name
mkdir -p "$tree/bin"
for program in orangebox orangeboxd; do
	for arch in amd64 arm64; do
		CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath \
			-ldflags "-s -w -X github.com/segfaultpw/orangebox/internal/version.stamped=$VERSION" \
			-o "$work/$program-$arch" "./cmd/$program"
	done
	/usr/bin/lipo -create -output "$tree/bin/$program" "$work/$program-amd64" "$work/$program-arm64"
	/usr/bin/codesign -s - -o runtime -f "$tree/bin/$program"
	/usr/bin/codesign --verify --strict --all-architectures "$tree/bin/$program"
done
cp -R Makefile packaging docs README.md LICENSE SECURITY.md "$tree/"
COPYFILE_DISABLE=1 tar -C "$work" --uid 0 --gid 0 -czf "$OUT/$name.tar.gz" "$name"
(cd "$OUT" && shasum -a 256 "$name.tar.gz")
