#!/bin/sh
# Installs Go from the drive's toolchains set: the binary tarball for this machine, checked against
# the set's SHA256SUMS, unpacked to ~/.local/opt/go-VERSION (or --prefix). Then, as a canary,
# builds age from the kit's source tarball with that Go and no network (vendored modules only) and
# sends a message through the result; --no-canary skips that.
# Run it as: sh kit/scripts/recipes/go.sh [--prefix DIR] [--no-canary]
set -eu
export LC_ALL=C
kit_up=../.. kit_also=scripts/recipes/lib.sh
canary=1
# shellcheck source=../common.sh
. "$(dirname -- "$0")/../common.sh"
# shellcheck source=lib.sh
. "$(dirname -- "$0")/lib.sh"

a=$(host_arch) || exit 1
case $a in
x86_64) goarch=amd64 ;;
*) goarch=arm64 ;;
esac
toolchain
if ! installed; then
	take "$version.linux-$goarch.tar.gz"
	[ "$(top "$tarball")" = go ] || die "$file does not unpack into go/; refused"
	stage
	tar -xf "$tarball" -C "$tmp"
	place "$tmp/go"
fi
gobin=$prefix/bin/go
"$gobin" version >/dev/null 2>&1 || die "the Go in $prefix does not run on this machine"
path_line "$prefix/bin"
[ -z "$no_canary" ] || exit 0

# The canary: age from source, offline. GOTOOLCHAIN=local keeps Go from fetching a newer
# toolchain, GOPROXY=off from fetching modules, -mod=vendor builds from vendor/ alone.
src=
for f in "$kit"/age/age-v*-source.tar.gz; do
	if [ -f "$f" ]; then src=${f##*/}; fi
done
[ -n "$src" ] || die "Go is installed, but the canary cannot run: the kit has no age source (age/age-v*-source.tar.gz). --no-canary skips it"
fetch "age/$src" "$run/age-src.tar.gz" || exit 1
d=$(top "$run/age-src.tar.gz")
tar -tf "$run/age-src.tar.gz" | awk -v w="$d/vendor/modules.txt" '{ n = $0; sub(/^(\.\/)+/, "", n) } n == w { f = 1 } END { exit !f }' ||
	die "Go is installed, but the canary cannot run: $src does not vendor its modules (no vendor/modules.txt), so it cannot build without a network"
mkdir -- "$run/src" "$run/bin"
tar -xf "$run/age-src.tar.gz" -C "$run/src"
echo "canary: building age from $src with $("$gobin" version), offline"
(
	cd -- "$run/src/$d"
	GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOWORK=off GOROOT="$prefix" \
		GOPATH="$run/gopath" GOMODCACHE="$run/gopath/pkg/mod" GOCACHE="$run/gocache" \
		"$gobin" build -trimpath -o "$run/bin/" ./cmd/...
) || die "canary failed: Go is installed, but it could not build age from $src offline"
"$run/bin/age-keygen" -o "$run/key.txt" 2>/dev/null || die "canary failed: the age-keygen just built does not run"
r=$("$run/bin/age-keygen" -y "$run/key.txt") || die "canary failed: age-keygen -y"
msg="preserver canary $version"
got_back=$(printf '%s\n' "$msg" | "$run/bin/age" -r "$r" | "$run/bin/age" -d -i "$run/key.txt") ||
	die "canary failed: the age just built could not encrypt and decrypt"
[ "$got_back" = "$msg" ] || die "canary failed: the age just built decrypted something else"
echo "canary passed: age built offline with Go $version and sent a message through itself"
