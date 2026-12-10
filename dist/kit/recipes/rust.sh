#!/bin/sh
# Installs Rust from the drive's toolchains set: the dist tarball for this machine (rustc, cargo,
# the standard library), checked against the set's SHA256SUMS, installed by its own install.sh
# into ~/.local/opt/rust-VERSION (or --prefix). Needs bash, which install.sh is written for.
# Run it as: sh kit/scripts/recipes/rust.sh [--prefix DIR]
set -eu
export LC_ALL=C
kit_up=../.. kit_also=scripts/recipes/lib.sh
# shellcheck source=../common.sh
. "$(dirname -- "$0")/../common.sh"
# shellcheck source=lib.sh
. "$(dirname -- "$0")/lib.sh"

a=$(host_arch) || exit 1
toolchain
if ! installed; then
	command -v bash >/dev/null 2>&1 || die "Rust's install.sh needs bash"
	take "rust-$version-$a-unknown-linux-gnu.tar.xz"
	d=$(top "$tarball")
	tar -xf "$tarball" -C "$run"
	[ -f "$run/$d/install.sh" ] || die "$file holds no install.sh; refused"
	stage
	# install.sh writes under DESTDIR/PREFIX; the finished tree is then renamed to the prefix.
	(cd -- "$run/$d" && bash ./install.sh --prefix="$prefix" --destdir="$tmp" --disable-ldconfig) ||
		die "Rust's install.sh failed"
	place "$tmp$prefix"
fi
"$prefix/bin/rustc" --version >/dev/null 2>&1 || die "the rustc in $prefix does not run on this machine"
path_line "$prefix/bin"
