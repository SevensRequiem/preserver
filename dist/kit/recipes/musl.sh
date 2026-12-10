#!/bin/sh
# Builds musl from the drive's toolchains set into ~/.local/opt/musl-VERSION (or --prefix), with
# its musl-gcc wrapper for building static binaries. The source tarball is checked against the
# set's SHA256SUMS first. Needs a C compiler and make.
# Run it as: sh kit/scripts/recipes/musl.sh [--prefix DIR]
set -eu
export LC_ALL=C
kit_up=../.. kit_also=scripts/recipes/lib.sh
# shellcheck source=../common.sh
. "$(dirname -- "$0")/../common.sh"
# shellcheck source=lib.sh
. "$(dirname -- "$0")/lib.sh"

toolchain
if ! installed; then
	for c in make cc; do
		command -v "$c" >/dev/null 2>&1 || die "building musl needs $c"
	done
	take "musl-$version.tar.gz"
	d=$(top "$tarball")
	tar -xf "$tarball" -C "$run"
	stage
	(
		cd -- "$run/$d"
		# The dynamic loader goes to --syslibdir (default /lib), which the stage would not hold.
		./configure --prefix="$prefix" --syslibdir="$prefix/lib"
		make -j "$(jobs)"
		make install DESTDIR="$tmp"
	) || die "building musl $version failed"
	place "$tmp$prefix"
fi
[ -f "$prefix/bin/musl-gcc" ] || die "$prefix has no bin/musl-gcc"
path_line "$prefix/bin"
