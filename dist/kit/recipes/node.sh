#!/bin/sh
# Installs Node.js from the drive's toolchains set to ~/.local/opt/node-VERSION (or --prefix): the
# linux-x64 binary tarball on x86_64; elsewhere it builds the source tarball, which needs python3,
# make and a C++ compiler (g++) and takes a while. Every tarball is checked against the set's
# SHA256SUMS first.
# Run it as: sh kit/scripts/recipes/node.sh [--prefix DIR]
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
	if [ "$a" = x86_64 ]; then
		take "node-$version-linux-x64.tar.xz"
		d=$(top "$tarball")
		stage
		tar -xf "$tarball" -C "$tmp"
		place "$tmp/$d"
	else
		for c in python3 make g++; do
			command -v "$c" >/dev/null 2>&1 || die "the set has no Node binary for $a, and building it from source needs $c"
		done
		take "node-$version.tar.xz"
		d=$(top "$tarball")
		tar -xf "$tarball" -C "$run"
		stage
		echo "building Node $version from source; this takes a while"
		(
			cd -- "$run/$d"
			./configure --prefix="$prefix"
			make -j "$(jobs)"
			make install DESTDIR="$tmp"
		) || die "building Node $version failed"
		place "$tmp$prefix"
	fi
fi
"$prefix/bin/node" --version >/dev/null 2>&1 || die "the Node in $prefix does not run on this machine"
path_line "$prefix/bin"
