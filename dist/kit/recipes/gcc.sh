#!/bin/sh
# Builds GCC (C and C++) from the drive's toolchains set into ~/.local/opt/gcc-VERSION (or
# --prefix). The source tarball is checked against the set's SHA256SUMS first. It needs a working
# C/C++ compiler, make, and the GMP, MPFR and MPC development files (Fedora: gmp-devel mpfr-devel
# libmpc-devel), and takes an hour or more.
# Run it as: sh kit/scripts/recipes/gcc.sh [--prefix DIR]
set -eu
export LC_ALL=C
kit_up=../.. kit_also=scripts/recipes/lib.sh
# shellcheck source=../common.sh
. "$(dirname -- "$0")/../common.sh"
# shellcheck source=lib.sh
. "$(dirname -- "$0")/lib.sh"

toolchain
if ! installed; then
	for c in make cc c++; do
		command -v "$c" >/dev/null 2>&1 || die "building GCC needs $c"
	done
	take "gcc-$version.tar.xz"
	d=$(top "$tarball")
	tar -xf "$tarball" -C "$run"
	mkdir -- "$run/build"
	stage
	echo "building GCC $version; this takes an hour or more"
	(
		cd -- "$run/build"
		"$run/$d/configure" --prefix="$prefix" --enable-languages=c,c++ --disable-multilib
	) || die "GCC's configure failed. It needs the GMP, MPFR and MPC development files; on Fedora, from this drive (sh kit/scripts/offline-dnf.sh first):
  sudo dnf --repo='preserver-offline*' install gmp-devel mpfr-devel libmpc-devel"
	(
		cd -- "$run/build"
		make -j "$(jobs)"
		make install DESTDIR="$tmp"
	) || die "building GCC $version failed"
	place "$tmp$prefix"
fi
"$prefix/bin/gcc" --version >/dev/null 2>&1 || die "the gcc in $prefix does not run on this machine"
path_line "$prefix/bin"
