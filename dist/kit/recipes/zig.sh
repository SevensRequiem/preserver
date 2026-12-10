#!/bin/sh
# Installs Zig from the drive's toolchains set: the binary tarball for this machine, checked
# against the set's SHA256SUMS, unpacked to ~/.local/opt/zig-VERSION (or --prefix). The set also
# holds Zig's source, but building it needs LLVM, Clang and LLD of the matching version.
# Run it as: sh kit/scripts/recipes/zig.sh [--prefix DIR]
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
	# Zig 0.14.1 swapped the arch and os in its tarball names.
	take "zig-$a-linux-$version.tar.xz" "zig-linux-$a-$version.tar.xz"
	d=$(top "$tarball")
	stage
	tar -xf "$tarball" -C "$tmp"
	[ -f "$tmp/$d/zig" ] || die "$file holds no zig binary at its top; refused"
	place "$tmp/$d"
fi
"$prefix/zig" version >/dev/null 2>&1 || die "the Zig in $prefix does not run on this machine"
path_line "$prefix"
