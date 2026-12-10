#!/bin/sh
# Writes a kickstart that installs Fedora from the repos on this drive, without a network, and
# prints the boot arguments for the Fedora netinst. The kickstart names the install source, the
# updates repo and a minimal package set, nothing else: disks, users, language and time zone are
# asked for during the install, so it never erases a disk by itself. It goes in
# <drive>/preserver/kit-extra/ks-<UUID>.cfg (kit/ is rebuilt by preserver; the UUID in the name
# keeps a copy of kit-extra/ on another drive from passing for that drive's own).
# Run it as: sh kit/scripts/make-ks.sh [--release N] [--arch ARCH] [--no-updates] [--out FILE]
set -eu
export LC_ALL=C
# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

usage() {
	echo "usage: sh $me [--release N] [--arch ARCH] [--no-updates] [--out FILE]" >&2
	echo "  N is the Fedora release (default: the newest the drive holds), ARCH the target machine's (default x86_64)" >&2
	exit 2
}
ver='' arch=x86_64 with_updates=1 out=''
while [ $# -gt 0 ]; do
	case $1 in
	--release | --arch | --out)
		[ $# -ge 2 ] || usage
		case $1 in
		--release) ver=$2 ;;
		--arch) arch=$2 ;;
		*) out=$2 ;;
		esac
		shift 2
		;;
	--no-updates)
		with_updates=
		shift
		;;
	*) usage ;;
	esac
done
case $ver in
*[!0-9]*) die "--release takes a Fedora release number, not '$ver'" ;;
esac
case $arch in
'' | *[!a-z0-9_]*) die "--arch takes a machine type such as x86_64, not '$arch'" ;;
esac

on_drive
uuid=$(drive_field UUID) || die "findmnt cannot tell the UUID of the drive at $drive"
case $uuid in
'') die "the filesystem at $drive has no UUID, and the installer finds the drive by it" ;;
*[!A-Za-z0-9-]*) die "the drive's UUID '$uuid' is not one the installer's hd: syntax can hold" ;;
esac
# The installer mounts the filesystem itself, so the paths below must be from its root.
[ "$(drive_field FSROOT)" = / ] ||
	die "the drive at $drive is mounted from a subdirectory of its filesystem; mount the whole filesystem and run this again"

if [ -z "$ver" ]; then
	for f in "$archive"/public/repo-fedora/fedora/releases/*/Everything/"$arch"/os/repodata/repomd.xml; do
		[ -f "$f" ] || continue
		v=${f#"$archive"/public/repo-fedora/fedora/releases/}
		v=${v%%/*}
		case $v in
		*[!0-9]* | '') continue ;;
		esac
		if [ -z "$ver" ] || [ "$v" -gt "$ver" ]; then ver=$v; fi
	done
	[ -n "$ver" ] || die "the drive has no Fedora repo for $arch (the public set repo-fedora) yet"
fi
if ! fedora_repo "$ver" "$arch"; then
	[ -z "$have" ] || die "the drive has no Fedora $ver $arch repo; it has $have"
	die "the drive has no Fedora repo (the public set repo-fedora) yet"
fi
[ -n "$with_updates" ] || updates=

tree=/preserver/public/repo-fedora/fedora
src=$tree/releases/$ver/Everything/$arch/os
text=$(
	echo "# Written by the preserver kit (sh kit/scripts/make-ks.sh) for Fedora $ver $arch from the drive UUID=$uuid."
	echo "# It names the install source only: disks, users, language and time zone are asked for, so it never erases a disk."
	echo "harddrive --partition=UUID=$uuid --dir=$src"
	if [ -n "$updates" ]; then
		echo "repo --name=preserver-updates --baseurl=hd:UUID=$uuid:$tree/updates/$ver/Everything/$arch"
	else
		echo "# The drive has no updates repo for Fedora $ver $arch, or --no-updates was given."
	fi
	echo
	echo "%packages"
	echo "@^minimal-environment"
	echo "%end"
)

ks=
if [ -z "$out" ]; then
	extra=$archive/kit-extra
	[ ! -L "$extra" ] || die "$extra is a link; refused"
	mkdir -p -- "$extra"
	ks=/preserver/kit-extra/ks-$uuid.cfg
	out=$extra/ks-$uuid.cfg
fi
d=$(dirname -- "$out")
case $d in
/*) ;;
*) d=./$d ;;
esac
tmp=$(mktemp "$d/.ks.XXXXXX")
if ! { printf '%s\n' "$text" >"$tmp" && mv -f -- "$tmp" "$out"; }; then
	rm -f -- "$tmp"
	die "writing $out failed"
fi
[ "$(cat -- "$out")" = "$text" ] || die "$out does not hold what was written"
echo "Wrote $out"
[ -n "$ks" ] || exit 0
cat <<EOF
Boot the Fedora $ver netinst for $arch (public/isos holds it; write it to a stick, or use
kit/scripts/ventoy-stick.sh) with this drive plugged in. At the boot menu, edit the
"Install Fedora" entry (e in GRUB) and add to the end of the line that starts with "linux":

  inst.repo=hd:UUID=$uuid:$src inst.ks=hd:UUID=$uuid:$ks

The installer then takes every package from this drive and asks you for the disk to install
to, the user and the language, as without a kickstart.
EOF
