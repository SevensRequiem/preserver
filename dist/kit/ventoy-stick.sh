#!/bin/sh
# Makes a Ventoy stick from this drive: installs Ventoy (the drive's copy of its Linux release,
# public/isos) on a whole disk, which erases it, then copies ISOs from the drive and the kit onto
# the stick, with a kickstart (make-ks.sh) so the Fedora netinst installs from this drive's repos.
# Ventoy2Disk.sh is a third-party script and runs as root, one pkexec or sudo prompt, only after
# you type the disk's model and size. The disk this drive is on and any disk in use (mounted, held
# by LUKS, LVM or md, part of a mounted multi-device filesystem, a ZFS pool member) are refused.
# Without ISO names it copies the Fedora netinst.
# Run it as: sh kit/scripts/ventoy-stick.sh /dev/sdX [ISO-NAME ...]
set -eu
export LC_ALL=C

# dev_ok DEV: whether DEV is a kernel disk name such as /dev/sdb or /dev/nvme1n1.
dev_ok() {
	case $1 in
	/dev/*) ;;
	*) return 1 ;;
	esac
	case ${1#/dev/} in
	'' | *[!A-Za-z0-9_-]*) return 1 ;;
	esac
}

# ident DEV: what tells DEV from a disk plugged in under its name later, on one line: type, size
# in bytes, the kernel's disk sequence number (new on every attach), serial, WWN and model.
# util-linux before 2.39 has no DISK-SEQ column; both halves then fall back alike.
ident() {
	lsblk -dnrb -o TYPE,SIZE,DISK-SEQ,SERIAL,WWN,MODEL -- "$1" 2>/dev/null ||
		lsblk -dnrb -o TYPE,SIZE,SERIAL,WWN,MODEL -- "$1"
}

# busy DEV: why DEV cannot be erased, one "PATH what" line per reason, empty when nothing on it is
# in use. A mount point shows only on the device mountinfo names, so a member of a mounted
# multi-device btrfs or bcachefs is caught by its filesystem UUID (only those: an ISO9660 UUID is
# the image's, shared by every copy of it); an open LUKS, LVM or md device shows as a
# node stacked on DEV; ZFS holds its pool members with neither, so a zfs_member is refused outright.
# A loop device over DEV or a partition of it is no sysfs holder either, so lsblk shows it, and a
# mount from it, apart from DEV's tree: its backing_file names the node it reads.
# Each column that can be empty comes last, since lsblk -r leaves an empty field blank.
busy() {
	l=$(lsblk -nr -o PATH,MOUNTPOINT -- "$1") || return 1
	printf '%s\n' "$l" | awk 'NF >= 2 { print $1 " is mounted at " $2 }'
	l=$(lsblk -nr -o TYPE,PATH -- "$1") || return 1
	printf '%s\n' "$l" | awk '$1 != "disk" && $1 != "part" { print $2 " (" $1 ") is open on it" }'
	l=$(lsblk -nr -o PATH,FSTYPE -- "$1") || return 1
	printf '%s\n' "$l" | awk '$2 == "zfs_member" { print $1 " is a ZFS pool member (if its pool is really gone: wipefs -a " $1 ")" }'
	l=$(lsblk -nr -o PATH -- "$1") || return 1
	for f in /sys/block/loop*/loop/backing_file; do
		b=$(cat -- "$f" 2>/dev/null) || continue
		n=${f%/loop/backing_file}
		printf '%s\n' "$l" | b=$b n=/dev/${n##*/} awk '$1 == ENVIRON["b"] { print ENVIRON["n"] " is a loop device on " $1 }'
	done
	u=$(lsblk -nr -o UUID,PATH,MOUNTPOINT) || return 1
	l=$(lsblk -nr -o PATH,FSTYPE,UUID -- "$1") || return 1
	{
		printf '%s\n' "$u" | awk 'NF == 3 { print "M", $0 }'
		printf '%s\n' "$l" | awk 'NF == 3 && ($2 == "btrfs" || $2 == "bcachefs") { print "D", $1, $3 }'
	} | awk '$1 == "M" { dev[$2] = $3; at[$2] = $4; next }
		($3 in dev) && dev[$3] != $2 { print $2 " shares its filesystem with " dev[$3] ", mounted at " at[$3] }'
}

# The root half: --as-root DIR DEV IDENT, run once through pkexec or sudo. A kernel name is reused
# when a disk is unplugged and another plugged in, so it opens DEV first and holds it on fd 3 until
# Ventoy2Disk.sh ends: while a descriptor holds a disk, its kernel name and device numbers go to no
# other disk, so a stick pulled after the checks makes Ventoy's writes fail instead of landing on
# a disk plugged in since. Then it refuses unless DEV is still the disk the user confirmed (IDENT,
# from ident) and nothing on it came into use while they typed or the password prompt waited, and
# runs Ventoy2Disk.sh -I from its own directory, as it needs: -I, since -i refuses a disk that
# holds Ventoy already, such as one an interrupted run left. The user typed the disk's model and
# size before the prompt, so Ventoy's own two "Continue? (y/n)" questions are answered here and no
# window is left open after the checks; an answer it asks for beyond those reads end of input,
# which it takes as no. PRESERVER_DEV stands in for /dev in tests.
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	[ $# -eq 3 ] || fail "usage: --as-root DIR DEV IDENT"
	dev_ok "$2" || fail "refused device: $2"
	case $3 in
	'disk '*) ;;
	*) fail "refused disk identity: $3" ;;
	esac
	[ -f "$1/Ventoy2Disk.sh" ] || fail "no Ventoy2Disk.sh in $1"
	node=${PRESERVER_DEV:-/dev}/${2#/dev/}
	# A failed exec redirection ends the shell before fail could say why, hence the probe; the
	# exec still fails closed should the disk go between the two.
	(: <"$node") 2>/dev/null || fail "cannot open $2 (unplugged?); nothing was written"
	exec 3<"$node"
	now=$(ident "$2") || fail "lsblk cannot read $2"
	[ "$now" = "$3" ] || fail "$2 is no longer the disk you confirmed (it was: $3; it is now: $now); nothing was written"
	m=$(busy "$2") || fail "lsblk cannot read $2"
	[ -z "$m" ] || fail "$2 is in use now ($m); nothing was written"
	cd -- "$1"
	printf 'y\ny\n' | sh ./Ventoy2Disk.sh -I "$2"
	exit
fi

# The kickstarts come from make-ks.sh, which runs from a copy checked when this script starts.
kit_also=scripts/make-ks.sh
# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

if [ $# -lt 1 ]; then
	echo "usage: sh $me /dev/sdX [ISO-NAME ...]" >&2
	echo "  /dev/sdX is the whole disk to erase (see lsblk); ISO-NAME a file name from public/isos" >&2
	exit 2
fi
dev=$1
shift
dev_ok "$dev" || die "give the disk by its kernel name, such as /dev/sdb (see lsblk), not $dev"
for c in lsblk udisksctl; do
	command -v "$c" >/dev/null 2>&1 || die "$c is needed (packages util-linux and udisks2)"
done
on_drive

# The newest version of the isos set, and Ventoy in it. Its SHA256SUMS is read from a copy taken
# now, before the question and the password prompt, like the kit's (common.sh): Ventoy and the
# ISOs on the stick are held to it, so a file and its line changed while either waits are refused.
vd=
for d in "$archive"/public/isos/*/; do
	if [ -f "$d/SET.toml" ] && [ -f "$d/SHA256SUMS" ]; then vd=${d%/}; fi
done
isums=$run/isos.sums
if [ -n "$vd" ]; then copy_meta "$vd/SHA256SUMS" "$isums"; fi
names() {
	[ -n "$vd" ] || return 0
	awk 'substr($0, 65, 2) == "  " { print substr($0, 67) }' "$isums"
}
vrel=$(names | grep '^ventoy/ventoy-[^/]*-linux\.tar\.gz$' | tail -n 1) || :
[ -n "$vrel" ] ||
	die "the drive has no Ventoy: public/isos holds no ventoy/ventoy-*-linux.tar.gz (the isos set's ventoy source in preserver's catalog). Run 'preserver public isos' with this drive as the primary, then try again."
vver=${vrel#ventoy/ventoy-}
vver=${vver%-linux.tar.gz}

# The ISOs to copy, as paths in the version: the names given, else every Fedora netinst.
isos=
pick() {
	case $1 in
	*[!A-Za-z0-9._+-]* | '' | .*) die "ISO name '$1' holds characters Ventoy's settings cannot carry; refused" ;;
	esac
	r=$(names | awk -v n="$1" '{ b = $0; sub(/.*\//, "", b) } b == n && /\.iso$/ { print; exit }')
	[ -n "$r" ] || die "public/isos has no ISO named $1; it has: $(names | grep '\.iso$' | sed 's,.*/,,' | tr '\n' ' ')"
	# The list is split on blanks below.
	case $r in
	*[!A-Za-z0-9._+/-]*) die "$r: an unexpected path in $vd/SHA256SUMS; refused" ;;
	esac
	isos="$isos$r
"
}
if [ $# -eq 0 ]; then
	for r in $(names | grep '^fedora-netinst/Fedora-Everything-netinst-[A-Za-z0-9._+-]*\.iso$'); do pick "${r##*/}"; done
	[ -n "$isos" ] || echo "public/isos has no Fedora netinst; the stick gets Ventoy and the kit only"
else
	for n in "$@"; do pick "$n"; done
fi

# The disk: whole, not this drive's, nothing on it in use. Its identity is taken before the model
# and size shown for confirmation, so the root half erases only the disk that was shown.
type=$(lsblk -dn -o TYPE -- "$dev") || die "lsblk does not know $dev"
[ "$type" = disk ] || die "$dev is a $type, not a whole disk; give the disk itself, such as /dev/sdb"
src=$(drive_field SOURCE) || src=
[ -n "$src" ] || die "findmnt cannot tell which device holds the drive at $drive"
tree=$(lsblk -nr -o PATH -- "$dev") || die "lsblk cannot read $dev"
printf '%s\n' "$tree" | grep -qxF -- "$src" && die "$dev holds this preserver drive ($src); pick another disk"
m=$(busy "$dev") || die "lsblk cannot read $dev"
if [ -n "$m" ]; then
	printf '%s\n' "$m" | grep -q ' mounted at /$' && die "$dev holds the running system (/ is mounted from it); refused"
	die "$dev is in use; unmount, close or export what is on it first if this is really the disk to erase:
$m"
fi
id=$(ident "$dev") || die "lsblk cannot read $dev"
case $id in
'disk '*) ;;
*) die "lsblk gives no identity for $dev" ;;
esac
bytes=$(lsblk -dnb -o SIZE -- "$dev")
size=$(lsblk -dn -o SIZE -- "$dev" | sed 's/^ *//; s/ *$//')
model=$(lsblk -dn -o MODEL -- "$dev" | sed 's/^ *//; s/ *$//')
case $bytes in
'' | *[!0-9]*) die "lsblk gives no size for $dev" ;;
esac
case $size$model in
*[[:cntrl:]]*) die "lsblk's model or size for $dev holds a control character; refused" ;;
esac
# Not "want": fetch (common.sh) sets that.
confirm=$size
[ -z "$model" ] || confirm="$model $size"

# Room: the ISOs and the kit, beside the 32 MiB VTOYEFI partition, with some slack.
need=$(du -sk -- "$kit" | awk '{ print $1 }')
for r in $isos; do
	need=$((need + $(du -sk -- "$vd/$r" | awk '{ print $1 }')))
done
room=$((bytes / 1024 - 65536))
[ "$need" -le "$room" ] || die "the ISOs and the kit need $((need / 1024)) MiB; $dev holds about $((room / 1024)) MiB once Ventoy is on it"

# Everything that can fail without root happens before the question: Ventoy is unpacked from a
# checked copy, and a kickstart is written for each Fedora netinst.
fetch "$vrel" "$run/ventoy.tar.gz" "$vd" "$isums" || exit 1
mkdir -- "$run/ventoy"
tar -xzf "$run/ventoy.tar.gz" -C "$run/ventoy" || die "unpacking ${vrel##*/} failed"
vdir=
for d in "$run"/ventoy/ventoy-*/; do
	if [ -f "$d/Ventoy2Disk.sh" ]; then vdir=${d%/}; fi
done
[ -n "$vdir" ] || die "${vrel##*/} holds no ventoy-*/Ventoy2Disk.sh"
json=
for r in $isos; do
	n=${r##*/}
	case $n in
	Fedora-Everything-netinst-*) ;;
	*) continue ;;
	esac
	v=${n#Fedora-Everything-netinst-}
	a=x86_64
	case $v in
	[a-z]*-*)
		a=${v%%-*}
		v=${v#*-}
		;;
	esac
	v=${v%%-*}
	if kit_sh scripts/make-ks.sh --release "$v" --arch "$a" --out "$run/ks-$v-$a.cfg" >/dev/null; then
		json="$json${json:+,
}    { \"image\": \"/$n\", \"template\": \"/ventoy/ks-$v-$a.cfg\", \"autosel\": 1 }"
	else
		echo "no kickstart for $n: it boots on the stick without one" >&2
	fi
done

cat <<EOF

About to erase $dev ($confirm) and install Ventoy $vver on it.

This runs Ventoy2Disk.sh, a third-party script from the Ventoy project, as root. preserver
checked it only against the sha256.txt Ventoy publishes on GitHub, over HTTPS; Ventoy signs
nothing, so it is as trustworthy as the Ventoy GitHub account. Every partition and file on
$dev is lost. Your answer below also answers Ventoy2Disk.sh's own two questions.

Then the stick gets:
$(for r in $isos; do printf '  %s\n' "${r##*/}"; done)  kit/ (this recovery kit)

To go on, type the disk's model and size exactly as shown:
  $confirm
EOF
printf '> '
IFS= read -r answer || answer=
[ "$answer" = "$confirm" ] || die "'$answer' does not match '$confirm'; nothing was written"

as_root "run Ventoy2Disk.sh -I $dev" "$vdir" "$dev" "$id" || die "Ventoy2Disk.sh did not install Ventoy on $dev"
if command -v udevadm >/dev/null 2>&1; then udevadm settle --timeout=30 || :; fi
part=$(lsblk -nr -o PATH,LABEL -- "$dev" | awk '$2 == "Ventoy" { print $1; exit }')
[ -n "$part" ] || die "Ventoy2Disk.sh ended, but $dev has no partition labelled Ventoy"

# mount_part: sets $mnt to where $part is mounted, mounting it with udisksctl unless something
# (a desktop that automounts the new partition) already has. An automount can also land between
# the look and udisksctl, which then fails as already mounted: what counts is that it is mounted.
mount_part() {
	mnt=$(lsblk -nr -o MOUNTPOINT -- "$part" | unescape)
	if [ -z "$mnt" ]; then
		err=$(udisksctl mount --block-device "$part" 2>&1 >/dev/null) || :
		mnt=$(lsblk -nr -o MOUNTPOINT -- "$part" | unescape)
		[ -n "$mnt" ] || die "udisksctl could not mount $part${err:+: $err}"
	fi
	[ -d "$mnt" ] || die "$part is mounted at $mnt, which is not a directory here"
}
mount_part

for r in $isos; do
	echo "copying ${r##*/}"
	cp -- "$vd/$r" "$mnt/${r##*/}"
done
echo "copying the kit"
cp -R -- "$kit" "$mnt/kit"
if [ -n "$json" ]; then
	printf '{\n  "auto_install": [\n%s\n  ]\n}\n' "$json" >"$run/ventoy.json"
	mkdir -p -- "$mnt/ventoy"
	cp -- "$run"/ks-*.cfg "$run/ventoy.json" "$mnt/ventoy/"
fi
# Hashed right after cp, the copies would be read from the page cache, not from the stick. So
# everything is written out first (sync -f, unlike plain sync, reports write-back errors), and
# read back after a remount, which drops the cached pages.
echo "writing to the stick and reading it back"
sync -f -- "$mnt" || die "writing to the stick on $dev failed; it is not usable"
udisksctl unmount --block-device "$part" >/dev/null || die "udisksctl could not unmount $part to read the stick back"
mount_part
for r in $isos; do
	got=$(sha256sum <"$mnt/${r##*/}")
	[ "${got%% *}" = "$(listed "$r" "$isums")" ] || die "the copy of ${r##*/} on the stick does not match $vd/SHA256SUMS as it was when this script started"
done
# The kit was copied after the prompt: its SHA256SUMS must be the one taken at the start before it
# vouches for the rest.
[ "$(sha256sum <"$run/SHA256SUMS")" = "$(sha256sum <"$mnt/kit/SHA256SUMS")" ] ||
	die "the kit's SHA256SUMS on the drive changed after this script started; the kit on the stick is not the one checked"
(cd "$mnt/kit" && sha256sum -c --quiet SHA256SUMS) || die "the kit on the stick does not match its SHA256SUMS"
if [ -n "$json" ]; then
	for f in "$run"/ks-*.cfg "$run/ventoy.json"; do
		[ "$(sha256sum <"$f")" = "$(sha256sum <"$mnt/ventoy/${f##*/}")" ] || die "ventoy/${f##*/} on the stick is not what was written"
	done
fi
udisksctl unmount --block-device "$part" >/dev/null || die "the stick is ready but udisksctl could not unmount $part; eject it before pulling it"
cat <<EOF
The Ventoy stick on $dev is ready and unmounted.
Boot from it and pick an ISO. For the Fedora netinst, keep this drive plugged in: its kickstart
installs every package from the drive and asks for the disk, user and language as usual.
With Secure Boot on, Ventoy asks once to enrol its key (MOK); see kit/README.txt.
EOF
