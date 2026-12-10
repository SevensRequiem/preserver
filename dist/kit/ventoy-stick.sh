#!/bin/sh
# Makes a Ventoy stick from this drive: installs Ventoy (the drive's copy of its Linux release,
# public/isos) on a whole disk, which erases it, then copies ISOs from the drive and the kit onto
# the stick, with a kickstart (make-ks.sh) so the Fedora netinst installs from this drive's repos.
# Ventoy2Disk.sh is a third-party script and runs as root, one pkexec or sudo prompt, only after
# you type the disk's model and size. The disk this drive is on and any disk with a mounted
# filesystem are refused. Without ISO names it copies the Fedora netinst.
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

# mounted DEV: what of DEV and everything on it is mounted, one "PATH MOUNTPOINT" per line.
mounted() {
	l=$(lsblk -nr -o PATH,MOUNTPOINT -- "$1") || return 1
	printf '%s\n' "$l" | awk 'NF >= 2'
}

# The root half: --as-root DIR DEV, run once through pkexec or sudo. It checks DEV again (a disk
# can be mounted while you type) and runs Ventoy2Disk.sh -i from its own directory, as it needs.
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	[ $# -eq 2 ] || fail "usage: --as-root DIR DEV"
	dev_ok "$2" || fail "refused device: $2"
	[ -f "$1/Ventoy2Disk.sh" ] || fail "no Ventoy2Disk.sh in $1"
	m=$(mounted "$2") || fail "lsblk cannot read $2"
	[ -z "$m" ] || fail "$2 has a mounted filesystem now ($m); nothing was written"
	cd -- "$1"
	exec sh ./Ventoy2Disk.sh -i "$2"
fi

# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

if [ $# -lt 1 ]; then
	echo "usage: sh $0 /dev/sdX [ISO-NAME ...]" >&2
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

# The newest version of the isos set, and Ventoy in it.
vd=
for d in "$archive"/public/isos/*/; do
	if [ -f "$d/SET.toml" ] && [ -f "$d/SHA256SUMS" ]; then vd=${d%/}; fi
done
names() {
	[ -n "$vd" ] || return 0
	awk 'substr($0, 65, 2) == "  " { print substr($0, 67) }' "$vd/SHA256SUMS"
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

# The disk: whole, not this drive's, nothing on it mounted.
type=$(lsblk -dn -o TYPE -- "$dev") || die "lsblk does not know $dev"
[ "$type" = disk ] || die "$dev is a $type, not a whole disk; give the disk itself, such as /dev/sdb"
src=$(drive_field SOURCE) && [ -n "$src" ] || die "findmnt cannot tell which device holds the drive at $drive"
tree=$(lsblk -nr -o PATH -- "$dev") || die "lsblk cannot read $dev"
printf '%s\n' "$tree" | grep -qxF -- "$src" && die "$dev holds this preserver drive ($src); pick another disk"
m=$(mounted "$dev") || die "lsblk cannot read $dev"
if [ -n "$m" ]; then
	printf '%s\n' "$m" | awk '{ print $2 }' | grep -qx '/' && die "$dev holds the running system (/ is mounted from it); refused"
	die "$dev has mounted filesystems; unmount them first if this is really the disk to erase:
$m"
fi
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
rundir
fetch "$vrel" "$run/ventoy.tar.gz" "$vd" || exit 1
mkdir -- "$run/ventoy"
tar -xzf "$run/ventoy.tar.gz" -C "$run/ventoy" || die "unpacking ${vrel##*/} failed"
vdir=
for d in "$run"/ventoy/ventoy-*/; do
	if [ -f "$d/Ventoy2Disk.sh" ]; then vdir=${d%/}; fi
done
[ -n "$vdir" ] || die "${vrel##*/} holds no ventoy-*/Ventoy2Disk.sh"
sh=$(command -v sh)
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
	if "$sh" "$kit/scripts/make-ks.sh" --release "$v" --arch "$a" --out "$run/ks-$v-$a.cfg" >/dev/null; then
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
$dev is lost. Ventoy2Disk.sh asks for its own confirmation too.

Then the stick gets:
$(for r in $isos; do printf '  %s\n' "${r##*/}"; done)  kit/ (this recovery kit)

To go on, type the disk's model and size exactly as shown:
  $confirm
EOF
printf '> '
IFS= read -r answer || answer=
[ "$answer" = "$confirm" ] || die "'$answer' does not match '$confirm'; nothing was written"

as_root ventoy-stick.sh "run Ventoy2Disk.sh -i $dev" "$vdir" "$dev" || die "Ventoy2Disk.sh did not install Ventoy on $dev"
if command -v udevadm >/dev/null 2>&1; then udevadm settle --timeout=30 || :; fi
part=$(lsblk -nr -o PATH,LABEL -- "$dev" | awk '$2 == "Ventoy" { print $1; exit }')
[ -n "$part" ] || die "Ventoy2Disk.sh ended, but $dev has no partition labelled Ventoy"
udisksctl mount --block-device "$part" >/dev/null || die "udisksctl could not mount $part"
mnt=$(lsblk -nr -o MOUNTPOINT -- "$part" | unescape)
[ -n "$mnt" ] && [ -d "$mnt" ] || die "$part is not mounted after udisksctl mount"

for r in $isos; do
	n=${r##*/}
	echo "copying $n"
	cp -- "$vd/$r" "$mnt/$n"
	got=$(sha256sum <"$mnt/$n")
	[ "${got%% *}" = "$(listed "$r" "$vd/SHA256SUMS")" ] || die "the copy of $n on the stick does not match $vd/SHA256SUMS"
done
echo "copying the kit"
cp -R -- "$kit" "$mnt/kit"
(cd "$mnt/kit" && sha256sum -c --quiet SHA256SUMS) || die "the kit on the stick does not match its SHA256SUMS"
if [ -n "$json" ]; then
	mkdir -p -- "$mnt/ventoy"
	cp -- "$run"/ks-*.cfg "$mnt/ventoy/"
	printf '{\n  "auto_install": [\n%s\n  ]\n}\n' "$json" >"$mnt/ventoy/ventoy.json"
fi
sync
udisksctl unmount --block-device "$part" >/dev/null || die "the stick is ready but udisksctl could not unmount $part; eject it before pulling it"
cat <<EOF
The Ventoy stick on $dev is ready and unmounted.
Boot from it and pick an ISO. For the Fedora netinst, keep this drive plugged in: its kickstart
installs every package from the drive and asks for the disk, user and language as usual.
With Secure Boot on, Ventoy asks once to enrol its key (MOK); see kit/README.txt.
EOF
