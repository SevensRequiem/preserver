#!/bin/sh
# Builds a Fedora live ISO from the repos on this drive, without a network, with preserver and
# this kit inside: livemedia-creator --make-iso --no-virt, run as root once (pkexec or sudo).
# Every package in the image is checked against the Fedora keys in kit/offline/keys/fedora.gpg
# (the installer itself checks no signatures), but only after the install: a package swapped on
# the drive has run its scriptlets as root by the time it fails the build. The ISO goes to
# <drive>/preserver/builds/live-<date>.iso, which copies to other drives leave out.
# Needs Fedora with the drive's release, and the packages lorax, lorax-lmc-novirt and pykickstart.
# Run it as: sh kit/scripts/build-live.sh
set -eu
export LC_ALL=C

# The root half: --as-root KS WORK RELEASE UID:GID, run once through pkexec or sudo. The ISO and
# logs land in WORK, handed back to the user where the filesystem keeps owners.
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	[ $# -eq 4 ] || fail "usage: --as-root KS WORK RELEASE UID:GID"
	case $1$2 in
	/*/*) ;;
	*) fail "refused paths: $1 $2" ;;
	esac
	case $3 in
	'' | *[!0-9]*) fail "refused release: $3" ;;
	esac
	case $4 in
	*[!0-9:]* | :* | *: | *:*:*) fail "refused owner: $4" ;;
	*:*) ;;
	*) fail "refused owner: $4" ;;
	esac
	[ -f "$1" ] && [ -d "$2" ] && [ ! -e "$2/out" ] || fail "refused: $1 must be a file and $2 a directory without out/"
	command -v livemedia-creator >/dev/null 2>&1 || fail "livemedia-creator is not installed"
	st=0
	livemedia-creator --make-iso --no-virt --ks "$1" --resultdir "$2/out" --iso-name live.iso \
		--project "preserver live" --releasever "$3" --volid "PRESERVER-LIVE-$3" \
		--logfile "$2/livemedia.log" || st=$?
	# FAT, exFAT and NTFS keep no owners: there the mount's owner already holds every file.
	chown -R -- "$4" "$2" 2>/dev/null || :
	exit "$st"
fi

# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

[ $# -eq 0 ] || {
	echo "usage: sh $me" >&2
	exit 2
}
on_drive
host_fedora
case $arch in
x86_64) boot='grub2-efi-x64-cdboot
grub2-pc
grub2-tools-extra
shim-x64
syslinux' ;;
aarch64) boot='grub2-efi-aa64-cdboot
shim-aa64' ;;
*) die "live ISOs are built for x86_64 and aarch64 only, not $arch" ;;
esac
if ! fedora_repo "$ver" "$arch"; then
	[ -z "$have" ] || die "this machine is Fedora $ver $arch, and livemedia-creator builds that release; the drive has only $have"
	die "this machine is Fedora $ver $arch; the drive has no Fedora repo (the public set repo-fedora) yet"
fi

command -v rpm >/dev/null 2>&1 || die "rpm is missing: is this Fedora?"
missing=
for p in lorax lorax-lmc-novirt pykickstart; do
	rpm -q --quiet -- "$p" || missing="$missing $p"
done
[ -z "$missing" ] || die "missing packages:$missing. Install them with
  sudo dnf install$missing
or, without a network, from this drive (sh kit/scripts/offline-dnf.sh first):
  sudo dnf --repo='preserver-offline*' install$missing"

builds=$archive/builds
[ ! -L "$builds" ] || die "$builds is a link; refused"
iso=$builds/live-$(date -u +%Y-%m-%d).iso
[ ! -e "$iso" ] || die "$iso already exists; move it aside to build another today"

# What goes into the image, checked against the kit's SHA256SUMS: the Fedora keys and the
# release preserver for this machine, else the host build.
fetch offline/keys/fedora.gpg "$run/fedora.gpg" || exit 1
a=$(host_arch) || exit 1
bin=
for c in preserver/release/preserver-$a-unknown-linux-musl "$kit"/preserver/host/preserver-"$a"-unknown-linux-*; do
	c=${c#"$kit"/}
	[ -f "$kit/$c" ] || continue
	if fetch "$c" "$run/preserver" && chmod 755 -- "$run/preserver" && "$run/preserver" --version >/dev/null 2>&1; then
		bin=$run/preserver
		echo "putting the kit's $c in the image"
		break
	fi
	rm -f -- "$run/preserver"
done
[ -n "$bin" ] || die "no preserver in the kit runs on this machine"

# The image's kit is a copy in the run dir, made here: root's cp -R in the %post walks the paths it
# copies by name, so a folder on the drive swapped for a link while it runs would carry whatever
# that link names on this machine into the image, and a file the SHA256SUMS copy does not list
# would go in unchecked. Only the names the SHA256SUMS copy lists are copied, each checked.
mkdir -- "$run/kit"
cp -- "$run/SHA256SUMS" "$run/kit/SHA256SUMS"
sed -n 's/^[0-9a-f]\{64\}  //p' "$run/SHA256SUMS" >"$run/kit.list"
while IFS= read -r f; do
	case /$f/ in
	*/../* | */./* | *//*) die "the kit's SHA256SUMS lists $f, which is not a plain path in the kit; refused" ;;
	esac
	case $f in */*) mkdir -p -- "$run/kit/${f%/*}" ;; esac
	fetch "$f" "$run/kit/$f" || exit 1
done <"$run/kit.list"

# q (common.sh) quotes for the kickstart; on_drive and this refuse control characters.
case $run in
*[[:cntrl:]]*) die "the run directory's path holds a control character; refused" ;;
esac

mkdir -p -- "$builds"
work=$(mktemp -d "$builds/.live-XXXXXX")
release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
{
	cat <<EOF
# Written by the preserver kit (sh kit/scripts/build-live.sh) for livemedia-creator --make-iso
# --no-virt, which installs into an image file: the part line only sizes that image.
lang en_US.UTF-8
keyboard us
timezone UTC
selinux --enforcing
firewall --enabled
network --bootproto=dhcp --device=link
rootpw --lock
bootloader --location=none
part / --size=8192 --fstype=ext4
shutdown
url --url=$release_url
EOF
	if [ -n "$updates_url" ]; then echo "repo --name=preserver-updates --baseurl=$updates_url"; fi
	cat <<EOF

%packages
@core
kernel
kernel-modules
kernel-modules-extra
dracut-live
dracut-config-generic
-dracut-config-rescue
glibc-langpack-en
$boot
age
git-core
rsync
cryptsetup
zstd
%end

%post
# The live system's root logs in on the console without a password.
passwd -d root >/dev/null
%end

%post --nochroot --erroronfail
set -eu
root=\${ANA_INSTALL_PATH:-/mnt/sysimage}
release=$(q "$release")
updates=$(q "$updates")
key=$(q "$run/fedora.gpg")
bin=$(q "$bin")
kit=$(q "$run/kit")
sums=$(q "$run/SHA256SUMS")
k=\$(mktemp -d)
trap 'rm -rf "\$k"' EXIT
mkdir "\$k/db" "\$k/ks"
rpmkeys --dbpath "\$k/db" --define "_keyringpath \$k/ks" --import "\$key"
# The installer checks no signatures, so every package in the image must be the drive's file
# (same header digest) and that file signed by a Fedora key. Only an imported key is skipped: name
# gpg-pubkey, no arch, and nothing an installed package could carry (files or scripts); a package
# merely named gpg-pubkey-* is checked like any other. NAME and ARCH appear twice per line, so a
# blank in either adds fields and the line is refused.
rpm --root "\$root" -qa --qf '%{NAME} %{ARCH} -%|FILENAMES?{f}|%|PRETRANS?{s}|%|PREIN?{s}|%|POSTIN?{s}|%|PREUN?{s}|%|POSTUN?{s}|%|POSTTRANS?{s}|%|TRIGGERSCRIPTS?{s}|%|FILETRIGGERSCRIPTS?{s}|%|TRANSFILETRIGGERSCRIPTS?{s}| %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{SHA256HEADER}\n' >"\$k/installed"
n=0
while read -r name arch carry nevra hdr rest; do
	[ -n "\$hdr" ] && [ -z "\$rest" ] || { echo "rpm listed an unreadable package line: \$name \$arch \$nevra" >&2; exit 1; }
	if [ "\$name \$arch \$carry" = "gpg-pubkey (none) -" ]; then continue; fi
	c=\$(printf '%s' "\$nevra" | awk '{ print tolower(substr(\$0, 1, 1)) }')
	f=
	for d in "\$release" "\$updates"; do
		if [ -n "\$d" ] && [ -f "\$d/Packages/\$c/\$nevra.rpm" ]; then f=\$d/Packages/\$c/\$nevra.rpm; fi
	done
	[ -n "\$f" ] || { echo "\$nevra is in the image but not in the drive's repos" >&2; exit 1; }
	[ "\$(rpm -qp --nosignature --qf '%{SHA256HEADER}' -- "\$f")" = "\$hdr" ] ||
		{ echo "\$nevra in the image is not the drive's \$f" >&2; exit 1; }
	case \$(rpmkeys --dbpath "\$k/db" --define "_keyringpath \$k/ks" --checksig -- "\$f") in
	*': digests signatures OK') ;;
	*) echo "\$f is not signed by a Fedora key" >&2; exit 1 ;;
	esac
	n=\$((n + 1))
done <"\$k/installed"
[ "\$n" -gt 0 ] || { echo "the image holds no packages" >&2; exit 1; }
echo "\$n packages checked against the Fedora keys"
mkdir -p "\$root/usr/local/bin" "\$root/usr/local/share/preserver"
cp -- "\$bin" "\$root/usr/local/bin/preserver"
chmod 755 "\$root/usr/local/bin/preserver"
dst=\$root/usr/local/share/preserver/kit
# The kit comes from the run dir, never the drive: build-live copied the names its SHA256SUMS copy
# lists there and checked each before the prompt. The image's copy is held to the same: that
# SHA256SUMS, only files and folders, every listed file matching and nothing else.
cp -R -- "\$kit" "\$dst"
odd=\$(find "\$dst" ! -type f ! -type d | head -n 3)
[ -z "\$odd" ] ||
	{ echo "the kit copy holds something other than files and folders (\$odd); not putting it in the image" >&2; exit 1; }
[ "\$(sha256sum <"\$sums")" = "\$(sha256sum <"\$dst/SHA256SUMS")" ] ||
	{ echo "the kit copy's SHA256SUMS is not the one build-live took at the start; not putting it in the image" >&2; exit 1; }
(cd "\$dst" && sha256sum -c --quiet SHA256SUMS)
listed=\$(sed -n 's/^[0-9a-f]\{64\}  //p' "\$dst/SHA256SUMS" | sort -u | wc -l)
held=\$(cd "\$dst" && find . -type f ! -path ./SHA256SUMS | wc -l)
[ "\$listed" -eq "\$held" ] ||
	{ echo "the kit copy holds files its SHA256SUMS does not list; not putting it in the image" >&2; exit 1; }
%end
EOF
} >"$run/live.ks"

cat <<EOF
Building a Fedora $ver $arch live ISO from this drive. livemedia-creator runs as root and takes
a while; its logs go to $work.
EOF
# The kickstart stays in the run dir: livemedia-creator reads it only once the prompt closes and
# runs its %post --nochroot as root on this machine, so a copy on the drive could be anything by
# then. The one in $work is only a record.
if ! as_root "run livemedia-creator for $iso" "$run/live.ks" "$work" "$ver" "$(id -u):$(id -g)"; then
	cp -- "$run/live.ks" "$work/live.ks" || :
	die "livemedia-creator failed; its logs and the kickstart are in $work"
fi
[ -s "$work/out/live.iso" ] || die "livemedia-creator ended without an ISO; its logs are in $work"
mv -- "$work/out/live.iso" "$iso"
rm -rf -- "$work"
cat <<EOF
Wrote $iso
Write it to a stick, or copy it onto a Ventoy stick (kit/scripts/ventoy-stick.sh). It boots to a console where root logs in without a password;
preserver is /usr/local/bin/preserver and the kit is /usr/local/share/preserver/kit.
EOF
