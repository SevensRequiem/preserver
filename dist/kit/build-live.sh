#!/bin/sh
# Builds a Fedora live ISO from the repos on this drive, without a network, with preserver and
# this kit inside: livemedia-creator --make-iso --no-virt, run as root once (pkexec or sudo).
# The installer checks no signatures and runs every package's scriptlets as root on this machine,
# so before root is asked the packages the image needs are copied off the drive into the run
# directory, each checked against the Fedora keys in kit/offline/keys/fedora.gpg, and the checked
# copies become the only repo the kickstart names. The ISO is built in the run directory, then
# copied to <drive>/preserver/builds/live-<date>.iso, which copies to other drives leave out; both
# filesystems are checked for room for it before root is asked, and an ISO the drive does not take
# is kept under ~/.cache/preserver.
# Needs Fedora with the drive's release, and the packages lorax, lorax-lmc-novirt, pykickstart and
# createrepo_c. Run it as: sh kit/scripts/build-live.sh
set -eu
export LC_ALL=C

# The root half: --as-root KS WORK RELEASE UID:GID, run once through pkexec or sudo. The ISO and
# logs land in WORK, then handed back to the user. livemedia-creator opens its result dir, its log
# file and the program.log and anaconda/ beside it by name and follows links as root, so WORK is an
# empty folder in the run dir (the user's, mode 0700), never on the drive, whose writers could plant
# a link there to any file on this machine while the prompt waits.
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
	if [ ! -f "$1" ] || [ -h "$2" ] || [ ! -d "$2" ] || [ -n "$(ls -A -- "$2")" ]; then
		fail "refused: $1 must be a file and $2 an empty directory, not a link"
	fi
	command -v livemedia-creator >/dev/null 2>&1 || fail "livemedia-creator is not installed"
	st=0
	livemedia-creator --make-iso --no-virt --ks "$1" --resultdir "$2/out" --iso-name live.iso \
		--project "preserver live" --releasever "$3" --volid "PRESERVER-LIVE-$3" \
		--logfile "$2/livemedia.log" || st=$?
	# Handed back so the user half can read the logs and its cleanup can remove WORK; a failure
	# leaves the build's outcome as it was and is only said.
	chown -R -- "$4" "$2" || echo "could not hand $2 back to $4; remove it as root" >&2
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
# boot: what lorax's live templates take from the image to make it boot (the BIOS and UEFI CD
# loaders, shim, syslinux's menu files), and what anaconda adds for its bootloader step on either
# firmware (grub2-efi, efibootmgr, grub2-tools, grub2-pc), so the image does not depend on how
# this machine booted.
case $arch in
x86_64) boot='grub2-efi-x64-cdboot
grub2-efi-x64
grub2-pc
grub2-tools
grub2-tools-extra
efibootmgr
shim-x64
syslinux' ;;
aarch64) boot='grub2-efi-aa64-cdboot
grub2-efi-aa64
grub2-tools
efibootmgr
shim-aa64' ;;
*) die "live ISOs are built for x86_64 and aarch64 only, not $arch" ;;
esac
if ! fedora_repo "$ver" "$arch"; then
	[ -z "$have" ] || die "this machine is Fedora $ver $arch, and livemedia-creator builds that release; the drive has only $have"
	die "this machine is Fedora $ver $arch; the drive has no Fedora repo (the public set repo-fedora) yet"
fi

for c in dnf rpm rpmkeys flock; do
	command -v "$c" >/dev/null 2>&1 || die "$c is missing: is this Fedora?"
done
missing=
for p in lorax lorax-lmc-novirt pykickstart createrepo_c; do
	rpm -q --quiet -- "$p" || missing="$missing $p"
done
[ -z "$missing" ] || die "missing packages:$missing. Install them with
  sudo dnf install$missing
or, without a network, from this drive (sh kit/scripts/offline-dnf.sh first):
  sudo dnf --repo='preserver-offline*' install$missing"

builds=$archive/builds
[ ! -L "$builds" ] || die "$builds is a link; refused"
iso=$builds/live-$(date -u +%Y-%m-%d).iso
# One build per drive at a time, for the whole run: two runs on one day would both find the name
# free here, and the later one's rename would replace the earlier one's ISO. The lock is on the
# folder itself (no lock file on the drive), and goes with the process, also when it is killed.
mkdir -p -- "$builds"
exec 9<"$builds"
flock -n -E 75 9 || case $? in
75) die "another build-live is building into $builds; wait for it to end" ;;
*) die "cannot lock $builds" ;;
esac
if [ -e "$iso" ] || [ -h "$iso" ]; then
	die "$iso already exists; move it aside to build another today"
fi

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

# The packages. livemedia-creator --no-virt runs anaconda on this machine as root, and anaconda
# installs with signature checks off: whatever it reads from a repo runs its scriptlets as root
# before anything could look at it. So the image is installed only from checked copies: dnf works
# out what the kickstart needs from the drive's repos, those rpms are copied into the run dir and
# each checked against the kit's Fedora keys, and createrepo_c makes the checked copies the one
# repo the kickstart names. Nothing of it is on the drive when root reads it.
#
# pkgs: the kickstart's %packages besides @core. The second line is what anaconda adds by itself
# for this kickstart (ext4, the firewall and timezone commands, the network), listed so the checked
# repo holds it. A package anaconda still asks for that the repo lacks stops the build: the repo is
# all it can install from.
pkgs="kernel kernel-modules kernel-modules-extra dracut-live dracut-config-generic glibc-langpack-en
e2fsprogs firewalld chrony NetworkManager langpacks-core-en
$boot
age git-core rsync cryptsetup zstd"
# nopkgs: the kickstart's exclusions, which dnf leaves out of the resolve as anaconda does.
nopkgs=dracut-config-rescue

# The drive's comps, for @core and for the checked repo, so anaconda reads the groups dnf used.
# repomd's group entry names it; Fedora's is zstd-compressed. At most 32 MiB come out, as for any
# drive metadata (copy_meta).
copy_meta "$release/repodata/repomd.xml" "$run/repomd.xml"
groups=$(awk 'BEGIN { RS = "<" }
/^data[ \t\r\n]/ { t = ""; if (match($0, /type="[^"]*"/)) t = substr($0, RSTART + 6, RLENGTH - 7) }
/^location[ \t\r\n]/ && t == "group" {
	if ($0 ~ /xml:base/) exit
	if (match($0, /href="[^"]*"/)) print substr($0, RSTART + 6, RLENGTH - 7)
	exit
}' "$run/repomd.xml")
case $groups in
repodata/*/* | repodata/.*) die "the drive's repomd names its comps as $groups; refused" ;;
repodata/[A-Za-z0-9]*) ;;
*) die "the drive's Fedora $ver repo has no comps (no group entry in $release/repodata/repomd.xml)" ;;
esac
case $groups in *[!A-Za-z0-9._/-]*) die "the drive's repomd names its comps as $groups; refused" ;; esac
c=$release/$groups
if [ -h "$c" ] || [ ! -f "$c" ]; then die "$c is not a regular file; refused"; fi
# unpack FILE: FILE decompressed by its name to stdout.
unpack() {
	case $1 in
	*.zst) zstd -dcq -- "$1" ;;
	*.xz) xz -dc -- "$1" ;;
	*.gz) gzip -dc -- "$1" ;;
	*.xml) cat -- "$1" ;;
	*) echo "$1: unknown compression" >&2; return 1 ;;
	esac
}
{ unpack "$c" || : >"$run/comps.err"; } | head -c 33554433 >"$run/comps.xml"
[ "$(($(wc -c <"$run/comps.xml")))" -le 33554432 ] || die "$c unpacks to more than 32 MiB; refused"
[ ! -e "$run/comps.err" ] || die "cannot unpack $c"
# The mandatory, default and conditional members of group core (anaconda installs those of @core;
# a conditional one is taken whatever it depends on, as a spare).
awk 'BEGIN { RS = "<" }
/^group[ \t\r\n>]/ { g = 1; id = ""; n = 0; next }
g && /^\/group>/ { if (id == "core") { for (i = 1; i <= n; i++) print p[i]; found = 1 } g = 0; next }
g && /^id>/ { id = $0; sub(/^id>/, "", id); gsub(/[ \t\r\n]/, "", id); next }
g && /^packagereq[ \t\r\n>]/ {
	head = $0; sub(/>.*/, "", head)
	if (head ~ /type="optional"/) next
	name = $0; sub(/^[^>]*>/, "", name); gsub(/[ \t\r\n]/, "", name)
	p[++n] = name
}
END { exit !found }' "$run/comps.xml" >"$run/core.list" || die "the drive's comps ($c) has no group core"
# shellcheck disable=SC2086 # pkgs is a list of plain names, one word each
printf '%s\n' $pkgs | cat - "$run/core.list" | awk -v x=" $nopkgs " 'index(x, " " $0 " ") == 0 && !seen[$0]++' >"$run/live.names"
if grep -qv '^[A-Za-z0-9][A-Za-z0-9._+-]*$' "$run/live.names"; then
	die "the drive's comps ($c) lists a package name that is not one: $(grep -v '^[A-Za-z0-9][A-Za-z0-9._+-]*$' "$run/live.names" | head -n 1 | tr -c '[:print:]\n' '?')"
fi

# What the image needs, as file:// URLs into the drive's two repos: once resolved together, as
# anaconda resolves its one transaction, and once name by name, which adds the other providers a
# smaller set would pick. Recommends count (anaconda installs them), the host's installed packages
# do not (--alldeps), and only this machine's architecture and noarch. reposdir=/dev/null keeps
# the host's repo files out, so no other kit script's repo ids can clash with these.
release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
mkdir -- "$run/live" "$run/live/Packages" "$run/db" "$run/ks"
for how in --together ''; do
	set -- -q --releasever="$ver" --setopt=reposdir=/dev/null --setopt=cachedir="$run/dnf-cache" \
		--setopt=logdir="$run" --setopt=install_weak_deps=True --setopt=excludepkgs="$nopkgs" \
		--repofrompath="preserver-live,$release_url" --repo=preserver-live
	if [ -n "$updates_url" ]; then
		set -- "$@" --repofrompath="preserver-live-updates,$updates_url" --repo=preserver-live-updates
	fi
	# shellcheck disable=SC2046,SC2086 # one checked name per line, none with blanks; how is one word or none
	dnf "$@" download --resolve --alldeps $how --arch="$arch" --arch=noarch --url -- $(cat "$run/live.names") \
		>>"$run/live.urls" 2>>"$run/dnf.log" ||
		die "dnf could not resolve the image's packages from the drive's Fedora $ver repos; dnf said:
$(tail -n 5 -- "$run/dnf.log")"
done

# Each URL must be a Packages/<x>/<name>.rpm of one of the two repos, written as given to dnf or
# as the plain path; one copy per file name, the first. Lines are "<repo> <path in the repo>".
LIVE_R1=$release_url/ LIVE_R2=file://$release/ LIVE_U1='' LIVE_U2=''
if [ -n "$updates" ]; then LIVE_U1=$updates_url/ LIVE_U2=file://$updates/; fi
export LIVE_R1 LIVE_R2 LIVE_U1 LIVE_U2
awk 'function dec(s,   out, i, hi, lo) {
	out = ""
	while ((i = index(s, "%")) > 0) {
		hi = index("0123456789abcdef", tolower(substr(s, i + 1, 1))) - 1
		lo = index("0123456789abcdef", tolower(substr(s, i + 2, 1))) - 1
		if (hi < 0 || lo < 0) return ""
		out = out substr(s, 1, i - 1) sprintf("%c", hi * 16 + lo)
		s = substr(s, i + 3)
	}
	return out s
}
function under(p) { return p != "" && substr($0, 1, length(p)) == p ? substr($0, length(p) + 1) : "" }
$0 == "" { next }
{
	repo = "release"; rel = under(ENVIRON["LIVE_R1"])
	if (rel == "") rel = under(ENVIRON["LIVE_R2"])
	if (rel == "") { repo = "updates"; rel = under(ENVIRON["LIVE_U1"]) }
	if (rel == "") rel = under(ENVIRON["LIVE_U2"])
	rel = dec(rel)
	if (rel !~ /^Packages\/[A-Za-z0-9]\/[A-Za-z0-9][A-Za-z0-9._+~^-]*\.rpm$/) {
		l = $0; gsub(/[^[:print:]]/, "?", l)
		print "dnf named " l ", which is not a package in the drive'\''s Fedora repos; refused" >"/dev/stderr"
		exit 1
	}
	b = rel; sub(/.*\//, "", b)
	if (!seen[b]++) print repo " " rel
}' "$run/live.urls" >"$run/live.list" || exit 1
[ -s "$run/live.list" ] || die "dnf named no packages for the image"

# free_kib PATH: sets free to the KiB df reports free on PATH's filesystem, or fails. The caller
# decides what a failure means: before root it refuses, after the build the ISO must be kept.
free_kib() {
	free=$(df -Pk -- "$1" | awk 'NR == 2 { print $4 }')
	case $free in '' | *[!0-9]*) return 1 ;; esac
}
# Room for the copies, before any is made: the drive's files' lengths, against what the run dir's
# filesystem has free (KiB). Each copy takes at most the length measured here, so a file that
# grows or is swapped after this pass cannot write past the room checked. A length is rounded up
# as s / 1024 + 1, never s + 1023, which wraps negative for a (sparse) file near 2^63 bytes, and
# the sum is held to free after every file, so it stays below free plus one file and cannot wrap.
free_kib "$run" || die "df gave no free space for $run"
n=$(($(wc -l <"$run/live.list")))
need=0
while read -r r rel; do
	if [ "$r" = release ]; then f=$release/$rel; else f=$updates/$rel; fi
	if [ -h "$f" ] || [ ! -f "$f" ]; then die "$f is not a regular file; refused"; fi
	s=$(($(wc -c <"$f")))
	printf '%s %s %s\n' "$r" "$s" "$rel" >>"$run/live.sized"
	need=$((need + s / 1024 + 1))
	[ "$need" -le "$free" ] ||
		die "the image's $n packages need more than the $((free / 1024)) MiB free in $run; refused"
done <"$run/live.list"
echo "copying the image's $n packages ($((need / 1024 + 1)) MiB) off the drive to check them"
while read -r r s rel; do
	if [ "$r" = release ]; then f=$release/$rel; else f=$updates/$rel; fi
	if [ -h "$f" ] || [ ! -f "$f" ]; then die "$f is not a regular file; refused"; fi
	p=$run/live/Packages/${rel##*/}
	head -c "$s" <"$f" >"$p" || die "cannot copy $f"
	[ "$(($(wc -c <"$p")))" -eq "$s" ] || die "$f changed while it was copied; refused"
done <"$run/live.sized"

# Every copy signed by a key in the kit's checked fedora.gpg, in a keyring of its own (never the
# host's rpmdb): an unsigned package or one another key signed stops the build here, before root.
rpmkeys --dbpath "$run/db" --define "_keyringpath $run/ks" --import "$run/fedora.gpg" ||
	die "rpmkeys could not import the kit's Fedora keys"
for p in "$run"/live/Packages/*.rpm; do
	case $(rpmkeys --dbpath "$run/db" --define "_keyringpath $run/ks" --checksig -- "$p") in
	*': digests signatures OK') ;;
	*) die "${p##*/} in the drive's Fedora repos is not signed by a Fedora key in kit/offline/keys/fedora.gpg; refused before asking for root (damaged or altered drive)" ;;
	esac
done
echo "$n packages signed by a Fedora key"
createrepo_c --quiet --groupfile "$run/comps.xml" -- "$run/live" >"$run/createrepo.log" 2>&1 ||
	die "createrepo_c could not index the checked packages:
$(tail -n 5 -- "$run/createrepo.log")"

# Room for the ISO, before root is asked: livemedia-creator writes it into the run dir, beside the
# checked copies, and it is then copied to builds/ on the drive. Its packages' size stands in for
# it (the image is their installed files, squashed), an estimate, not a bound: the drive is held to
# the real ISO again before the copy, and the ISO outlives a failed copy (keep_iso).
free_kib "$run" || die "df gave no free space for $run"
[ "$free" -ge "$need" ] ||
	die "the ISO is built in $run beside the checked packages and takes about their $((need / 1024 + 1)) MiB, and that filesystem has $((free / 1024)) MiB left; refused"
free_kib "$builds" || die "df gave no free space for $builds"
[ "$free" -ge "$need" ] ||
	die "the ISO goes to $builds and takes about its packages' $((need / 1024 + 1)) MiB, and the drive has $((free / 1024)) MiB free; refused"
lw=$run/lmc
mkdir -- "$lw"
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
url --url=$(url "$run/live")

%packages
@core
-$nopkgs
EOF
	# shellcheck disable=SC2086 # pkgs is a list of plain names, one word each
	printf '%s\n' $pkgs
	cat <<EOF
%end

%post
# The live system's root logs in on the console without a password.
passwd -d root >/dev/null
%end

%post --nochroot --erroronfail
set -eu
root=\${ANA_INSTALL_PATH:-/mnt/sysimage}
repo=$(q "$run/live")
key=$(q "$run/fedora.gpg")
bin=$(q "$bin")
kit=$(q "$run/kit")
sums=$(q "$run/SHA256SUMS")
k=\$(mktemp -d)
trap 'rm -rf "\$k"' EXIT
mkdir "\$k/db" "\$k/ks"
rpmkeys --dbpath "\$k/db" --define "_keyringpath \$k/ks" --import "\$key"
# Checked again after the install: build-live checked every copy before root was asked, and this
# holds the image to them, so every package in the image must be a copy in the checked repo (same
# header digest) and that copy signed by a Fedora key. Only an imported key is skipped: name
# gpg-pubkey, no arch, and nothing an installed package could carry (files or scripts); a package
# merely named gpg-pubkey-* is checked like any other. NAME and ARCH appear twice per line, so a
# blank in either adds fields and the line is refused.
rpm --root "\$root" -qa --qf '%{NAME} %{ARCH} -%|FILENAMES?{f}|%|PRETRANS?{s}|%|PREIN?{s}|%|POSTIN?{s}|%|PREUN?{s}|%|POSTUN?{s}|%|POSTTRANS?{s}|%|TRIGGERSCRIPTS?{s}|%|FILETRIGGERSCRIPTS?{s}|%|TRANSFILETRIGGERSCRIPTS?{s}| %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{SHA256HEADER}\n' >"\$k/installed"
n=0
while read -r name arch carry nevra hdr rest; do
	[ -n "\$hdr" ] && [ -z "\$rest" ] || { echo "rpm listed an unreadable package line: \$name \$arch \$nevra" >&2; exit 1; }
	if [ "\$name \$arch \$carry" = "gpg-pubkey (none) -" ]; then continue; fi
	f=\$repo/Packages/\$nevra.rpm
	[ -f "\$f" ] || { echo "\$nevra is in the image but not in the checked repo" >&2; exit 1; }
	[ "\$(rpm -qp --nosignature --qf '%{SHA256HEADER}' -- "\$f")" = "\$hdr" ] ||
		{ echo "\$nevra in the image is not the checked copy \$f" >&2; exit 1; }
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

# keep_logs: livemedia-creator's logs (not its result dir) and the kickstart, copied as this user
# into a new folder in builds/, named by $work, since the run dir goes when the script ends.
keep_logs() {
	work=$(mktemp -d "$builds/.live-XXXXXX") || die "livemedia-creator failed, and its logs could not be kept in $builds"
	for f in "$lw"/*; do
		[ "$f" = "$lw/out" ] || [ ! -e "$f" ] || cp -R -- "$f" "$work/" || :
	done
	cp -- "$run/live.ks" "$work/live.ks" || :
}
cat <<EOF
Building a Fedora $ver $arch live ISO from this drive. livemedia-creator runs as root and takes
a while.
EOF
# The kickstart stays in the run dir: livemedia-creator reads it only once the prompt closes and
# runs its %post --nochroot as root on this machine, so a copy on the drive could be anything by
# then. Root writes only into $lw, also in the run dir; the copy keep_logs makes is only a record.
# The lock's descriptor stays here: a process the build leaves running must not hold it.
if ! as_root "run livemedia-creator for $iso" "$run/live.ks" "$lw" "$ver" "$(id -u):$(id -g)" 9<&-; then
	keep_logs
	die "livemedia-creator failed; its logs and the kickstart are in $work. anaconda installs only
from the checked repo this script made in the run directory: a package it asked for that the repo
does not hold (its packaging log in $work names it) stops the build by design, rather than coming
unchecked from the drive"
fi
if [ -h "$lw/out/live.iso" ] || [ ! -f "$lw/out/live.iso" ] || [ ! -s "$lw/out/live.iso" ]; then
	keep_logs
	die "livemedia-creator ended without an ISO; its logs are in $work"
fi
# keep_iso WHY [WHAT NEXT]: the drive did not take the ISO. It is moved out of the run dir, which
# goes when the script ends, into a folder of its own beside it (same filesystem, so a rename), and
# said.
keep_iso() {
	if ! kept=$(mktemp -d "${run%/*}/live-XXXXXX") || ! mv -- "$lw/out/live.iso" "$kept/${iso##*/}"; then
		die "$1, and the ISO could not be kept out of the run directory, which goes now"
	fi
	die "$1. The ISO is kept in $kept/${iso##*/}; ${2:-move it to $builds once there is room}"
}
isz=$(($(wc -c <"$lw/out/live.iso")))
# The drive may have gone during the build (pulled, unmounted, a dead FUSE mount), so df failing
# here means the drive did not take the ISO, not a reason to drop it with the run dir.
free_kib "$builds" || keep_iso "cannot read the free space of $builds"
[ "$free" -gt $((isz / 1024)) ] ||
	keep_iso "the ISO takes $((isz / 1048576 + 1)) MiB, and the drive has $((free / 1024)) MiB free in $builds"
# Copied into a folder of its own on the drive, written out (sync -f reports write-back errors),
# then renamed into place and the rename written out, so a partial copy never carries the ISO's
# name, also across a crash or a pulled drive. The removals on failure are best effort: a drive
# that failed the copy (remounted read-only, gone) refuses them too, and the ISO is kept either way.
work=$(mktemp -d "$builds/.live-XXXXXX") || keep_iso "cannot make a folder in $builds for the ISO"
if ! cp -- "$lw/out/live.iso" "$work/live.iso" || ! sync -f -- "$work"; then
	rm -rf -- "$work" || :
	keep_iso "writing the ISO to $iso failed"
fi
# The lock keeps other runs off the name, not a person or another program: whatever took it during
# the build stays as it is, since mv would replace it and a failed write-out below removes the name.
if [ -e "$iso" ] || [ -h "$iso" ]; then
	rm -rf -- "$work" || :
	keep_iso "$iso appeared during the build and is left as it is" "move it to $builds under another name"
fi
if ! mv -- "$work/live.iso" "$iso"; then
	rm -rf -- "$work" || :
	keep_iso "writing the ISO to $iso failed"
fi
if ! sync -f -- "$builds"; then
	rm -rf -- "$work" || :
	rm -f -- "$iso" ||
		keep_iso "writing the ISO to $iso failed, and $iso could not be removed: delete it, it was not confirmed written"
	keep_iso "writing the ISO to $iso failed"
fi
rm -rf -- "$work"
cat <<EOF
Wrote $iso
Write it to a stick, or copy it onto a Ventoy stick (kit/scripts/ventoy-stick.sh). It boots to a console where root logs in without a password;
preserver is /usr/local/bin/preserver and the kit is /usr/local/share/preserver/kit.
EOF
