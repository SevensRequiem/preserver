#!/bin/sh
# Points dnf at the Fedora repos on this drive, to install and upgrade without a network: writes
# /etc/yum.repos.d/preserver-offline.repo as root, one pkexec or sudo prompt. The repos stay off
# for plain dnf commands, and packages are checked against the Fedora keys compiled into the
# preserver that built this kit (kit/offline/keys/fedora.gpg). --remove deletes the file again.
# Run it as: sh kit/scripts/offline-dnf.sh [--remove]
set -eu
export LC_ALL=C

# Tests point this at a scratch directory; pkexec and sudo drop it, so root always uses /etc.
etc=${PRESERVER_ETC:-/etc}
repo_file=$etc/yum.repos.d/preserver-offline.repo

section() {
	printf '[%s]\nname=%s\nbaseurl=%s\nenabled=0\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=%s\nskip_if_unavailable=1\nmetadata_expire=0\n' "$@"
}

# repo_text RELEASE UPDATES KEY: the repo file for these file:// URLs; UPDATES may be empty.
repo_text() {
	echo '# Written by the preserver kit: sh kit/scripts/offline-dnf.sh --remove deletes it.'
	section preserver-offline "Fedora release, from the preserver drive" "$1" "$3"
	if [ -n "$2" ]; then
		echo
		section preserver-offline-updates "Fedora updates, from the preserver drive" "$2" "$3"
	fi
}

# The root half: run once through pkexec or sudo, with the URLs the user half built as arguments,
# each checked again here, so nothing else reaches the file.
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	case ${1:-} in
	remove)
		[ $# -eq 1 ] || fail "usage: --as-root remove"
		rm -f -- "$repo_file"
		exit 0
		;;
	write) [ $# -eq 4 ] || fail "usage: --as-root write RELEASE UPDATES KEY" ;;
	*) fail "usage: --as-root write|remove" ;;
	esac
	check() {
		case $1 in
		file:///*) ;;
		*) fail "refused URL: $1" ;;
		esac
		case ${1#file://} in
		*[!A-Za-z0-9%/._~-]*) fail "refused URL: $1" ;;
		esac
	}
	check "$2"
	[ -z "$3" ] || check "$3"
	check "$4"
	d=${repo_file%/*}
	[ -d "$d" ] || fail "$d does not exist: is this a dnf system?"
	# Made in the target directory so it gets that directory's SELinux label; dnf reads only
	# *.repo, so it never sees the file half written.
	tmp=$(mktemp "$d/.preserver-offline.XXXXXX")
	if repo_text "$2" "$3" "$4" >"$tmp" && chmod 644 "$tmp" && mv -f -- "$tmp" "$repo_file"; then
		exit 0
	fi
	rm -f -- "$tmp"
	fail "writing $repo_file failed"
fi

# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

case $#,${1:-} in
0,) remove= ;;
1,--remove) remove=1 ;;
*)
	echo "usage: sh $0 [--remove]" >&2
	exit 2
	;;
esac

# as_root ARGS...: this script's root half, through pkexec with a graphical session, else sudo.
as_root() {
	sh=$(command -v sh)
	case $sh in
	/*) ;;
	*) sh=/bin/sh ;;
	esac
	self=$kit/scripts/offline-dnf.sh
	if [ "$(id -u)" = 0 ]; then
		"$sh" "$self" --as-root "$@"
	elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v pkexec >/dev/null 2>&1; then
		echo "asking for root through pkexec to $1 $repo_file"
		pkexec "$sh" "$self" --as-root "$@"
	elif command -v sudo >/dev/null 2>&1; then
		echo "asking for root through sudo to $1 $repo_file"
		sudo -- "$sh" "$self" --as-root "$@"
	else
		die "writing $repo_file needs root: run this from a desktop session (pkexec) or with sudo installed"
	fi
}

if [ -n "$remove" ]; then
	if [ ! -e "$repo_file" ]; then
		echo "$repo_file is not there; nothing to remove"
		exit 0
	fi
	as_root remove || die "removing $repo_file failed"
	[ ! -e "$repo_file" ] || die "$repo_file is still there"
	echo "Removed $repo_file"
	exit 0
fi

# Control characters could not stand in a repo file or a message; everything else is
# percent-encoded.
case $kit in
*[[:cntrl:]]*) die "the kit's path holds a control character; refused" ;;
esac
command -v findmnt >/dev/null 2>&1 || die "findmnt (util-linux) is needed to find the drive"
raw=$(findmnt -n -r -o TARGET -T "$kit") || die "findmnt found no mount holding $kit"
# findmnt -r writes blanks, backslashes and unprintable bytes as \xHH.
case $raw in
*[[:cntrl:]]* | *'\x'[01][0-9a-fA-F]* | *'\x7'[fF]*) die "the drive's mount point holds a control character; refused" ;;
esac
drive=$(printf '%s\n' "$raw" | awk 'NR == 1 {
	s = $0; out = ""
	while ((i = index(s, "\\x")) > 0) {
		hi = index("0123456789abcdef", tolower(substr(s, i + 2, 1))) - 1
		lo = index("0123456789abcdef", tolower(substr(s, i + 3, 1))) - 1
		if (hi < 0 || lo < 0) { out = out substr(s, 1, i + 1); s = substr(s, i + 2); continue }
		out = out substr(s, 1, i - 1) sprintf("%c", hi * 16 + lo)
		s = substr(s, i + 4)
	}
	print out s
}')
archive=${drive%/}/preserver
[ "$kit" = "$archive/kit" ] ||
	die "this kit is at $kit, not in the preserver folder of the drive mounted at $drive; run the kit on the drive that holds the repos"

[ -f "$etc/os-release" ] || die "$etc/os-release is missing: cannot tell which Fedora this is"
osval() {
	awk -F= -v k="$1" '$1 == k { v = substr($0, length(k) + 2); sub(/^["\047]/, "", v); sub(/["\047]$/, "", v); print v }' "$etc/os-release" | tail -n 1
}
os=$(osval ID) ver=$(osval VERSION_ID)
[ "$os" = fedora ] || die "this machine runs ${os:-an unknown system} ($etc/os-release); the drive's offline repos are Fedora's"
case $ver in
'' | *[!0-9]*) die "VERSION_ID '$ver' in $etc/os-release is not a Fedora release number" ;;
esac
arch=$(uname -m)
case $arch in
'' | *[!a-z0-9_]*) die "unexpected machine type '$arch'" ;;
esac

fed=$archive/public/repo-fedora/fedora
release=$fed/releases/$ver/Everything/$arch/os
updates=$fed/updates/$ver/Everything/$arch
if [ ! -f "$release/repodata/repomd.xml" ]; then
	have=
	for f in "$fed"/releases/*/Everything/*/os/repodata/repomd.xml; do
		[ -f "$f" ] || continue
		r=${f#"$fed"/releases/}
		v=${r%%/*} r=${r#*/Everything/}
		have="$have, Fedora $v ${r%%/*}"
	done
	if [ -n "$have" ]; then
		die "this machine is Fedora $ver $arch; the drive has only${have#,}"
	fi
	die "this machine is Fedora $ver $arch; the drive has no Fedora repo (the public set repo-fedora) yet"
fi
if [ ! -f "$updates/repodata/repomd.xml" ]; then
	echo "the drive has no updates repo for Fedora $ver $arch; setting up the release repo alone"
	updates=
fi

key=offline/keys/fedora.gpg
want=$(listed "$key")
[ -n "$want" ] || die "$key is not listed in $kit/SHA256SUMS"
got=$(sha256sum <"$kit/$key")
[ "${got%% *}" = "$want" ] || die "$key does not match the kit's SHA256SUMS, refused (damaged or altered drive)"

# url PATH: a file:// URL with every byte but [A-Za-z0-9._~/-] percent-encoded, so neither the
# ini syntax nor dnf's $variables can read anything into it.
url() {
	printf '%s' "$1" | od -An -v -tx1 | awk '
	BEGIN { for (i = 32; i < 127; i++) { c = sprintf("%c", i); if (c ~ /[A-Za-z0-9._~\/-]/) keep[sprintf("%02x", i)] = c } }
	{ for (i = 1; i <= NF; i++) out = out (($i in keep) ? keep[$i] : "%" toupper($i)) }
	END { print "file://" out }'
}
release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
key_url=$(url "$kit/$key")
text=$(repo_text "$release_url" "$updates_url" "$key_url")

if [ -f "$repo_file" ] && [ "$(cat -- "$repo_file")" = "$text" ]; then
	echo "$repo_file is already set up for this drive"
else
	as_root write "$release_url" "$updates_url" "$key_url" || die "writing $repo_file failed"
	[ -f "$repo_file" ] && [ "$(cat -- "$repo_file")" = "$text" ] ||
		die "$repo_file does not hold what was written"
	echo "Wrote $repo_file"
fi
cat <<EOF
While the drive is mounted at $drive, install and upgrade from it with
  sudo dnf --repo='preserver-offline*' install PACKAGE
  sudo dnf --repo='preserver-offline*' upgrade
Plain dnf commands leave these repos alone. To take them out again:
  sh '$kit/scripts/offline-dnf.sh' --remove
EOF
