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

if [ -n "$remove" ]; then
	if [ ! -e "$repo_file" ]; then
		echo "$repo_file is not there; nothing to remove"
		exit 0
	fi
	as_root offline-dnf.sh "remove $repo_file" remove || die "removing $repo_file failed"
	[ ! -e "$repo_file" ] || die "$repo_file is still there"
	echo "Removed $repo_file"
	exit 0
fi

on_drive
host_fedora
if ! fedora_repo "$ver" "$arch"; then
	[ -z "$have" ] || die "this machine is Fedora $ver $arch; the drive has only $have"
	die "this machine is Fedora $ver $arch; the drive has no Fedora repo (the public set repo-fedora) yet"
fi
[ -n "$updates" ] || echo "the drive has no updates repo for Fedora $ver $arch; setting up the release repo alone"

key=offline/keys/fedora.gpg
want=$(listed "$key")
[ -n "$want" ] || die "$key is not listed in $kit/SHA256SUMS"
got=$(sha256sum <"$kit/$key")
[ "${got%% *}" = "$want" ] || die "$key does not match the kit's SHA256SUMS, refused (damaged or altered drive)"

release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
key_url=$(url "$kit/$key")
text=$(repo_text "$release_url" "$updates_url" "$key_url")

if [ -f "$repo_file" ] && [ "$(cat -- "$repo_file")" = "$text" ]; then
	echo "$repo_file is already set up for this drive"
else
	as_root offline-dnf.sh "write $repo_file" write "$release_url" "$updates_url" "$key_url" || die "writing $repo_file failed"
	[ -f "$repo_file" ] && [ "$(cat -- "$repo_file")" = "$text" ] ||
		die "$repo_file does not hold what was written"
	echo "Wrote $repo_file"
fi
cat <<EOT
While the drive is mounted at $drive, install and upgrade from it with
  sudo dnf --repo='preserver-offline*' install PACKAGE
  sudo dnf --repo='preserver-offline*' upgrade
Plain dnf commands leave these repos alone. To take them out again:
  sh '$kit/scripts/offline-dnf.sh' --remove
EOT
