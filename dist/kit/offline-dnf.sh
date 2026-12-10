#!/bin/sh
# Points dnf at the Fedora repos on this drive, to install and upgrade without a network: writes
# /etc/yum.repos.d/preserver-offline.repo and a root-owned copy of kit/offline/keys/fedora.gpg (the
# Fedora keys compiled into the preserver that built this kit) as root, one pkexec or sudo prompt.
# The repos stay off for plain dnf commands, and dnf imports a Fedora key from that copy when a
# package needs one rpm does not hold yet. --remove deletes both files again.
# Run it as: sh kit/scripts/offline-dnf.sh [--remove]
set -eu
export LC_ALL=C

# Tests point this at a scratch directory; pkexec and sudo drop it, so root always uses /etc.
etc=${PRESERVER_ETC:-/etc}
repo_file=$etc/yum.repos.d/preserver-offline.repo
# dnf reads gpgkey= whenever it imports a key, which may be months later: the file it names is
# root's own, never one on the drive, which anyone who can write the drive could swap by then.
key_file=$etc/pki/rpm-gpg/preserver-offline-fedora.gpg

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

# The root half: run once through pkexec or sudo, with the URLs the user half built, the key copy
# it checked and that copy's SHA-256 as arguments, each checked again here, so nothing else
# reaches the files.
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	case ${1:-} in
	remove)
		[ $# -eq 1 ] || fail "usage: --as-root remove"
		rm -f -- "$repo_file" "$key_file"
		exit 0
		;;
	write) [ $# -eq 5 ] || fail "usage: --as-root write RELEASE UPDATES KEY SHA256" ;;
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
	case $4 in
	*[[:cntrl:]]*) fail "refused key file: $4" ;;
	/*) ;;
	*) fail "refused key file: $4" ;;
	esac
	case $5 in
	*[!0-9a-f]*) fail "refused SHA-256: $5" ;;
	esac
	[ ${#5} -eq 64 ] || fail "refused SHA-256: $5"
	key_url=file://$key_file
	check "$key_url"
	d=${repo_file%/*} kd=${key_file%/*}
	[ -d "$d" ] || fail "$d does not exist: is this a dnf system?"
	[ -d "$kd" ] || fail "$kd does not exist: is this a Fedora system?"
	# Both made in their target directory, so they get its SELinux label and are never seen half
	# written. The key goes first, so the repo file never names a missing key, and it is hashed
	# as root's copy, which nobody else can change, not as the file it was copied from.
	tmp=$(mktemp "$kd/.preserver-offline.XXXXXX")
	sum=
	if cp -- "$4" "$tmp"; then sum=$(sha256sum <"$tmp"); fi
	if [ "${sum%% *}" != "$5" ]; then
		rm -f -- "$tmp"
		fail "the copy of $4 does not match the SHA-256 checked against the kit's SHA256SUMS; refused"
	fi
	if ! { chmod 644 "$tmp" && mv -f -- "$tmp" "$key_file"; }; then
		rm -f -- "$tmp"
		fail "writing $key_file failed"
	fi
	tmp=$(mktemp "$d/.preserver-offline.XXXXXX")
	if repo_text "$2" "$3" "$key_url" >"$tmp" && chmod 644 "$tmp" && mv -f -- "$tmp" "$repo_file"; then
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
	if [ ! -e "$repo_file" ] && [ ! -e "$key_file" ]; then
		echo "$repo_file is not there; nothing to remove"
		exit 0
	fi
	as_root offline-dnf.sh "remove $repo_file" remove || die "removing $repo_file failed"
	[ ! -e "$repo_file" ] || die "$repo_file is still there"
	[ ! -e "$key_file" ] || die "$key_file is still there"
	echo "Removed $repo_file and $key_file"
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
key_sum=$(listed "$key")
rundir
fetch "$key" "$run/fedora.gpg" || exit 1

release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
text=$(repo_text "$release_url" "$updates_url" "$(url "$key_file")")

# set_up: whether the repo file holds $text and root's key copy is the kit's key.
set_up() {
	[ -f "$repo_file" ] && [ "$(cat -- "$repo_file")" = "$text" ] && [ -f "$key_file" ] || return 1
	s=$(sha256sum <"$key_file")
	[ "${s%% *}" = "$key_sum" ]
}

if set_up; then
	echo "$repo_file is already set up for this drive"
else
	as_root offline-dnf.sh "write $repo_file and $key_file" write "$release_url" "$updates_url" "$run/fedora.gpg" "$key_sum" ||
		die "writing $repo_file failed"
	set_up || die "$repo_file or $key_file does not hold what was written"
	echo "Wrote $repo_file and $key_file"
fi
cat <<EOT
While the drive is mounted at $drive, install and upgrade from it with
  sudo dnf --repo='preserver-offline*' install PACKAGE
  sudo dnf --repo='preserver-offline*' upgrade
Plain dnf commands leave these repos alone. To take them out again:
  sh $(q "$kit/scripts/offline-dnf.sh") --remove
EOT
