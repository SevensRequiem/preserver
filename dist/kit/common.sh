# Sourced by the kit's scripts: the kit's path, a private run directory, copies checked against
# the kit's SHA256SUMS, and age. Nothing runs from the drive (it may be noexec): binaries are
# copied into the run directory and checked there.
#
# A script started from the drive runs again from a copy before it does anything: the end of
# this file copies the kit's SHA256SUMS, the script, this file and the kit file named by kit_also
# into the run directory, checks each copy against that SHA256SUMS copy and execs the script's
# copy. sh reads a script while it runs it (bash goes back to the file before every command it
# forks), so a script read from the drive would run whatever someone who can write the drive put
# after the line it is on, also after a sudo prompt whose timestamp is still fresh. Every later
# check reads the SHA256SUMS copy, so the kit counts as it was when the person started the
# script, not as it is when a prompt closes. That holds for a whole copy of the kit too (on a
# Ventoy stick, in a live image): its SHA256SUMS must equal the copy before it is checked.
# shellcheck shell=sh disable=SC2034 # age is read by the scripts that source this file

run=
tmp=
cleanup() {
	if [ -n "$run" ]; then rm -rf -- "$run"; fi
	if [ -n "$tmp" ]; then rm -rf -- "$tmp"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
	printf '%s\n' "$*" >&2
	exit 1
}

sh=$(command -v sh) || :
case $sh in
/*) ;;
*) sh=/bin/sh ;;
esac

# script is the checked copy that is running, me the drive's file it was copied from (for
# messages); both stay empty until the script runs from its copy.
script=
me=
if [ -n "${PRESERVER_KIT_RUN:-}" ]; then
	kit=$PRESERVER_KIT run=$PRESERVER_KIT_RUN
	unset PRESERVER_KIT PRESERVER_KIT_RUN
	script=$0
	me=$kit/${0#"$run"/}
else
	# kit_up is how far the script sits below the kit: "..", or "../.." for scripts/recipes/.
	kit=$(cd -- "$(dirname -- "$0")/${kit_up:-..}" && pwd -P)
fi

# listed REL [SUMS]: the hash SUMS (the run dir's copy of the kit's SHA256SUMS by default) gives
# for REL, empty when it lists none.
listed() {
	awk -v f="$1" 'substr($0, 65, 2) == "  " && substr($0, 67) == f { print substr($0, 1, 64); exit }' "${2:-$run/SHA256SUMS}"
}

# copy_meta FILE OUT: copies FILE, a SHA256SUMS on the drive, to OUT, refusing anything but a
# regular file (a link, a FIFO, a device) and anything over 32 MiB, the cap preserver puts on the
# drive's metadata (read_meta). The size is checked on the copy, which is what is read later, and
# at most one byte past the cap is ever written.
copy_meta() {
	if [ -h "$1" ] || [ ! -f "$1" ]; then die "$1 is not a regular file; refused"; fi
	head -c 33554433 -- "$1" >"$2" || die "cannot read $1"
	if [ "$(($(wc -c <"$2")))" -gt 33554432 ]; then
		rm -f -- "$2"
		die "$1 is larger than 32 MiB; refused"
	fi
}

# fetch REL OUT [DIR SUMS]: copies DIR/REL (DIR is the kit by default) to OUT and checks the copy
# against SUMS, by default the run dir's copy of the kit's SHA256SUMS taken when the script started,
# so what is checked is what runs. A caller that fetches from a set passes the run dir's copy of
# that set's SHA256SUMS (copy_meta), taken once, before the script waits for anything, and only
# that copy is read: a file and its line changed together while a question or a password prompt
# waits then count for nothing.
fetch() {
	base=${3:-$kit}
	sums_name="the kit's SHA256SUMS"
	[ -z "${4:-}" ] || sums_name=$base/SHA256SUMS
	want=$(listed "$1" "${4:-$run/SHA256SUMS}")
	[ -n "$want" ] || {
		printf '%s\n' "$1: not listed in $sums_name" >&2
		return 1
	}
	cp -- "$base/$1" "$2"
	got=$(sha256sum <"$2")
	got=${got%% *}
	if [ "$got" != "$want" ]; then
		rm -f -- "$2"
		printf '%s\n' "$1: does not match $sums_name, refused (damaged or altered drive)" >&2
		return 1
	fi
}

# unescape: stdin's first line with the \xHH escapes findmnt -r and lsblk -r write decoded.
unescape() {
	awk 'NR == 1 {
	s = $0; out = ""
	while ((i = index(s, "\\x")) > 0) {
		hi = index("0123456789abcdef", tolower(substr(s, i + 2, 1))) - 1
		lo = index("0123456789abcdef", tolower(substr(s, i + 3, 1))) - 1
		if (hi < 0 || lo < 0) { out = out substr(s, 1, i + 1); s = substr(s, i + 2); continue }
		out = out substr(s, 1, i - 1) sprintf("%c", hi * 16 + lo)
		s = substr(s, i + 4)
	}
	print out s
}'
}

# on_drive: sets $drive to the mount point holding the kit and $archive to its preserver folder,
# refusing a kit anywhere but <drive>/preserver/kit, paths with control characters, which could
# not stand in a repo file, a kickstart or a message, and a mount point with the sticky bit: that
# is a shared scratch mount such as /tmp or /dev/shm (no drive's root has it), where anyone may
# have put a preserver folder and the sets beside the kit.
on_drive() {
	case $kit in
	*[[:cntrl:]]*) die "the kit's path holds a control character; refused" ;;
	esac
	command -v findmnt >/dev/null 2>&1 || die "findmnt (util-linux) is needed to find the drive"
	raw=$(findmnt -n -r -o TARGET -T "$kit") || die "findmnt found no mount holding $kit"
	# findmnt -r writes blanks, backslashes and unprintable bytes as \xHH.
	case $raw in
	*[[:cntrl:]]* | *'\x'[01][0-9a-fA-F]* | *'\x7'[fF]*) die "the drive's mount point holds a control character; refused" ;;
	esac
	drive=$(printf '%s\n' "$raw" | unescape)
	# find -perm, since POSIX test has no -k.
	[ -z "$(find "$drive" -prune -perm -1000)" ] ||
		die "the kit is under $drive, a shared scratch directory anyone can write to, not a drive; run the kit on the drive that holds the repos"
	archive=${drive%/}/preserver
	[ "$kit" = "$archive/kit" ] ||
		die "this kit is at $kit, not in the preserver folder of the drive mounted at $drive; run the kit on the drive that holds the repos"
}

# drive_field FIELD: findmnt's FIELD (UUID, SOURCE, FSROOT) for the mount holding the kit.
drive_field() {
	findmnt -n -r -o "$1" -T "$kit" | unescape
}

# osval KEY: KEY's value in os-release (under PRESERVER_ETC, which tests set; default /etc).
osval() {
	awk -F= -v k="$1" '$1 == k { v = substr($0, length(k) + 2); sub(/^["\047]/, "", v); sub(/["\047]$/, "", v); print v }' "${PRESERVER_ETC:-/etc}/os-release" | tail -n 1
}

# fedora_repo VERSION ARCH: sets $release and $updates (empty when the drive has none) to the
# drive's Fedora repos for VERSION and ARCH; returns 1, with $have naming the releases the drive
# does hold, when it has no such release.
fedora_repo() {
	fed=$archive/public/repo-fedora/fedora
	release=$fed/releases/$1/Everything/$2/os
	updates=$fed/updates/$1/Everything/$2
	[ -f "$updates/repodata/repomd.xml" ] || updates=
	[ -f "$release/repodata/repomd.xml" ] && return 0
	have=
	for f in "$fed"/releases/*/Everything/*/os/repodata/repomd.xml; do
		[ -f "$f" ] || continue
		r=${f#"$fed"/releases/}
		v=${r%%/*} r=${r#*/Everything/}
		have="$have, Fedora $v ${r%%/*}"
	done
	have=${have#, }
	return 1
}

# q TEXT: TEXT single-quoted for sh, for lines printed to paste and for kickstarts.
q() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# url PATH: a file:// URL with every byte but [A-Za-z0-9._~/-] percent-encoded, so neither the
# ini syntax nor dnf's $variables can read anything into it.
url() {
	printf '%s' "$1" | od -An -v -tx1 | awk '
	BEGIN { for (i = 32; i < 127; i++) { c = sprintf("%c", i); if (c ~ /[A-Za-z0-9._~\/-]/) keep[sprintf("%02x", i)] = c } }
	{ for (i = 1; i <= NF; i++) out = out (($i in keep) ? keep[$i] : "%" toupper($i)) }
	END { print "file://" out }'
}

# as_root WHAT ARGS...: this script's root half (--as-root ARGS) as root, through pkexec with a
# graphical session, else sudo; WHAT says what for. Root runs the script's checked copy, the one
# running now: root reads it only once the prompt closes, and the drive's file may be anything by
# then. Root halves come before the script sources this file, so the copy needs nothing beside it.
as_root() {
	what=$1
	shift
	if [ "$(id -u)" = 0 ]; then
		"$sh" "$script" --as-root "$@"
	elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v pkexec >/dev/null 2>&1; then
		echo "asking for root through pkexec to $what"
		pkexec "$sh" "$script" --as-root "$@"
	elif command -v sudo >/dev/null 2>&1; then
		echo "asking for root through sudo to $what"
		sudo -- "$sh" "$script" --as-root "$@"
	else
		die "root is needed to $what: run this from a desktop session (pkexec) or with sudo installed"
	fi
}

# host_fedora: sets $ver and $arch to this machine's Fedora release and machine type, refusing
# anything else.
host_fedora() {
	[ -f "${PRESERVER_ETC:-/etc}/os-release" ] || die "${PRESERVER_ETC:-/etc}/os-release is missing: cannot tell which Fedora this is"
	os=$(osval ID) ver=$(osval VERSION_ID)
	[ "$os" = fedora ] || die "this machine runs ${os:-an unknown system} (${PRESERVER_ETC:-/etc}/os-release); the drive's repos are Fedora's"
	case $ver in
	'' | *[!0-9]*) die "VERSION_ID '$ver' in ${PRESERVER_ETC:-/etc}/os-release is not a Fedora release number" ;;
	esac
	arch=$(uname -m)
	case $arch in
	'' | *[!a-z0-9_]*) die "unexpected machine type '$arch'" ;;
	esac
}

# host_arch: x86_64 or aarch64, as release names spell it.
host_arch() {
	[ "$(uname -s)" = Linux ] || die "this script is for Linux; see kit/README.txt"
	case $(uname -m) in
	x86_64 | amd64) echo x86_64 ;;
	aarch64 | arm64) echo aarch64 ;;
	*) die "no binaries in the kit for $(uname -m); see kit/README.txt for building age from source" ;;
	esac
}

# path_age_ok: whether the age on PATH is 1.1 or newer, which reads identities from stdin
# ("-i -"), as the scripts need. Returns 2 when it gives no version number, as a source build
# without version stamping ("(devel)") does.
path_age_ok() {
	v=$(age --version 2>/dev/null) || return 1
	v=${v#v}
	case $v in
	*.*) ;;
	*) return 2 ;;
	esac
	major=${v%%.*} minor=${v#*.}
	minor=${minor%%.*}
	case $major,$minor in
	,* | *, | *[!0-9,]*) return 2 ;;
	esac
	[ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -ge 1 ]; }
}

# use_age: sets $age to an age 1.1+ on PATH, else to the kit's own, unpacked into the run dir,
# else to an age on PATH that gives no version.
use_age() {
	onpath=1
	if command -v age >/dev/null 2>&1; then
		path_age_ok && { age=age; return 0; }
		onpath=$?
		if [ "$onpath" -eq 2 ]; then
			echo "the age on PATH gives no version number; using the kit's if it has one" >&2
		else
			echo "the age on PATH is older than 1.1; using the kit's" >&2
		fi
	fi
	a=$(host_arch) || exit 1
	case $a in
	x86_64) goarch=amd64 ;;
	*) goarch=arm64 ;;
	esac
	tarball=
	for f in "$kit"/age/age-v*-linux-"$goarch".tar.gz; do
		if [ -f "$f" ]; then tarball=${f##*/}; fi
	done
	if [ -z "$tarball" ] && [ "$onpath" -eq 2 ]; then
		echo "the kit has no age for linux-$goarch; trying the one on PATH (it needs 1.1 or newer)" >&2
		age=age
		return 0
	fi
	[ -n "$tarball" ] || die "age is not installed and the kit has no age for linux-$goarch"
	fetch "age/$tarball" "$run/age.tar.gz" || exit 1
	tar -xzf "$run/age.tar.gz" -C "$run" age/age
	age=$run/age/age
	echo "using the kit's $tarball (Sigsum-checked when preserver built the kit)"
}

# identity FILE: the identity.age stored with a backup, looked for the way preserver does.
identity() {
	d=$(dirname -- "$1")
	for _ in 1 2 3 4; do
		for c in "$d/identity.age" "$d/github-repos-personal/identity.age"; do
			if [ -f "$c" ]; then
				printf '%s\n' "$c"
				return 0
			fi
		done
		d=$(dirname -- "$d")
	done
	return 1
}

# sha256_hint BUNDLE: after a clone of BUNDLE failed, says when an older git would be why.
sha256_hint() {
	{ read -r _ && read -r line; } <"$1" || return 0
	if [ "$line" = '@object-format=sha256' ]; then
		echo "this is a SHA-256 repository's bundle, which an older git cannot clone" >&2
	fi
}

# kit_sh REL ARGS...: the kit script REL (this script's kit_also), run from its checked copy in a
# run directory of its own inside this one, with the same SHA256SUMS copy.
kit_sh() {
	sub=$(mktemp -d "$run/sub.XXXXXX")
	cp -R -- "$run/SHA256SUMS" "$run/scripts" "$sub/"
	f=$1
	shift
	PRESERVER_KIT=$kit PRESERVER_KIT_RUN=$sub "$sh" "$sub/$f" "$@"
}

# Started from the drive: the copies described at the top, then the script again from its copy.
if [ -z "$script" ]; then
	here=$(cd -- "$(dirname -- "$0")" && pwd -P)
	case $here/ in
	"$kit"/scripts/*) ;;
	*) die "$0 is not in the scripts folder of a kit" ;;
	esac
	base=${XDG_CACHE_HOME:-}
	case $base in
	/*) ;;
	*) base=$HOME/.cache ;;
	esac
	case $base in
	/*) ;;
	*) die "HOME is not an absolute path" ;;
	esac
	# Under the user's cache: home is rarely noexec, /tmp often is. The template is absolute, so
	# it cannot be read as an option.
	mkdir -p -- "$base/preserver"
	run=$(mktemp -d "$base/preserver/kit-run.XXXXXX")
	[ -f "$kit/SHA256SUMS" ] || die "$kit/SHA256SUMS is missing: the kit is incomplete"
	copy_meta "$kit/SHA256SUMS" "$run/SHA256SUMS"
	script=$run/${here#"$kit"/}/${0##*/}
	for f in "${script#"$run"/}" scripts/common.sh ${kit_also:+"$kit_also"}; do
		mkdir -p -- "$run/${f%/*}"
		fetch "$f" "$run/$f" || exit 1
	done
	PRESERVER_KIT=$kit PRESERVER_KIT_RUN=$run
	export PRESERVER_KIT PRESERVER_KIT_RUN
	exec "$sh" "$script" "$@"
fi
