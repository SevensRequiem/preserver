# Sourced by the kit's scripts: the kit's path, a private run directory, copies checked against
# the kit's SHA256SUMS, and age. Nothing runs from the drive (it may be noexec): binaries are
# copied into the run directory and checked there.
# shellcheck shell=sh disable=SC2034 # age is read by the scripts that source this file

kit=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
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

# rundir: makes $run, a fresh directory under the user's cache. Home is rarely noexec, /tmp
# often is.
rundir() {
	[ -z "$run" ] || return 0
	base=${XDG_CACHE_HOME:-}
	case $base in
	/*) ;;
	*) base=$HOME/.cache ;;
	esac
	case $base in
	/*) ;;
	*) die "HOME is not an absolute path" ;;
	esac
	mkdir -p -- "$base/preserver"
	# The template is absolute, so it cannot be read as an option.
	run=$(mktemp -d "$base/preserver/kit-run.XXXXXX")
}

# listed REL: the hash the kit's SHA256SUMS gives for REL, empty when it lists none.
listed() {
	awk -v f="$1" 'substr($0, 65, 2) == "  " && substr($0, 67) == f { print substr($0, 1, 64); exit }' "$kit/SHA256SUMS"
}

# fetch REL OUT: copies kit/REL to OUT and checks the copy, so what is checked is what runs.
fetch() {
	want=$(listed "$1")
	[ -n "$want" ] || {
		printf '%s\n' "$1: not listed in $kit/SHA256SUMS" >&2
		return 1
	}
	cp -- "$kit/$1" "$2"
	got=$(sha256sum <"$2")
	got=${got%% *}
	if [ "$got" != "$want" ]; then
		rm -f -- "$2"
		printf '%s\n' "$1: does not match the kit's SHA256SUMS, refused (damaged or altered drive)" >&2
		return 1
	fi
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
	rundir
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
