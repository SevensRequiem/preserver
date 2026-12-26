#!/bin/sh
# Restores one preserver backup (a .bundle.age repo or a .tar.zst.age folder archive) on a Linux
# machine without preserver. Uses the kit's preserver (the release build for this machine, else
# the host build), checked against the kit's SHA256SUMS and run from a private copy; without a
# usable one, the kit's age (or one on PATH) with git, zstd and GNU tar.
# Run it as: sh kit/scripts/restore.sh FILE DEST
set -eu
# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

if [ $# -ne 2 ]; then
	echo "usage: sh $me FILE DEST" >&2
	echo "  FILE is a .bundle.age or .tar.zst.age on the drive; identity.age is found above it" >&2
	exit 2
fi
file=$1 dest=$2
[ -f "$file" ] || die "$file: no such file"
case $file in
*.bundle.age) command -v git >/dev/null 2>&1 || die "git is not installed; restoring a repo bundle needs it" ;;
esac
a=$(host_arch) || exit 1

# The binaries to try, release first: a static musl build runs on any Linux of its arch.
candidates() {
	r=preserver/release/preserver-$a-unknown-linux-musl
	if [ -f "$kit/$r" ]; then printf '%s\n' "$r"; fi
	for h in "$kit"/preserver/host/preserver-"$a"-unknown-linux-*; do
		if [ -f "$h" ]; then printf '%s\n' "preserver/host/${h##*/}"; fi
	done
}

bin=
for c in $(candidates); do
	if fetch "$c" "$run/preserver" && chmod 700 -- "$run/preserver" && "$run/preserver" --version >/dev/null 2>&1; then
		bin=$run/preserver
		echo "using the kit's $c"
		break
	fi
	echo "$c: cannot run here, trying the next" >&2
	rm -f -- "$run/preserver"
done
if [ -n "$bin" ]; then
	"$bin" restore -- "$file" "$dest"
	exit
fi

echo "no preserver in the kit runs here; falling back to age" >&2
use_age
id=$(identity "$file") || die "no identity.age found above $file"
mkdir -p -- "$dest"
[ -z "$(ls -A -- "$dest")" ] || die "$dest is not empty"
umask 077
key=$("$age" -d -- "$id")
name=${file##*/}
case $name in
*.bundle.age)
	b=$run/repo.bundle
	printf '%s\n' "$key" | "$age" -d -i - -o "$b" -- "$file"
	git clone -q -- "$b" "$dest" || {
		sha256_hint "$b"
		die "git clone failed"
	}
	git -C "$dest" fetch -q --update-head-ok -- "$b" '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*'
	git -C "$dest" remote remove origin
	;;
*.tar.zst.age)
	command -v zstd >/dev/null 2>&1 || die "zstd is not installed; a folder archive needs it"
	tar --version 2>/dev/null | grep -q 'GNU tar' || die "GNU tar is needed for a folder archive"
	# unpack ARCHIVE: decrypt, decompress and extract; a failure anywhere in the pipe counts.
	unpack() {
		st=$run/status
		: >"$st"
		{ printf '%s\n' "$key" | "$age" -d -i - -- "$1" || echo age >>"$st"; } |
			{ zstd -dc || echo zstd >>"$st"; } |
			{ tar -x --listed-incremental=/dev/null -C "$dest" || echo tar >>"$st"; }
		[ ! -s "$st" ] || die "${1##*/}: $(tr '\n' ' ' <"$st")failed"
	}
	# A differential (Dnn) holds only what changed since its month's full archive (L0).
	case $name in
	D*) unpack "$(dirname -- "$file")/L0.tar.zst.age" ;;
	esac
	unpack "$file"
	echo "note: without preserver, files deleted since the full archive are not removed" >&2
	;;
*)
	printf '%s\n' "$key" | "$age" -d -i - -o "$dest/${name%.age}" -- "$file"
	;;
esac
echo "Restored into $dest"
