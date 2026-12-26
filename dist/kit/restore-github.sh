#!/bin/sh
# Restores GitHub backups from a preserver drive with age (1.1+) and git, for a machine without
# preserver: an age on PATH, else the kit's own. Takes the newest snapshot of each repo; every
# branch and tag comes back as a local ref. The restore password is asked once and the key only
# ever passes through pipes. Run it as: sh kit/scripts/restore-github.sh ...
set -eu
# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

if [ $# -lt 2 ]; then
	echo "usage: sh $me GITHUB_REPOS_DIR DEST [OWNER/REPO...]" >&2
	echo "  GITHUB_REPOS_DIR is <drive>/preserver/github-repos-personal" >&2
	exit 2
fi
src=${1%/} dest=${2%/}
shift 2
command -v git >/dev/null 2>&1 || die "git is not installed; bundles need it"
[ -f "$src/identity.age" ] || die "no identity.age in $src"
use_age

umask 077
key=$("$age" -d -- "$src/identity.age")
mkdir -p -- "$dest"
dest=$(cd -- "$dest" && pwd -P)
tmp=$(mktemp -d "$dest/.restore.XXXXXX")

# restore OWNER/REPO: the repo's newest snapshot into $dest/OWNER/REPO.
restore() {
	rel=$1 out=$dest/$1 snap=
	# Snapshot names start with their UTC time, so the last in glob order is the newest.
	for s in "$src/$rel"/*.bundle.age; do
		if [ -f "$s" ]; then snap=$s; fi
	done
	if [ -z "$snap" ]; then
		echo "$rel: no .bundle.age snapshots" >&2
		return 1
	fi
	if [ -e "$out" ] && [ -n "$(ls -A -- "$out")" ]; then
		echo "$rel: $out is not empty, skipped" >&2
		return 1
	fi
	b=$tmp/repo.bundle
	printf '%s\n' "$key" | "$age" -d -i - -o "$b" -- "$snap" || {
		echo "$rel: decrypt failed" >&2
		return 1
	}
	if git clone -q -- "$b" "$out" &&
		git -C "$out" fetch -q --update-head-ok -- "$b" '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*' &&
		git -C "$out" remote remove origin; then
		rm -f -- "$b"
		echo "$rel <- ${snap##*/}"
		return 0
	fi
	sha256_hint "$b"
	rm -rf -- "$out" "$b"
	echo "$rel: git restore failed" >&2
	return 1
}

if [ $# -eq 0 ]; then
	for d in "$src"/*/*/; do
		[ -d "$d" ] || continue
		d=${d%/}
		set -- "$@" "${d#"$src"/}"
	done
fi
failed=0
for rel in "$@"; do
	restore "${rel%/}" || failed=$((failed + 1))
done
echo "$(($# - failed)) of $# restored into $dest"
[ "$failed" -eq 0 ]
