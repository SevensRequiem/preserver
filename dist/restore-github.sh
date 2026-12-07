#!/usr/bin/env bash
# Restores GitHub backups from a preserver drive with stock age (1.1+) and git, for a machine
# without preserver. Takes the newest snapshot of each repo; every branch and tag comes back as a
# local ref. The restore password is asked once and the key only ever passes through pipes.
set -euo pipefail
shopt -s nullglob

if [ $# -lt 2 ]; then
  echo "usage: $0 GITHUB_REPOS_DIR DEST [OWNER/REPO...]" >&2
  echo "  GITHUB_REPOS_DIR is <drive>/preserver/github-repos-personal" >&2
  exit 2
fi
src=${1%/} dest=${2%/}
shift 2
for tool in age git; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done
[ -f "$src/identity.age" ] || { echo "no identity.age in $src" >&2; exit 1; }

umask 077
key=$(age -d -- "$src/identity.age")
mkdir -p -- "$dest"
dest=$(cd -- "$dest" && pwd -P)
tmp=$(mktemp -d -- "$dest/.restore.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

restore() {
  local rel=$1 out=$dest/$1 snaps=("$src/$1"/*.bundle.age)
  if [ ${#snaps[@]} -eq 0 ]; then
    echo "$rel: no .bundle.age snapshots" >&2
    return 1
  fi
  if [ -e "$out" ] && [ -n "$(ls -A -- "$out")" ]; then
    echo "$rel: $out is not empty, skipped" >&2
    return 1
  fi
  local snap=${snaps[-1]} b=$tmp/repo.bundle
  printf '%s\n' "$key" | age -d -i - -o "$b" -- "$snap" || { echo "$rel: decrypt failed" >&2; return 1; }
  if git clone -q -- "$b" "$out" &&
    git -C "$out" fetch -q --update-head-ok -- "$b" '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*' &&
    git -C "$out" remote remove origin; then
    rm -f -- "$b"
    echo "$rel <- ${snap##*/}"
    return 0
  fi
  rm -rf -- "$out" "$b"
  echo "$rel: git restore failed" >&2
  return 1
}

if [ $# -eq 0 ]; then
  for d in "$src"/*/*/; do
    d=${d%/}
    set -- "$@" "${d#"$src"/}"
  done
fi
failed=0
for rel in "$@"; do
  restore "${rel%/}" || failed=$((failed + 1))
done
echo "$(( $# - failed )) of $# restored into $dest"
[ "$failed" -eq 0 ]
