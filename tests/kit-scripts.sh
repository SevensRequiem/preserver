#!/usr/bin/env bash
# Runs the kit's scripts (dist/kit) against a fixture kit and drive in a scratch dir, on a PATH
# that holds only the tools they may use. identity.age is encrypted to a test key instead of a
# passphrase: the age the scripts find is a wrapper that unlocks it with that key and passes every
# other call to the real age, so the scripts run unchanged.
# shellcheck disable=SC2015,SC2016 # fail() exits, so A && B || fail is a plain check; the fake preserver's body must stay unexpanded
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; [ ! -f "$t/out" ] || cat "$t/out" >&2; exit 1; }
ok() { echo "ok: $*"; }

real_age=$(command -v age) || fail "age is needed for this test"
command -v age-keygen >/dev/null || fail "age-keygen is needed for this test"
case $(uname -m) in
x86_64 | amd64) arch=x86_64 goarch=amd64 ;;
aarch64 | arm64) arch=aarch64 goarch=arm64 ;;
*) echo "skip: no kit binaries for $(uname -m)"; exit 0 ;;
esac

# base: the tools the scripts may use, without age and git; gitbin adds git.
mkdir -p "$t/base" "$t/gitbin" "$t/agebin"
for c in sh bash cat cp mv rm mkdir mktemp chmod ls dirname uname awk grep tr sed sort find xargs \
	head tail env sha256sum tar gzip zstd od du df sync date chown touch wc flock; do
	p=$(command -v "$c") || fail "$c is needed for this test"
	ln -s "$p" "$t/base/$c"
done
ln -s "$(command -v git)" "$t/gitbin/git"

export HOME=$t/home XDG_CACHE_HOME=$t/cache GIT_CONFIG_NOSYSTEM=1 REAL_AGE=$real_age
export UNLOCK=$t/unlock.txt AGELOG=$t/agelog
unset GIT_DIR GIT_WORK_TREE
mkdir -p "$HOME" "$XDG_CACHE_HOME"
age-keygen -o "$UNLOCK" 2>/dev/null
age-keygen -o "$t/backup.txt" 2>/dev/null
unlock_r=$(age-keygen -y "$UNLOCK")
backup_r=$(age-keygen -y "$t/backup.txt")

# wrapper NAME OUT: an age that unlocks identity.age with the test key and logs NAME.
wrapper() {
	cat >"$2" <<'AGE'
#!/bin/sh
echo NAME >>"$AGELOG"
if [ $# -eq 3 ] && [ "$1" = -d ] && [ "$2" = -- ]; then exec "$REAL_AGE" -d -i "$UNLOCK" -- "$3"; fi
exec "$REAL_AGE" "$@"
AGE
	sed -i "s/NAME/$1/" "$2"
	chmod +x "$2"
}
wrapper path "$t/agebin/age"

# The drive: identity.age, two snapshots of one repo, a folder archive with a differential.
drive=$t/drive/preserver
gh=$drive/github-repos-personal
mkdir -p "$gh/owner/repo" "$drive/local-personal/docs/2026-12"
"$real_age" -r "$unlock_r" -o "$gh/identity.age" "$t/backup.txt"
src=$t/src
git -c init.defaultBranch=main init -q "$src"
g() { git -C "$src" -c user.name=t -c user.email=t@t "$@"; }
echo old >"$src/f" && g add f && g commit -qm old
g bundle create -q "$t/old.bundle" --all
"$real_age" -r "$backup_r" -o "$gh/owner/repo/20261101T000000Z.bundle.age" "$t/old.bundle"
echo new >"$src/f" && g commit -qam new && g tag v1
g checkout -qb feature && echo feat >"$src/g" && g add g && g commit -qm feat && g checkout -q main
g bundle create -q "$t/new.bundle" --all
"$real_age" -r "$backup_r" -o "$gh/owner/repo/20261201T000000Z.bundle.age" "$t/new.bundle"
bundle=$gh/owner/repo/20261201T000000Z.bundle.age

mkdir -p "$t/docs/sub"
echo one >"$t/docs/a" && echo two >"$t/docs/sub/b"
month=$drive/local-personal/docs/2026-12
tar -c --listed-incremental="$t/snar" -C "$t/docs" . | zstd -q | "$real_age" -r "$backup_r" -o "$month/L0.tar.zst.age"
echo changed >"$t/docs/a" && echo three >"$t/docs/c"
cp "$t/snar" "$t/snar1"
tar -c --listed-incremental="$t/snar1" -C "$t/docs" . | zstd -q | "$real_age" -r "$backup_r" -o "$month/D01.tar.zst.age"

# The kit: the scripts, an age tarball, release and host preserver stand-ins, SHA256SUMS.
kit=$t/kit
mkdir -p "$kit/scripts" "$kit/age" "$kit/preserver/release" "$kit/preserver/host" "$t/agetar/age"
for s in common restore restore-github install-preserver; do cp "$repo/dist/kit/$s.sh" "$kit/scripts/"; done
wrapper kit "$t/agetar/age/age"
tar -czf "$kit/age/age-v1.4.0-linux-$goarch.tar.gz" -C "$t/agetar" age
# fake NAME OUT: a preserver that logs its path and arguments to $LOG as NAME.
fake() {
	printf '#!/bin/sh\ncase $1 in --version) echo "preserver 0"; exit 0 ;; esac\n{ echo %s; printf "%%s\\n" "$0" "$@"; } >"$LOG"\n' "$1" >"$2"
}
release=$kit/preserver/release/preserver-$arch-unknown-linux-musl
host=$kit/preserver/host/preserver-$arch-unknown-linux-gnu
fake release "$release"
fake host "$host"
mkdir -p "$t/inst"
cat >"$t/inst/install.sh" <<'INST'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$PWD" "$1" >"$LOG"
ls "$1" >>"$LOG"
INST
tar -czf "$kit/preserver/release/preserver-install.tar.gz" -C "$t/inst" install.sh
echo sums >"$kit/preserver/release/SHA256SUMS"
echo sig >"$kit/preserver/release/SHA256SUMS.mldsa65"
# sums [KIT]: rewrites the SHA256SUMS of KIT, by default the fixture kit.
sums() {
	local k=${1:-$kit}
	(cd "$k" && find . -path ./SHA256SUMS -prune -o -type f -printf '%P\n' | LC_ALL=C sort | xargs sha256sum >"$t/sums")
	mv "$t/sums" "$k/SHA256SUMS"
}
sums
export LOG=$t/log

# go PATHDIRS SCRIPT ARGS...: runs a kit script with only PATHDIRS on PATH.
go() {
	local p=$1 s=$2
	shift 2
	: >"$AGELOG"
	rm -f "$LOG"
	PATH=$p "$t/base/sh" "$kit/scripts/$s" "$@" >"$t/out" 2>&1
}
clean_run() { [ -z "$(ls -A "$XDG_CACHE_HOME/preserver")" ] || fail "$1: run dir left behind"; }
in_run() { case $1 in "$XDG_CACHE_HOME"/preserver/kit-run.*) ;; *) fail "$2: ran from $1, not a run dir" ;; esac; }
base=$t/base
withgit=$t/gitbin:$t/base

# restore-github.sh
go "$withgit" restore-github.sh "$gh" "$t/r1" && ok "restore-github without age on PATH" || fail "restore-github with the kit's age"
grep -q "using the kit's age-v1.4.0-linux-$goarch.tar.gz" "$t/out" && grep -qx kit "$AGELOG" || fail "the kit's age was not used"
[ "$(cat "$t/r1/owner/repo/f")" = new ] || fail "not the newest snapshot"
[ "$(git -C "$t/r1/owner/repo" for-each-ref --format='%(refname)' | sort | tr '\n' ' ')" = "refs/heads/feature refs/heads/main refs/tags/v1 " ] ||
	fail "branches or tags lost: $(git -C "$t/r1/owner/repo" for-each-ref)"
[ -z "$(git -C "$t/r1/owner/repo" remote)" ] || fail "origin left in place"
[ -z "$(find "$t/r1" -maxdepth 1 -name '.restore.*')" ] || fail "restore-github left its temp dir"
clean_run restore-github && ok "all refs, newest snapshot, run dir removed"

go "$t/agebin:$withgit" restore-github.sh "$gh" "$t/r2" owner/repo || fail "restore-github with age on PATH"
! grep -q kit "$AGELOG" && grep -q path "$AGELOG" && ok "an age on PATH comes first" || fail "age on PATH not preferred"
mkdir -p "$t/oldage"
printf '#!/bin/sh\ncase $1 in --version) echo v1.0.0; exit 0 ;; esac\necho old >>"$AGELOG"\nexit 1\n' >"$t/oldage/age"
chmod +x "$t/oldage/age"
go "$t/oldage:$withgit" restore-github.sh "$gh" "$t/r5" || fail "restore-github with an age older than 1.1 on PATH"
grep -q "older than 1.1" "$t/out" && grep -qx kit "$AGELOG" && ! grep -qx old "$AGELOG" &&
	ok "an age older than 1.1 on PATH is passed over for the kit's" || fail "an age older than 1.1 was used"
mkdir -p "$t/develage"
printf '#!/bin/sh\ncase $1 in --version) echo "(devel)"; exit 0 ;; esac\nexec "%s" "$@"\n' "$t/agebin/age" >"$t/develage/age"
chmod +x "$t/develage/age"
go "$t/develage:$withgit" restore-github.sh "$gh" "$t/r6" || fail "restore-github with an unversioned age on PATH"
grep -q "gives no version number" "$t/out" && grep -qx kit "$AGELOG" && ! grep -qx path "$AGELOG" &&
	ok "an unversioned age on PATH is passed over for the kit's" || fail "the kit's age was not preferred"
mv "$kit/age/age-v1.4.0-linux-$goarch.tar.gz" "$t/age.away"
go "$t/develage:$withgit" restore-github.sh "$gh" "$t/r7" || fail "restore-github with only an unversioned age"
mv "$t/age.away" "$kit/age/age-v1.4.0-linux-$goarch.tar.gz"
grep -qx path "$AGELOG" && ok "an unversioned age on PATH is used when the kit has none" || fail "the age on PATH was not used"
go "$t/agebin:$withgit" restore-github.sh "$gh" "$t/r2" owner/repo && fail "restored over a non-empty dir"
grep -q "is not empty, skipped" "$t/out" && ok "a non-empty destination is skipped" || fail "no skip message"

cp "$kit/age/age-v1.4.0-linux-$goarch.tar.gz" "$t/age.bak"
echo x >>"$kit/age/age-v1.4.0-linux-$goarch.tar.gz"
go "$withgit" restore-github.sh "$gh" "$t/r3" && fail "a damaged kit age ran"
grep -q "does not match the kit's SHA256SUMS" "$t/out" && [ ! -s "$AGELOG" ] && ok "a damaged kit age is refused" || fail "no refusal"
cp "$t/age.bak" "$kit/age/age-v1.4.0-linux-$goarch.tar.gz"
clean_run "refused age"

go "$base" restore-github.sh "$gh" "$t/r4" && fail "ran without git"
grep -q "git is not installed" "$t/out" && ok "restore-github without git says so" || fail "no git message"

# A SHA-256 repository's bundle: a SHA-256 clone, and a git that cannot read it says why.
gh256=$t/gh256
mkdir -p "$gh256/owner/s256" "$t/oldgit"
cp "$gh/identity.age" "$gh256/"
git -c init.defaultBranch=main init -q --object-format=sha256 "$t/src256"
echo wide >"$t/src256/f"
git -C "$t/src256" add f
git -C "$t/src256" -c user.name=t -c user.email=t@t commit -qm wide
git -C "$t/src256" bundle create -q "$t/s256.bundle" --all
bundle256=$gh256/owner/s256/20261201T000000Z.bundle.age
"$real_age" -r "$backup_r" -o "$bundle256" "$t/s256.bundle"
go "$withgit" restore-github.sh "$gh256" "$t/r8" || fail "restore-github with a SHA-256 bundle"
[ "$(git -C "$t/r8/owner/s256" rev-parse --show-object-format)" = sha256 ] && [ "$(cat "$t/r8/owner/s256/f")" = wide ] &&
	ok "a SHA-256 bundle restores to a SHA-256 clone" || fail "not a working SHA-256 clone"
printf '#!/bin/sh\n[ "$1" = clone ] && exit 128\nexit 0\n' >"$t/oldgit/git"
chmod +x "$t/oldgit/git"
go "$t/oldgit:$base" restore-github.sh "$gh256" "$t/r9" && fail "a failed clone passed"
grep -q "older git cannot clone" "$t/out" && ok "restore-github names SHA-256 when git cannot clone" || fail "no SHA-256 message"
go "$t/oldgit:$base" restore-github.sh "$gh" "$t/r10" && fail "a failed clone passed"
grep -q "older git cannot clone" "$t/out" && fail "a SHA-1 bundle blamed on SHA-256"

# restore.sh
go "$base" restore.sh && fail "no usage error"
go "$base" restore.sh "$bundle" "$t/x" && fail "bundle restore without git"
grep -q "git is not installed" "$t/out" && ok "restore.sh asks for git before anything" || fail "no git message"

go "$withgit" restore.sh "$bundle" "$t/d1" || fail "restore.sh with the release binary"
mapfile -t l <"$LOG"
[ "${l[0]}" = release ] || fail "not the release binary: ${l[0]}"
in_run "${l[1]}" release
[ "${l[*]:2}" = "restore -- $bundle $t/d1" ] || fail "arguments: ${l[*]:2}"
clean_run release && ok "release binary from a checked copy in the run dir, run dir removed"

cp "$release" "$t/rel.bak"
echo x >>"$release"
go "$withgit" restore.sh "$bundle" "$t/d2" || fail "restore.sh with the host binary"
grep -q "preserver-$arch-unknown-linux-musl: does not match" "$t/out" && [ "$(head -1 "$LOG")" = host ] ||
	fail "a damaged release binary was not passed over for the host build"
ok "a damaged release binary is refused, the host build runs"
cp "$t/rel.bak" "$release"
printf '#!/bin/sh\nexit 1\n' >"$release"
sums
go "$withgit" restore.sh "$bundle" "$t/d3" || fail "restore.sh after a release that cannot run"
grep -q "cannot run here" "$t/out" && [ "$(head -1 "$LOG")" = host ] && ok "a release that cannot run is passed over" || fail "no fallback to the host build"

# Without a usable preserver: the age fallback.
mv "$release" "$host" "$t/"
sums
go "$withgit" restore.sh "$bundle" "$t/d4" || fail "age fallback for a bundle"
grep -q "falling back to age" "$t/out" && [ ! -e "$LOG" ] || fail "a preserver ran"
[ "$(cat "$t/d4/f")" = new ] && [ -n "$(git -C "$t/d4" rev-parse -q --verify refs/heads/feature)" ] || fail "bundle not restored"
clean_run fallback && ok "age fallback restores a bundle"
go "$withgit" restore.sh "$bundle256" "$t/d256" || fail "age fallback for a SHA-256 bundle"
[ "$(git -C "$t/d256" rev-parse --show-object-format)" = sha256 ] || fail "not a SHA-256 clone"
go "$t/oldgit:$base" restore.sh "$bundle256" "$t/d257" && fail "a failed clone passed"
grep -q "older git cannot clone" "$t/out" && ok "the fallback names SHA-256 when git cannot clone" || fail "no SHA-256 message"

go "$withgit" restore.sh "$month/D01.tar.zst.age" "$t/d5" || fail "age fallback for a differential"
[ "$(cat "$t/d5/a")" = changed ] && [ "$(cat "$t/d5/sub/b")" = two ] && [ "$(cat "$t/d5/c")" = three ] ||
	fail "differential not applied over its L0: $(find "$t/d5")"
ok "age fallback restores L0 then the differential"
go "$withgit" restore.sh "$month/D01.tar.zst.age" "$t/d5" && fail "restored into a non-empty dir"
grep -q "is not empty" "$t/out" && ok "a non-empty destination is refused" || fail "no refusal"

cp "$month/L0.tar.zst.age" "$t/L0.bak"
head -c 200 "$t/L0.bak" >"$month/L0.tar.zst.age"
go "$withgit" restore.sh "$month/L0.tar.zst.age" "$t/d6" && fail "a truncated archive restored"
grep -q "L0.tar.zst.age: age .*failed" "$t/out" && ok "a broken archive fails" || fail "no failure message"
cp "$t/L0.bak" "$month/L0.tar.zst.age"
clean_run broken

# install-preserver.sh
mv "$t/${release##*/}" "$release"
sums
go "$base" install-preserver.sh || fail "install-preserver"
mapfile -t l <"$LOG"
in_run "${l[0]}" install
[ "${l[0]}" = "${l[1]}" ] && [ "${l[0]##*/}" = release ] || fail "install.sh not run in the release copy: ${l[*]}"
printf '%s\n' "${l[@]}" | grep -qx "${release##*/}" && printf '%s\n' "${l[@]}" | grep -qx SHA256SUMS.mldsa65 || fail "release files not copied"
grep -q "ML-DSA-65) was checked by preserver" "$t/out" || fail "no signature note"
clean_run install && ok "install-preserver installs from a checked copy"
echo x >>"$kit/preserver/release/SHA256SUMS"
go "$base" install-preserver.sh && fail "installed from a damaged release"
grep -q "SHA256SUMS: does not match" "$t/out" && [ ! -e "$LOG" ] && ok "a damaged release is not installed" || fail "no refusal"
clean_run "refused install"

# offline-dnf.sh: a drive mounted at a path with a space, fakes for findmnt, id, pkexec and sudo,
# and /etc under PRESERVER_ETC. The fake pkexec and sudo clear the environment as the real ones
# do, but for PRESERVER_ETC and PRESERVER_DEV (the fake device nodes ventoy-stick's root half
# opens), so the root half gets nothing else from the user half.
unset DISPLAY WAYLAND_DISPLAY
fakes=$t/fakes
mkdir -p "$fakes" "$t/etc/yum.repos.d" "$t/etc/pki/rpm-gpg" "$t/dev"
export ROOTLOG=$t/rootlog PRESERVER_ETC=$t/etc PRESERVER_DEV=$t/dev
cat >"$fakes/findmnt" <<'FINDMNT'
#!/bin/sh
# Answers "findmnt -n -r -o TARGET -T PATH" for FAKE_MNT, escaped the way -r escapes, and the
# drive's UUID, SOURCE and FSROOT.
[ "$1 $2 $3 $5" = "-n -r -o -T" ] || exit 64
# $ROOTLOG.early plays a change to the drive after a script started and before it asks anything.
[ ! -x "$ROOTLOG.early" ] || "$ROOTLOG.early"
case $4 in
TARGET) ;;
UUID) printf '%s\n' "${FAKE_UUID-1234-ABCD}"; exit 0 ;;
SOURCE) echo /dev/sdc1; exit 0 ;;
FSROOT) echo "${FAKE_FSROOT:-/}"; exit 0 ;;
*) exit 64 ;;
esac
if [ -n "${FAKE_RAW:-}" ]; then printf '%s\n' "$FAKE_RAW"; exit 0; fi
case $6 in "$FAKE_MNT"/*) ;; *) exit 1 ;; esac
printf '%s\n' "$FAKE_MNT" | sed 's/\\/\\x5c/g; s/ /\\x20/g'
FINDMNT
printf '#!/bin/sh\ncase $1 in -u) echo "${FAKE_UID:-1000}" ;; -g) echo 1000 ;; *) exit 64 ;; esac\n' >"$fakes/id"
cat >"$fakes/pkexec" <<'PKEXEC'
#!/bin/sh
echo "pkexec $*" >>"$ROOTLOG"
[ -z "${FAKE_DENY:-}" ] || exit 126
case $1 in /*) ;; *) exit 127 ;; esac
exec env -i PATH="$PATH" PRESERVER_ETC="$PRESERVER_ETC" PRESERVER_DEV="$PRESERVER_DEV" "$@"
PKEXEC
cat >"$fakes/sudo" <<'SUDO'
#!/bin/sh
echo "sudo $*" >>"$ROOTLOG"
# $ROOTLOG.hook plays what happens while the password prompt waits.
[ ! -x "$ROOTLOG.hook" ] || "$ROOTLOG.hook"
[ "$1" = -- ] && shift
exec env -i PATH="$PATH" PRESERVER_ETC="$PRESERVER_ETC" PRESERVER_DEV="$PRESERVER_DEV" "$@"
SUDO
chmod +x "$fakes"/*
rf=$t/etc/yum.repos.d/preserver-offline.repo
kf=$t/etc/pki/rpm-gpg/preserver-offline-fedora.gpg
# Scripts, and so their root halves, run from checked copies in the run dir, never from the drive.
runroot="$XDG_CACHE_HOME/preserver/kit-run\.[^/ ]*/scripts/"
osrel() { printf 'NAME="Fedora Linux"\nID=%s\nVERSION_ID=%s\n' "$1" "$2" >"$t/etc/os-release"; }
osrel fedora 45

# drive MOUNT: a drive at MOUNT with a kit, Fedora 45 release and updates, a Fedora 44 release.
drive() {
	local k=$1/preserver/kit f=$1/preserver/public/repo-fedora/fedora
	mkdir -p "$k/scripts" "$k/offline/keys" "$f/releases/45/Everything/$arch/os/repodata" \
		"$f/updates/45/Everything/$arch/repodata" "$f/releases/44/Everything/$arch/os/repodata"
	touch "$f/releases/45/Everything/$arch/os/repodata/repomd.xml" "$f/updates/45/Everything/$arch/repodata/repomd.xml" \
		"$f/releases/44/Everything/$arch/os/repodata/repomd.xml"
	for s in common offline-dnf make-ks ventoy-stick build-live; do cp "$repo/dist/kit/$s.sh" "$k/scripts/"; done
	echo "fedora keys" >"$k/offline/keys/fedora.gpg"
	mkdir -p "$k/preserver/release"
	fake release "$k/preserver/release/preserver-$arch-unknown-linux-musl"
	sums "$k"
}
mnt="$t/media/My Drive"
drive "$mnt"
export FAKE_MNT=$mnt
fed="file://$t/media/My%20Drive/preserver/public/repo-fedora/fedora"

# dnf GUI|TTY ARGS...: runs offline-dnf.sh from the drive at $FAKE_MNT, with a graphical session
# or without one. KIT_SH picks the shell that starts it (sh by default).
dnf() {
	local d=
	[ "$1" = GUI ] && d=:0
	shift
	: >"$ROOTLOG"
	DISPLAY=$d PATH=$fakes:$base "${KIT_SH:-$t/base/sh}" "$FAKE_MNT/preserver/kit/scripts/offline-dnf.sh" "$@" >"$t/out" 2>&1
}
no_root() { [ ! -s "$ROOTLOG" ] || fail "$1: asked for root: $(cat "$ROOTLOG")"; }

dnf GUI || fail "offline-dnf with a graphical session"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^pkexec /.*/sh ${runroot}offline-dnf\.sh --as-root write .* ${runroot%scripts/}fedora\.gpg [0-9a-f]\{64\}$" "$ROOTLOG" ||
	fail "not one pkexec call: $(cat "$ROOTLOG")"
grep -qx "baseurl=$fed/releases/45/Everything/$arch/os" "$rf" && grep -qx "baseurl=$fed/updates/45/Everything/$arch" "$rf" ||
	fail "baseurls: $(cat "$rf")"
# dnf reads gpgkey whenever it imports a key: it must name root's copy, never the drive's file.
[ "$(grep -c "^gpgkey=file://$kf$" "$rf")" -eq 2 ] || fail "gpgkey: $(cat "$rf")"
[ "$(cat "$kf")" = "fedora keys" ] && [ "$(stat -c %a "$kf")" = 644 ] || fail "key copy: $(ls -l "$kf")"
for l in '\[preserver-offline\]' '\[preserver-offline-updates\]'; do grep -qx "$l" "$rf" || fail "no $l section"; done
for l in gpgcheck=1 repo_gpgcheck=0 skip_if_unavailable=1 enabled=0; do
	[ "$(grep -cx "$l" "$rf")" -eq 2 ] || fail "$l not in both sections"
done
grep -qF "sudo dnf --repo='preserver-offline*' install PACKAGE" "$t/out" || fail "no dnf command printed"
ok "offline-dnf writes both repos through one pkexec, the space percent-encoded"

dnf GUI || fail "offline-dnf a second time"
grep -q "already set up" "$t/out" && no_root "second run" && ok "an unchanged repo file needs no root" || fail "no 'already set up'"

echo other >"$kf"
dnf GUI || fail "offline-dnf with a changed key copy"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && [ "$(cat "$kf")" = "fedora keys" ] || fail "key copy not rewritten: $(cat "$ROOTLOG")"
ok "a key copy that is not the kit's key is written again"

# The drive's script replaced while the password prompt waits: root runs the copy checked
# before the prompt, so the replacement never runs.
rm "$rf" "$kf"
ds=$mnt/preserver/kit/scripts/offline-dnf.sh
printf '#!/bin/sh\ntouch %s\n' "'$t/swapped'" >"$t/evil.sh"
# mv, a new file; the case after the next rewrites the file in place.
printf '#!/bin/sh\nmv -f %s %s\n' "'$t/evil.sh'" "'$ds'" >"$ROOTLOG.hook"
chmod +x "$ROOTLOG.hook"
dnf TTY || fail "offline-dnf with the script swapped at the prompt"
rm "$ROOTLOG.hook"
grep -q swapped "$ds" || fail "the hook did not swap the script"
[ ! -e "$t/swapped" ] && [ -f "$rf" ] && [ -f "$kf" ] || fail "root ran the drive's script, not the checked copy"
cp "$repo/dist/kit/offline-dnf.sh" "$ds"
ok "root runs the checked copy of the script, not the drive's file swapped at the prompt"

# The script and its SHA256SUMS line changed together after the script started (here while it
# looks for the drive; ventoy-stick and rebuild-srpm wait for an answer before they ask for root):
# every check reads the SHA256SUMS copy taken at the start, so root runs the script as it was.
rm "$rf" "$kf"
ks=$mnt/preserver/kit/SHA256SUMS
cp "$ks" "$t/sums.bak"
printf '#!/bin/sh\ntouch %s\n' "'$t/early'" >"$t/evil.keep"
cp "$t/evil.keep" "$t/evil.sh"
esum=$(sha256sum <"$t/evil.sh")
awk -v s="${esum%% *}" 'substr($0, 67) == "scripts/offline-dnf.sh" { $0 = s "  scripts/offline-dnf.sh" } { print }' "$ks" >"$t/sums.evil"
printf '#!/bin/sh\n[ ! -e %s ] || mv -f %s %s\n[ ! -e %s ] || mv -f %s %s\n' "'$t/evil.sh'" "'$t/evil.sh'" "'$ds'" \
	"'$t/sums.evil'" "'$t/sums.evil'" "'$ks'" >"$ROOTLOG.early"
chmod +x "$ROOTLOG.early"
dnf GUI || fail "offline-dnf with the script and SHA256SUMS changed after it started"
rm "$ROOTLOG.early"
cmp -s "$t/evil.keep" "$ds" && grep -q "^${esum%% *}  scripts/offline-dnf.sh$" "$ks" || fail "the hook did not change the script and SHA256SUMS"
[ ! -e "$t/early" ] && [ -f "$rf" ] && [ -f "$kf" ] || fail "root ran a script SHA256SUMS listed only after the start"
cp "$repo/dist/kit/offline-dnf.sh" "$ds"
cp "$t/sums.bak" "$ks"
ok "a script and SHA256SUMS line changed together after the start never reach root"

# bash goes back to the script file before every command it forks and reads on from there, so a
# script read from the drive would run a tail rewritten in place while the prompt waits, as the
# user, with sudo's timestamp still fresh. Started by bash, the script runs from its copy.
rm "$rf" "$kf"
awk -v t="$t" '{ print } /as_root "write/ { seen = 1 } seen && /^fi$/ { print "touch \047" t "/tail\047"; exit }' "$ds" >"$t/tail.sh"
grep -q "/tail'$" "$t/tail.sh" || fail "no tail to write"
printf '#!/bin/sh\ncat %s >%s\n' "'$t/tail.sh'" "'$ds'" >"$ROOTLOG.hook"
chmod +x "$ROOTLOG.hook"
KIT_SH=$t/base/bash dnf TTY || fail "offline-dnf under bash with the script's tail rewritten at the prompt"
rm "$ROOTLOG.hook"
cmp -s "$t/tail.sh" "$ds" || fail "the hook did not rewrite the script"
[ ! -e "$t/tail" ] && [ -f "$rf" ] && [ -f "$kf" ] || fail "the script ran its tail as rewritten on the drive"
grep -q "install and upgrade from it" "$t/out" || fail "the script's own tail did not run: $(cat "$t/out")"
cp "$repo/dist/kit/offline-dnf.sh" "$ds"
ok "nothing past the start is read from the drive's script, even by bash after a prompt"

echo '# altered' >>"$ds"
rm "$rf" "$kf"
dnf GUI && fail "ran a root half that does not match SHA256SUMS"
grep -q "scripts/offline-dnf.sh: does not match the kit's SHA256SUMS" "$t/out" && no_root "altered script" && [ ! -e "$rf" ] ||
	fail "no refusal of an altered script"
cp "$repo/dist/kit/offline-dnf.sh" "$ds"
ok "a script that does not match SHA256SUMS never reaches root"
dnf GUI || fail "offline-dnf after the swap tests"

dnf TTY --remove || fail "offline-dnf --remove"
grep -q "^sudo -- /.*/sh ${runroot}offline-dnf\.sh --as-root remove$" "$ROOTLOG" && [ ! -e "$rf" ] && [ ! -e "$kf" ] ||
	fail "--remove: $(cat "$ROOTLOG")"
ok "--remove deletes the repo file and the key copy through sudo without a graphical session"
echo "fedora keys" >"$kf"
dnf TTY --remove || fail "--remove with only the key copy left"
[ ! -e "$kf" ] || fail "--remove left the key copy"
dnf TTY --remove || fail "--remove with nothing to remove"
grep -q "nothing to remove" "$t/out" && no_root "--remove again" && ok "--remove with no file asks for nothing" || fail "no 'nothing to remove'"

FAKE_UID=0 dnf TTY || fail "offline-dnf as root"
no_root "as root" && [ -f "$rf" ] && [ -f "$kf" ] && ok "as root it writes the files itself" || fail "no file written as root"
rm "$rf" "$kf"

FAKE_DENY=1 dnf GUI && fail "succeeded with root refused"
grep -q "writing .*preserver-offline.repo failed" "$t/out" && [ ! -e "$rf" ] && [ ! -e "$kf" ] && ok "a refused pkexec fails the run" || fail "no failure"

osrel fedora 43
dnf GUI && fail "set up a repo for another release"
grep -q "this machine is Fedora 43 $arch; the drive has only Fedora 44 $arch, Fedora 45 $arch" "$t/out" && no_root mismatch && [ ! -e "$rf" ] ||
	fail "no refusal naming what the drive has"
ok "a release the drive lacks is refused with what the drive has"
osrel debian 13
dnf GUI && fail "set up a repo on Debian"
grep -q "runs debian" "$t/out" && no_root debian && ok "a host that is not Fedora is refused" || fail "no refusal"
osrel fedora 45

mv "$mnt/preserver/public/repo-fedora/fedora/updates" "$t/updates.away"
dnf GUI || fail "offline-dnf without an updates repo"
mv "$t/updates.away" "$mnt/preserver/public/repo-fedora/fedora/updates"
grep -q "no updates repo" "$t/out" && ! grep -q updates "$rf" && grep -qx '\[preserver-offline\]' "$rf" ||
	fail "updates section written: $(cat "$rf")"
ok "without updates on the drive only the release repo is set up"
rm "$rf"

echo altered >"$mnt/preserver/kit/offline/keys/fedora.gpg"
dnf GUI && fail "set up with an altered key"
grep -q "fedora.gpg: does not match the kit's SHA256SUMS" "$t/out" && no_root "altered key" && ok "an altered key is refused" || fail "no refusal"
echo "fedora keys" >"$mnt/preserver/kit/offline/keys/fedora.gpg"

FAKE_RAW=$t/media dnf GUI && fail "a kit outside <drive>/preserver ran"
grep -q "not in the preserver folder" "$t/out" && no_root "kit elsewhere" && ok "a kit not in the drive's preserver/ is refused" || fail "no refusal"

# Hostile names: control characters are refused, everything else is percent-encoded.
bad=$t/media/bad$'\n'line
drive "$bad"
FAKE_MNT=$bad dnf GUI && fail "a newline in the path was accepted"
grep -q "holds a control character; refused" "$t/out" && no_root newline && [ ! -e "$rf" ] || fail "no refusal of a newline"
FAKE_RAW='/media/x\x0ay' dnf GUI && fail "a newline in the mount point was accepted"
grep -q "mount point holds a control character" "$t/out" && no_root "escaped newline" && ok "control characters in the path are refused" || fail "no refusal"

# shellcheck disable=SC1003 # the trailing backslash is a literal path character, not an escape
odd=$t/media/'$releasever %41 q'"'"'"[x]#;=\'
drive "$odd"
FAKE_MNT=$odd dnf GUI || fail "offline-dnf on a mount point with odd characters"
while IFS= read -r l; do
	case $l in baseurl=*) ;; *) continue ;; esac
	u=${l#*=}
	[[ $u =~ ^file:///[A-Za-z0-9%/._~-]+$ ]] || fail "unencoded URL: $l"
	p=${u#file://}
	d=$(printf '%b' "${p//%/\\x}")
	[[ $d == "$odd"/preserver/* ]] || fail "$u decodes to $d"
done <"$rf"
[ "$(grep -c "^gpgkey=file://$kf$" "$rf")" -eq 2 ] || fail "gpgkey on an odd mount point: $(cat "$rf")"
ok "quotes, \$, %, [, #, ; and = in the mount point are percent-encoded"
# The printed --remove line must give back the script's path as one word, quote and all.
l=$(grep -- ' --remove$' "$t/out") || fail "no --remove line printed"
words=()
eval "words=($l)"
[ "${#words[@]}" -eq 3 ] && [ "${words[0]}" = sh ] && [ "${words[1]}" = "$odd/preserver/kit/scripts/offline-dnf.sh" ] &&
	[ "${words[2]}" = --remove ] || fail "the --remove line does not quote the path: $l"
ok "the printed --remove line quotes a mount point with a single quote in it"
rm "$rf"

k="$mnt/preserver/kit/scripts/offline-dnf.sh"
rm -f "$kf"
echo "fedora keys" >"$t/keysrc"
ksum=$(sha256sum <"$t/keysrc")
ksum=${ksum%% *}
for u in 'file:///a$releasever' 'file:///a b' $'file:///a\nb' 'http://h/a' 'file://h/a' ''; do
	PATH=$base "$t/base/sh" "$k" --as-root write "$u" '' "$t/keysrc" "$ksum" >"$t/out" 2>&1 && fail "the root half took ${u@Q}"
	[ ! -e "$rf" ] && [ ! -e "$kf" ] || fail "the root half wrote for ${u@Q}"
done
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' 'file:///b c' "$t/keysrc" "$ksum" >"$t/out" 2>&1 && fail "the root half took a space in UPDATES"
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' "$t/keysrc" >"$t/out" 2>&1 && fail "the root half ran with four arguments"
[ ! -e "$rf" ] && [ ! -e "$kf" ] && ok "the root half refuses any URL it would not have built" || fail "the root half wrote a file"
other=$(printf '%s' "$ksum" | tr 0-9a-f 1-9a-f0)
for s in "$other" "${ksum%?}" "${ksum}0" "${ksum^^}" ''; do
	PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' "$t/keysrc" "$s" >"$t/out" 2>&1 && fail "the root half took hash ${s@Q}"
	[ ! -e "$rf" ] && [ ! -e "$kf" ] || fail "the root half wrote for hash ${s@Q}"
done
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' "$t/keysrc" "$other" >"$t/out" 2>&1 && fail "the root half took another hash"
grep -q "does not match the SHA-256" "$t/out" || fail "no refusal of a key copy with another hash: $(cat "$t/out")"
[ -z "$(ls -A "${kf%/*}")" ] || fail "the root half left a temp file: $(ls -A "${kf%/*}")"
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' keysrc "$ksum" >"$t/out" 2>&1 && fail "the root half took a relative key path"
[ ! -e "$kf" ] && ok "the root half refuses a key copy whose hash differs, a malformed hash and a relative path" || fail "key written"
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' "$t/keysrc" "$ksum" >"$t/out" 2>&1 || fail "the root half refused a good call: $(cat "$t/out")"
[ "$(cat "$kf")" = "fedora keys" ] && [ "$(grep -c "^gpgkey=file://$kf$" "$rf")" -eq 1 ] || fail "good call: $(cat "$rf")"
rm "$rf" "$kf"
ok "the root half installs the key copy and names it in gpgkey"

# make-ks.sh. safe_ks FILE: fails unless every command outside %packages is harddrive or repo,
# so nothing in the kickstart can touch a disk.
safe_ks() {
	local extra
	extra=$(awk '/^%packages/ { p = 1; next } /^%end/ { p = 0; next } p || /^#/ || /^$/ { next } { print $1 }' "$1" | grep -vx -e harddrive -e repo || :)
	[ -z "$extra" ] || fail "kickstart $1 has commands beyond the source: $extra"
	! grep -Eiq '(^|[[:space:]])(clearpart|autopart|zerombr|reqpart|ignoredisk|part|partition|logvol|volgroup|raid)([[:space:]]|$)' "$1" ||
		fail "kickstart $1 names a disk command: $(cat "$1")"
}
mk() { PATH=$fakes:$base "$t/base/sh" "$FAKE_MNT/preserver/kit/scripts/make-ks.sh" "$@" >"$t/out" 2>&1; }
ks="$mnt/preserver/kit-extra/ks-1234-ABCD.cfg"
ksrc=/preserver/public/repo-fedora/fedora/releases/45/Everything/$arch/os
mk --arch "$arch" || fail "make-ks"
grep -qx "harddrive --partition=UUID=1234-ABCD --dir=$ksrc" "$ks" || fail "harddrive line: $(cat "$ks")"
grep -qx "repo --name=preserver-updates --baseurl=hd:UUID=1234-ABCD:/preserver/public/repo-fedora/fedora/updates/45/Everything/$arch" "$ks" ||
	fail "updates line: $(cat "$ks")"
grep -qxF '@^minimal-environment' "$ks" || fail "no package set"
safe_ks "$ks"
grep -qF "inst.repo=hd:UUID=1234-ABCD:$ksrc inst.ks=hd:UUID=1234-ABCD:/preserver/kit-extra/ks-1234-ABCD.cfg" "$t/out" ||
	fail "boot arguments not printed"
ok "make-ks writes kit-extra/ks-<uuid>.cfg for the newest release, source and updates only, and prints the boot arguments"
if [ "$arch" = x86_64 ]; then
	mk || fail "make-ks without --arch"
	grep -q "releases/45/Everything/x86_64/os" "$ks" && ok "make-ks defaults to x86_64" || fail "not x86_64"
fi
mk --arch "$arch" --release 44 || fail "make-ks --release 44"
grep -q "releases/44/" "$ks" && ! grep -q '^repo ' "$ks" && safe_ks "$ks" &&
	ok "a release without updates on the drive gets no repo line" || fail "repo line for 44: $(cat "$ks")"
mk --arch "$arch" --no-updates || fail "make-ks --no-updates"
! grep -q '^repo ' "$ks" && ok "--no-updates drops the updates repo" || fail "repo line kept"
mk --arch "$arch" --release 43 && fail "make-ks for a release the drive lacks"
grep -q "no Fedora 43 $arch repo; it has Fedora 44 $arch, Fedora 45 $arch" "$t/out" && ok "a missing release is refused with what the drive has" || fail "no refusal"
for u in '' '12 34' '1234:ABCD' '$(id)'; do
	FAKE_UUID=$u mk --arch "$arch" && fail "make-ks with UUID ${u@Q}"
	grep -q "UUID" "$t/out" || fail "no UUID refusal for ${u@Q}"
done
ok "a missing or odd UUID is refused"
FAKE_FSROOT=/sub mk --arch "$arch" && fail "make-ks on a subdirectory mount"
grep -q "subdirectory" "$t/out" && ok "a drive mounted from a subdirectory is refused" || fail "no refusal"
mk --arch "$arch" --out "$t/my ks.cfg" || fail "make-ks --out"
safe_ks "$t/my ks.cfg" && ! grep -q inst.ks "$t/out" && ok "--out writes the given file and prints no boot line" || fail "--out"
FAKE_MNT=$odd mk --arch "$arch" || fail "make-ks on a mount point with odd characters"
safe_ks "$odd/preserver/kit-extra/ks-1234-ABCD.cfg" && ok "make-ks works under a hostile mount point" || fail "odd mount"

# ventoy-stick.sh: fake disks for lsblk under $devs, an info file ("TYPE|BYTES|SIZE|MODEL|SEQ|SERIAL")
# and a tree file ("PATH|MOUNTPOINT|LABEL|UUID|TYPE|FSTYPE" lines, mount points escaped as lsblk -r
# does; an empty TYPE is disk on the first line, part below) per disk; $devs/old-lsblk plays a
# util-linux without the DISK-SEQ column, and $PRESERVER_DEV/<disk> its node. A Ventoy release
# whose Ventoy2Disk.sh checks that the root half holds the disk's node on fd 3, reads its two
# answers as the real one does (anything but y twice ends it without a change), only rewrites the
# fake partition table (mounting the new partition at once while $t/automount exists) and, like
# the real one, refuses -i on a disk that holds Ventoy; a udisksctl that mounts the Ventoy partition
# at a path with blanks, fails as already mounted after mounting while $t/mount-race exists (an
# automount landing just before it) and, while $t/lossy exists, empties the stick's ISOs on
# unmount, as a stick that kept only what the page cache had would; a sync that logs to
# udisks.log, so the order of writing out and remounting shows, and fails while $t/sync-fail exists
# or on the one directory $t/sync-fail-at names.
devs=$t/devs stick="$t/run media/Ventoy stick"
mkdir -p "$devs"
disk() {
	printf '%s\n' "$2" >"$devs/$1.info"
	printf '%s\n' "${@:3}" >"$devs/$1.tree"
	: >"$PRESERVER_DEV/$1"
}
esc_mnt=$(printf '%s' "$mnt" | sed 's/ /\\x20/g')
disk sda 'disk|500107862016|465.8G|Samsung SSD 870|1|S1' '/dev/sda||' '/dev/sda1|/boot/efi|' '/dev/sda2|/|' \
	'/dev/sda3|/home||b7f0-home||btrfs'
disk sdc 'disk|2000398934016|1.8T|WD Elements|3|W3' '/dev/sdc||' "/dev/sdc1|$esc_mnt|preserver|1234-ABCD||exfat"
disk sdd 'disk|31457280000|29.3G|Kingston|4|' '/dev/sdd||' '/dev/sdd1|/run/media/u/STUFF|STUFF'
disk sde 'disk|67108864|64M|Tiny|5|' '/dev/sde||'
disk sdf 'disk|31457280000|29.3G|Raid Member|6|' '/dev/sdf||' '/dev/sdf1|||b7f0-home||btrfs'
disk sdg 'disk|31457280000|29.3G|Locked|8|' '/dev/sdg||' '/dev/sdg1|||c0de||crypto_LUKS' '/dev/mapper/luks-c0de||||crypt|'
disk sdh 'disk|31457280000|29.3G|Pool|9|' '/dev/sdh||' '/dev/sdh1||tank|5150||zfs_member'
target() { disk sdb 'disk|30752636928|28.6G|SanDisk Ultra|7|4C53' '/dev/sdb||' '/dev/sdb1||OLD'; rm -rf "$stick"; }
target
sed "s|__DEVS__|$devs|" >"$fakes/lsblk" <<'LSBLK'
#!/bin/sh
D=__DEVS__
# rows FILE...: the tree lines with TYPE filled in.
rows() { awk -F'|' 'BEGIN { OFS = "|" } { if ($5 == "") $5 = (FNR == 1 ? "disk" : "part"); print $1, $2, $3, $4, $5, $6 }' "$@"; }
if [ $# -eq 3 ]; then
	[ "$*" = "-nr -o UUID,PATH,MOUNTPOINT" ] || exit 64
	rows "$D"/*.tree | awk -F'|' '{ print $4 " " $1 " " $2 }'
	exit 0
fi
[ $# -eq 5 ] && [ "$4" = -- ] || exit 64
dev=$5
if [ -f "$D/${dev#/dev/}.info" ]; then disk=${dev#/dev/} whole=1; else
	disk=$(grep -l "^$dev|" "$D"/*.tree | head -n 1)
	disk=${disk##*/} disk=${disk%.tree} whole=
	[ -n "$disk" ] || { echo "lsblk: $dev: not a block device" >&2; exit 32; }
fi
IFS='|' read -r type bytes hsize model seq serial <"$D/$disk.info"
[ -n "$whole" ] || type=part
emodel=$(printf '%s' "$model" | sed 's/ /\\x20/g')
# sub EXPR: EXPR for every line of the disk's tree, or the partition's line.
sub() { rows "$D/$disk.tree" | awk -F'|' -v d="$dev" -v w="$whole" "w != \"\" || \$1 == d { print $1 }"; }
case "$1 $3" in
"-dn TYPE") echo "$type" ;;
"-dnb SIZE") echo "$bytes" ;;
"-dn SIZE") echo "  $hsize" ;;
"-dn MODEL") echo "$model  " ;;
"-dnrb TYPE,SIZE,DISK-SEQ,SERIAL,WWN,MODEL")
	[ ! -e "$D/old-lsblk" ] || { echo "lsblk: unknown column: DISK-SEQ" >&2; exit 1; }
	echo "$type $bytes $seq $serial  $emodel" ;;
"-dnrb TYPE,SIZE,SERIAL,WWN,MODEL") echo "$type $bytes $serial  $emodel" ;;
"-nr PATH,MOUNTPOINT") sub '$1 " " $2' ;;
"-nr TYPE,PATH") sub '$5 " " $1' ;;
"-nr PATH,FSTYPE") sub '$1 " " $6' ;;
"-nr PATH,FSTYPE,UUID") sub '$1 " " $6 " " $4' ;;
"-nr PATH") sub '$1' ;;
"-nr MOUNTPOINT") sub '$2' ;;
"-nr PATH,LABEL") sub '$1 " " $3' ;;
*) exit 64 ;;
esac
LSBLK
sed "s|__DEVS__|$devs|g; s|__T__|$t|g; s|__STICK__|$stick|g" >"$fakes/udisksctl" <<'UDISKS'
#!/bin/sh
echo "udisksctl $*" >>__T__/udisks.log
[ "$2" = --block-device ] || exit 64
f=$(grep -l "^$3|" __DEVS__/*.tree) || exit 1
case $1 in
mount) mkdir -p "__STICK__"; M=$(printf '%s' "__STICK__" | sed 's/ /\\x20/g') ;;
unmount)
	M=
	if [ -e __T__/lossy ]; then for i in "__STICK__"/*.iso; do : >"$i"; done; fi ;;
*) exit 64 ;;
esac
P=$3 M=$M awk -F'|' 'BEGIN { OFS = "|" } $1 == ENVIRON["P"] { $2 = ENVIRON["M"] } { print }' "$f" >"$f.new" && mv "$f.new" "$f"
if [ "$1" = mount ] && [ -e __T__/mount-race ]; then
	echo "Error mounting $3: GDBus.Error:org.freedesktop.UDisks2.Error.AlreadyMounted: Device $3 is already mounted" >&2
	exit 1
fi
UDISKS
sed "s|__T__|$t|g" >"$fakes/sync" <<'SYNC'
#!/bin/sh
echo "sync $*" >>__T__/udisks.log
[ $# -eq 3 ] && [ "$1 $2" = "-f --" ] && [ -d "$3" ] || exit 64
[ ! -e __T__/sync-fail ] || { echo "sync: error syncing '$3': Input/output error" >&2; exit 1; }
if [ -e __T__/sync-fail-at ] && [ "$3" = "$(cat __T__/sync-fail-at)" ]; then
	echo "sync: error syncing '$3': Input/output error" >&2
	exit 1
fi
SYNC
mkdir -p "$t/vt/ventoy-1.0.99/boot"
echo boot >"$t/vt/ventoy-1.0.99/boot/boot.img"
# The fake pkexec and sudo clear the environment, so the paths are written into the script.
sed "s|__DEVS__|$devs|g; s|__T__|$t|g; s|__STICK__|$stick|g" >"$t/vt/ventoy-1.0.99/Ventoy2Disk.sh" <<'VENTOY'
#!/bin/sh
echo "ventoy $PWD $*" >>__T__/ventoy.log
[ -f ./boot/boot.img ] || exit 9
[ ! -e __T__/ventoy-fail ] || exit 1
tree=__DEVS__/${2#/dev/}.tree
case $1 in
-i) if grep -q '|VTOYEFI' "$tree"; then echo "$2 already contains a Ventoy, use -u or -I" >&2; exit 1; fi ;;
-I) ;;
*) exit 64 ;;
esac
[ /dev/fd/3 -ef "$PRESERVER_DEV/${2#/dev/}" ] || { echo "$2 is not held on fd 3" >&2; exit 8; }
read -r a || a=
read -r b || b=
[ "$a$b" = yy ] || exit 0
rm -rf "__STICK__"
M=
if [ -e __T__/automount ]; then mkdir -p "__STICK__"; M=$(printf '%s' "__STICK__" | sed 's/ /\\x20/g'); fi
printf '%s||\n%s1|%s|Ventoy\n%s2||VTOYEFI\n' "$2" "$2" "$M" "$2" >"$tree"
VENTOY
chmod +x "$fakes"/* "$t/vt/ventoy-1.0.99/Ventoy2Disk.sh"
vlog=$t/ventoy.log
isos=$mnt/preserver/public/isos/2026-12-01
mkdir -p "$isos/ventoy" "$isos/fedora-netinst" "$isos/debian-netinst"
tar -czf "$isos/ventoy/ventoy-1.0.99-linux.tar.gz" -C "$t/vt" ventoy-1.0.99
fiso=Fedora-Everything-netinst-$arch-45-1.1.iso
echo "fedora netinst" >"$isos/fedora-netinst/$fiso"
echo "debian netinst" >"$isos/debian-netinst/debian-13.2.0-amd64-netinst.iso"
echo 'set = "isos"' >"$isos/SET.toml"
sums "$isos"

# vs [GUI] DEV ARGS...: runs ventoy-stick.sh from the drive, typing $ANSWER at the question.
vs() {
	local d=
	if [ "$1" = GUI ]; then d=:0; shift; fi
	: >"$ROOTLOG"
	: >"$vlog"
	: >"$t/udisks.log"
	printf '%s\n' "${ANSWER-}" | DISPLAY=$d PATH=$fakes:$base "$t/base/sh" "$mnt/preserver/kit/scripts/ventoy-stick.sh" "$@" >"$t/out" 2>&1
}
nothing_done() {
	no_root "$1"
	[ ! -s "$vlog" ] || fail "$1: Ventoy2Disk.sh ran"
	grep -q '^/dev/sdb1||OLD$' "$devs/sdb.tree" || fail "$1: the target was changed"
}
export ANSWER="SanDisk Ultra 28.6G"

sdb_id='disk 30752636928 7 4C53  SanDisk\x20Ultra'
# udisks_log [mounted]: the udisksctl and sync calls of a run, from a Ventoy partition nobody
# mounted, or (mounted) one the desktop mounted as soon as it appeared.
udisks_log() {
	[ -n "${1:-}" ] || echo 'udisksctl mount --block-device /dev/sdb1'
	printf '%s\n' "sync -f -- $stick" 'udisksctl unmount --block-device /dev/sdb1' 'udisksctl mount --block-device /dev/sdb1' \
		'udisksctl unmount --block-device /dev/sdb1'
}
vs /dev/sdb || fail "ventoy-stick"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^sudo -- /.*/sh ${runroot}ventoy-stick\.sh --as-root $XDG_CACHE_HOME/preserver/kit-run\.[^ ]*/ventoy/ventoy-1\.0\.99 /dev/sdb disk 30752636928 7 4C53  SanDisk\\\\x20Ultra$" "$ROOTLOG" ||
	fail "not one sudo call with the disk's identity: $(cat "$ROOTLOG")"
grep -q "^ventoy $XDG_CACHE_HOME/preserver/kit-run\.[^ ]*/ventoy/ventoy-1\.0\.99 -I /dev/sdb$" "$vlog" || fail "Ventoy2Disk.sh: $(cat "$vlog")"
w=$(grep -n "third-party script" "$t/out" | head -n 1 | cut -d: -f1)
r=$(grep -n "asking for root" "$t/out" | cut -d: -f1)
[ -n "$w" ] && [ -n "$r" ] && [ "$w" -lt "$r" ] && grep -q "as root" "$t/out" || fail "the warning does not come before the root prompt"
[ "$(cat "$stick/$fiso")" = "fedora netinst" ] && [ ! -e "$stick/debian-13.2.0-amd64-netinst.iso" ] || fail "ISOs on the stick: $(ls "$stick")"
(cd "$stick/kit" && sha256sum -c --quiet SHA256SUMS) || fail "the kit on the stick"
grep -qF "{ \"image\": \"/$fiso\", \"template\": \"/ventoy/ks-45-$arch.cfg\", \"autosel\": 1 }" "$stick/ventoy/ventoy.json" ||
	fail "ventoy.json: $(cat "$stick/ventoy/ventoy.json")"
grep -q "^harddrive --partition=UUID=1234-ABCD --dir=/preserver/public/repo-fedora/fedora/releases/45/" "$stick/ventoy/ks-45-$arch.cfg" || fail "no kickstart on the stick"
safe_ks "$stick/ventoy/ks-45-$arch.cfg"
grep -q '^/dev/sdb1||Ventoy$' "$devs/sdb.tree" && [ "$(cat "$t/udisks.log")" = "$(udisks_log)" ] ||
	fail "not mounted, written out, remounted and unmounted: $(cat "$t/udisks.log")"
clean_run ventoy
ok "ventoy-stick warns, asks, runs Ventoy2Disk.sh -I once through sudo with the disk's identity, copies the netinst and the kit, writes ventoy.json and the kickstart, checks them after a remount, unmounts"

vs /dev/sdb || fail "ventoy-stick on a stick that holds Ventoy already"
grep -q -- "-I /dev/sdb$" "$vlog" && [ "$(cat "$stick/$fiso")" = "fedora netinst" ] || fail "rerun: $(cat "$vlog")"
target
touch "$t/automount"
vs /dev/sdb || fail "ventoy-stick when the desktop mounts the new partition"
rm "$t/automount"
[ "$(cat "$t/udisks.log")" = "$(udisks_log mounted)" ] && [ -f "$stick/kit/SHA256SUMS" ] || fail "automounted: $(cat "$t/udisks.log")"
target
touch "$t/mount-race"
vs /dev/sdb || fail "ventoy-stick when the desktop mounts the new partition just before udisksctl: $(cat "$t/out")"
rm "$t/mount-race"
[ "$(cat "$t/udisks.log")" = "$(udisks_log)" ] && [ -f "$stick/kit/SHA256SUMS" ] || fail "mount race: $(cat "$t/udisks.log")"
target
disk sdb 'disk|30752636928|28.6G|SanDisk Ultra|7|4C53' '/dev/sdb||' '/dev/sdb1||Fedora-WS|2024-10-24-21-30-00-00||iso9660'
disk sr0 'rom|1073741824|1G|DVD|11|' '/dev/sr0|/run/media/u/Fedora-WS|Fedora-WS|2024-10-24-21-30-00-00|rom|iso9660'
vs /dev/sdb || fail "ventoy-stick on a stick written from the ISO a mounted DVD holds: $(cat "$t/out")"
rm "$devs/sr0.info" "$devs/sr0.tree" "$PRESERVER_DEV/sr0"
grep -q -- "-I /dev/sdb$" "$vlog" || fail "no Ventoy2Disk.sh run on the ISO stick"
ok "a stick that holds Ventoy already or an ISO that is also mounted elsewhere, or whose new partition the desktop mounts before or while udisksctl does, is finished"

target
touch "$t/lossy"
vs /dev/sdb && fail "ready although the stick lost the ISO"
rm "$t/lossy"
grep -q "the copy of $fiso on the stick does not match" "$t/out" && ! grep -q "is ready" "$t/out" || fail "no read-back failure"
target
touch "$t/sync-fail"
vs /dev/sdb && fail "ready although writing out failed"
rm "$t/sync-fail"
grep -q "writing to the stick on /dev/sdb failed" "$t/out" && ! grep -q "is ready" "$t/out" &&
	[ "$(tail -n 1 "$t/udisks.log")" = "sync -f -- $stick" ] || fail "no write-back failure: $(cat "$t/udisks.log")"
clean_run "lossy stick"
ok "the stick is read back after a remount, not from the page cache, and a write-back error stops the run"

target
touch "$devs/old-lsblk"
vs /dev/sdb || fail "ventoy-stick with an lsblk that has no DISK-SEQ"
rm "$devs/old-lsblk"
grep -q " /dev/sdb disk 30752636928 4C53  SanDisk\\\\x20Ultra$" "$ROOTLOG" || fail "identity without DISK-SEQ: $(cat "$ROOTLOG")"
ok "without lsblk's DISK-SEQ column the disk is told by serial, WWN, model and size"

# swap SCRIPT: runs ventoy-stick on /dev/sdb with SCRIPT run while the password prompt waits.
swap() {
	target
	printf '#!/bin/sh\n%s\n' "$1" >"$ROOTLOG.hook"
	chmod +x "$ROOTLOG.hook"
	vs /dev/sdb && fail "erased after: $1"
	rm "$ROOTLOG.hook"
	[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && [ ! -s "$vlog" ] || fail "Ventoy2Disk.sh ran after: $1"
}
swap "printf '%s\\n' 'disk|30752636928|28.6G|SanDisk Ultra|12|4C53' >'$devs/sdb.info'"
grep -qF "/dev/sdb is no longer the disk you confirmed (it was: $sdb_id; it is now: disk 30752636928 12 4C53" "$t/out" ||
	fail "no refusal of a disk plugged in under the same name"
swap "printf '%s\\n' '/dev/sdb||' '/dev/sdb1|/run/media/u/OLD|OLD' >'$devs/sdb.tree'"
grep -q "/dev/sdb is in use now (/dev/sdb1 is mounted at /run/media/u/OLD)" "$t/out" || fail "no refusal of a disk mounted at the prompt"
swap "rm '$PRESERVER_DEV/sdb'"
grep -q "cannot open /dev/sdb (unplugged?); nothing was written" "$t/out" || fail "no refusal of a disk unplugged at the prompt"
target
ok "the root half refuses a disk swapped in under the same name, mounted or unplugged while the password prompt waited"

# $t/rewrite DIR NAME TEXT: writes TEXT to DIR/NAME and puts its hash on NAME's line in
# DIR/SHA256SUMS, as someone who can write the drive would while a prompt waits.
cat >"$t/rewrite" <<'REWRITE'
#!/bin/sh
set -e
printf '%s\n' "$3" >"$1/$2"
s=$(sha256sum <"$1/$2")
awk -v s="${s%% *}" -v n="$2" 'substr($0, 67) == n { $0 = s "  " n } { print }' "$1/SHA256SUMS" >"$1/SHA256SUMS.new"
mv "$1/SHA256SUMS.new" "$1/SHA256SUMS"
REWRITE
chmod +x "$t/rewrite"
dk=$mnt/preserver/kit
# at_prompt DIR NAME TEXT: $t/rewrite as the hook the fake sudo runs while its prompt waits.
at_prompt() {
	printf '#!/bin/sh\n%s %s %s %s\n' "'$t/rewrite'" "'$1'" "'$2'" "'$3'" >"$ROOTLOG.hook"
	chmod +x "$ROOTLOG.hook"
}
cp "$dk/SHA256SUMS" "$t/kit-sums.bak"
cp "$dk/offline/keys/fedora.gpg" "$t/kit-key.bak"
cp "$isos/SHA256SUMS" "$t/isos-sums.bak"
cp "$isos/fedora-netinst/$fiso" "$t/iso.bak"
target
at_prompt "$dk" offline/keys/fedora.gpg "other keys"
vs /dev/sdb && fail "ready with a kit changed together with its SHA256SUMS at the prompt"
rm "$ROOTLOG.hook"
[ "$(cat "$stick/kit/offline/keys/fedora.gpg")" = "other keys" ] || fail "the hook did not change the kit before it was copied"
grep -q "the kit's SHA256SUMS on the drive changed after this script started" "$t/out" && ! grep -q "is ready" "$t/out" ||
	fail "no refusal of a kit changed at the prompt: $(cat "$t/out")"
cp "$t/kit-sums.bak" "$dk/SHA256SUMS"
cp "$t/kit-key.bak" "$dk/offline/keys/fedora.gpg"
target
at_prompt "$isos" "fedora-netinst/$fiso" "other netinst"
vs /dev/sdb && fail "ready with an ISO changed together with its SHA256SUMS at the prompt"
rm "$ROOTLOG.hook"
grep -q "the copy of $fiso on the stick does not match $isos/SHA256SUMS as it was when this script started" "$t/out" &&
	! grep -q "is ready" "$t/out" || fail "no refusal of an ISO changed at the prompt: $(cat "$t/out")"
cp "$t/isos-sums.bak" "$isos/SHA256SUMS"
cp "$t/iso.bak" "$isos/fedora-netinst/$fiso"
target
clean_run "kit changed at the prompt"
ok "a kit file or an ISO changed on the drive together with its SHA256SUMS line while the prompt waits is refused on the stick"

target
vs GUI /dev/sdb "$fiso" debian-13.2.0-amd64-netinst.iso || fail "ventoy-stick with a graphical session"
grep -q "^pkexec /.*/sh .*ventoy-stick.sh --as-root .* /dev/sdb disk 30752636928 7 4C53  SanDisk\\\\x20Ultra$" "$ROOTLOG" && [ -f "$stick/debian-13.2.0-amd64-netinst.iso" ] ||
	fail "pkexec or the named ISOs: $(cat "$ROOTLOG")"
ok "with a graphical session it asks through pkexec, and copies the ISOs named"

target
ANSWER="SanDisk 28.6G" vs /dev/sdb && fail "went on after a wrong confirmation"
grep -q "does not match 'SanDisk Ultra 28.6G'; nothing was written" "$t/out" && nothing_done "wrong answer" || fail "no refusal"
ANSWER='' vs /dev/sdb && fail "went on without a confirmation"
nothing_done "no answer"
ok "a wrong or missing confirmation writes nothing"

vs /dev/sda && fail "ventoy-stick on the system disk"
grep -q "holds the running system" "$t/out" && nothing_done "system disk" || fail "no refusal of the system disk"
vs /dev/sdc && fail "ventoy-stick on the drive's own disk"
grep -q "holds this preserver drive (/dev/sdc1)" "$t/out" && nothing_done "drive disk" || fail "no refusal of the drive's disk"
vs /dev/sdd && fail "ventoy-stick on a mounted disk"
grep -q "/dev/sdd is in use" "$t/out" && grep -qx "/dev/sdd1 is mounted at /run/media/u/STUFF" "$t/out" && nothing_done "mounted" || fail "no refusal of a mounted disk"
vs /dev/sdf && fail "ventoy-stick on a member of a mounted btrfs"
grep -q "/dev/sdf is in use" "$t/out" && grep -qx "/dev/sdf1 shares its filesystem with /dev/sda3, mounted at /home" "$t/out" &&
	nothing_done "btrfs member" || fail "no refusal of a btrfs member"
vs /dev/sdg && fail "ventoy-stick on an open LUKS disk"
grep -qx "/dev/mapper/luks-c0de (crypt) is open on it" "$t/out" && nothing_done "open LUKS" || fail "no refusal of an open LUKS disk"
vs /dev/sdh && fail "ventoy-stick on a ZFS pool member"
grep -qx "/dev/sdh1 is a ZFS pool member (if its pool is really gone: wipefs -a /dev/sdh1)" "$t/out" && nothing_done "ZFS" || fail "no refusal of a ZFS member"
vs /dev/sdb1 && fail "ventoy-stick on a partition"
grep -q "not a whole disk" "$t/out" && nothing_done partition || fail "no refusal of a partition"
vs /dev/disk/by-id/usb-x && fail "ventoy-stick on a by-id path"
grep -q "kernel name" "$t/out" && nothing_done by-id || fail "no refusal of a by-id path"
vs /dev/sde && fail "ventoy-stick on a disk too small"
grep -q "MiB once Ventoy is on it" "$t/out" && nothing_done small || fail "no refusal of a small disk"
ok "the system disk, the drive's disk, disks in use (mounted, a mounted btrfs's other member, open LUKS, ZFS), partitions, other paths and small disks are refused before asking"

vs /dev/sdb nope.iso && fail "an unknown ISO"
grep -q "has no ISO named nope.iso; it has: debian-13.2.0-amd64-netinst.iso $fiso" "$t/out" && nothing_done unknown || fail "no refusal"
vs /dev/sdb 'a b.iso' && fail "an ISO name with a blank"
grep -q "cannot carry; refused" "$t/out" && nothing_done blank || fail "no refusal"
vs /dev/sdb '../x.iso' && fail "an ISO name with a slash"
nothing_done slash
ok "unknown ISOs and names Ventoy's settings cannot carry are refused"

cp "$isos/ventoy/ventoy-1.0.99-linux.tar.gz" "$t/ventoy.bak"
echo x >>"$isos/ventoy/ventoy-1.0.99-linux.tar.gz"
vs /dev/sdb && fail "a damaged Ventoy ran"
grep -q "ventoy-1.0.99-linux.tar.gz: does not match $isos/SHA256SUMS" "$t/out" && ! grep -q "About to erase" "$t/out" && nothing_done damaged ||
	fail "no refusal of a damaged Ventoy"
rm "$isos/ventoy/ventoy-1.0.99-linux.tar.gz"
sums "$isos"
vs /dev/sdb && fail "ventoy-stick without Ventoy on the drive"
grep -q "the drive has no Ventoy: public/isos holds no ventoy/ventoy-\*-linux.tar.gz" "$t/out" && nothing_done missing || fail "no refusal without Ventoy"
mv "$t/ventoy.bak" "$isos/ventoy/ventoy-1.0.99-linux.tar.gz"
sums "$isos"
ok "a damaged or missing Ventoy is refused before asking, naming what is missing"

touch "$t/ventoy-fail"
vs /dev/sdb && fail "went on after Ventoy2Disk.sh failed"
rm "$t/ventoy-fail"
grep -q "did not install Ventoy on /dev/sdb" "$t/out" && [ ! -s "$t/udisks.log" ] && ok "a failed Ventoy2Disk.sh stops the run before mounting" || fail "no failure"
clean_run "failed ventoy"
# vr DEV [IDENT]: the root half alone on DEV, with IDENT (by default DEV's own) as confirmed.
vr() {
	: >"$vlog"
	local id=${2-$(PATH=$fakes:$base lsblk -dnrb -o TYPE,SIZE,DISK-SEQ,SERIAL,WWN,MODEL -- "$1")}
	PATH=$fakes:$base "$t/base/sh" "$mnt/preserver/kit/scripts/ventoy-stick.sh" --as-root "$t/vt/ventoy-1.0.99" "$1" "$id" >"$t/out" 2>&1
}
vr /dev/sdd && fail "the root half ran on a mounted disk"
grep -q "/dev/sdd is in use now (/dev/sdd1 is mounted at /run/media/u/STUFF)" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdf && fail "the root half ran on a member of a mounted btrfs"
grep -q "/dev/sdf is in use now (/dev/sdf1 shares its filesystem with /dev/sda3, mounted at /home)" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdg && fail "the root half ran on an open LUKS disk"
grep -qF "(crypt) is open on it" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdh && fail "the root half ran on a ZFS member"
grep -qF "is a ZFS pool member" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdb "disk 30752636928 6 4C53  SanDisk\\x20Ultra" && fail "the root half ran on another attach"
grep -q "is no longer the disk you confirmed" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdb1 "part 30752636928 7 4C53  SanDisk\\x20Ultra" && fail "the root half took a partition"
grep -q "refused disk identity" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr '/dev/sdb;x' && fail "the root half took an odd device"
grep -q "refused device" "$t/out" && [ ! -s "$vlog" ] || fail "no refusal"
vr /dev/sdb "$sdb_id" || fail "the root half on the confirmed disk"
grep -q -- "-I /dev/sdb$" "$vlog" && ok "the root half checks the disk's identity and use again" || fail "no Ventoy2Disk.sh run"
target

# build-live.sh: fakes for rpm, rpmkeys, dnf, df, createrepo_c and livemedia-creator. The fake
# livemedia-creator runs the kickstart's %post --nochroot as anaconda would, against an empty image
# root, with the fake rpm listing the packages in $t/pkgs as installed. dnf, rpmkeys --checksig,
# createrepo_c, the sudo hook and livemedia-creator append to $t/order, so the order of resolving,
# checking, indexing and asking for root shows.
sed "s|__T__|$t|g" >"$fakes/rpm" <<'RPM'
#!/bin/sh
case $1 in
-q) [ "$2 $3" = "--quiet --" ] || exit 64
	case " ${FAKE_MISSING:-} " in *" $4 "*) exit 1 ;; esac ;;
--root) [ "$3 $4" = "-qa --qf" ] && [ -d "$2" ] || exit 64
	cat __T__/pkgs ;;
-qp) [ "$2 $3 $5" = "--nosignature --qf --" ] || exit 64
	head -n 1 -- "$6" | sed 's/^hdr://' ;;
*) exit 64 ;;
esac
RPM
# A package holding "unsigned" has no signature, one holding "otherkey" a key outside the ring.
sed "s|__T__|$t|g" >"$fakes/rpmkeys" <<'RPMKEYS'
#!/bin/sh
[ "$1 $3" = "--dbpath --define" ] && [ -d "$2" ] || exit 64
case $5 in
--import) [ "$(cat -- "$6")" = "fedora keys" ] && touch "$2/imported" ;;
--checksig) [ "$6" = -- ] && [ -f "$2/imported" ] || exit 64
	echo check >>__T__/order
	if grep -q unsigned -- "$7"; then echo "$7: digests OK"
	elif grep -q otherkey -- "$7"; then echo "$7: digests SIGNATURES NOT OK"; exit 1
	else echo "$7: digests signatures OK"; fi ;;
*) exit 64 ;;
esac
RPMKEYS
# dnf download --url: one line per "<n> <path>" line of $t/live-pkgs, under the nth repo given,
# then $FAKE_DNF_EXTRA. Refuses the host's repo files, a repo id other build-live scripts could
# define, a repo that is not file://, and the kickstart's exclusion asked for by name.
sed "s|__T__|$t|g" >"$fakes/dnf" <<'DNF'
#!/bin/sh
{ printf '%s\n' "$@"; echo --; } >>__T__/live-dnf.args
echo download >>__T__/order
printf '%s\n' "$@" | grep -qx -- --setopt=reposdir=/dev/null || exit 64
printf '%s\n' "$@" | grep -qx -- --setopt=excludepkgs=dracut-config-rescue || exit 64
case " $* " in *" download --resolve --alldeps "*" --url -- "*) ;; *) exit 64 ;; esac
urls= names=
for a; do
	case $a in
	--repofrompath=preserver-live,file:///* | --repofrompath=preserver-live-updates,file:///*) urls="$urls ${a#*,}" ;;
	--repofrompath=*) echo "repo $a" >&2; exit 65 ;;
	--) names=1 ;;
	dracut-config-rescue) [ -z "$names" ] || { echo "asked for the excluded $a" >&2; exit 66; } ;;
	esac
done
set -- $urls
while read -r n rel; do
	eval "u=\${$n}"
	printf '%s/%s\n' "$u" "$rel"
done <__T__/live-pkgs
[ -z "${FAKE_DNF_EXTRA:-}" ] || printf '%s\n' "$FAKE_DNF_EXTRA"
DNF
sed "s|__T__|$t|g" >"$fakes/createrepo_c" <<'CREATEREPO'
#!/bin/sh
echo createrepo >>__T__/order
[ "$1 $2 $4" = "--quiet --groupfile --" ] && [ -f "$3" ] && [ -d "$5/Packages" ] || exit 64
grep -q '<id>core</id>' "$3" || exit 65
ls "$5/Packages" >__T__/createrepo.pkgs
mkdir -p "$5/repodata" && echo repomd >"$5/repodata/repomd.xml"
CREATEREPO
# FAKE_DF: the KiB df reports free, one word per call of a run, the last one for every later call;
# each call's path goes to $t/df.paths. The word "gone" fails that call as df on a drive that went
# away does, with nothing on stdout.
sed "s|__T__|$t|g" >"$fakes/df" <<'DF'
#!/bin/sh
[ -n "${FAKE_DF:-}" ] || exec __T__/base/df "$@"
[ "$1 $2" = "-Pk --" ] && [ $# -eq 3 ] || exit 64
d=$3
printf '%s\n' "$d" >>__T__/df.paths
n=$(($(wc -l <__T__/df.paths)))
set -- $FAKE_DF
[ "$n" -le $# ] || n=$#
eval "k=\${$n}"
[ "$k" != gone ] || { echo "df: $d: Transport endpoint is not connected" >&2; exit 1; }
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfake 1 1 %s 100%% /\n' "$k"
DF
# rm refuses the ISO's work dir on the drive while $t/rm-fail exists, as on a drive that remounted
# read-only or went away during the copy; every other call is the real rm.
sed "s|__T__|$t|g" >"$fakes/rm" <<'RM'
#!/bin/sh
if [ -e __T__/rm-fail ]; then
	for a; do
		case $a in */builds/.live-*) echo "rm: cannot remove '$a': Read-only file system" >&2; exit 1 ;; esac
	done
fi
exec __T__/base/rm "$@"
RM
sed "s|__T__|$t|g" >"$fakes/livemedia-creator" <<'LMC'
#!/bin/sh
printf '%s\n' "$@" >__T__/lmc.args
echo lmc >>__T__/order
while [ $# -gt 0 ]; do
	case $1 in
	--ks) ks=$2; shift ;;
	--resultdir) res=$2; shift ;;
	--logfile) log=$2; shift ;;
	--iso-name) name=$2; shift ;;
	esac
	shift
done
cp -- "$ks" __T__/last.ks
# The logs livemedia-creator writes as root: its log file, and program.log and anaconda/ beside it.
echo lmc-log >"$log"
echo program-log >"${log%/*}/program.log"
mkdir -p "${log%/*}/anaconda"
echo anaconda-log >"${log%/*}/anaconda/anaconda.log"
if [ -e __T__/lmc-fail ]; then
	mkdir -p "$res" && echo partial >"$res/partial"
	exit 1
fi
[ ! -e "$res" ] || exit 2
# anaconda reads the repo the url line names: it must be indexed by now.
u=$(sed -n 's|^url --url=file://||p' "$ks")
[ -f "$u/repodata/repomd.xml" ] || exit 3
rm -rf __T__/sysroot
mkdir -p __T__/sysroot
awk '/^%post --nochroot/ { p = 1; next } /^%end/ { p = 0 } p' "$ks" >__T__/post.sh
TMPDIR=__T__ ANA_INSTALL_PATH=__T__/sysroot sh __T__/post.sh >__T__/post.out 2>&1 || exit 1
mkdir -p "$res"
echo iso >"$res/$name"
LMC
chmod +x "$fakes"/*
# $t/pkgs: the installed packages as the %post's --qf prints them (NAME ARCH -CARRY NEVRA HDR,
# CARRY an f for files and an s per script); the last is an imported key, as rpm 6.1 lists one.
printf 'bash %s -fss bash-5.3-1.fc45.%s H1\nkernel %s -fs kernel-6.18-1.fc45.%s H2\ngpg-pubkey (none) - gpg-pubkey-abcd-1.(none) X\n' \
	"$arch" "$arch" "$arch" "$arch" >"$t/pkgs"
# The release repo's comps, zstd-compressed and named by repomd's group entry as Fedora's is: core
# has a mandatory, a default the kickstart excludes, an optional and a conditional member; another
# group's member must not be asked for.
cat >"$t/comps.xml" <<'COMPS'
<?xml version="1.0" encoding="UTF-8"?>
<comps>
  <group>
    <id>other</id>
    <packagelist>
      <packagereq type="mandatory">nope</packagereq>
    </packagelist>
  </group>
  <group>
    <id>core</id>
    <name>Core</name>
    <packagelist>
      <packagereq type="mandatory">bash</packagereq>
      <packagereq type="default">dracut-config-rescue</packagereq>
      <packagereq type="optional">zsh</packagereq>
      <packagereq requires="x" type="conditional">cond-pkg</packagereq>
    </packagelist>
  </group>
</comps>
COMPS
# $t/live-pkgs: what the fake dnf resolves, "<repo> <path>": 1 is the release repo, 2 updates.
printf '1 Packages/b/bash-5.3-1.fc45.%s.rpm\n2 Packages/k/kernel-6.18-1.fc45.%s.rpm\n' "$arch" "$arch" >"$t/live-pkgs"
# pkgs DRIVE: the two packages, in DRIVE's Fedora 45 release and updates repos, and the comps.
pkgs() {
	local f=$1/preserver/public/repo-fedora/fedora
	local r=$f/releases/45/Everything/$arch/os
	mkdir -p "$r/Packages/b" "$f/updates/45/Everything/$arch/Packages/k"
	echo hdr:H1 >"$r/Packages/b/bash-5.3-1.fc45.$arch.rpm"
	echo hdr:H2 >"$f/updates/45/Everything/$arch/Packages/k/kernel-6.18-1.fc45.$arch.rpm"
	zstd -q -f "$t/comps.xml" -o "$r/repodata/c0ffee-comps-Everything.$arch.xml.zst"
	printf '<repomd>\n  <data type="primary">\n    <location href="repodata/aa-primary.xml.zst"/>\n  </data>\n  <data type="group">\n    <location href="repodata/c0ffee-comps-Everything.%s.xml.zst"/>\n  </data>\n</repomd>\n' \
		"$arch" >"$r/repodata/repomd.xml"
}
pkgs "$mnt"
live="$mnt/preserver/builds/live-$(date -u +%Y-%m-%d).iso"
bl() {
	: >"$ROOTLOG"
	rm -f "$t/order" "$t/live-dnf.args" "$t/createrepo.pkgs" "$t/last.ks" "$t/df.paths"
	: >"$t/udisks.log"
	PATH=$fakes:$base "$t/base/sh" "$FAKE_MNT/preserver/kit/scripts/build-live.sh" "$@" >"$t/out" 2>&1
}

bl --out x && fail "build-live took an argument"
grep -q "usage:" "$t/out" && no_root usage || fail "no usage message"
FAKE_MISSING="lorax-lmc-novirt pykickstart createrepo_c" bl && fail "build-live without lorax-lmc-novirt"
grep -qF "sudo dnf install lorax-lmc-novirt pykickstart createrepo_c" "$t/out" &&
	grep -qF "sudo dnf --repo='preserver-offline*' install lorax-lmc-novirt pykickstart createrepo_c" "$t/out" &&
	no_root "missing packages" && [ ! -e "$t/order" ] &&
	ok "missing host packages (createrepo_c too) are named with the dnf command, nothing installed" || fail "no package message"

# livemedia-creator reads the kickstart once the prompt closes and runs its %post --nochroot as
# root on the host, so while the prompt waits no kickstart may be on the drive to be swapped. It
# also writes its results and logs as root, following links, so no folder it writes to may be on
# the drive either: a drive writer could plant a link there to any file on the host.
printf '#!/bin/sh\necho sudo >>%s\nfind %s -name "*.ks" -o -name ".live-*" >>%s\n' "'$t/order'" "'$mnt/preserver/builds'" "'$t/ks-on-drive'" >"$ROOTLOG.hook"
chmod +x "$ROOTLOG.hook"
: >"$t/ks-on-drive"
bl || fail "build-live"
rm "$ROOTLOG.hook"
[ ! -s "$t/ks-on-drive" ] || fail "a kickstart or work dir was on the drive at the prompt: $(cat "$t/ks-on-drive")"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] &&
	grep -q "^sudo -- /.*/sh ${runroot}build-live\.sh --as-root ${runroot%scripts/}live\.ks ${runroot%scripts/}lmc 45 1000:1000$" "$ROOTLOG" ||
	fail "not one sudo call with the run dir's kickstart and work dir: $(cat "$ROOTLOG")"
[ "$(cat "$live")" = iso ] || fail "no ISO at $live"
[ -z "$(find "$mnt/preserver/builds" -name '.live-*')" ] || fail "work dir left behind"
for a in --make-iso --no-virt --ks --resultdir --logfile; do grep -qx -- "$a" "$t/lmc.args" || fail "livemedia-creator without $a"; done
grep -A1 -x -- --resultdir "$t/lmc.args" | grep -qx "${runroot%scripts/}lmc/out" &&
	grep -A1 -x -- --logfile "$t/lmc.args" | grep -qx "${runroot%scripts/}lmc/livemedia\.log" ||
	fail "livemedia-creator writes outside the run dir: $(cat "$t/lmc.args")"
grep -q "^2 packages checked against the Fedora keys$" "$t/post.out" || fail "packages not checked: $(cat "$t/post.out")"
cmp -s "$t/sysroot/usr/local/bin/preserver" "$mnt/preserver/kit/preserver/release/preserver-$arch-unknown-linux-musl" || fail "preserver not in the image"
(cd "$t/sysroot/usr/local/share/preserver/kit" && sha256sum -c --quiet SHA256SUMS) || fail "kit not in the image"
# The copy on the drive is written out before it takes the ISO's name, and the rename after.
[ "$(sed 's|/\.live-[A-Za-z0-9]*$|/.live-X|' "$t/udisks.log")" = "$(printf 'sync -f -- %s\nsync -f -- %s' "$mnt/preserver/builds/.live-X" "$mnt/preserver/builds")" ] ||
	fail "the ISO was not written out around its rename: $(cat "$t/udisks.log")"
clean_run build-live
ok "build-live runs livemedia-creator once through sudo, checks every package, puts preserver and the kit in, and moves the ISO to builds/"

# order: the steps of the last run, a step repeated in a row written once.
order() { awk '$0 != p { printf "%s%s", s, $0; s = " "; p = $0 }' "$t/order"; }
# Every package is resolved, copied, checked and indexed before root is asked; the %post checks
# them again inside livemedia-creator.
[ "$(order)" = "download check createrepo sudo lmc check" ] || fail "order: $(order)"
[ "$(grep -c '^check$' "$t/order")" -eq 4 ] || fail "not every package checked twice: $(cat "$t/order")"
[ "$(cat "$t/createrepo.pkgs")" = "$(printf 'bash-5.3-1.fc45.%s.rpm\nkernel-6.18-1.fc45.%s.rpm' "$arch" "$arch")" ] ||
	fail "createrepo_c indexed: $(cat "$t/createrepo.pkgs")"
ok "build-live resolves, copies and checks every package, then indexes the checked copies, all before it asks for root"
# anaconda reads only the run dir's checked repo: one url line, no repo line, and nothing in the
# kickstart names the drive.
lks=$t/last.ks
[ "$(grep -c '^url ' "$lks")" -eq 1 ] && grep -qx "url --url=file://$XDG_CACHE_HOME/preserver/kit-run\.[A-Za-z0-9]*/live" "$lks" ||
	fail "url: $(grep '^url' "$lks")"
! grep -q '^repo ' "$lks" && ! grep -qF 'My Drive' "$lks" && ! grep -qF 'My%20Drive' "$lks" ||
	fail "the kickstart names the drive or another repo: $(grep -n 'Drive\|^repo ' "$lks")"
for p in @core -dracut-config-rescue kernel dracut-live firewalld chrony age zstd; do
	grep -qx -- "$p" "$lks" || fail "%packages without $p"
done
ok "the kickstart's only repo is the checked one in the run dir; nothing in it names the drive"
# dnf resolved twice from the drive's two repos alone (exact ids, the host's repo files left out),
# together and name by name, asking for core's mandatory, default and conditional members and the
# kickstart's names, never an optional member, another group's or the exclusion.
da=$t/live-dnf.args
[ "$(grep -cx -- --setopt=reposdir=/dev/null "$da")" -eq 2 ] && [ "$(grep -cx -- --together "$da")" -eq 1 ] &&
	[ "$(grep -cx -- --alldeps "$da")" -eq 2 ] && [ "$(grep -cx -- "--arch=$arch" "$da")" -eq 2 ] ||
	fail "dnf runs: $(cat "$da")"
grep -qx -- "--repofrompath=preserver-live,$fed/releases/45/Everything/$arch/os" "$da" &&
	grep -qx -- "--repofrompath=preserver-live-updates,$fed/updates/45/Everything/$arch" "$da" &&
	[ "$(grep -c -- '^--repofrompath=' "$da")" -eq 4 ] || fail "dnf repos: $(grep repofrompath "$da")"
for n in bash cond-pkg age kernel grub2-tools; do grep -qx -- "$n" "$da" || fail "dnf not asked for $n"; done
for n in zsh nope dracut-config-rescue; do ! grep -qx -- "$n" "$da" || fail "dnf asked for $n"; done
ok "dnf resolves @core from the drive's comps and the kickstart's names from the drive's repos only"
bl && fail "built over an existing ISO"
grep -q "already exists" "$t/out" && no_root "existing ISO" && ok "an existing ISO of the day is refused" || fail "no refusal"
rm "$live"
# A dangling link of the day's name counts too: the rename would replace it.
ln -s "$t/nowhere" "$live"
bl && fail "built over a dangling link"
grep -q "already exists" "$t/out" && no_root "dangling link" || fail "no refusal of a dangling link: $(cat "$t/out")"
rm "$live"
clean_run "dangling link"
# Two runs on one day both found the name free, and the later one's rename replaced the earlier
# one's ISO: a run holds builds/ locked from the name check to its end, and another is refused.
exec 8<"$mnt/preserver/builds"
flock -n 8 || fail "could not take the build lock"
bl && fail "built while another build-live held the drive"
exec 8<&-
grep -qF "another build-live is building into $mnt/preserver/builds; wait for it to end" "$t/out" &&
	no_root "a held build lock" && [ ! -e "$live" ] || fail "no refusal while locked: $(cat "$t/out")"
clean_run "a held build lock"
ok "a dangling link of the day's name is refused, and so is a second build-live while one runs"

# The image's kit is the run dir's copy, taken and checked before the prompt, never the drive: a
# kit file changed on the drive together with its SHA256SUMS line while the prompt waits does not
# reach the image.
ik=$t/sysroot/usr/local/share/preserver/kit
at_prompt "$dk" offline/keys/fedora.gpg "other keys"
bl || fail "build-live with the kit changed together with its SHA256SUMS at the prompt: $(cat "$t/out")"
rm "$ROOTLOG.hook"
[ "$(cat "$dk/offline/keys/fedora.gpg")" = "other keys" ] || fail "the hook did not change the kit"
[ "$(cat "$ik/offline/keys/fedora.gpg")" = "fedora keys" ] && [ "$(sha256sum <"$ik/SHA256SUMS")" = "$(sha256sum <"$t/kit-sums.bak")" ] ||
	fail "the kit as changed at the prompt reached the image"
cp "$t/kit-sums.bak" "$dk/SHA256SUMS"
cp "$t/kit-key.bak" "$dk/offline/keys/fedora.gpg"
rm "$live"
clean_run "build-live with the kit changed"
ok "a kit changed on the drive with its SHA256SUMS while build-live's prompt waits never goes into the image"

# Root's cp -R walks paths by name and follows a folder swapped for a link while it copies, and
# copies files nothing lists. A file the drive adds, and a kit folder swapped for a link to this
# machine's files while the prompt waits, never reach the image: only the names the SHA256SUMS
# copy lists go in, from the run dir.
mkdir -p "$dk/x" "$t/host-etc/keys"
echo secret >"$dk/x/ssh_host_ed25519_key"
echo secret >"$t/host-etc/keys/fedora.gpg"
# The hook runs on the fake sudo's PATH, which has no ln: the scripts may not use it.
printf '#!/bin/sh\nmv %s %s && %s -s %s %s\n' "'$dk/offline'" "'$t/offline.away'" "'$(command -v ln)'" "'$t/host-etc'" "'$dk/offline'" >"$ROOTLOG.hook"
chmod +x "$ROOTLOG.hook"
bl || fail "build-live with a kit folder swapped for a link at the prompt: $(cat "$t/out")"
rm "$ROOTLOG.hook"
[ -h "$dk/offline" ] || fail "the hook did not swap in a link"
[ ! -e "$ik/x" ] && [ ! -h "$ik/offline" ] && [ "$(cat "$ik/offline/keys/fedora.gpg")" = "fedora keys" ] && ! grep -rq secret "$ik" ||
	fail "drive content past the SHA256SUMS copy reached the image: $(find "$ik")"
rm "$dk/offline"
mv "$t/offline.away" "$dk/offline"
rm -r "$dk/x" "$t/host-etc" "$live"
clean_run "build-live with a kit folder swapped for a link"
ok "an unlisted kit file, and a kit folder swapped for a link while build-live's prompt waits, never go into the image"

# A SHA256SUMS line naming a path out of the kit is refused before root is asked.
s=$(sha256sum <"$dk/offline/keys/fedora.gpg")
printf '%s  ../evil\n' "${s%% *}" >>"$dk/SHA256SUMS"
cp "$dk/offline/keys/fedora.gpg" "$mnt/preserver/evil"
bl && fail "build-live with ../evil in the kit's SHA256SUMS"
grep -q "the kit's SHA256SUMS lists ../evil, which is not a plain path in the kit; refused" "$t/out" && no_root "../evil" ||
	fail "no refusal of ../evil: $(cat "$t/out")"
cp "$t/kit-sums.bak" "$dk/SHA256SUMS"
rm "$mnt/preserver/evil"
rm -rf "$mnt"/preserver/builds/.live-*
clean_run "build-live with ../evil"
ok "a kit SHA256SUMS line naming a path outside the kit is refused before root"

touch "$t/lmc-fail"
bl && fail "build-live after livemedia-creator failed"
rm "$t/lmc-fail"
grep -q "livemedia-creator failed; its logs and the kickstart are in" "$t/out" && grep -q "stops the build by design" "$t/out" &&
	[ ! -e "$live" ] || fail "no failure"
lks=$(find "$mnt/preserver/builds" -path '*/.live-*/live.ks' | head -n 1)
[ -n "$lks" ] || fail "no work dir kept"
# The logs come along, copied by the user half; the partial result dir stays behind.
lwd=${lks%/live.ks}
[ "$(cat "$lwd/livemedia.log")" = lmc-log ] && [ "$(cat "$lwd/program.log")" = program-log ] &&
	[ "$(cat "$lwd/anaconda/anaconda.log")" = anaconda-log ] && [ ! -e "$lwd/out" ] ||
	fail "logs not kept: $(find "$lwd")"
clean_run "failed livemedia-creator"

# br WORK: the root half, called directly with WORK, the run's last kickstart and a release.
br() {
	rm -f "$t/order"
	PATH=$fakes:$base "$t/base/sh" "$mnt/preserver/kit/scripts/build-live.sh" --as-root "$t/last.ks" "$1" 45 1000:1000 >"$t/out" 2>&1
}
# livemedia-creator follows links as root wherever it writes, so the root half refuses a work dir
# that holds anything (a planted log link) or is itself a link.
mkdir -p "$t/lw-full" "$t/lw-real"
ln -s "$t/host-shadow" "$t/lw-full/livemedia.log"
ln -s "$t/lw-real" "$t/lw-link"
br "$t/lw-full" && fail "the root half ran with a link in its work dir"
grep -q "an empty directory, not a link" "$t/out" && [ ! -e "$t/order" ] && [ ! -e "$t/host-shadow" ] ||
	fail "no refusal of a link in the work dir: $(cat "$t/out")"
br "$t/lw-link" && fail "the root half ran with a linked work dir"
grep -q "an empty directory, not a link" "$t/out" && [ ! -e "$t/order" ] && [ -z "$(ls -A "$t/lw-real")" ] ||
	fail "no refusal of a linked work dir: $(cat "$t/out")"
rm -r "$t/lw-full" "$t/lw-link" "$t/lw-real"
ok "a failed livemedia-creator's logs are copied to builds/ by the user; the root half refuses a work dir that is a link or not empty"
grep -qx "url --url=file://$XDG_CACHE_HOME/preserver/kit-run\.[A-Za-z0-9]*/live" "$lks" && ! grep -q '^repo ' "$lks" ||
	fail "url: $(grep '^url\|^repo ' "$lks")"
! grep -Eq '^(clearpart|autopart|zerombr|reqpart|ignoredisk|text|graphical|cmdline)' "$lks" || fail "the live kickstart has a disk or display command"
grep -q '^%post --nochroot --erroronfail$' "$lks" &&
	ok "a failed livemedia-creator keeps its work dir and says a package outside the checked repo fails by design; no disk command" ||
	fail "no erroronfail"
rm -rf "$mnt"/preserver/builds/.live-*

# refused_early WHAT TEXT: the run stops before root with TEXT said, no checked repo made and
# no work dir on the drive.
refused_early() {
	bl && fail "built with $1"
	grep -qF "$2" "$t/out" && no_root "$1" && [ ! -e "$t/createrepo.pkgs" ] && [ ! -e "$live" ] &&
		[ -z "$(find "$mnt/preserver/builds" -name '.live-*' 2>/dev/null)" ] || fail "$1: $(cat "$t/out")"
	clean_run "$1"
}
b="$mnt/preserver/public/repo-fedora/fedora/releases/45/Everything/$arch/os/Packages/b/bash-5.3-1.fc45.$arch.rpm"
# A swapped package never reaches anaconda: it is refused in the user half, before any prompt.
printf 'hdr:H1\nunsigned\n' >"$b"
refused_early "an unsigned package" "bash-5.3-1.fc45.$arch.rpm in the drive's Fedora repos is not signed by a Fedora key in kit/offline/keys/fedora.gpg; refused before asking for root"
printf 'hdr:H1\notherkey\n' >"$b"
refused_early "a package signed by another key" "bash-5.3-1.fc45.$arch.rpm in the drive's Fedora repos is not signed by a Fedora key"
[ "$(order)" = "download check" ] || fail "checked past the bad package or went on: $(order)"
echo hdr:H1 >"$b"
ok "an unsigned package or one signed by another key is refused before root, before createrepo_c"
# 64 KiB of padding, so du counts the package as more than nothing on any filesystem.
printf 'hdr:H1\n%065536d\n' 0 >"$b"
FAKE_DF=0 refused_early "a full run dir" "the image's 2 packages need more than the 0 MiB free in $XDG_CACHE_HOME/preserver/kit-run."
grep -q "kit-run\.[A-Za-z0-9]*; refused$" "$t/out" && [ "$(order)" = download ] ||
	fail "space: $(order) $(cat "$t/out")"
echo hdr:H1 >"$b"
ok "the summed package sizes are held to the run dir's free space before anything is copied"
# A sparse package near 2^63 bytes: its KiB, rounded up as (s + 1023) / 1024, wrapped the sum
# negative and passed the check, and head -c then wrote zeros into the run dir until it filled.
# Only filesystems with 2^63-byte files (tmpfs, btrfs, XFS) can hold one.
if truncate -s 9223372036854775000 "$b" 2>/dev/null; then
	refused_early "a sparse package near 2^63 bytes" "the image's 2 packages need more than the"
	[ "$(order)" = download ] || fail "sparse: $(order)"
	ok "a package length near 2^63 does not wrap the room check"
else
	echo "skip: $t holds no file near 2^63 bytes"
fi
echo hdr:H1 >"$b"

# not_built WHAT TEXT: the run stops after the packages were checked and indexed but before root,
# with TEXT said, no ISO and no work dir on the drive.
not_built() {
	bl && fail "built with $1"
	grep -qF "$2" "$t/out" && no_root "$1" && [ "$(order)" = "download check createrepo" ] && [ ! -e "$live" ] &&
		[ -z "$(find "$mnt/preserver/builds" -name '.live-*' 2>/dev/null)" ] || fail "$1: $(order) $(cat "$t/out")"
	clean_run "$1"
}
rd="$XDG_CACHE_HOME/preserver/kit-run."
FAKE_DF="1000000 0" not_built "no room for the ISO in the run dir" "the ISO is built in $rd"
grep -q "takes about their 1 MiB, and that filesystem has 0 MiB left; refused$" "$t/out" &&
	[ "$(sed -n 2p "$t/df.paths")" = "$(sed -n 1p "$t/df.paths")" ] && case $(sed -n 2p "$t/df.paths") in "$rd"*) ;; *) false ;; esac ||
	fail "run dir ISO room: $(cat "$t/df.paths") $(cat "$t/out")"
FAKE_DF="1000000 1000000 0" not_built "no room for the ISO on the drive" "the ISO goes to $mnt/preserver/builds and takes about its packages' 1 MiB, and the drive has 0 MiB free; refused"
[ "$(sed -n 3p "$t/df.paths")" = "$mnt/preserver/builds" ] || fail "drive ISO room: $(cat "$t/df.paths")"
ok "room for the ISO, its packages' size, is checked in the run dir beside the copies and on the drive before root"

# kept_iso WHAT TEXT: livemedia-creator ran but the drive did not take its ISO: TEXT is said, and
# the ISO is kept in the user's cache, outside the run dir, under the name it would have had.
kept_iso() {
	bl && fail "built with $1"
	[ -z "$(find "$mnt/preserver/builds" -name '.live-*')" ] || fail "$1: work dir left behind: $(cat "$t/out")"
	iso_kept "$1" "$2"
}
# iso_kept WHAT TEXT: kept_iso's checks of the run bl just made, apart from the work dir.
iso_kept() {
	[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -qF "$2" "$t/out" && [ ! -e "$live" ] || fail "$1: $(cat "$t/out")"
	local k
	k=$(sed -n "s|.*The ISO is kept in \($XDG_CACHE_HOME/preserver/live-[A-Za-z0-9]*/${live##*/}\); move it to $mnt/preserver/builds once there is room$|\1|p" "$t/out")
	[ -n "$k" ] && [ "$(cat "$k")" = iso ] || fail "$1: ISO not kept: $(cat "$t/out")"
	rm -r "${k%/*}"
	clean_run "$1"
}
FAKE_DF="1000000 1000000 1000000 0" kept_iso "a drive filled during the build" "the ISO takes 1 MiB, and the drive has 0 MiB free in $mnt/preserver/builds."
[ "$(sed -n 4p "$t/df.paths")" = "$mnt/preserver/builds" ] && [ ! -s "$t/udisks.log" ] || fail "drive room after the build: $(cat "$t/df.paths")"
# df fails on a drive pulled, unmounted or whose FUSE mount died during the build: that is the drive
# not taking the ISO, which is kept, not removed with the run dir.
FAKE_DF="1000000 1000000 1000000 gone" kept_iso "a drive gone during the build" "cannot read the free space of $mnt/preserver/builds."
[ ! -s "$t/udisks.log" ] || fail "wrote to a drive df could not read: $(cat "$t/udisks.log")"
touch "$t/sync-fail"
kept_iso "a drive that fails write-back" "writing the ISO to $live failed."
rm "$t/sync-fail"
# Only the write-out of the rename fails: the ISO already carries its name on the drive, and loses
# it again, since it was not confirmed written (and a file of that name stops the day's next build).
printf '%s\n' "$mnt/preserver/builds" >"$t/sync-fail-at"
kept_iso "a drive that fails to write out the rename" "writing the ISO to $live failed."
rm "$t/sync-fail-at"
[ "$(sed 's|/\.live-[A-Za-z0-9]*$|/.live-X|' "$t/udisks.log")" = "$(printf 'sync -f -- %s\nsync -f -- %s' "$mnt/preserver/builds/.live-X" "$mnt/preserver/builds")" ] ||
	fail "the rename was not written out: $(cat "$t/udisks.log")"
# A drive that failed the copy (remounted read-only, or gone) refuses the work dir's removal too;
# the ISO is still kept.
touch "$t/sync-fail" "$t/rm-fail"
bl && fail "built with a drive that refuses removals"
rm "$t/sync-fail" "$t/rm-fail"
[ -n "$(find "$mnt/preserver/builds" -name '.live-*')" ] || fail "the work dir was removed despite rm-fail: $(cat "$t/out")"
iso_kept "a drive that refuses removals after a failed write" "writing the ISO to $live failed."
rm -r "$mnt"/preserver/builds/.live-*
ok "an ISO the drive has no room for, cannot be read for room, or fails to write is kept in the user's cache and named, and never left under its name"
# The lock keeps other runs off the day's name, not a person: a file that took it during the build
# is left as it is (the rename would have replaced it), and the new ISO is kept.
printf '#!/bin/sh\necho theirs >%s\n' "'$live'" >"$ROOTLOG.hook"
chmod +x "$ROOTLOG.hook"
bl && fail "built over a file that appeared during the build"
rm "$ROOTLOG.hook"
[ "$(cat "$live")" = theirs ] && [ -z "$(find "$mnt/preserver/builds" -name '.live-*')" ] ||
	fail "a file that appeared during the build: $(cat "$t/out")"
k=$(sed -n "s|^$live appeared during the build and is left as it is\. The ISO is kept in \($XDG_CACHE_HOME/preserver/live-[A-Za-z0-9]*/${live##*/}\); move it to $mnt/preserver/builds under another name$|\1|p" "$t/out")
[ -n "$k" ] && [ "$(cat "$k")" = iso ] || fail "appeared: ISO not kept: $(cat "$t/out")"
rm -r "${k%/*}" "$live"
clean_run "a file that appeared during the build"
ok "a file that takes the ISO's name during the build is left alone, and the ISO is kept"
for u in 'file:///etc/passwd' "$fed/releases/45/Everything/$arch/os/Packages/b/../../../../../../etc/x.rpm" \
	"$fed/releases/45/Everything/$arch/os/repodata/x.rpm" "$fed/releases/45/Everything/$arch/os/Packages/b/a%2Fb.rpm"; do
	FAKE_DNF_EXTRA=$u refused_early "dnf naming $u" "which is not a package in the drive's Fedora repos; refused"
done
ok "a URL dnf names outside the drive's two Packages trees is refused before anything is copied"
rp=$mnt/preserver/public/repo-fedora/fedora/releases/45/Everything/$arch/os/repodata/repomd.xml
cp "$rp" "$t/repomd.bak"
sed -i 's/type="group"/type="other"/g' "$rp"
refused_early "no comps" "the drive's Fedora 45 repo has no comps"
sed 's/type="other"/type="group"/g; s|repodata/c0ffee|repodata/../c0ffee|g' "$t/repomd.bak" >"$rp"
refused_early "comps outside repodata" "the drive's repomd names its comps as repodata/../c0ffee"
cp "$t/repomd.bak" "$rp"
ok "comps the drive's repomd does not name, or names outside repodata/, is refused"

# check_bad WHAT: a build whose %post check fails leaves no ISO.
check_bad() {
	bl && fail "built with $1"
	grep -q "livemedia-creator failed" "$t/out" && [ ! -e "$live" ] || fail "no failure for $1"
	rm -rf "$mnt"/preserver/builds/.live-*
}
# The %post holds the image to the checked copies: a package that differs from its copy, or that
# the checked repo lacks, fails the build (anaconda could only have read it from elsewhere).
cp "$t/pkgs" "$t/pkgs.bak"
sed -i 's/ H1$/ HX/' "$t/pkgs"
check_bad "a package that is not the checked copy"
grep -q "in the image is not the checked copy" "$t/post.out" || fail "no header message"
cp "$t/pkgs.bak" "$t/pkgs"
echo "zsh $arch -fs zsh-5.9-1.fc45.$arch H3" >>"$t/pkgs"
check_bad "a package not in the checked repo"
grep -q "is in the image but not in the checked repo" "$t/post.out" || fail "no missing-package message"
cp "$t/pkgs.bak" "$t/pkgs"
ok "an image package that is not its checked copy, or not in the checked repo, fails the build"

# bad_pkg LINE WHAT: a build whose image also holds LINE fails, with WHAT in %post's output.
bad_pkg() {
	cp "$t/pkgs.bak" "$t/pkgs"
	printf '%s\n' "$1" >>"$t/pkgs"
	check_bad "$1"
	grep -qF "$2" "$t/post.out" || fail "$1: $(cat "$t/post.out")"
}
bad_pkg "gpg-pubkey-x $arch -fs gpg-pubkey-x-1-1.$arch H9" "gpg-pubkey-x-1-1.$arch is in the image but not in the checked repo"
bad_pkg "gpg-pubkey (none) -s gpg-pubkey-beef-1.(none) H9" "gpg-pubkey-beef-1.(none) is in the image but not in the checked repo"
bad_pkg "gpg-pubkey (none) -f gpg-pubkey-beef-1.(none) H9" "gpg-pubkey-beef-1.(none) is in the image but not in the checked repo"
bad_pkg "gpg-pubkey x86_64 - gpg-pubkey-beef-1.x86_64 H9" "gpg-pubkey-beef-1.x86_64 is in the image but not in the checked repo"
bad_pkg "gpg-pubkey (none) - gpg-pubkey (none) - gpg-pubkey (none)-1-1.(none) H9" "rpm listed an unreadable package line"
mv "$t/pkgs.bak" "$t/pkgs"
ok "only an imported key (gpg-pubkey, no arch, no files, no scripts) is skipped; a package named like one is checked"

osrel fedora 43
bl && fail "build-live for a release the drive lacks"
grep -q "this machine is Fedora 43 $arch, and livemedia-creator builds that release; the drive has only Fedora 44 $arch, Fedora 45 $arch" "$t/out" &&
	no_root "43" && ok "a host release the drive lacks is refused" || fail "no refusal"
osrel fedora 45

pkgs "$odd"
FAKE_MNT=$odd bl || fail "build-live on a mount point with odd characters"
[ -f "$odd/preserver/builds/live-$(date -u +%Y-%m-%d).iso" ] && grep -q "^2 packages checked" "$t/post.out" &&
	[ -x "$t/sysroot/usr/local/bin/preserver" ] || fail "odd mount: $(cat "$t/out")"
# The kickstart names no drive path any more: what an odd mount point reaches is dnf's
# --repofrompath URL, percent-encoded, and the matching and decoding of the URLs dnf prints back.
grep -q -- "^--repofrompath=preserver-live,file://.*/%24releasever%20%2541%20q%27%22%5Bx%5D%23%3B%3D%5C/preserver/" "$t/live-dnf.args" &&
	! grep -- '^--repofrompath=' "$t/live-dnf.args" | grep -qF '$releasever' ||
	fail "odd mount dnf repos: $(grep repofrompath "$t/live-dnf.args")"
[ "$(cat "$t/createrepo.pkgs")" = "$(printf 'bash-5.3-1.fc45.%s.rpm\nkernel-6.18-1.fc45.%s.rpm' "$arch" "$arch")" ] ||
	fail "odd mount packages: $(cat "$t/createrepo.pkgs")"
ok "quotes, \$, % and ; in the mount point reach dnf percent-encoded, and its URLs map back to the drive's packages"

# rebuild-srpm.sh: fakes for id (user "tester", groups from FAKE_GROUPS, the group database from
# FAKE_DB_GROUPS), dnf, mock, rpmbuild and usermod, ahead of the fakes above. The root half's
# fakes write to fixed paths: the fake pkexec and sudo clear the environment.
k4=$t/k4 mockbin=$t/mockbin
mkdir -p "$k4" "$mockbin"
unset ANSWER
cat >"$k4/id" <<'ID'
#!/bin/sh
case "$*" in
-u) echo "${FAKE_UID:-1000}" ;;
-g | '-u -- tester') echo 1000 ;;
-un) echo tester ;;
-nG) echo "tester wheel ${FAKE_GROUPS:-}" ;;
'-nG -- tester') echo "tester wheel ${FAKE_DB_GROUPS:-}" ;;
*) exit 1 ;;
esac
ID
sed "s|__T__|$t|g" >"$k4/dnf" <<'DNF'
#!/bin/sh
{ printf '%s\n' "$@"; echo --; } >>__T__/dnf.args
# Loads repos as dnf does: the host's repo files first (all of them, enabled or not), unless
# reposdir is /dev/null; an id defined twice is refused; --repo enables whatever it matches.
host=
printf '%s\n' "$@" | grep -qx -- --setopt=reposdir=/dev/null ||
	host=$(cat __T__/etc/yum.repos.d/*.repo 2>/dev/null | sed -n 's/^\[\(.*\)\]$/\1/p')
ids=$host
last= dest=
for a; do
	last=$a
	case $a in
	--repofrompath=*)
		r=${a#--repofrompath=}
		case ${r#*,} in file:///*) ;; *) echo "not a file:// repo: $r" >&2; exit 64 ;; esac
		printf '%s\n' "$@" | grep -qx -- "--setopt=${r%%,*}.gpgcheck=1" || { echo "${r%%,*} without gpgcheck" >&2; exit 65; }
		printf '%s\n' $ids | grep -qxF -- "${r%%,*}" &&
			{ echo "Failed to create repo \"${r%%,*}\": Id is present more than once in the configuration" >&2; exit 1; }
		ids="$ids ${r%%,*}" ;;
	--destdir=*) dest=${a#--destdir=} ;;
	esac
done
for a; do
	case $a in --repo=*) ;; *) continue ;; esac
	for h in $host; do
		case $h in ${a#--repo=}) echo "$a enables the host's repo $h" >&2; exit 67 ;; esac
	done
done
case " $* " in
*" download --source "*) [ "$last" = hello-libs ] || exit 1 ;;
*" download --arch=src "*) [ "$last" = hello ] || exit 1 ;;
*" builddep "*)
	[ "$1" = -y ] && [ -f "$last" ] || exit 66
	touch __T__/builddep.done
	exit 0 ;;
*) exit 64 ;;
esac
cp __T__/srpm "$dest/hello-2.12-1.fc45.src.rpm"
DNF
sed "s|__T__|$t|g" >"$mockbin/mock" <<'MOCK'
#!/bin/sh
printf '%s\n' "$@" >__T__/mock.args
[ "$1 $3 $5" = "-r --resultdir --rebuild" ] && [ -f "$6" ] || exit 64
cp -- "$2" __T__/mock.cfg
mkdir -p "$4" && echo rpm >"$4/hello-2.12-1.fc45.x86_64.rpm"
MOCK
sed "s|__T__|$t|g" >"$k4/rpmbuild" <<'RPMBUILD'
#!/bin/sh
printf '%s\n' "$@" >__T__/rpmbuild.args
[ "$1 $3" = "--define --rebuild" ] && [ -f "$4" ] && [ "$(id -u)" != 0 ] || exit 64
top=${2#_topdir }
mkdir -p "$top/RPMS/x86_64" && echo rpm >"$top/RPMS/x86_64/hello-2.12-1.fc45.x86_64.rpm"
RPMBUILD
sed "s|__T__|$t|g" >"$k4/usermod" <<'USERMOD'
#!/bin/sh
printf '%s\n' "$*" >>__T__/usermod.log
USERMOD
chmod +x "$k4"/* "$mockbin"/*
cp "$repo/dist/kit/rebuild-srpm.sh" "$mnt/preserver/kit/scripts/"
sums "$mnt/preserver/kit"
# The route the kit sends people down: offline-dnf.sh first (for mock or rpm-build), so its
# preserver-offline repos are in the host's repo files while rebuild-srpm runs.
dnf GUI && [ -f "$rf" ] || fail "offline-dnf before rebuild-srpm: $(cat "$t/out")"
echo "signed srpm" >"$t/srpm"
srcrepo=$mnt/preserver/public/repo-fedora/fedora/releases/45/Everything/source/tree
srpm_out=$HOME/rpmbuild/preserver
# rs GUI|TTY MOCK|NOMOCK ARGS...: runs rebuild-srpm.sh from the drive, answering $ANSWER.
rs() {
	local d='' p=$k4:$fakes:$base
	[ "$1" = GUI ] && d=:0
	[ "$2" = MOCK ] && p=$mockbin:$p
	shift 2
	: >"$ROOTLOG"
	rm -rf "$t/dnf.args" "$t/mock.args" "$t/mock.cfg" "$t/rpmbuild.args" "$t/usermod.log" "$t/builddep.done" "$srpm_out"
	printf '%s\n' "${ANSWER:-}" | DISPLAY=$d PATH=$p "$t/base/sh" "$mnt/preserver/kit/scripts/rebuild-srpm.sh" "$@" >"$t/out" 2>&1
}
nothing_run() { no_root "$1"; [ ! -e "$t/dnf.args" ] || fail "$1: dnf ran"; }

for bad in -rf 'a b' 'foo/bar' '$(id)' '' '.hidden' 'x;y' "$(printf 'a\nb')"; do
	rs TTY MOCK "$bad" && fail "rebuild-srpm took the name '$bad'"
	grep -q "is not a package name" "$t/out" || fail "no name message for '$bad'"
	nothing_run "name '$bad'"
done
rs TTY MOCK && fail "rebuild-srpm without a name"
grep -q usage: "$t/out" && nothing_run usage || fail "no usage message"
ok "rebuild-srpm refuses anything but a package name before it runs anything"

rs TTY MOCK hello-libs && fail "rebuild-srpm without a source repo"
grep -q "the drive has no Fedora 45 source repo .*repo-fedora" "$t/out" && nothing_run "no source repo" &&
	ok "rebuild-srpm without the drive's source repo names the set that mirrors it" || fail "no source repo message"
mkdir -p "$srcrepo/repodata" && touch "$srcrepo/repodata/repomd.xml"

FAKE_UID=0 rs TTY MOCK hello-libs && fail "rebuild-srpm as root"
grep -q "not as root" "$t/out" && nothing_run root && ok "rebuild-srpm does not run as root" || fail "no root refusal"

FAKE_GROUPS=mock rs TTY MOCK hello-libs || fail "rebuild-srpm with mock"
no_root mock
[ -f "$srpm_out/hello-libs/hello-2.12-1.fc45.x86_64.rpm" ] || fail "mock result not in $srpm_out"
grep -qx -- --source "$t/dnf.args" || fail "dnf download --source not used"
c=$t/mock.cfg
[ "$(grep -c '^gpgcheck=1$' "$c")" -eq 3 ] && [ "$(grep -Eic '^ *gpgcheck' "$c")" -eq 3 ] && ! grep -qi nogpgcheck "$c" ||
	fail "mock config: gpgcheck not on in [main] and both repos: $(cat "$c")"
grep -qx 'reposdir=/dev/null' "$c" && grep -qx "config_opts\['use_bootstrap'\] = False" "$c" ||
	fail "mock config: other repos or a bootstrap chroot"
grep -qx "baseurl=$fed/releases/45/Everything/$arch/os" "$c" && grep -qx "baseurl=$fed/updates/45/Everything/$arch" "$c" ||
	fail "mock config: baseurls: $(grep baseurl "$c")"
[ "$(grep -c '^baseurl=' "$c")" -eq 2 ] && grep -q '^gpgkey=file:///.*/kit-run\..*/fedora.gpg$' "$c" || fail "mock config: repos or key"
clean_run rebuild-srpm
ok "rebuild-srpm builds in mock from the drive's repos only, gpgcheck on everywhere, nothing as root"

ANSWER=y rs GUI MOCK hello-libs || fail "joining the mock group"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^pkexec /.*/sh ${runroot}rebuild-srpm\.sh --as-root mock-group tester$" "$ROOTLOG" ||
	fail "not one pkexec call: $(cat "$ROOTLOG")"
[ "$(cat "$t/usermod.log")" = "-aG mock -- tester" ] && grep -q "log out and in again" "$t/out" && [ ! -e "$t/mock.args" ] ||
	fail "usermod: $(cat "$t/usermod.log" 2>/dev/null)"
ok "joining the mock group is one pkexec usermod -aG mock, after asking, and then a new login"
FAKE_DB_GROUPS=mock rs GUI MOCK hello-libs && fail "built in a session without the new group"
grep -q "log out and in again" "$t/out" && no_root "new group" || fail "no new-login message"

ANSWER=n rs TTY MOCK hello-libs || fail "rebuild-srpm with rpmbuild"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^sudo -- /.*/sh ${runroot}rebuild-srpm\.sh --as-root builddep $XDG_CACHE_HOME/preserver/kit-run\..*/hello-2.12-1.fc45.src.rpm file:///" "$ROOTLOG" ||
	fail "not one sudo builddep call: $(cat "$ROOTLOG")"
[ -e "$t/builddep.done" ] && [ ! -e "$t/mock.args" ] && [ -f "$srpm_out/hello-libs/hello-2.12-1.fc45.x86_64.rpm" ] ||
	fail "rpmbuild path: $(cat "$t/out")"
grep -q "^_topdir $XDG_CACHE_HOME/preserver/kit-run\." "$t/rpmbuild.args" || fail "rpmbuild not in the run dir"
clean_run rebuild-srpm-rpmbuild
ok "without mock: one sudo dnf builddep from the drive (gpgcheck on, offline-dnf's repos left out), then rpmbuild --rebuild as the user"
rs TTY NOMOCK hello || fail "a source package name, without mock"
grep -qx -- --arch=src "$t/dnf.args" || fail "source name not looked up with --arch=src"

echo unsigned >"$t/srpm"
FAKE_GROUPS=mock rs TTY MOCK hello-libs && fail "built an unsigned source rpm"
grep -q "is not signed by a Fedora key" "$t/out" && [ ! -e "$t/mock.args" ] && no_root unsigned ||
	fail "no signature refusal"
echo "signed srpm" >"$t/srpm"
rs TTY NOMOCK nosuch && fail "built a package the drive lacks"
grep -q "have no package or source package named nosuch" "$t/out" && no_root nosuch &&
	ok "an unsigned source rpm or a missing package is refused before any build" || fail "no missing message"
[ "$(grep -cx -- --setopt=reposdir=/dev/null "$t/dnf.args")" -eq 2 ] || fail "a dnf download read the host's repo files"
rm "$rf"

# Toolchain recipes: a kit with the recipes and an age source tarball, a toolchains set with Go
# and Rust (fake tarballs, gzip whatever their names say: tar reads the compression from the
# bytes) and node listed before them in SET.toml.
tcd=$t/tc/preserver
tck=$tcd/kit
mkdir -p "$tck/scripts/recipes" "$tck/age"
cp "$repo/dist/kit/common.sh" "$tck/scripts/"
cp "$repo"/dist/kit/recipes/*.sh "$tck/scripts/recipes/"
mkdir -p "$t/agesrc/age-1.4.0/vendor" "$t/agesrc/age-1.4.0/cmd/age"
echo "# modules" >"$t/agesrc/age-1.4.0/vendor/modules.txt"
tar -czf "$tck/age/age-v1.4.0-source.tar.gz" -C "$t/agesrc" age-1.4.0
sums "$tck"
# The fake go checks the offline environment and vendor/, and "builds" an age that prefixes
# "enc:" and takes it off again.
mkdir -p "$t/gotar/go/bin"
cat >"$t/gotar/go/bin/go" <<'GO'
#!/bin/sh
case $1 in
version) echo "go version go1.25.5 linux" ;;
build)
	[ "$GOTOOLCHAIN $GOFLAGS $GOPROXY $GOWORK" = "local -mod=vendor off off" ] || { echo "not offline" >&2; exit 1; }
	[ "$GOROOT" = "${0%/bin/go}" ] || { echo "GOROOT $GOROOT is not this Go" >&2; exit 1; }
	[ -f vendor/modules.txt ] && [ "$2 $3 $5" = "-trimpath -o ./cmd/..." ] || exit 1
	printf '#!/bin/sh\ncase $1 in -o) echo AGE-SECRET-KEY-1 >"$2" ;; -y) echo age1fake ;; esac\n' >"$4/age-keygen"
	printf '#!/bin/sh\ncase $1 in -r) sed "s/^/enc:/" ;; -d) sed "s/^enc://" ;; esac\n' >"$4/age"
	chmod +x "$4/age" "$4/age-keygen" ;;
*) exit 1 ;;
esac
GO
chmod +x "$t/gotar/go/bin/go"
rdir=rust-1.92.0-$arch-unknown-linux-gnu
mkdir -p "$t/rusttar/$rdir"
cat >"$t/rusttar/$rdir/install.sh" <<'RUST'
#!/bin/bash
for a; do case $a in --prefix=*) p=${a#*=} ;; --destdir=*) d=${a#*=} ;; esac; done
mkdir -p "$d$p/bin" && printf '#!/bin/sh\necho rustc 1.92.0\n' >"$d$p/bin/rustc" && chmod +x "$d$p/bin/rustc"
RUST
ver_dir=$tcd/public/toolchains/2026-12-01
# toolchains: (re)writes the set from the fixture trees.
toolchains() {
	rm -rf "$tcd/public/toolchains"
	mkdir -p "$ver_dir/go" "$ver_dir/rust" "$ver_dir/node"
	tar -czf "$ver_dir/go/go1.25.5.linux-$goarch.tar.gz" -C "$t/gotar" go
	tar -czf "$ver_dir/rust/$rdir.tar.xz" -C "$t/rusttar" "$rdir"
	cat >"$ver_dir/SET.toml" <<'SET'
set = "toolchains"
version = "2026-12-01"

[[source]]
name = "node"
kind = "http"
version = "v22.12.0"

[[source]]
name = "go"
kind = "http"
url = "https://go.dev/dl/?mode=json"
version = "go1.25.5"

[[source]]
name = "rust"
kind = "http"
version = "1.92.0"

[[entry]]
source = "zig"
version = "0.15.1"
SET
	sums "$ver_dir"
}
# tc RECIPE ARGS...: runs a recipe from the toolchain kit.
tc() {
	local r=$1
	shift
	FAKE_MNT=$t/tc GOROOT=/elsewhere GOWORK=$t/go.work PATH=$k4:$fakes:$base \
		"$t/base/sh" "$tck/scripts/recipes/$r.sh" "$@" >"$t/out" 2>&1
}
gopfx=$HOME/.local/opt/go-1.25.5

tc go && fail "go recipe without a toolchains set"
grep -q "the drive has no toolchains set" "$t/out" && [ ! -e "$gopfx" ] || fail "no missing-set message"
toolchains
tc zig && fail "zig recipe without zig in the set"
grep -q "the drive's toolchains set 2026-12-01 has no zig" "$t/out" && clean_run zig ||
	fail "no missing-source message: $(cat "$t/out")"
ok "a recipe refuses when the drive has no toolchains set or the set has no such source"
FAKE_UID=0 tc go && fail "a recipe as root"
grep -q "do not run as root" "$t/out" || fail "no root refusal"
tc go --prefix relative/dir && fail "a relative prefix"
grep -q "absolute path" "$t/out" && [ ! -e "$gopfx" ] && ok "recipes refuse root and relative prefixes" || fail "no prefix refusal"

cp "$ver_dir/go/go1.25.5.linux-$goarch.tar.gz" "$t/go.tar.gz"
echo tampered >>"$ver_dir/go/go1.25.5.linux-$goarch.tar.gz"
tc go && fail "installed a Go tarball that does not match the sums"
grep -q "go/go1.25.5.linux-$goarch.tar.gz: does not match $ver_dir/SHA256SUMS, refused" "$t/out" &&
	[ ! -e "$gopfx" ] && [ -z "$(find "$HOME/.local/opt" -mindepth 1 -maxdepth 1 2>/dev/null)" ] && clean_run go-tampered ||
	fail "tampered Go: $(cat "$t/out")"
ok "the Go recipe refuses a tarball whose hash does not match the set's SHA256SUMS, and installs nothing"
cp "$t/go.tar.gz" "$ver_dir/go/go1.25.5.linux-$goarch.tar.gz"

# A kit extracted off the drive (into /tmp, say) beside a toolchains set someone else put there,
# whose SHA256SUMS matches its own tarballs: refused before the set is read.
cp -r "$tcd" "$t/away"
FAKE_RAW=$t/media PATH=$k4:$fakes:$base "$t/base/sh" "$t/away/kit/scripts/recipes/go.sh" >"$t/out" 2>&1 &&
	fail "a recipe ran from a kit off the drive"
grep -q "not in the preserver folder of the drive" "$t/out" && [ ! -e "$gopfx" ] &&
	[ -z "$(find "$HOME/.local/opt" -mindepth 1 -maxdepth 1 2>/dev/null)" ] && clean_run go-away ||
	fail "kit off the drive: $(cat "$t/out")"
rm -rf "$t/away"
# The same at <mount>/preserver/kit of a sticky, world-writable mount such as /tmp or /dev/shm.
mkdir "$t/scratch"
cp -r "$tcd" "$t/scratch/"
chmod 1777 "$t/scratch"
FAKE_MNT=$t/scratch PATH=$k4:$fakes:$base "$t/base/sh" "$t/scratch/preserver/kit/scripts/recipes/go.sh" >"$t/out" 2>&1 &&
	fail "a recipe ran from a kit on a scratch mount"
grep -q "a shared scratch directory anyone can write to" "$t/out" && [ ! -e "$gopfx" ] &&
	[ -z "$(find "$HOME/.local/opt" -mindepth 1 -maxdepth 1 2>/dev/null)" ] && clean_run go-scratch ||
	fail "kit on a scratch mount: $(cat "$t/out")"
rm -rf "$t/scratch"
ok "a recipe refuses a kit that is not at <drive>/preserver/kit or sits on a scratch mount, and installs nothing"

tc go || fail "go recipe: $(cat "$t/out")"
[ -x "$gopfx/bin/go" ] && [ "$(head -n 1 "$gopfx/.preserver-recipe")" = "recipe go go1.25.5" ] || fail "Go not installed in $gopfx"
grep -qxF "  export PATH='$gopfx/bin':\"\$PATH\"" "$t/out" || fail "no PATH line: $(cat "$t/out")"
grep -q "canary passed" "$t/out" && clean_run go && [ -z "$(find "$HOME/.local/opt" -name '.go-*')" ] ||
	fail "canary: $(cat "$t/out")"
ok "the Go recipe installs the checked tarball under ~/.local/opt, prints the PATH line, and builds age offline as the canary"
tc go || fail "go recipe again"
grep -q "already installed" "$t/out" && grep -q "canary passed" "$t/out" || fail "rerun: $(cat "$t/out")"
rm "$gopfx/.preserver-recipe"
tc go && fail "installed over a foreign tree"
grep -q "exists and is not this recipe's install" "$t/out" || fail "no foreign-prefix refusal"
echo "recipe go go1.25.5" >"$gopfx/.preserver-recipe"
ok "a rerun keeps the install; a prefix holding anything else is refused"

rm -rf "$t/agesrc/age-1.4.0/vendor"
tar -czf "$tck/age/age-v1.4.0-source.tar.gz" -C "$t/agesrc" age-1.4.0
sums "$tck"
tc go && fail "canary with an age source without vendor/"
grep -q "does not vendor its modules" "$t/out" && clean_run go-novendor || fail "no vendor refusal: $(cat "$t/out")"
tc go --no-canary || fail "go --no-canary"
ok "the canary refuses an age source that does not vendor its modules; --no-canary skips it"

rpfx="$t/opt dir/rust"
tc rust --prefix "$rpfx" || fail "rust recipe: $(cat "$t/out")"
[ -x "$rpfx/bin/rustc" ] && [ "$(head -n 1 "$rpfx/.preserver-recipe")" = "recipe rust 1.92.0" ] &&
	grep -qxF "  export PATH='$rpfx/bin':\"\$PATH\"" "$t/out" && clean_run rust ||
	fail "rust not installed: $(cat "$t/out")"
ok "the Rust recipe installs through the dist tarball's install.sh into the prefix"
