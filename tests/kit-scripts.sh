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
	head tail env sha256sum tar gzip zstd od du sync date chown touch; do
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
# do, but for PRESERVER_ETC, so the root half gets nothing else from the user half.
unset DISPLAY WAYLAND_DISPLAY
fakes=$t/fakes
mkdir -p "$fakes" "$t/etc/yum.repos.d"
export ROOTLOG=$t/rootlog PRESERVER_ETC=$t/etc
cat >"$fakes/findmnt" <<'FINDMNT'
#!/bin/sh
# Answers "findmnt -n -r -o TARGET -T PATH" for FAKE_MNT, escaped the way -r escapes, and the
# drive's UUID, SOURCE and FSROOT.
[ "$1 $2 $3 $5" = "-n -r -o -T" ] || exit 64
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
exec env -i PATH="$PATH" PRESERVER_ETC="$PRESERVER_ETC" "$@"
PKEXEC
cat >"$fakes/sudo" <<'SUDO'
#!/bin/sh
echo "sudo $*" >>"$ROOTLOG"
[ "$1" = -- ] && shift
exec env -i PATH="$PATH" PRESERVER_ETC="$PRESERVER_ETC" "$@"
SUDO
chmod +x "$fakes"/*
rf=$t/etc/yum.repos.d/preserver-offline.repo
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
# or without one.
dnf() {
	local d=
	[ "$1" = GUI ] && d=:0
	shift
	: >"$ROOTLOG"
	DISPLAY=$d PATH=$fakes:$base "$t/base/sh" "$FAKE_MNT/preserver/kit/scripts/offline-dnf.sh" "$@" >"$t/out" 2>&1
}
no_root() { [ ! -s "$ROOTLOG" ] || fail "$1: asked for root: $(cat "$ROOTLOG")"; }

dnf GUI || fail "offline-dnf with a graphical session"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^pkexec /.*/sh $mnt/preserver/kit/scripts/offline-dnf.sh --as-root write " "$ROOTLOG" ||
	fail "not one pkexec call: $(cat "$ROOTLOG")"
grep -qx "baseurl=$fed/releases/45/Everything/$arch/os" "$rf" && grep -qx "baseurl=$fed/updates/45/Everything/$arch" "$rf" ||
	fail "baseurls: $(cat "$rf")"
[ "$(grep -c "^gpgkey=file://$t/media/My%20Drive/preserver/kit/offline/keys/fedora.gpg$" "$rf")" -eq 2 ] || fail "gpgkey: $(cat "$rf")"
for l in '\[preserver-offline\]' '\[preserver-offline-updates\]'; do grep -qx "$l" "$rf" || fail "no $l section"; done
for l in gpgcheck=1 repo_gpgcheck=0 skip_if_unavailable=1 enabled=0; do
	[ "$(grep -cx "$l" "$rf")" -eq 2 ] || fail "$l not in both sections"
done
grep -qF "sudo dnf --repo='preserver-offline*' install PACKAGE" "$t/out" || fail "no dnf command printed"
ok "offline-dnf writes both repos through one pkexec, the space percent-encoded"

dnf GUI || fail "offline-dnf a second time"
grep -q "already set up" "$t/out" && no_root "second run" && ok "an unchanged repo file needs no root" || fail "no 'already set up'"

dnf TTY --remove || fail "offline-dnf --remove"
grep -q "^sudo -- /.*/sh $mnt/preserver/kit/scripts/offline-dnf.sh --as-root remove$" "$ROOTLOG" && [ ! -e "$rf" ] ||
	fail "--remove: $(cat "$ROOTLOG")"
ok "--remove deletes the file through sudo without a graphical session"
dnf TTY --remove || fail "--remove with nothing to remove"
grep -q "nothing to remove" "$t/out" && no_root "--remove again" && ok "--remove with no file asks for nothing" || fail "no 'nothing to remove'"

FAKE_UID=0 dnf TTY || fail "offline-dnf as root"
no_root "as root" && [ -f "$rf" ] && ok "as root it writes the file itself" || fail "no file written as root"
rm "$rf"

FAKE_DENY=1 dnf GUI && fail "succeeded with root refused"
grep -q "writing .*preserver-offline.repo failed" "$t/out" && [ ! -e "$rf" ] && ok "a refused pkexec fails the run" || fail "no failure"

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
grep -q "fedora.gpg does not match the kit's SHA256SUMS" "$t/out" && no_root "altered key" && ok "an altered key is refused" || fail "no refusal"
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
	case $l in baseurl=* | gpgkey=*) ;; *) continue ;; esac
	u=${l#*=}
	[[ $u =~ ^file:///[A-Za-z0-9%/._~-]+$ ]] || fail "unencoded URL: $l"
	p=${u#file://}
	d=$(printf '%b' "${p//%/\\x}")
	[[ $d == "$odd"/preserver/* ]] || fail "$u decodes to $d"
done <"$rf"
ok "quotes, \$, %, [, #, ; and = in the mount point are percent-encoded"
rm "$rf"

k="$mnt/preserver/kit/scripts/offline-dnf.sh"
for u in 'file:///a$releasever' 'file:///a b' $'file:///a\nb' 'http://h/a' 'file://h/a' ''; do
	PATH=$base "$t/base/sh" "$k" --as-root write "$u" '' 'file:///k' >"$t/out" 2>&1 && fail "the root half took ${u@Q}"
	[ ! -e "$rf" ] || fail "the root half wrote for ${u@Q}"
done
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' 'file:///b c' 'file:///k' >"$t/out" 2>&1 && fail "the root half took a space in UPDATES"
PATH=$base "$t/base/sh" "$k" --as-root write 'file:///a' '' >"$t/out" 2>&1 && fail "the root half ran with three arguments"
[ ! -e "$rf" ] && ok "the root half refuses any URL it would not have built" || fail "the root half wrote a file"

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

# ventoy-stick.sh: fake disks for lsblk under $devs, an info file ("TYPE|BYTES|SIZE|MODEL") and
# a tree file ("PATH|MOUNTPOINT|LABEL" lines, mount points escaped as lsblk -r does) per disk; a
# Ventoy release whose Ventoy2Disk.sh only rewrites the fake partition table; a udisksctl that
# mounts the Ventoy partition at a path with blanks.
devs=$t/devs stick="$t/run media/Ventoy stick"
mkdir -p "$devs"
disk() { printf '%s\n' "$2" >"$devs/$1.info"; printf '%s\n' "${@:3}" >"$devs/$1.tree"; }
esc_mnt=$(printf '%s' "$mnt" | sed 's/ /\\x20/g')
disk sda 'disk|500107862016|465.8G|Samsung SSD 870' '/dev/sda||' '/dev/sda1|/boot/efi|' '/dev/sda2|/|'
disk sdc 'disk|2000398934016|1.8T|WD Elements' '/dev/sdc||' "/dev/sdc1|$esc_mnt|preserver"
disk sdd 'disk|31457280000|29.3G|Kingston' '/dev/sdd||' '/dev/sdd1|/run/media/u/STUFF|STUFF'
disk sde 'disk|67108864|64M|Tiny' '/dev/sde||'
target() { disk sdb 'disk|30752636928|28.6G|SanDisk Ultra' '/dev/sdb||' '/dev/sdb1||OLD'; rm -rf "$stick"; }
target
sed "s|__DEVS__|$devs|" >"$fakes/lsblk" <<'LSBLK'
#!/bin/sh
D=__DEVS__
[ $# -eq 5 ] && [ "$4" = -- ] || exit 64
dev=$5
if [ -f "$D/${dev#/dev/}.info" ]; then disk=${dev#/dev/} whole=1; else
	disk=$(grep -l "^$dev|" "$D"/*.tree | head -n 1)
	disk=${disk##*/} disk=${disk%.tree} whole=
	[ -n "$disk" ] || { echo "lsblk: $dev: not a block device" >&2; exit 32; }
fi
IFS='|' read -r type bytes hsize model <"$D/$disk.info"
# sub EXPR: EXPR for every line of the disk's tree, or the partition's line.
sub() { awk -F'|' -v d="$dev" -v w="$whole" "w != \"\" || \$1 == d { print $1 }" "$D/$disk.tree"; }
case "$1 $3" in
"-dn TYPE") if [ -n "$whole" ]; then echo "$type"; else echo part; fi ;;
"-dnb SIZE") echo "$bytes" ;;
"-dn SIZE") echo "  $hsize" ;;
"-dn MODEL") echo "$model  " ;;
"-nr PATH,MOUNTPOINT") sub '$1 " " $2' ;;
"-nr PATH") sub '$1' ;;
"-nr MOUNTPOINT") sub '$2' ;;
"-nr PATH,LABEL") sub '$1 " " $3' ;;
*) exit 64 ;;
esac
LSBLK
sed "s|__DEVS__|$devs|; s|__T__|$t|; s|__STICK__|$stick|" >"$fakes/udisksctl" <<'UDISKS'
#!/bin/sh
echo "udisksctl $*" >>__T__/udisks.log
[ "$2" = --block-device ] || exit 64
f=$(grep -l "^$3|" __DEVS__/*.tree) || exit 1
case $1 in
mount) mkdir -p "__STICK__"; M=$(printf '%s' "__STICK__" | sed 's/ /\\x20/g') ;;
unmount) M= ;;
*) exit 64 ;;
esac
P=$3 M=$M awk -F'|' 'BEGIN { OFS = "|" } $1 == ENVIRON["P"] { $2 = ENVIRON["M"] } { print }' "$f" >"$f.new" && mv "$f.new" "$f"
UDISKS
mkdir -p "$t/vt/ventoy-1.0.99/boot"
echo boot >"$t/vt/ventoy-1.0.99/boot/boot.img"
# The fake pkexec and sudo clear the environment, so the paths are written into the script.
sed "s|__DEVS__|$devs|; s|__T__|$t|" >"$t/vt/ventoy-1.0.99/Ventoy2Disk.sh" <<'VENTOY'
#!/bin/sh
echo "ventoy $PWD $*" >>__T__/ventoy.log
[ -f ./boot/boot.img ] || exit 9
[ ! -e __T__/ventoy-fail ] || exit 1
[ "$1" = -i ] || exit 64
printf '%s||\n%s1||Ventoy\n%s2||VTOYEFI\n' "$2" "$2" "$2" >"__DEVS__/${2#/dev/}.tree"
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

vs /dev/sdb || fail "ventoy-stick"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] && grep -q "^sudo -- /.*/sh $mnt/preserver/kit/scripts/ventoy-stick.sh --as-root $XDG_CACHE_HOME/preserver/kit-run\.[^ ]*/ventoy/ventoy-1\.0\.99 /dev/sdb$" "$ROOTLOG" ||
	fail "not one sudo call: $(cat "$ROOTLOG")"
grep -q "^ventoy $XDG_CACHE_HOME/preserver/kit-run\.[^ ]*/ventoy/ventoy-1\.0\.99 -i /dev/sdb$" "$vlog" || fail "Ventoy2Disk.sh: $(cat "$vlog")"
w=$(grep -n "third-party script" "$t/out" | head -n 1 | cut -d: -f1)
r=$(grep -n "asking for root" "$t/out" | cut -d: -f1)
[ -n "$w" ] && [ -n "$r" ] && [ "$w" -lt "$r" ] && grep -q "as root" "$t/out" || fail "the warning does not come before the root prompt"
[ "$(cat "$stick/$fiso")" = "fedora netinst" ] && [ ! -e "$stick/debian-13.2.0-amd64-netinst.iso" ] || fail "ISOs on the stick: $(ls "$stick")"
(cd "$stick/kit" && sha256sum -c --quiet SHA256SUMS) || fail "the kit on the stick"
grep -qF "{ \"image\": \"/$fiso\", \"template\": \"/ventoy/ks-45-$arch.cfg\", \"autosel\": 1 }" "$stick/ventoy/ventoy.json" ||
	fail "ventoy.json: $(cat "$stick/ventoy/ventoy.json")"
grep -q "^harddrive --partition=UUID=1234-ABCD --dir=/preserver/public/repo-fedora/fedora/releases/45/" "$stick/ventoy/ks-45-$arch.cfg" || fail "no kickstart on the stick"
safe_ks "$stick/ventoy/ks-45-$arch.cfg"
grep -q '^/dev/sdb1||Ventoy$' "$devs/sdb.tree" && [ "$(grep -c '^udisksctl' "$t/udisks.log")" -eq 2 ] &&
	tail -n 1 "$t/udisks.log" | grep -q '^udisksctl unmount --block-device /dev/sdb1$' || fail "not mounted and unmounted once: $(cat "$t/udisks.log")"
clean_run ventoy
ok "ventoy-stick warns, asks, runs Ventoy2Disk.sh -i once through sudo, copies the netinst and the kit, writes ventoy.json and the kickstart, unmounts"

target
vs GUI /dev/sdb "$fiso" debian-13.2.0-amd64-netinst.iso || fail "ventoy-stick with a graphical session"
grep -q "^pkexec /.*/sh .*ventoy-stick.sh --as-root .* /dev/sdb$" "$ROOTLOG" && [ -f "$stick/debian-13.2.0-amd64-netinst.iso" ] ||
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
grep -q "has mounted filesystems" "$t/out" && grep -q "/run/media/u/STUFF" "$t/out" && nothing_done "mounted" || fail "no refusal of a mounted disk"
vs /dev/sdb1 && fail "ventoy-stick on a partition"
grep -q "not a whole disk" "$t/out" && nothing_done partition || fail "no refusal of a partition"
vs /dev/disk/by-id/usb-x && fail "ventoy-stick on a by-id path"
grep -q "kernel name" "$t/out" && nothing_done by-id || fail "no refusal of a by-id path"
vs /dev/sde && fail "ventoy-stick on a disk too small"
grep -q "MiB once Ventoy is on it" "$t/out" && nothing_done small || fail "no refusal of a small disk"
ok "the system disk, the drive's disk, mounted disks, partitions, other paths and small disks are refused before asking"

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
vk=$mnt/preserver/kit/scripts/ventoy-stick.sh
PATH=$fakes:$base "$t/base/sh" "$vk" --as-root "$t/vt/ventoy-1.0.99" /dev/sdd >"$t/out" 2>&1 && fail "the root half ran on a mounted disk"
grep -q "has a mounted filesystem now" "$t/out" || fail "no refusal"
PATH=$fakes:$base "$t/base/sh" "$vk" --as-root "$t/vt/ventoy-1.0.99" '/dev/sdb;x' >"$t/out" 2>&1 && fail "the root half took an odd device"
grep -q "refused device" "$t/out" && ok "the root half checks the disk again" || fail "no refusal"

# build-live.sh: fakes for rpm, rpmkeys and livemedia-creator. The fake livemedia-creator runs
# the kickstart's %post --nochroot as anaconda would, against an empty image root, with the fake
# rpm listing the packages in $t/pkgs as installed.
sed "s|__T__|$t|" >"$fakes/rpm" <<'RPM'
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
cat >"$fakes/rpmkeys" <<'RPMKEYS'
#!/bin/sh
[ "$1 $3" = "--dbpath --define" ] && [ -d "$2" ] || exit 64
case $5 in
--import) [ "$(cat -- "$6")" = "fedora keys" ] && touch "$2/imported" ;;
--checksig) [ "$6" = -- ] && [ -f "$2/imported" ] || exit 64
	if grep -q unsigned -- "$7"; then echo "$7: digests OK"; else echo "$7: digests signatures OK"; fi ;;
*) exit 64 ;;
esac
RPMKEYS
sed "s|__T__|$t|" >"$fakes/livemedia-creator" <<'LMC'
#!/bin/sh
printf '%s\n' "$@" >__T__/lmc.args
while [ $# -gt 0 ]; do
	case $1 in
	--ks) ks=$2; shift ;;
	--resultdir) res=$2; shift ;;
	--iso-name) name=$2; shift ;;
	esac
	shift
done
[ ! -e __T__/lmc-fail ] || exit 1
[ ! -e "$res" ] || exit 2
rm -rf __T__/sysroot
mkdir -p __T__/sysroot
awk '/^%post --nochroot/ { p = 1; next } /^%end/ { p = 0 } p' "$ks" >__T__/post.sh
TMPDIR=__T__ ANA_INSTALL_PATH=__T__/sysroot sh __T__/post.sh >__T__/post.out 2>&1 || exit 1
mkdir -p "$res"
echo iso >"$res/$name"
LMC
chmod +x "$fakes"/*
printf 'bash-5.3-1.fc45.%s H1\nkernel-6.18-1.fc45.%s H2\ngpg-pubkey-abcd-1 X\n' "$arch" "$arch" >"$t/pkgs"
# pkgs DRIVE: the two packages, in DRIVE's Fedora 45 release and updates repos.
pkgs() {
	local f=$1/preserver/public/repo-fedora/fedora
	mkdir -p "$f/releases/45/Everything/$arch/os/Packages/b" "$f/updates/45/Everything/$arch/Packages/k"
	echo hdr:H1 >"$f/releases/45/Everything/$arch/os/Packages/b/bash-5.3-1.fc45.$arch.rpm"
	echo hdr:H2 >"$f/updates/45/Everything/$arch/Packages/k/kernel-6.18-1.fc45.$arch.rpm"
}
pkgs "$mnt"
live="$mnt/preserver/builds/live-$(date -u +%Y-%m-%d).iso"
bl() {
	: >"$ROOTLOG"
	PATH=$fakes:$base "$t/base/sh" "$FAKE_MNT/preserver/kit/scripts/build-live.sh" "$@" >"$t/out" 2>&1
}

bl --out x && fail "build-live took an argument"
grep -q "usage:" "$t/out" && no_root usage || fail "no usage message"
FAKE_MISSING="lorax-lmc-novirt pykickstart" bl && fail "build-live without lorax-lmc-novirt"
grep -qF "sudo dnf install lorax-lmc-novirt pykickstart" "$t/out" && grep -qF "sudo dnf --repo='preserver-offline*' install lorax-lmc-novirt pykickstart" "$t/out" &&
	no_root "missing packages" && ok "missing host packages are named with the dnf command, nothing installed" || fail "no package message"

bl || fail "build-live"
[ "$(wc -l <"$ROOTLOG")" -eq 1 ] &&
	grep -q "^sudo -- /.*/sh $mnt/preserver/kit/scripts/build-live.sh --as-root $mnt/preserver/builds/\.live-[^/]*/live.ks $mnt/preserver/builds/\.live-[^/ ]* 45 1000:1000$" "$ROOTLOG" ||
	fail "not one sudo call: $(cat "$ROOTLOG")"
[ "$(cat "$live")" = iso ] || fail "no ISO at $live"
[ -z "$(find "$mnt/preserver/builds" -name '.live-*')" ] || fail "work dir left behind"
for a in --make-iso --no-virt --ks --resultdir; do grep -qx -- "$a" "$t/lmc.args" || fail "livemedia-creator without $a"; done
grep -q "^2 packages checked against the Fedora keys$" "$t/post.out" || fail "packages not checked: $(cat "$t/post.out")"
cmp -s "$t/sysroot/usr/local/bin/preserver" "$mnt/preserver/kit/preserver/release/preserver-$arch-unknown-linux-musl" || fail "preserver not in the image"
(cd "$t/sysroot/usr/local/share/preserver/kit" && sha256sum -c --quiet SHA256SUMS) || fail "kit not in the image"
clean_run build-live
ok "build-live runs livemedia-creator once through sudo, checks every package, puts preserver and the kit in, and moves the ISO to builds/"
bl && fail "built over an existing ISO"
grep -q "already exists" "$t/out" && no_root "existing ISO" && ok "an existing ISO of the day is refused" || fail "no refusal"
rm "$live"

touch "$t/lmc-fail"
bl && fail "build-live after livemedia-creator failed"
rm "$t/lmc-fail"
grep -q "livemedia-creator failed; its logs and the kickstart are in" "$t/out" && [ ! -e "$live" ] || fail "no failure"
lks=$(find "$mnt/preserver/builds" -path '*/.live-*/live.ks' | head -n 1)
[ -n "$lks" ] || fail "no work dir kept"
grep -qx "url --url=$fed/releases/45/Everything/$arch/os" "$lks" || fail "url: $(grep '^url' "$lks")"
grep -qx "repo --name=preserver-updates --baseurl=$fed/updates/45/Everything/$arch" "$lks" || fail "repo line"
! grep -Eq '^(clearpart|autopart|zerombr|reqpart|ignoredisk|text|graphical|cmdline)' "$lks" || fail "the live kickstart has a disk or display command"
grep -q '^%post --nochroot --erroronfail$' "$lks" &&
	ok "a failed livemedia-creator keeps its work dir; the kickstart's repos are percent-encoded file:// URLs with no disk command" || fail "no erroronfail"
rm -rf "$mnt"/preserver/builds/.live-*

# check_bad WHAT: a build whose package check fails leaves no ISO.
check_bad() {
	bl && fail "built with $1"
	grep -q "livemedia-creator failed" "$t/out" && [ ! -e "$live" ] || fail "no failure for $1"
	rm -rf "$mnt"/preserver/builds/.live-*
}
b="$mnt/preserver/public/repo-fedora/fedora/releases/45/Everything/$arch/os/Packages/b/bash-5.3-1.fc45.$arch.rpm"
echo hdr:HX >"$b"
check_bad "a package that is not the drive's"
grep -q "is not the drive's" "$t/post.out" || fail "no header message"
printf 'hdr:H1\nunsigned\n' >"$b"
check_bad "an unsigned package"
grep -q "is not signed by a Fedora key" "$t/post.out" || fail "no signature message"
echo hdr:H1 >"$b"
cp "$t/pkgs" "$t/pkgs.bak"
echo "zsh-5.9-1.fc45.$arch H3" >>"$t/pkgs"
check_bad "a package not in the repos"
grep -q "not in the drive's repos" "$t/post.out" || fail "no missing-package message"
mv "$t/pkgs.bak" "$t/pkgs"
ok "a package not from the drive, unsigned, or missing from its repos fails the build"

osrel fedora 43
bl && fail "build-live for a release the drive lacks"
grep -q "this machine is Fedora 43 $arch, and livemedia-creator builds that release; the drive has only Fedora 44 $arch, Fedora 45 $arch" "$t/out" &&
	no_root "43" && ok "a host release the drive lacks is refused" || fail "no refusal"
osrel fedora 45

pkgs "$odd"
FAKE_MNT=$odd bl || fail "build-live on a mount point with odd characters"
[ -f "$odd/preserver/builds/live-$(date -u +%Y-%m-%d).iso" ] && grep -q "^2 packages checked" "$t/post.out" &&
	[ -x "$t/sysroot/usr/local/bin/preserver" ] || fail "odd mount: $(cat "$t/out")"
ok "quotes, \$, % and ; in the mount point survive into the kickstart's %post"
