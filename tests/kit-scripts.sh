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
	head tail env sha256sum tar gzip zstd od; do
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
# Answers "findmnt -n -r -o TARGET -T PATH" for FAKE_MNT, escaped the way -r escapes.
[ "$1 $2 $3 $4 $5" = "-n -r -o TARGET -T" ] || exit 64
if [ -n "${FAKE_RAW:-}" ]; then printf '%s\n' "$FAKE_RAW"; exit 0; fi
case $6 in "$FAKE_MNT"/*) ;; *) exit 1 ;; esac
printf '%s\n' "$FAKE_MNT" | sed 's/\\/\\x5c/g; s/ /\\x20/g'
FINDMNT
printf '#!/bin/sh\n[ "$1" = -u ] || exit 64\necho "${FAKE_UID:-1000}"\n' >"$fakes/id"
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
	cp "$repo/dist/kit/common.sh" "$repo/dist/kit/offline-dnf.sh" "$k/scripts/"
	echo "fedora keys" >"$k/offline/keys/fedora.gpg"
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
