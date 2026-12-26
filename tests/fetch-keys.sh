#!/usr/bin/env bash
# Runs a copy of keys/fetch.sh --update against keyrings made in a scratch GNUPGHOME, with a
# fake curl on PATH and python3's pty module as the terminal.
# shellcheck disable=SC2015 # fail() exits, so A && B || fail is a plain check
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
t=$(mktemp -d)
gh=$t/gh
trap 'GNUPGHOME=$gh gpgconf --kill all 2>/dev/null || true; rm -rf "$t"' EXIT
export HOME=$t/home
unset GNUPGHOME
mkdir -p "$HOME" "$t/fakebin" "$t/keys"
mkdir -m700 "$gh"
cp "$repo/keys/fetch.sh" "$t/keys/"
export CALLS=$t/calls SERVED=$t/served
: >"$CALLS"
cat >"$t/fakebin/curl" <<'CURL'
#!/bin/sh
echo "curl $*" >>"$CALLS"
while [ $# -gt 1 ]; do
	[ "$1" != -o ] || out=$2
	shift
done
# A run without arguments ends at alpine-ncopa, before gpg would look for the kernel's keys.
case "$*" in *alpinelinux.org*) echo "curl: (22) 404" >&2; exit 22 ;; esac
[ -e "$SERVED" ] || { echo "curl: (22) 404" >&2; exit 22; }
cp "$SERVED" "$out"
CURL
chmod +x "$t/fakebin/curl"
export PATH=$t/fakebin:$PATH

fail() { echo "FAIL: $*" >&2; cat "$t/out" >&2; exit 1; }
ok() { echo "ok: $*"; }
update() { "$t/keys/fetch.sh" --update "$@" </dev/null >"$t/out" 2>&1; }
# on_tty ANSWER NAME: the same on a terminal, where ANSWER is typed.
on_tty() {
	printf '%s\n' "$1" | python3 -c '
import os, pty, sys
sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' "$t/keys/fetch.sh" --update "$2" >"$t/out" 2>&1
}
says() { grep -qF -- "$1" "$t/out" || fail "does not say: $1"; }
stored=$t/keys/gnu-keyring.gpg
prints=$t/keys/FINGERPRINTS

# g SECONDS ARGS: gpg on the scratch home, SECONDS after 2026-01-01. Later calls name later
# times: gpg refuses to change a key made in the future.
g() {
	local at=$((1767225600 + $1))
	shift
	GNUPGHOME=$gh gpg --quiet --yes --no-tty --pinentry-mode loopback --passphrase '' \
		--faked-system-time "$at!" "$@" 2>>"$t/gpg.log" || { cat "$t/gpg.log" >&2; fail "gpg $*"; }
}
fpr() { g 0 --with-colons --list-keys "=$1" | awk -F: '/^pub/{p=1} /^fpr/&&p{print $10; exit}'; }
last_sub() { g 0 --with-colons --list-keys "$1" | awk -F: '/^sub/{s=1} /^fpr/&&s{f=$10} END{print f}'; }

: >"$t/out"
for who in stays leaves; do g 0 --batch --quick-gen-key "$who <$who@example.org>" ed25519 sign,cert never; done
stays=$(fpr "stays <stays@example.org>")
leaves=$(fpr "leaves <leaves@example.org>")
g 1 --batch --quick-add-key "$stays" ed25519 sign 2026-07-01
longer=$(last_sub "$stays")
g 2 --batch --quick-add-key "$stays" ed25519 sign never
revoked=$(last_sub "$stays")
g 0 --export "$stays" "$leaves" >"$stored"
g 0 --export "$leaves" >"$t/keys/other.gpg"
printf 'gnu-keyring.gpg %s\ngnu-keyring.gpg %s\nother.gpg %s\n' "$stays" "$leaves" "$leaves" | LC_ALL=C sort >"$prints"
cp "$stored" "$t/before.gpg"
cp "$stored" "$t/first.gpg"
cp "$prints" "$t/before.txt"
kept() {
	cmp -s "$stored" "$t/before.gpg" && cmp -s "$prints" "$t/before.txt" || fail "$1 changed a stored file"
	[ -z "$(find "$t/keys" -name '.fetch*')" ] || fail "$1 left a file in keys/"
}

cp "$stored" "$SERVED"
update gnu-keyring || fail "update with the same file"
says "gnu-keyring: nothing changed"
kept "the same file"
g 0 --armor --export "$stays" "$leaves" >"$SERVED"
update gnu-keyring || fail "update with the same keys in armor"
says "gnu-keyring: nothing changed"
grep -qF "https://ftp.gnu.org/gnu/gnu-keyring.gpg" "$CALLS" || fail "curl was not asked for the keyring's URL"
ok "nothing changed"

# Upstream: a subkey more, one revoked, one that lives longer, a key less and a key whose user
# id holds an escape sequence, a C1 control and a right-to-left override.
g 3 --batch --quick-set-expire "$stays" 2028-07-01 "$longer"
printf 'key 2\nrevkey\ny\n0\n\ny\nsave\n' | g 4 --command-fd 0 --edit-key "$stays" >/dev/null
g 5 --batch --quick-add-key "$stays" ed25519 sign 2027-01-01
added=$(last_sub "$stays")
evil=$'evil: \e[31mred\u009b2J\u202e back\\slash <evil@example.org>'
g 6 --batch --allow-freeform-uid --quick-gen-key "$evil" ed25519 sign 2030-01-01
joins=$(g 0 --with-colons --list-keys evil@example.org | awk -F: '/^fpr/{print $10; exit}')
g 0 --export "$stays" "$joins" >"$SERVED"

update gnu-keyring || fail "update without a terminal"
says "primary key added: $joins"
says "    created 2026-01-01, expires 2030-01-01"
says "primary key removed: $leaves"
says "    user id: leaves <leaves@example.org>"
says "primary key $stays"
says "    subkey added: $added, created 2026-01-01, expires 2027-01-01"
says "    subkey $revoked is now REVOKED"
says "    subkey $longer now expires 2028-07-01, was 2026-07-01"
says "    user id: evil: [31mred2J back\\slash <evil@example.org>"
[ "$(LC_ALL=C tr -d '\n\040-\176' <"$t/out" | wc -c)" -eq 0 ] || fail "a control character came through"
says "not on a terminal"
kept "a run without a terminal"
ok "changes are listed, and only listed without a terminal"

for answer in no y ''; do
	on_tty "$answer" gnu-keyring || fail "answer '$answer'"
	says "stored keyring kept"
	kept "answer '$answer'"
done
ok "anything but yes keeps the stored keyring"

on_tty yes gnu-keyring || fail "answer yes"
says "gnu-keyring: replaced"
cmp -s "$stored" "$SERVED" || fail "the keyring was not replaced"
printf 'gnu-keyring.gpg %s\ngnu-keyring.gpg %s\nother.gpg %s\n' "$stays" "$joins" "$leaves" | LC_ALL=C sort >"$t/want"
cmp -s "$prints" "$t/want" || fail "FINGERPRINTS is not the new list: $(cat "$prints")"
cp "$stored" "$t/before.gpg"
cp "$prints" "$t/before.txt"
kept "yes"
ok "yes replaces the keyring and rewrites FINGERPRINTS"

echo '<html>moved</html>' >"$SERVED"
if on_tty yes gnu-keyring; then fail "a page without a key was taken"; fi
kept "a page without a key"
rm "$SERVED"
if on_tty yes gnu-keyring; then fail "a failed download was taken"; fi
kept "a failed download"
if update kernel; then fail "kernel has no one URL"; fi
says "does not come from one URL"
if update fedora; then fail "updated a keyring that is not stored"; fi
says "no fedora.gpg yet"
if update; then fail "--update without a name"; fi
if update ../gnu-keyring; then fail "a path as a name"; fi
kept "a refused call"
ok "refusals leave everything as it was"

# The same key twice, once as it was before its subkey was revoked: gpg shows the two as one.
# $t/before.gpg holds $stays and $joins after the revocation, $t/first.gpg $stays and $leaves
# before it.
cat "$stored" "$t/first.gpg" >"$SERVED"
if on_tty yes gnu-keyring; then fail "a key listed twice was taken"; fi
says "lists a key more than once, so it is not taken: ${stays: -16}"
kept "a key listed twice"
# One entry, with the old packets of its first subkey, unrevoked, listed after the new ones.
g 0 --export "$stays" >"$t/one.gpg"
g 0 --list-packets "$t/first.gpg" | awk '/^# off=/{sub("off=", "", $2); o=$2} /^:public/{n++; if (n == 2) from=o; if (n == 3) to=o} END{print from, to}' >"$t/span"
read -r from to <"$t/span"
{ cat "$t/one.gpg"; tail -c +$((from + 1)) "$t/first.gpg" | head -c $((to - from)); } >"$SERVED"
if on_tty yes gnu-keyring; then fail "a subkey listed twice was taken"; fi
says "so it is not taken: ${stays: -16}/"
kept "a subkey listed twice"
ok "a keyring that lists a key twice is refused"

# The first fetch of a keyring asks no question, and holds it to the same.
fetched=$t/keys/fedora.gpg
cat "$stored" "$t/first.gpg" >"$SERVED"
if "$t/keys/fetch.sh" </dev/null >"$t/out" 2>&1; then fail "a new keyring that lists a key twice was taken"; fi
says "the fedora keyring just fetched lists a key more than once, so it is not taken: ${stays: -16}"
[ ! -e "$fetched" ] || fail "a new keyring that lists a key twice was stored"
kept "a new keyring that lists a key twice"
cp "$stored" "$SERVED"
if "$t/keys/fetch.sh" </dev/null >"$t/out" 2>&1; then fail "the fake curl served alpine-ncopa"; fi
cmp -s "$fetched" "$SERVED" || fail "a sound new keyring was not stored"
rm "$fetched"
kept "a new keyring"
ok "a new keyring that lists a key twice is refused"

# Every stored keyring passes that check.
for f in "$repo"/keys/*.gpg; do
	cp "$f" "$SERVED"
	update gnu-keyring || fail "update to $f"
	kept "$f"
done
ok "no stored keyring is refused"

# The real keyring: hundreds of keys, some with names that are not UTF-8.
cp "$repo/keys/gnu-keyring.gpg" "$SERVED"
update gnu-keyring || fail "update to the real keyring"
grep '^primary key added: ' "$t/out" | sed 's/.*: /gnu-keyring.gpg /' >"$t/listed"
grep '^gnu-keyring.gpg ' "$repo/keys/FINGERPRINTS" | cmp -s - "$t/listed" || fail "the added keys are not those of FINGERPRINTS"
[ "$(LC_ALL=C tr -d '\n\040-\176\200-\377' <"$t/out" | wc -c)" -eq 0 ] || fail "a control character came through"
kept "the real keyring"
ok "the real gnu-keyring is listed whole"

[ ! -e "$HOME/.gnupg" ] || fail "the person's GnuPG home was touched"
ok "the person's GnuPG home is untouched"
