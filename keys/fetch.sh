#!/usr/bin/env bash
# Trust anchors for keys/. Run by hand: it needs gpg, curl and the network.
#
#   fetch.sh                 Fetch the keyrings that keys/ is still missing and print each
#                            fingerprint to check against the catalog pins. An existing keyring
#                            is never overwritten: a different upstream key is reported and left
#                            alone. A new keyring also needs its line in src/keys.rs.
#   fetch.sh --update NAME   Fetch a stored keyring again, print which keys, subkeys and user
#                            ids changed, and replace it only after "yes" on the terminal.
#
# A fetched keyring that lists a primary key or a subkey twice is refused.
#
# FINGERPRINTS is rewritten from the keyrings whenever one may have been added or replaced.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work" "$here"/.fetch.*' EXIT
export GNUPGHOME="$work/gh" TZ=UTC
mkdir -m700 "$GNUPGHOME"

die() { echo "fetch.sh: $*" >&2; exit 1; }

# The keyrings that one URL serves whole.
single=(gnu-keyring fedora alpine-ncopa llvm musl debian-cd)
url() {
    case $1 in
    gnu-keyring) echo https://ftp.gnu.org/gnu/gnu-keyring.gpg ;;
    fedora) echo https://fedoraproject.org/fedora.gpg ;;
    alpine-ncopa) echo https://alpinelinux.org/keys/ncopa.asc ;;
    llvm) echo https://releases.llvm.org/release-keys.asc ;;
    musl) echo https://musl.libc.org/musl.pub ;;
    debian-cd) echo https://www.debian.org/CD/key-DA87E80D6294BE9B.txt ;;
    *) return 1 ;;
    esac
}

# binary NAME FILE: FILE without its armor, as $work/NAME.gpg.
binary() { gpg --batch --dearmor <"$2" >"$work/$1.gpg" 2>/dev/null || cp "$2" "$work/$1.gpg"; }

get() {
    curl -fsS --max-time 300 --max-filesize 67108864 --proto '=https' -o "$work/$1.raw" "$(url "$1")"
    binary "$1" "$work/$1.raw"
}

fprs() {
    gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
        awk -F: '/^pub/{p=1} /^fpr/&&p{print $10; p=0}' | sort
}

# A subkey that upstream's gnu-keyring lists twice, neither time revoked: primary key and subkey.
# A test in src/verify/pgp.rs holds the stored keyrings to it.
known='C015E1AE00989199/AB915D93EF9E0F9A'

# distinct FILE WHAT: dies when FILE lists a primary key twice, or one subkey twice under a primary
# key. gpg merges such a pair in every listing, and so hides what only one of the two says, a
# revocation for one; the packets show both.
distinct() {
    local twice
    gpg --batch --list-packets "$1" 2>/dev/null >"$work/packets" || die "gpg cannot read $2"
    twice=$(awk -v known="$known" '
        /^:/ { if (kind != "") { bad = 1; exit } }
        /^:public key packet:/ { kind = "pub" }
        /^:public sub key packet:/ { kind = "sub" }
        kind != "" && $1 == "keyid:" {
            if (kind == "pub") { p = $2; k = p } else k = p "/" $2
            kind = ""
            n++
            if (++seen[k] > 1 + (k == known)) print k
        }
        END { exit bad || kind != "" || !n }' "$work/packets") || die "no list of the keys in $2"
    [[ -z $twice ]] || die "$2 lists a key more than once, so it is not taken: ${twice//$'\n'/ }"
}

# put NAME: stores $work/NAME.gpg unless keys/ holds a NAME.gpg already.
put() {
    local name=$1 fprs
    fprs=$(fprs "$work/$name.gpg")
    if [[ -e $here/$name.gpg ]]; then
        if [[ $(fprs "$here/$name.gpg") == "$fprs" ]]; then
            echo "$name: unchanged"
        else
            echo "$name: UPSTREAM KEY CHANGED, stored key kept" >&2
        fi
        return
    fi
    distinct "$work/$name.gpg" "the $name keyring just fetched"
    install -m644 "$work/$name.gpg" "$here/$name.gpg"
    printf '%s:\n  %s\n' "$name" "${fprs//$'\n'/$'\n'  }"
}

# fingerprints [NAME]: writes $here/.fetch.fpr, with NAME's keys read from $work.
fingerprints() {
    local f n
    for f in "$here"/*.gpg; do
        n=$(basename "$f" .gpg)
        [[ $n != "${1-}" ]] || f=$work/$n.gpg
        fprs "$f" | awk -v n="$n.gpg" '{print n, $1}'
    done | LC_ALL=C sort >"$here/.fetch.fpr"
    chmod 644 "$here/.fetch.fpr"
}

# User ids are anyone's text. gpg writes C0 controls, DEL, ':' and '\' as escapes; the escapes
# of the controls go, and so do invalid UTF-8, the C1 controls and the marks that reorder text.
clean() {
    # iconv exits 1 when it dropped something: old keys have Latin-1 names.
    { iconv -c -f UTF-8 -t UTF-8 || true; } | LC_ALL=C sed -E \
        -e 's/\\(x[01][0-9a-f]|x7f|[abfnrtv0])//g' \
        -e 's/[\x01-\x08\x0b-\x1f\x7f]//g' \
        -e 's/\xc2[\x80-\x9f]//g' \
        -e 's/\xe2\x80[\x8b-\x8f\xa8-\xae]|\xe2\x81[\xa6-\xa9]//g'
}

# table FILE: P:fpr:created:expires:validity, U:fpr:user id, S:fpr:subkey:created:expires:validity.
table() {
    gpg --batch --show-keys --with-colons "$1" 2>/dev/null >"$work/colons" || die "gpg cannot read $2"
    clean <"$work/colons" | awk -F: '
        $1 == "pub" || $1 == "sub" { kind = $1; info = $6 ":" $7 ":" $2 }
        $1 == "uid" { print "U:" p ":" $10 }
        $1 == "fpr" && kind == "pub" { p = $10; print "P:" p ":" info; kind = "" }
        $1 == "fpr" && kind == "sub" { print "S:" p ":" $10 ":" info; kind = "" }'
}

day() {
    if [[ $1 =~ ^[0-9]{1,11}$ ]]; then printf '%(%F)T' "$1"; else printf never; fi
}

# dates CREATED:EXPIRES:VALIDITY
dates() {
    local c e v
    IFS=: read -r c e v <<<"$1"
    printf 'created %s, expires %s%s' "$(day "$c")" "$(day "$e")" "$([[ $v != r ]] || echo ', revoked')"
}

# Both tables, every index starting with "old " or "new ": the life of a primary key (FPR) or a
# subkey (FPR/SUB), and per primary key its subkeys and user ids, one per line.
declare -A life subs ids
# load old|new TABLE
load() {
    local kind p rest at
    while IFS=: read -r kind p rest; do
        at="$1 $p"
        case $kind in
        P) life["$at"]=$rest ;;
        S)
            [[ -v life["$at/${rest%%:*}"] ]] || subs["$at"]+=${rest%%:*}$'\n'
            life["$at/${rest%%:*}"]=${rest#*:}
            ;;
        U)
            rest=${rest//'\x3a'/:}
            ids["$at"]+=${rest//'\x5c'/\\}$'\n'
            ;;
        esac
    done <"$2"
}

# whole "old|new FPR": everything a listing says about one primary key.
whole() {
    local s
    echo "    $(dates "${life["$1"]}")"
    while IFS= read -r s; do printf '    user id: %s\n' "$s"; done < <(printf %s "${ids["$1"]-}")
    while IFS= read -r s; do
        echo "    subkey $s, $(dates "${life["$1/$s"]}")"
    done < <(printf %s "${subs["$1"]-}")
}

# aged KEY WHAT: how the life of a key in both tables changed.
aged() {
    local e1 v1 e2 v2
    IFS=: read -r _ e1 v1 <<<"${life["old $1"]}"
    IFS=: read -r _ e2 v2 <<<"${life["new $1"]}"
    if [[ $v2 == r && $v1 != r ]]; then echo "    $2 is now REVOKED"; fi
    if [[ $v1 == r && $v2 != r ]]; then echo "    $2 is NO LONGER REVOKED"; fi
    if [[ $e1 != "$e2" ]]; then echo "    $2 now expires $(day "$e2"), was $(day "$e1")"; fi
}

# within FPR: what changed under a primary key that both tables hold.
within() {
    local s
    aged "$1" "the primary key"
    while IFS= read -r s; do
        if [[ -v life["old $1/$s"] ]]; then
            aged "$1/$s" "subkey $s"
        else
            echo "    subkey added: $s, $(dates "${life["new $1/$s"]}")"
        fi
    done < <(printf %s "${subs["new $1"]-}")
    while IFS= read -r s; do
        [[ -v life["new $1/$s"] ]] || echo "    subkey removed: $s, $(dates "${life["old $1/$s"]}")"
    done < <(printf %s "${subs["old $1"]-}")
    printf %s "${ids["old $1"]-}" | sort -u >"$work/ids.old"
    printf %s "${ids["new $1"]-}" | sort -u >"$work/ids.new"
    comm -13 "$work/ids.old" "$work/ids.new" | sed 's/^/    user id added: /'
    comm -23 "$work/ids.old" "$work/ids.new" | sed 's/^/    user id removed: /'
}

# primaries TABLE: its primary keys, sorted.
primaries() { sed -n 's/^P:\([^:]*\):.*/\1/p' "$1" | sort -u; }

report() {
    local p diff
    while IFS= read -r p; do
        if [[ ! -v life["old $p"] ]]; then
            echo "primary key added: $p"
            whole "new $p"
        else
            diff=$(within "$p")
            [[ -z $diff ]] || printf 'primary key %s\n%s\n' "$p" "$diff"
        fi
    done < <(primaries "$work/new")
    while IFS= read -r p; do
        [[ ! -v life["new $p"] ]] || continue
        echo "primary key removed: $p"
        whole "old $p"
    done < <(primaries "$work/old")
}

update() {
    local name=$1 answer='' changes
    url "$name" >/dev/null || die "$name does not come from one URL; --update takes: ${single[*]}"
    [[ -e $here/$name.gpg ]] || die "there is no $name.gpg yet: run fetch.sh without arguments"
    get "$name"
    if cmp -s "$work/$name.gpg" "$here/$name.gpg"; then
        echo "$name: nothing changed"
        return
    fi
    distinct "$work/$name.gpg" "what $(url "$name") serves"
    table "$here/$name.gpg" "the stored $name.gpg" >"$work/old"
    table "$work/$name.gpg" "what $(url "$name") serves" >"$work/new"
    [[ -s $work/new ]] || die "$(url "$name") serves no key"
    load old "$work/old"
    load new "$work/new"
    changes=$(report)
    printf '%s\n' "${changes:-$name: no key, subkey or user id changed, only signatures or other data}"
    if ! [[ -t 0 && -t 1 ]]; then
        echo "$name: not on a terminal, stored keyring kept"
        return
    fi
    read -rp "Replace $name.gpg and rewrite FINGERPRINTS? Only \"yes\" does: " answer || true
    if [[ $answer != yes ]]; then
        echo "$name: stored keyring kept"
        return
    fi
    # Both files are ready before either is replaced, so a failure leaves the old pair.
    fingerprints "$name"
    install -m644 "$work/$name.gpg" "$here/.fetch.gpg"
    mv -f "$here/.fetch.gpg" "$here/$name.gpg"
    mv -f "$here/.fetch.fpr" "$here/FINGERPRINTS"
    echo "$name: replaced. Run the tests, which hold keys/ and the catalog pins together."
}

case $#:${1-} in
0:) ;;
2:--update)
    update "$2"
    exit
    ;;
*) die "usage: fetch.sh [--update NAME]" ;;
esac

for name in "${single[@]}"; do
    get "$name"
    put "$name"
done

gpg --batch --auto-key-locate clear,wkd,nodefault --locate-keys torvalds@kernel.org gregkh@kernel.org alx@kernel.org jwboyer@kernel.org >/dev/null 2>&1
gpg --batch --export >"$work/kernel.raw"
binary kernel "$work/kernel.raw"
put kernel

fingerprints
mv -f "$here/.fetch.fpr" "$here/FINGERPRINTS"
