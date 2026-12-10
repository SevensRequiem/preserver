# Sourced by the toolchain recipes after common.sh: the drive's newest toolchains set, its files
# copied into the run directory and checked against that version's SHA256SUMS, and an install
# prefix under the user's home that appears only once it is complete. Each recipe is named after
# its source in the toolchains set (catalog.toml) and finds its files under <version>/<name>/.
# shellcheck shell=sh disable=SC2034,SC2154 # set here and read by the recipes; kit and run come from common.sh

recipe=${0##*/}
recipe=${recipe%.sh}
prefix=
no_canary=
while [ $# -gt 0 ]; do
	case $1 in
	--prefix)
		[ $# -ge 2 ] || die "--prefix needs a directory"
		prefix=$2
		shift
		;;
	--no-canary)
		[ -n "${canary:-}" ] || die "usage: sh $0 [--prefix DIR]"
		no_canary=1
		;;
	*) die "usage: sh $0 [--prefix DIR]${canary:+ [--no-canary]}" ;;
	esac
	shift
done
[ "$(id -u)" != 0 ] || die "the recipes do not run as root: run this as the user who will use the toolchain"
case $prefix in
'' | /*) ;;
*) die "--prefix must be an absolute path" ;;
esac

# q TEXT: TEXT single-quoted for sh, for the lines printed to paste.
q() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# toolchain: sets $dir to the drive's newest toolchains version, $version to this recipe's source
# version in its SET.toml, and $prefix (unless --prefix gave one) to ~/.local/opt/NAME-VERSION.
# Only a kit at <drive>/preserver/kit runs: a set beside a kit extracted anywhere else (/tmp, say)
# is whatever someone put there, and its SHA256SUMS would vouch for itself.
toolchain() {
	on_drive
	sets=$archive/public/toolchains
	dir=
	for f in "$sets"/*/SET.toml; do
		if [ -f "$f" ]; then dir=${f%/SET.toml}; fi
	done
	[ -n "$dir" ] || die "the drive has no toolchains set ($sets); 'preserver public toolchains' fetches it on a machine with a network"
	# SET.toml is read only once it matches its version's sums.
	sw=$(listed SET.toml "$dir/SHA256SUMS")
	sg=$(sha256sum <"$dir/SET.toml")
	[ -n "$sw" ] && [ "${sg%% *}" = "$sw" ] ||
		die "$dir/SET.toml does not match its SHA256SUMS, refused (damaged or altered drive)"
	version=$(awk -v s="$recipe" '
		/^\[/ { in_src = ($0 == "[[source]]"); hit = 0; next }
		in_src && $0 == "name = \"" s "\"" { hit = 1 }
		in_src && hit && /^version = "/ { v = substr($0, 12); sub(/"$/, "", v); print v; exit }
	' "$dir/SET.toml")
	[ -n "$version" ] || die "the drive's toolchains set ${dir##*/} has no $recipe: it was copied without it or fetched before it was in the catalog; 'preserver public toolchains' fetches it on a machine with a network"
	case $version in
	-* | *[!A-Za-z0-9._+-]*) die "the toolchains set gives $recipe the version '$version'; refused" ;;
	esac
	num=${version#go}
	num=${num#v}
	[ -n "$prefix" ] || prefix=$HOME/.local/opt/$recipe-$num
	case $prefix in
	/*/*) ;;
	*) die "refused prefix: $prefix" ;;
	esac
	case $prefix in
	*[[:cntrl:]]*) die "the prefix holds a control character; refused" ;;
	esac
	prefix=${prefix%/}
	stamp="recipe $recipe $version"
}

# installed: whether $prefix already holds this recipe's install of $version; refuses a prefix
# that holds anything else.
installed() {
	[ -e "$prefix" ] || [ -L "$prefix" ] || return 1
	if [ -f "$prefix/.preserver-recipe" ] && [ "$(head -n 1 -- "$prefix/.preserver-recipe")" = "$stamp" ]; then
		echo "$recipe $version is already installed in $prefix"
		return 0
	fi
	die "$prefix exists and is not this recipe's install of $recipe $version: remove it or choose another --prefix"
}

# take NAME...: copies the first NAME the set lists under $recipe/ into the run directory,
# checked against the set's SHA256SUMS; sets $file and $tarball.
take() {
	file=
	for n in "$@"; do
		if [ -n "$(listed "$recipe/$n" "$dir/SHA256SUMS")" ]; then
			file=$n
			break
		fi
	done
	[ -n "$file" ] || die "the drive's toolchains set ${dir##*/} has no $recipe $version file for this machine (looked for: $*)"
	rundir
	echo "checking $recipe/$file against the set's SHA256SUMS"
	fetch "$recipe/$file" "$run/$file" "$dir" || exit 1
	tarball=$run/$file
}

# top TARBALL: the one directory every member of TARBALL sits in; refuses absolute names, ..
# and members outside it.
top() {
	tar -tf "$1" | awk '
		{ n = $0; sub(/^(\.\/)+/, "", n) }
		n == "" { next }
		n ~ /^\// || n ~ /(^|\/)\.\.(\/|$)/ { bad = 1; exit }
		{ d = n; sub(/\/.*/, "", d) }
		t == "" { t = d }
		d != t { bad = 1; exit }
		END { if (bad || t == "") exit 1; print t }
	' || die "${1##*/} holds names outside one top directory; refused"
}

# stage: a fresh directory beside $prefix, so the finished tree is renamed into place; common.sh
# removes it on exit.
stage() {
	parent=${prefix%/*}
	mkdir -p -- "$parent"
	tmp=$(mktemp -d "$parent/.${prefix##*/}.XXXXXX")
}

# place DIR: stamps the finished tree DIR and renames it to $prefix.
place() {
	{
		echo "$stamp"
		echo "from $file, checked against public/toolchains/${dir##*/}/SHA256SUMS"
	} >"$1/.preserver-recipe"
	[ ! -e "$prefix" ] || die "$prefix appeared while installing; left alone"
	mv -- "$1" "$prefix"
}

# jobs: parallel make jobs, 90% of the cores so the machine stays usable.
jobs() {
	n=$(nproc 2>/dev/null) || n=1
	n=$((n * 9 / 10))
	[ "$n" -ge 1 ] || n=1
	echo "$n"
}

# path_line BINDIR: says where the toolchain is and how to put it on PATH.
path_line() {
	cat <<EOF
$recipe $version is in $prefix. To use it, add its bin directory to PATH, for example in
~/.profile:
  export PATH=$(q "$1"):"\$PATH"
EOF
}
