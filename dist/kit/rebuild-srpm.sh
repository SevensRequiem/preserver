#!/bin/sh
# Rebuilds a Fedora source package from the repos on this drive, without a network. The source
# rpm comes from the drive's Fedora source repo and must be signed by a key in
# kit/offline/keys/fedora.gpg. With mock installed it builds in a mock chroot whose only repos are
# the drive's, with gpgcheck on; joining the mock group takes one pkexec or sudo prompt, after
# asking. Without mock: dnf builddep once as root, then rpmbuild --rebuild as you.
# Run it as: sh kit/scripts/rebuild-srpm.sh NAME
set -eu
export LC_ALL=C

# The root half, run once through pkexec or sudo with the arguments the user half built, each
# checked again here: "mock-group USER" or "builddep SRPM RELEASE UPDATES KEY".
if [ "${1:-}" = --as-root ]; then
	shift
	fail() {
		printf '%s\n' "$*" >&2
		exit 1
	}
	check() {
		case $1 in
		file:///*) ;;
		*) fail "refused URL: $1" ;;
		esac
		case ${1#file://} in
		*[!A-Za-z0-9%/._~-]*) fail "refused URL: $1" ;;
		esac
	}
	case ${1:-} in
	mock-group)
		[ $# -eq 2 ] || fail "usage: --as-root mock-group USER"
		case $2 in
		'' | -* | *[!A-Za-z0-9._-]*) fail "refused user name: $2" ;;
		esac
		id -u -- "$2" >/dev/null 2>&1 || fail "there is no user $2"
		exec usermod -aG mock -- "$2"
		;;
	builddep)
		[ $# -eq 5 ] || fail "usage: --as-root builddep SRPM RELEASE UPDATES KEY"
		case $2 in
		*[[:cntrl:]]*) fail "refused source rpm: $2" ;;
		/*.src.rpm) ;;
		*) fail "refused source rpm: $2" ;;
		esac
		[ -f "$2" ] || fail "$2 is not a file"
		check "$3"
		[ -z "$4" ] || check "$4"
		check "$5"
		srpm=$2 updates=$4 key=$5
		# No repo files and ids no other kit script defines, each named; why: at repo() below.
		set -- --setopt=reposdir=/dev/null --repofrompath="preserver-rebuild,$3" \
			--setopt=preserver-rebuild.gpgcheck=1 --setopt="preserver-rebuild.gpgkey=$key" --repo=preserver-rebuild
		if [ -n "$updates" ]; then
			set -- "$@" --repofrompath="preserver-rebuild-updates,$updates" --setopt=preserver-rebuild-updates.gpgcheck=1 \
				--setopt="preserver-rebuild-updates.gpgkey=$key" --repo=preserver-rebuild-updates
		fi
		exec dnf -y "$@" builddep "$srpm"
		;;
	*) fail "usage: --as-root mock-group|builddep" ;;
	esac
fi

# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

[ $# -eq 1 ] || {
	echo "usage: sh $0 NAME" >&2
	exit 2
}
name=$1
# A package name: it goes into dnf's arguments, file names and messages.
case $name in
'' | [!A-Za-z0-9]* | *[!A-Za-z0-9._+-]*) die "'$name' is not a package name: letters, digits and . _ + - only, starting with a letter or digit" ;;
esac
[ "${#name}" -le 200 ] || die "'$name' is too long for a package name"
[ "$(id -u)" != 0 ] || die "run this as your user, not as root: it asks for root itself where it needs it"

on_drive
host_fedora
if ! fedora_repo "$ver" "$arch"; then
	[ -z "$have" ] || die "this machine is Fedora $ver $arch; the drive has only $have"
	die "this machine is Fedora $ver $arch; the drive has no Fedora repo (the public set repo-fedora) yet"
fi
src=$fed/releases/$ver/Everything/source/tree
src_updates=$fed/updates/$ver/Everything/source/tree
[ -f "$src/repodata/repomd.xml" ] ||
	die "the drive has no Fedora $ver source repo ($src); the catalog's repo-fedora set mirrors it (tree releases/$ver/Everything/source/tree): run 'preserver public repo-fedora' with a network"
[ -f "$src_updates/repodata/repomd.xml" ] || src_updates=
for c in dnf rpm rpmkeys; do
	command -v "$c" >/dev/null 2>&1 || die "$c is missing: is this Fedora?"
done

rundir
case $run in
*[[:cntrl:]]*) die "the run directory's path holds a control character; refused" ;;
esac
fetch offline/keys/fedora.gpg "$run/fedora.gpg" || exit 1
release_url=$(url "$release")
updates_url=
if [ -n "$updates" ]; then updates_url=$(url "$updates"); fi
key_url=$(url "$run/fedora.gpg")

# repo ID URL: dnf options for one of the drive's repos, gpgcheck on, enabled by its exact id.
# Both dnf runs set reposdir=/dev/null: the host's repo files take no part, so offline-dnf.sh's
# preserver-offline repos (perhaps another drive or an old mount path) are never read, and an id
# they define cannot clash with one given here, which dnf refuses.
repo() {
	printf '%s\n' "--repofrompath=$1,$2" "--setopt=$1.gpgcheck=1" "--setopt=$1.gpgkey=$key_url" "--repo=$1"
}
# download HOW: dnf download into $run/srpm from the drive's repos only, as this user.
download() {
	# shellcheck disable=SC2046 # repo prints one option per line, none with blanks (url encodes them)
	dnf -q --setopt=reposdir=/dev/null --setopt=cachedir="$run/cache" $(repo preserver-src "$(url "$src")") \
		$(if [ -n "$src_updates" ]; then repo preserver-src-updates "$(url "$src_updates")"; fi) \
		$(repo preserver-bin "$release_url") \
		$(if [ -n "$updates_url" ]; then repo preserver-bin-updates "$updates_url"; fi) \
		download "$1" --destdir="$run/srpm" "$name" >>"$run/dnf.log" 2>&1 || :
}
mkdir -- "$run/srpm"
# NAME may be a binary package (its source rpm is taken) or a source package.
download --source
set -- "$run"/srpm/*.src.rpm
if [ ! -f "$1" ]; then
	download --arch=src
	set -- "$run"/srpm/*.src.rpm
fi
[ -f "$1" ] || die "the drive's Fedora $ver repos have no package or source package named $name; dnf said:
$(tail -n 5 -- "$run/dnf.log")"
[ $# -eq 1 ] || die "dnf downloaded more than one source rpm for $name: $*"
srpm=$1
mkdir -- "$run/db" "$run/ks"
rpmkeys --dbpath "$run/db" --define "_keyringpath $run/ks" --import "$run/fedora.gpg" ||
	die "rpmkeys could not import the kit's Fedora keys"
case $(rpmkeys --dbpath "$run/db" --define "_keyringpath $run/ks" --checksig -- "$srpm") in
*': digests signatures OK') ;;
*) die "${srpm##*/} is not signed by a Fedora key in kit/offline/keys/fedora.gpg; refused" ;;
esac
echo "${srpm##*/}: signed by a Fedora key"

out=$HOME/rpmbuild/preserver/$name
user=$(id -un)

# mock_cfg: a mock config whose only repos are the drive's, with gpgcheck on everywhere and the
# host's dnf installing into the chroot (no bootstrap chroot or image, which would need a network).
# Every URL is percent-encoded (url), so nothing in it can end the Python string.
mock_cfg() {
	cat <<EOF
# Written by the preserver kit (sh kit/scripts/rebuild-srpm.sh): the drive's Fedora repos only.
config_opts['root'] = 'preserver-fedora-$ver-$arch'
config_opts['description'] = 'Fedora $ver $arch from the preserver drive'
config_opts['target_arch'] = '$arch'
config_opts['legal_host_arches'] = ('$arch',)
config_opts['releasever'] = '$ver'
config_opts['dist'] = 'fc$ver'
config_opts['chroot_setup_cmd'] = 'install @buildsys-build'
config_opts['package_manager'] = 'dnf5'
config_opts['use_bootstrap'] = False
config_opts['use_bootstrap_image'] = False
config_opts['rpmbuild_networking'] = False
config_opts['dnf.conf'] = """
[main]
keepcache=1
reposdir=/dev/null
gpgcheck=1
repo_gpgcheck=0
assumeyes=1
best=1
install_weak_deps=0
metadata_expire=0
skip_if_unavailable=False
protected_packages=

[preserver-offline]
name=Fedora $ver release, from the preserver drive
baseurl=$release_url
enabled=1
gpgcheck=1
gpgkey=$key_url
EOF
	if [ -n "$updates_url" ]; then
		cat <<EOF

[preserver-offline-updates]
name=Fedora $ver updates, from the preserver drive
baseurl=$updates_url
enabled=1
gpgcheck=1
gpgkey=$key_url
EOF
	fi
	cat <<'EOF'
"""
config_opts['dnf5.conf'] = config_opts['dnf.conf']
EOF
}

mock=
if command -v mock >/dev/null 2>&1; then
	mock=1
	case " $(id -nG) " in
	*' mock '*) ;;
	*)
		case " $(id -nG -- "$user") " in
		*' mock '*) die "$user is in the mock group, but this session started before that: log out and in again, then run this again" ;;
		esac
		cat <<EOF
mock builds in a clean chroot, but only members of the mock group may run it, and members can
get root through mock. Add $user to the mock group now (one password prompt)? Without it the
package is built with rpmbuild instead. [y/N]
EOF
		IFS= read -r answer || answer=
		case $answer in
		y | Y | yes | Yes | YES)
			as_root rebuild-srpm.sh "add $user to the mock group" mock-group "$user" ||
				die "adding $user to the mock group failed"
			echo "Added $user to the mock group. It takes effect at the next login: log out and in again, then run this again."
			exit 0
			;;
		*) mock= ;;
		esac
		;;
	esac
fi

mkdir -p -- "$out"
if [ -n "$mock" ]; then
	mock_cfg >"$run/preserver-offline.cfg"
	echo "building ${srpm##*/} with mock, from the drive's repos only"
	mock -r "$run/preserver-offline.cfg" --resultdir "$out" --rebuild "$srpm" ||
		die "mock failed; its logs are in $out"
else
	command -v rpmbuild >/dev/null 2>&1 || die "neither mock nor rpmbuild is installed. Install one from this drive (sh kit/scripts/offline-dnf.sh first):
  sudo dnf --repo='preserver-offline*' install mock
  sudo dnf --repo='preserver-offline*' install rpm-build"
	as_root rebuild-srpm.sh "install the build dependencies of ${srpm##*/} with dnf builddep" \
		builddep "$srpm" "$release_url" "$updates_url" "$key_url" ||
		die "dnf builddep could not install the build dependencies from the drive"
	echo "building ${srpm##*/} with rpmbuild"
	rpmbuild --define "_topdir $run/top" --rebuild "$srpm" || die "rpmbuild failed"
	found=
	for f in "$run"/top/RPMS/*/*.rpm; do
		[ -f "$f" ] || continue
		cp -- "$f" "$out/"
		found=1
	done
	[ -n "$found" ] || die "rpmbuild made no packages"
fi
echo "The rebuilt packages are in $out"
