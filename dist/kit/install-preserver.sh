#!/bin/sh
# Installs preserver from the release in kit/preserver/release: every file is copied into a
# private run directory and checked against the kit's SHA256SUMS there, then the release's own
# install.sh installs from that directory (it checks the release's SHA256SUMS again).
# Run it as: sh kit/scripts/install-preserver.sh
set -eu
# shellcheck source=common.sh
. "$(dirname -- "$0")/common.sh"

a=$(host_arch) || exit 1
rel=preserver/release
[ -f "$kit/$rel/preserver-$a-unknown-linux-musl" ] ||
	die "the kit has no preserver release for $a (no release yet when the kit was built?); kit/preserver/host may hold this host's own build"
[ -f "$kit/$rel/preserver-install.tar.gz" ] || die "the kit has no preserver-install.tar.gz"
command -v bash >/dev/null 2>&1 || die "bash is not installed; the release's install.sh needs it"

rundir
mkdir -- "$run/release"
for f in "$kit/$rel"/*; do
	[ -f "$f" ] || continue
	fetch "$rel/${f##*/}" "$run/release/${f##*/}" || exit 1
done
if [ -f "$run/release/SHA256SUMS.mldsa65" ]; then
	echo "the release's SHA256SUMS signature (ML-DSA-65) was checked by preserver when it built this kit; KIT.toml records it"
fi
tar -xzf "$run/release/preserver-install.tar.gz" -C "$run/release"
(cd -- "$run/release" && bash ./install.sh "$run/release")
