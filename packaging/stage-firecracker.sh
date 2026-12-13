#!/usr/bin/env bash
# Put the pinned Firecracker and jailer, and a copy of guest/fc/pins.env,
# into a release directory. The checksums in the tarball are that pin
# file. The binaries are copied only after their digests match it.
set -euo pipefail

dest="${1:?release directory}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="${repo}/guest/fc/pins.env"

die() { echo "stage-firecracker: $*" >&2; exit 1; }
digest() { sha256sum "$1" | awk '{print $1}'; }

[[ -f "${pins}" ]] || die "missing ${pins}"
# shellcheck source=/dev/null
source "${pins}"
for var in FIRECRACKER_VERSION FIRECRACKER_SHA256 JAILER_SHA256; do
    [[ -n "${!var:-}" ]] || die "${pins} does not set ${var}"
done

fc_src="/usr/local/bin/firecracker-${FIRECRACKER_VERSION}"
jail_src="/usr/local/bin/jailer-${FIRECRACKER_VERSION}"
if [[ ! -x "${fc_src}" || ! -x "${jail_src}" \
    || "$(digest "${fc_src}")" != "${FIRECRACKER_SHA256}" \
    || "$(digest "${jail_src}")" != "${JAILER_SHA256}" ]]; then
    bash "${repo}/utils/install-firecracker.sh"
fi
[[ "$(digest "${fc_src}")" == "${FIRECRACKER_SHA256}" ]] \
    || die "firecracker sha256 is not ${pins}"
[[ "$(digest "${jail_src}")" == "${JAILER_SHA256}" ]] \
    || die "jailer sha256 is not ${pins}"

install -d "${dest}"
install -m 755 "${fc_src}" "${dest}/firecracker-${FIRECRACKER_VERSION}"
install -m 755 "${jail_src}" "${dest}/jailer-${FIRECRACKER_VERSION}"
install -m 644 "${pins}" "${dest}/fc-pins.env"
