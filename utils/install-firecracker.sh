#!/usr/bin/env bash
# Install the pinned Firecracker + jailer from guest/fc/pins.env.
#
# Each version lives in /usr/local/lib/k7d/firecracker/<ver>/ with
# `firecracker`, `jailer` and `pins.env`. /usr/local/bin/firecracker and
# jailer stay as symlinks to the default (this pin). Older version
# directories are left in place.
#
# A node that still has the 0.11.0 names
# /usr/local/bin/firecracker-<ver> and jailer-<ver> is migrated: those
# files move into the version directory and pins.env is written from
# the bytes just moved. The pinned version is then installed from the
# upstream tarball, which replaces that directory when the digests differ.
#
# Idempotent: a node that already has the pinned binaries with matching
# digests, and both symlinks pointing at them, exits 0 without
# downloading anything. Migration of any leftover 0.11.0 names still runs.
#
# Usage (as root):
#   bash utils/install-firecracker.sh
#   bash utils/install-firecracker.sh --firecracker <ver>
#   bash utils/install-firecracker.sh --firecracker-from <dir>
#
# --firecracker installs one older version listed in guest/fc/fc-known.env
# and does not move the default symlink. --firecracker-from does that
# from a local directory. Both are handed to packaging/install.sh.
#
# The integration suite calls the same install through
# common::ensure_firecracker_installed().
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${1:-}" == "--firecracker" || "${1:-}" == "--firecracker-from" ]]; then
    exec bash "${REPO_ROOT}/packaging/install.sh" "$@"
fi
PINS="${REPO_ROOT}/guest/fc/pins.env"
BIN_DIR="/usr/local/bin"
LIB_ROOT="/usr/local/lib/k7d/firecracker"
CACHE="/var/cache/k7d-firecracker"

die() { echo "install-firecracker: $*" >&2; exit 1; }

[[ -f "${PINS}" ]] || die "missing pin file ${PINS}"
# shellcheck source=/dev/null
source "${PINS}"
for var in FIRECRACKER_VERSION FIRECRACKER_RELEASE_URL FIRECRACKER_TGZ_SHA256 \
           FIRECRACKER_SHA256 JAILER_SHA256; do
    [[ -n "${!var:-}" ]] || die "${PINS} does not set ${var}"
done

[[ "$(id -u)" -eq 0 ]] || die "must run as root (installs into ${LIB_ROOT})"
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"
command -v tar >/dev/null || die "tar is required"

digest() { sha256sum "$1" | cut -d' ' -f1; }

# Move /usr/local/bin/firecracker-<ver> and jailer-<ver> (regular files,
# the 0.11.0 layout) into the version directory. A directory that
# already holds the same bytes loses the legacy names. A directory that
# holds different bytes is a conflict and stops the install.
migrate_legacy() {
    shopt -s nullglob
    local legacy ver jail_legacy dest
    for legacy in "${BIN_DIR}"/firecracker-v*; do
        [[ -f "${legacy}" && ! -L "${legacy}" ]] || continue
        ver="${legacy##*/firecracker-}"
        jail_legacy="${BIN_DIR}/jailer-${ver}"
        [[ -f "${jail_legacy}" && ! -L "${jail_legacy}" ]] \
            || die "legacy ${legacy} has no regular file ${jail_legacy}"
        dest="${LIB_ROOT}/${ver}"
        mkdir -p "${dest}"
        if [[ -f "${dest}/firecracker" && -f "${dest}/jailer" ]]; then
            if [[ "$(digest "${legacy}")" == "$(digest "${dest}/firecracker")" \
               && "$(digest "${jail_legacy}")" == "$(digest "${dest}/jailer")" ]]; then
                rm -f "${legacy}" "${jail_legacy}"
                continue
            fi
            die "legacy ${legacy} and ${dest} both exist and differ"
        fi
        install -m 755 "${legacy}" "${dest}/firecracker"
        install -m 755 "${jail_legacy}" "${dest}/jailer"
        cat > "${dest}/pins.env" <<EOF
FIRECRACKER_VERSION=${ver}
FIRECRACKER_SHA256=$(digest "${dest}/firecracker")
JAILER_SHA256=$(digest "${dest}/jailer")
EOF
        rm -f "${legacy}" "${jail_legacy}"
        echo "install-firecracker: migrated ${ver} to ${dest}"
    done
}

link_default() {
    local dest="$1"
    ln -sfn "${dest}/firecracker" "${BIN_DIR}/firecracker"
    ln -sfn "${dest}/jailer" "${BIN_DIR}/jailer"
}

write_pinned_pins() {
    local dest="$1"
    cat > "${dest}/pins.env" <<EOF
FIRECRACKER_VERSION=${FIRECRACKER_VERSION}
FIRECRACKER_SHA256=${FIRECRACKER_SHA256}
JAILER_SHA256=${JAILER_SHA256}
EOF
}

migrate_legacy

DEST="${LIB_ROOT}/${FIRECRACKER_VERSION}"
if [[ -x "${DEST}/firecracker" && -x "${DEST}/jailer" \
      && "$(digest "${DEST}/firecracker")" == "${FIRECRACKER_SHA256}" \
      && "$(digest "${DEST}/jailer")" == "${JAILER_SHA256}" \
      && "$(readlink -f "${BIN_DIR}/firecracker" 2>/dev/null)" == "${DEST}/firecracker" \
      && "$(readlink -f "${BIN_DIR}/jailer" 2>/dev/null)" == "${DEST}/jailer" ]]; then
    echo "install-firecracker: already ${FIRECRACKER_VERSION} at ${DEST}"
    exit 0
fi

mkdir -p "${CACHE}"
tgz="${CACHE}/firecracker-${FIRECRACKER_VERSION}-x86_64.tgz"
if [[ -f "${tgz}" && "$(digest "${tgz}")" != "${FIRECRACKER_TGZ_SHA256}" ]]; then
    echo "install-firecracker: cached tarball digest is stale, refetching"
    rm -f "${tgz}"
fi
if [[ ! -f "${tgz}" ]]; then
    echo "install-firecracker: downloading ${FIRECRACKER_RELEASE_URL}"
    curl -fsSL -o "${tgz}.part" "${FIRECRACKER_RELEASE_URL}"
    mv "${tgz}.part" "${tgz}"
fi
got="$(digest "${tgz}")"
[[ "${got}" == "${FIRECRACKER_TGZ_SHA256}" ]] \
    || die "tarball sha256 ${got}, pinned ${FIRECRACKER_TGZ_SHA256}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
rel="release-${FIRECRACKER_VERSION}-x86_64"
tar -xzf "${tgz}" -C "${work}" \
    "${rel}/firecracker-${FIRECRACKER_VERSION}-x86_64" \
    "${rel}/jailer-${FIRECRACKER_VERSION}-x86_64"

install_one() {
    local src="$1" dst="$2" want="$3"
    local got
    got="$(digest "${src}")"
    [[ "${got}" == "${want}" ]] || die "$(basename "${dst}") sha256 ${got}, pinned ${want}"
    # Install via a temp name + rename: a live jailer/Firecracker has
    # the current file open, and overwriting in place is ETXTBSY.
    install -m 755 "${src}" "${dst}.new"
    mv -f "${dst}.new" "${dst}"
}

mkdir -p "${DEST}"
install_one "${work}/${rel}/firecracker-${FIRECRACKER_VERSION}-x86_64" \
            "${DEST}/firecracker" "${FIRECRACKER_SHA256}"
install_one "${work}/${rel}/jailer-${FIRECRACKER_VERSION}-x86_64" \
            "${DEST}/jailer" "${JAILER_SHA256}"
write_pinned_pins "${DEST}"
link_default "${DEST}"

reported="$("${DEST}/firecracker" --version | head -1)"
[[ "${reported}" == *"${FIRECRACKER_VERSION#v}"* ]] \
    || die "installed binary reports ${reported}, want ${FIRECRACKER_VERSION}"
echo "install-firecracker: ${FIRECRACKER_VERSION} at ${DEST} (${reported})"
