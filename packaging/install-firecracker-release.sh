#!/usr/bin/env bash
# Install or check the Firecracker and jailer shipped in a release tarball.
#
# The checksums are guest/fc/pins.env, copied into the tarball as
# fc-pins.env. make release verifies the bytes against that file before
# it packs them, and this script verifies them again before install.
#
#   install-firecracker-release.sh install <release-dir>
#   install-firecracker-release.sh check <--with-crio|--with-k3s> <release-dir>
set -euo pipefail

mode="${1:?install or check}"
die() { echo "install-firecracker-release: $*" >&2; exit 1; }

digest() { sha256sum "$1" | awk '{print $1}'; }

load_pins() {
    local dir="$1"
    PINS="${dir}/fc-pins.env"
    [[ -f "${PINS}" ]] || die "missing ${PINS}"
    # shellcheck source=/dev/null
    source "${PINS}"
    local var
    for var in FIRECRACKER_VERSION FIRECRACKER_SHA256 JAILER_SHA256; do
        [[ -n "${!var:-}" ]] || die "${PINS} does not set ${var}"
    done
    FC_NAME="firecracker-${FIRECRACKER_VERSION}"
    JAILER_NAME="jailer-${FIRECRACKER_VERSION}"
    FC_BIN_DIR="/usr/local/bin"
}

check_bytes() {
    local path="$1" want="$2" label="$3"
    [[ -f "${path}" ]] || die "${label} is missing (${path})"
    local got
    got="$(digest "${path}")"
    [[ "${got}" == "${want}" ]] || die "${label} sha256 ${got}, pin ${want}"
}

case "${mode}" in
install)
    dir="${2:?release directory}"
    load_pins "${dir}"
    check_bytes "${dir}/${FC_NAME}" "${FIRECRACKER_SHA256}" "firecracker"
    check_bytes "${dir}/${JAILER_NAME}" "${JAILER_SHA256}" "jailer"
    echo "==> installing Firecracker ${FIRECRACKER_VERSION} to ${FC_BIN_DIR}"
    install -d "${FC_BIN_DIR}"
    # Temp name + rename: a running jailer has the current file open.
    install -m 755 "${dir}/${FC_NAME}" "${FC_BIN_DIR}/${FC_NAME}.new"
    mv -f "${FC_BIN_DIR}/${FC_NAME}.new" "${FC_BIN_DIR}/${FC_NAME}"
    install -m 755 "${dir}/${JAILER_NAME}" "${FC_BIN_DIR}/${JAILER_NAME}.new"
    mv -f "${FC_BIN_DIR}/${JAILER_NAME}.new" "${FC_BIN_DIR}/${JAILER_NAME}"
    ln -sfn "${FC_BIN_DIR}/${FC_NAME}" "${FC_BIN_DIR}/firecracker"
    ln -sfn "${FC_BIN_DIR}/${JAILER_NAME}" "${FC_BIN_DIR}/jailer"
    ;;
check)
    flag="${2:?--with-crio or --with-k3s}"
    dir="${3:?release directory}"
    load_pins "${dir}"
    for path in \
        "${FC_BIN_DIR}/${FC_NAME}" \
        "${FC_BIN_DIR}/${JAILER_NAME}" \
        "${FC_BIN_DIR}/firecracker" \
        "${FC_BIN_DIR}/jailer"
    do
        if [[ ! -e "${path}" ]]; then
            echo "${flag}: ${path} does not exist" >&2
            exit 1
        fi
        if [[ ! -x "${path}" ]]; then
            echo "${flag}: ${path} is not executable" >&2
            exit 1
        fi
    done
    got="$(digest "${FC_BIN_DIR}/${FC_NAME}")"
    if [[ "${got}" != "${FIRECRACKER_SHA256}" ]]; then
        echo "${flag}: ${FC_BIN_DIR}/${FC_NAME} sha256 ${got}, pin ${FIRECRACKER_SHA256}" >&2
        exit 1
    fi
    got="$(digest "${FC_BIN_DIR}/${JAILER_NAME}")"
    if [[ "${got}" != "${JAILER_SHA256}" ]]; then
        echo "${flag}: ${FC_BIN_DIR}/${JAILER_NAME} sha256 ${got}, pin ${JAILER_SHA256}" >&2
        exit 1
    fi
    ;;
*)
    die "unknown mode ${mode} (install or check)"
    ;;
esac
