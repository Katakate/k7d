#!/usr/bin/env bash
# Install or check the Firecracker and jailer shipped in a release tarball.
#
# The checksums are guest/fc/pins.env, copied into the tarball as
# fc-pins.env. make release verifies the bytes against that file before
# it packs them, and this script verifies them again before install.
#
# The installed layout is /usr/local/lib/k7d/firecracker/<ver>/{firecracker,
# jailer,pins.env}. /usr/local/bin/firecracker and jailer are symlinks to
# that version. Versions already installed stay. 0.11.0's
# /usr/local/bin/firecracker-<ver> and jailer-<ver> regular files are
# moved into their version directory.
#
#   install-firecracker-release.sh install <release-dir>
#   install-firecracker-release.sh check <--with-crio|--with-k3s> <release-dir>
#   install-firecracker-release.sh known-install <fc-known.env> <ver>
#   install-firecracker-release.sh known-from <fc-known.env> <dir>
#
# known-install downloads one version listed in fc-known.env and puts it
# in the version directory. known-from does the same from a local
# directory whose file digests match exactly one listed version. Neither
# moves /usr/local/bin/firecracker. K7D_FC_VERSIONS_DIR overrides the
# version root (tests). A version already there with the same digests
# is left alone, including a REVOKED line in its pins.env.
set -euo pipefail

mode="${1:?install, check, known-install, or known-from}"
work=""
trap '[[ -n "${work}" ]] && rm -rf "${work}"' EXIT
die() {
    [[ -n "${work}" ]] && rm -rf "${work}"
    echo "install-firecracker-release: $*" >&2
    exit 1
}

digest() { sha256sum "$1" | awk '{print $1}'; }

BIN_DIR="/usr/local/bin"
LIB_ROOT="${K7D_FC_VERSIONS_DIR:-/usr/local/lib/k7d/firecracker}"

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
    DEST="${LIB_ROOT}/${FIRECRACKER_VERSION}"
}

check_bytes() {
    local path="$1" want="$2" label="$3"
    [[ -f "${path}" ]] || die "${label} is missing (${path})"
    local got
    got="$(digest "${path}")"
    [[ "${got}" == "${want}" ]] || die "${label} sha256 ${got}, pin ${want}"
}

# 0.11.0 installed versioned names next to the symlinks. Move a regular
# file pair into the version directory. pins.env is the computed digest
# of those bytes; the pinned install overwrites its own directory after.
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
        echo "==> migrated Firecracker ${ver} to ${dest}"
    done
}

# Five fields: version url tarball_sha256 firecracker_sha256 jailer_sha256.
# A version that is not in the file is refused.
known_lookup() {
    local file="$1" ver="$2" line
    [[ -f "${file}" ]] || die "missing ${file}"
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in
            ''|'#'*) continue ;;
        esac
        # shellcheck disable=SC2086
        set -- ${line}
        if [[ "$1" == "${ver}" ]]; then
            [[ $# -eq 5 ]] || die "${file}: ${ver} must have 5 fields"
            K_URL="$2"
            K_TGZ="$3"
            K_FC="$4"
            K_JAIL="$5"
            return 0
        fi
    done < "${file}"
    die "Firecracker ${ver} is not listed in ${file}"
}

install_known_pair() {
    local ver="$1" fc_src="$2" jail_src="$3"
    local dest="${LIB_ROOT}/${ver}" reported
    check_bytes "${fc_src}" "${K_FC}" "firecracker ${ver}"
    check_bytes "${jail_src}" "${K_JAIL}" "jailer ${ver}"
    if [[ -f "${dest}/firecracker" && -f "${dest}/jailer" \
          && "$(digest "${dest}/firecracker")" == "${K_FC}" \
          && "$(digest "${dest}/jailer")" == "${K_JAIL}" ]]; then
        echo "install-firecracker-release: ${ver} already at ${dest} (default unchanged)"
        return 0
    fi
    if [[ -e "${dest}/firecracker" || -e "${dest}/jailer" ]]; then
        die "${dest} exists and its digests do not match fc-known.env"
    fi
    install -d "${dest}"
    install -m 755 "${fc_src}" "${dest}/firecracker.new"
    mv -f "${dest}/firecracker.new" "${dest}/firecracker"
    install -m 755 "${jail_src}" "${dest}/jailer.new"
    mv -f "${dest}/jailer.new" "${dest}/jailer"
    cat > "${dest}/pins.env" <<EOF
FIRECRACKER_VERSION=${ver}
FIRECRACKER_SHA256=${K_FC}
JAILER_SHA256=${K_JAIL}
EOF
    reported="$("${dest}/firecracker" --version | head -1)"
    [[ "${reported}" == *"${ver#v}"* ]] \
        || die "installed binary reports ${reported}, want ${ver}"
    echo "install-firecracker-release: installed ${ver} at ${dest} (default unchanged)"
}

known_install() {
    local file="$1" ver="$2" cache tgz rel
    [[ "$(id -u)" -eq 0 ]] || die "must run as root"
    known_lookup "${file}" "${ver}"
    cache="${K7D_FC_CACHE:-/var/cache/k7d-firecracker}"
    mkdir -p "${cache}"
    tgz="${cache}/firecracker-${ver}-x86_64.tgz"
    if [[ -f "${tgz}" && "$(digest "${tgz}")" != "${K_TGZ}" ]]; then
        rm -f "${tgz}"
    fi
    if [[ ! -f "${tgz}" ]]; then
        command -v curl >/dev/null || die "curl is required"
        echo "install-firecracker-release: downloading ${K_URL}"
        curl -fsSL --retry 3 -o "${tgz}.part" "${K_URL}"
        mv "${tgz}.part" "${tgz}"
    fi
    check_bytes "${tgz}" "${K_TGZ}" "tarball ${ver}"
    work="$(mktemp -d)"
    rel="release-${ver}-x86_64"
    tar -xzf "${tgz}" -C "${work}" \
        "${rel}/firecracker-${ver}-x86_64" \
        "${rel}/jailer-${ver}-x86_64"
    install_known_pair "${ver}" \
        "${work}/${rel}/firecracker-${ver}-x86_64" \
        "${work}/${rel}/jailer-${ver}-x86_64"
    rm -rf "${work}"
    work=""
}

known_from() {
    local file="$1" dir="$2" path sha line
    local -a shas=()
    local -a paths=()
    local fc_path jail_path match_ver match_fc match_jail matches i
    [[ "$(id -u)" -eq 0 ]] || die "must run as root"
    [[ -d "${dir}" ]] || die "not a directory: ${dir}"
    [[ -f "${file}" ]] || die "missing ${file}"
    while IFS= read -r path; do
        sha="$(digest "${path}")"
        shas+=("${sha}")
        paths+=("${path}")
    done < <(find "${dir}" -maxdepth 2 -type f)
    match_ver=""
    matches=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in
            ''|'#'*) continue ;;
        esac
        # shellcheck disable=SC2086
        set -- ${line}
        [[ $# -eq 5 ]] || die "${file}: a line must have 5 fields"
        fc_path=""
        jail_path=""
        for i in "${!shas[@]}"; do
            if [[ "${shas[$i]}" == "$4" ]]; then fc_path="${paths[$i]}"; fi
            if [[ "${shas[$i]}" == "$5" ]]; then jail_path="${paths[$i]}"; fi
        done
        if [[ -n "${fc_path}" && -n "${jail_path}" ]]; then
            matches=$((matches + 1))
            match_ver="$1"
            match_fc="${fc_path}"
            match_jail="${jail_path}"
            K_FC="$4"
            K_JAIL="$5"
        fi
    done < "${file}"
    [[ "${matches}" -eq 1 ]] \
        || die "files in ${dir} match ${matches} versions in ${file}; want exactly one"
    install_known_pair "${match_ver}" "${match_fc}" "${match_jail}"
}

case "${mode}" in
install)
    dir="${2:?release directory}"
    load_pins "${dir}"
    check_bytes "${dir}/${FC_NAME}" "${FIRECRACKER_SHA256}" "firecracker"
    check_bytes "${dir}/${JAILER_NAME}" "${JAILER_SHA256}" "jailer"
    migrate_legacy
    echo "==> installing Firecracker ${FIRECRACKER_VERSION} to ${DEST}"
    install -d "${DEST}"
    install -m 755 "${dir}/${FC_NAME}" "${DEST}/firecracker.new"
    mv -f "${DEST}/firecracker.new" "${DEST}/firecracker"
    install -m 755 "${dir}/${JAILER_NAME}" "${DEST}/jailer.new"
    mv -f "${DEST}/jailer.new" "${DEST}/jailer"
    cat > "${DEST}/pins.env" <<EOF
FIRECRACKER_VERSION=${FIRECRACKER_VERSION}
FIRECRACKER_SHA256=${FIRECRACKER_SHA256}
JAILER_SHA256=${JAILER_SHA256}
EOF
    ln -sfn "${DEST}/firecracker" "${BIN_DIR}/firecracker"
    ln -sfn "${DEST}/jailer" "${BIN_DIR}/jailer"
    ;;
check)
    flag="${2:?--with-crio or --with-k3s}"
    dir="${3:?release directory}"
    load_pins "${dir}"
    for path in \
        "${DEST}/firecracker" \
        "${DEST}/jailer" \
        "${BIN_DIR}/firecracker" \
        "${BIN_DIR}/jailer"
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
    if [[ "$(readlink -f "${BIN_DIR}/firecracker")" != "${DEST}/firecracker" ]]; then
        echo "${flag}: ${BIN_DIR}/firecracker does not point at ${DEST}/firecracker" >&2
        exit 1
    fi
    if [[ "$(readlink -f "${BIN_DIR}/jailer")" != "${DEST}/jailer" ]]; then
        echo "${flag}: ${BIN_DIR}/jailer does not point at ${DEST}/jailer" >&2
        exit 1
    fi
    got="$(digest "${DEST}/firecracker")"
    if [[ "${got}" != "${FIRECRACKER_SHA256}" ]]; then
        echo "${flag}: ${DEST}/firecracker sha256 ${got}, pin ${FIRECRACKER_SHA256}" >&2
        exit 1
    fi
    got="$(digest "${DEST}/jailer")"
    if [[ "${got}" != "${JAILER_SHA256}" ]]; then
        echo "${flag}: ${DEST}/jailer sha256 ${got}, pin ${JAILER_SHA256}" >&2
        exit 1
    fi
    ;;
known-install)
    known_install "${2:?fc-known.env}" "${3:?version}"
    ;;
known-from)
    known_from "${2:?fc-known.env}" "${3:?directory}"
    ;;
*)
    die "unknown mode ${mode} (install, check, known-install, known-from)"
    ;;
esac
