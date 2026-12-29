#!/usr/bin/env bash
# Build a minimal guest kernel for k7d.
# Must run on a Linux x86 host (not macOS).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL_VERSION="6.12.10"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"
# Line from https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
# The pin stays 6.12.10. Linux 6.12.112 walks virtio-mmio queues in
# setup order; k7d does not patch that. A cold snapshot does not
# inject TRANSPORT_RESET into a source that keeps running. See
# CHALLENGES.md #337.
KERNEL_TARBALL_SHA256="4a516e5ed748537a73cb42ec47fbbeb6df8b1298e8892c29c0e91de79095b297"
BUILD_DIR="${SCRIPT_DIR}/linux-${KERNEL_VERSION}"
CONFIG_FILE="${SCRIPT_DIR}/config-minimal"
DRIFT_FILE="${SCRIPT_DIR}/config-drift-allowed"

for f in "$CONFIG_FILE" "$DRIFT_FILE"; do
    [[ -f "$f" ]] || {
        echo "Missing $f" >&2
        exit 1
    }
done

# `make olddefconfig` answers the requests it can and drops the rest
# without a word — an option whose dependency is unmet reads exactly
# like an option nobody asked for. That silence once shipped a guest
# whose nf_tables had no address families at all (CONFIG_NF_TABLES_INET
# depends on IPV6, which was off then), and the only symptom was nested
# dockerd dying on "TABLE_ADD failed (Not supported): table nat" weeks
# later. So: compare what kconfig answered against what config-minimal
# asked for, and refuse to build anything else. Symbols kconfig will
# never answer as asked are listed, with a reason each, in
# config-drift-allowed.
assert_config_survived() {
    local answered="$1"
    local sym want got drifted=0

    while IFS= read -r line; do
        if [[ "$line" =~ ^(CONFIG_[A-Za-z0-9_]+)=(.*)$ ]]; then
            sym="${BASH_REMATCH[1]}"
            want="${BASH_REMATCH[2]}"
        elif [[ "$line" =~ ^#[[:space:]](CONFIG_[A-Za-z0-9_]+)[[:space:]]is[[:space:]]not[[:space:]]set$ ]]; then
            sym="${BASH_REMATCH[1]}"
            want=""
        else
            continue
        fi
        grep -qE "^${sym}([[:space:]]|$)" "$DRIFT_FILE" && continue

        # A symbol kconfig turned off is absent from the answer, not
        # written out as "is not set", so a missing line reads as off.
        got="$(sed -n "s/^${sym}=//p" "$answered")"
        [[ "$got" == "$want" ]] && continue

        ((drifted == 0)) && echo "==> kconfig did not honour config-minimal:" >&2
        printf '      %-38s asked %-12s got %s\n' \
            "$sym" "${want:-off}" "${got:-off}" >&2
        drifted=$((drifted + 1))
    done <"$CONFIG_FILE"

    ((drifted == 0)) && return 0

    cat >&2 <<EOF

$drifted option(s) did not survive 'make olddefconfig'. A guest built
from this config would not be the guest config-minimal describes.
Satisfy the dependency kconfig is missing, ask for the value it
enforces, or — if it is one kconfig will never honour — record it in
$(basename "$DRIFT_FILE") with the reason.
EOF
    exit 1
}

if [[ ! -d "$BUILD_DIR" ]]; then
    echo "==> Downloading Linux ${KERNEL_VERSION}"
    tarball="${SCRIPT_DIR}/linux-${KERNEL_VERSION}.tar.xz"
    curl -fSL -o "$tarball" "$KERNEL_URL"
    got="$(sha256sum "$tarball" | awk '{print $1}')"
    if [[ "$got" != "$KERNEL_TARBALL_SHA256" ]]; then
        echo "kernel tarball sha256 mismatch: got $got want $KERNEL_TARBALL_SHA256" >&2
        rm -f "$tarball"
        exit 1
    fi
    tar -xJf "$tarball" -C "$SCRIPT_DIR"
    rm -f "$tarball"
fi

# CONFIG_DEBUG_INFO_BTF is gated on `PAHOLE_VERSION >= 116`, and
# PAHOLE_VERSION comes from scripts/pahole-version.sh, which prints 0
# when pahole is not installed. So a node without the `dwarves` package
# does not fail the build — kconfig just drops BTF, the guest boots
# fine, and Cilium is the thing that discovers /sys/kernel/btf/vmlinux
# is missing, three increments later. Check it here instead, using the
# tree's own version script so the floor cannot drift from Kconfig's.
echo "==> Checking pahole (BTF generation)"
PAHOLE_MIN_VERSION=116
command -v "${PAHOLE:-pahole}" >/dev/null 2>&1 || {
    cat >&2 <<EOF
pahole not found. CONFIG_DEBUG_INFO_BTF would be silently dropped and
the guest would ship without /sys/kernel/btf/vmlinux, which Cilium
(CO-RE) hard-requires. Install it:  apt-get install -y dwarves
EOF
    exit 1
}
pahole_version="$("$BUILD_DIR/scripts/pahole-version.sh" "${PAHOLE:-pahole}")"
((pahole_version >= PAHOLE_MIN_VERSION)) || {
    echo "pahole version $pahole_version is below the $PAHOLE_MIN_VERSION" \
        "CONFIG_DEBUG_INFO_BTF requires ($(pahole --version))" >&2
    exit 1
}
echo "    pahole version $pahole_version (>= $PAHOLE_MIN_VERSION)"

echo "==> Applying haltpoll warm-pool patches"
python3 - "$BUILD_DIR/drivers/cpuidle/governors/haltpoll.c" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
t = p.read_text()
orig = t
if "dev->poll_limit_ns = 0;" in t:
    t = t.replace(
        "\tdev->poll_limit_ns = 0;",
        "\t/* k7d: seed the configured window; vanilla starts at 0. */\n"
        "\tdev->poll_limit_ns = guest_halt_poll_ns;",
        1,
    )
t = t.replace(
    "\t\t*stop_tick = false;\n\t\t/* Otherwise, poll again */",
    "\t\t/* Otherwise, poll again. k7d: leave stop_tick true — poll uses\n"
    "\t\t * local_clock, not the scheduler tick. */",
    1,
)
t = t.replace(
    "\t*stop_tick = false;\n\t/* Last state was halt: poll */",
    "\t/* Last state was halt: poll. k7d: leave stop_tick true. */",
    1,
)
if "dev->poll_limit_ns = guest_halt_poll_ns" not in t:
    sys.exit("haltpoll seed did not take")
select = t.split("haltpoll_select", 1)[1].split("haltpoll_reflect", 1)[0]
if select.count("*stop_tick = false;") != 1:
    sys.exit(f"haltpoll_select stop_tick=false count={select.count('*stop_tick = false;')} want 1 (latency_req==0 only)")
if t != orig:
    p.write_text(t)
    print("    patched", p)
else:
    print("    already applied")
PY

echo "==> Applying minimal config"
cp "$CONFIG_FILE" "${BUILD_DIR}/.config"
cd "$BUILD_DIR"
make olddefconfig

echo "==> Checking the config kconfig answered against the one we asked for"
assert_config_survived "${BUILD_DIR}/.config"

echo "==> Building vmlinux"
# HOSTCFLAGS reaches tools/bpf/resolve_btfids' bundled libbpf, which is
# built -Werror. glibc >= 2.42 in C23 mode makes strchr/strstr return
# `const char *` for a const argument, and 6.12's libbpf assigns that
# to `char *` — a hard error on gcc 15 / Ubuntu 26.04 hosts, a no-op on
# gcc 13 / 24.04. Only the host-side BTF tool is affected, not vmlinux.
make -j"$(nproc)" HOSTCFLAGS="-Wno-error=discarded-qualifiers" vmlinux

cp vmlinux "$SCRIPT_DIR/vmlinux"
strip --strip-all "$SCRIPT_DIR/vmlinux" 2>/dev/null || true

# The strip above is best-effort on purpose (binutils is noisy about
# vmlinux), so its exit code proves nothing — assert the two properties
# the shipped image must have instead. `.BTF` is what CO-RE consumers
# read back as /sys/kernel/btf/vmlinux; whether `--strip-all` keeps it
# depends on the section being SHF_ALLOC in this layout, which is not
# something to reason about across kernel versions. And `.debug_info`
# absent is what keeps the DWARF this config now generates (a ~1 GB
# intermediate vmlinux) out of a guest image that boots in ~230 ms.
echo "==> Checking the shipped vmlinux sections"
sections="$(readelf -S "$SCRIPT_DIR/vmlinux")"
grep -q '\.BTF\b' <<<"$sections" || {
    cat >&2 <<EOF
The stripped vmlinux has no .BTF section, so the guest will have no
/sys/kernel/btf/vmlinux and Cilium (CO-RE) cannot load. Either BTF was
never generated (check CONFIG_DEBUG_INFO_BTF survived olddefconfig) or
strip ate it — in the latter case use
  strip --strip-all --keep-section=.BTF
above.
EOF
    exit 1
}
if grep -q '\.debug_info' <<<"$sections"; then
    echo "strip left DWARF in the shipped vmlinux ($(du -h "$SCRIPT_DIR/vmlinux" |
        cut -f1)); the guest image would carry the whole debug build" >&2
    exit 1
fi
echo "==> Guest kernel built: ${SCRIPT_DIR}/vmlinux ($(du -h "$SCRIPT_DIR/vmlinux" | cut -f1))"
