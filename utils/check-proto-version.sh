#!/bin/bash
# Fail when the committed k7d-proto wire shape changed and neither
# protocol version moved.
#
# The plan job passes the last tag reachable from HEAD, not the
# previous commit. A final tag freezes the protocol it carries. A
# pre-release of a version that has no final tag does not: 0.12.0 is
# unreleased, v0.12.0-rc2 already speaks control protocol 4, and a
# wire change folded into that protocol stays on 4. v0.11.0-rc1 is
# control protocol 3, which a protocol-4 daemon still accepts.
#
# A version changes only when a wire type changes. The shape file is
# fixtures/wire-shape.txt, refreshed by the k7d-proto test when
# K7D_UPDATE_PROTO=1. Introducing the crate (no version.rs on the base)
# is the bump.
#
# Usage: utils/check-proto-version.sh <base-sha>
# An empty base, or the all-zero push sentinel, skips the check.

set -euo pipefail

base="${1:-}"
if [[ -z "$base" || "$base" == "0000000000000000000000000000000000000000" ]]; then
  echo "check-proto-version: no base commit; nothing to compare"
  exit 0
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  git fetch --no-tags origin "$base"
fi

shape="crates/k7d-proto/fixtures/wire-shape.txt"
ver="crates/k7d-proto/src/version.rs"
if ! git cat-file -e "$base:$ver" 2>/dev/null; then
  # The crate may have been added earlier in this same pull request.
  # Compare later commits to that introduction so a follow-up that
  # changes the wire shape still has to move a version.
  first="$(git log --diff-filter=A --format=%H "${base}..HEAD" -- "$ver" | tail -n 1)"
  head_sha="$(git rev-parse HEAD)"
  if [[ -z "$first" || "$first" == "$head_sha" ]]; then
    echo "check-proto-version: $ver is new relative to the base; introducing the crate is the version bump"
    exit 0
  fi
  echo "check-proto-version: $ver was added in $first; comparing later commits to that"
  base="$first"
fi
if git diff --quiet "$base" HEAD -- "$shape"; then
  echo "check-proto-version: wire shape unchanged"
  exit 0
fi

# True when every tag on rev is a pre-release (vX.Y.Z-suffix) and no
# final tag vX.Y.Z exists. A bare commit, an unknown tag, or a final
# tag is not this case: those still require a protocol bump.
unreleased_prerelease() {
  local rev="$1" tags tag ver
  tags="$(git tag --points-at "$rev")"
  [[ -n "$tags" ]] || return 1
  while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    if [[ ! "$tag" =~ ^v([0-9]+([.][0-9]+)*)- ]]; then
      return 1
    fi
    ver="${BASH_REMATCH[1]}"
    if git rev-parse -q --verify "refs/tags/v${ver}" >/dev/null; then
      return 1
    fi
  done <<< "$tags"
  return 0
}

const_of() {
  local rev="$1" name="$2"
  git show "$rev:$ver" | sed -n "s/^pub const ${name}: u32 = \\([0-9][0-9]*\\);/\\1/p"
}
old_c="$(const_of "$base" CONTROL_PROTO_VERSION)"
new_c="$(const_of HEAD CONTROL_PROTO_VERSION)"
old_a="$(const_of "$base" AGENT_PROTO_VERSION)"
new_a="$(const_of HEAD AGENT_PROTO_VERSION)"
if [[ -z "$old_c" || -z "$new_c" || -z "$old_a" || -z "$new_a" ]]; then
  echo "check-proto-version: could not read CONTROL_PROTO_VERSION and AGENT_PROTO_VERSION" >&2
  exit 1
fi
if [[ "$old_c" == "$new_c" && "$old_a" == "$new_a" ]]; then
  if unreleased_prerelease "$base"; then
    echo "check-proto-version: shape changed and the protocol stays control ${new_c} (agent ${new_a}); the base tag is a pre-release of an unreleased version"
    exit 0
  fi
  echo "check-proto-version: $shape changed but CONTROL_PROTO_VERSION ($new_c) and AGENT_PROTO_VERSION ($new_a) did not." >&2
  echo "A protocol version changes only when a wire type changes. Bump the constant for the type that changed, then refresh the shape file." >&2
  exit 1
fi
echo "check-proto-version: shape changed and a version moved (control ${old_c} -> ${new_c}, agent ${old_a} -> ${new_a})"
