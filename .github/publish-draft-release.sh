#!/usr/bin/env bash
# Publish dist/k7d-v*-x86_64-linux.tar.gz and dist/SHA256SUMS as a draft
# GitHub release. The tag and the title are the full commit SHA.
#
# Refuses the public org before any API call. Does not publish the
# draft, and does not take a repository name from anywhere but
# GITHUB_REPOSITORY after that refusal. A re-run uploads onto the same
# draft; a release that is not a draft is left untouched.
set -euo pipefail

unset GH_REPO

die() {
    echo "publish-draft-release: $*" >&2
    exit 1
}

repo="${GITHUB_REPOSITORY:-}"
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "refusing repository ${repo:-<unset>}"

owner="${repo%%/*}"
owner_lc="$(printf '%s' "$owner" | tr '[:upper:]' '[:lower:]')"
[[ "$owner_lc" != "katakate" ]] || die "refusing repository ${repo}"

[[ "${GITHUB_EVENT_NAME:-}" == "push" ]] || die "refusing event ${GITHUB_EVENT_NAME:-<unset>}"
[[ "${GITHUB_REF:-}" == "refs/heads/main" ]] || die "refusing ref ${GITHUB_REF:-<unset>}"

tag="${GITHUB_SHA:-}"
[[ "$tag" =~ ^[0-9a-f]{40}$ ]] || die "refusing release name ${tag:-<unset>}"

[[ -n "${GH_TOKEN:-}" ]] || die "GH_TOKEN is not set"
command -v gh >/dev/null 2>&1 || die "gh is not installed"

shopt -s nullglob
tarballs=(dist/k7d-v*-x86_64-linux.tar.gz)
[[ "${#tarballs[@]}" -eq 1 ]] || die "expected one release tarball, found ${#tarballs[@]}"
tarball="${tarballs[0]}"
base="$(basename "$tarball")"
[[ "$base" == k7d-v*-x86_64-linux.tar.gz ]] || die "release name does not match k7d-v*-x86_64-linux.tar.gz"
[[ -f dist/SHA256SUMS ]] || die "missing dist/SHA256SUMS"

(
    cd dist
    got="$(sha256sum "$base")"
    have="$(tr -d '\r' < SHA256SUMS)"
    [[ "$have" == "$got" ]] || die "SHA256SUMS is not sha256sum of ${base}"
    sha256sum -c SHA256SUMS >/dev/null
)

# Only now is the repository allowed to receive an API call.
export GH_REPO="$repo"

notes="$(mktemp)"
cleanup() {
    rm -f "$notes"
}
trap cleanup EXIT
printf 'Draft build of %s.\n' "$tag" > "$notes"

if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
    is_draft="$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)"
    [[ "$is_draft" == "true" ]] || die "release ${tag} exists and is not a draft"
    gh release upload "$tag" --repo "$repo" --clobber "$tarball" dist/SHA256SUMS
else
    gh release create "$tag" \
        --repo "$repo" \
        --draft \
        --title "$tag" \
        --target "$tag" \
        --notes-file "$notes" \
        "$tarball" dist/SHA256SUMS
fi

is_draft="$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)"
got_tag="$(gh release view "$tag" --repo "$repo" --json tagName --jq .tagName)"
got_name="$(gh release view "$tag" --repo "$repo" --json name --jq .name)"
url="$(gh release view "$tag" --repo "$repo" --json url --jq .url)"
assets="$(gh release view "$tag" --repo "$repo" --json assets --jq '.assets[].name')"

ok=1
[[ "$is_draft" == "true" ]] || ok=0
[[ "$got_tag" == "$tag" && "$got_name" == "$tag" ]] || ok=0
case "$url" in
    "https://github.com/${repo}/"*) ;;
    *) ok=0 ;;
esac
# Path segment, not a substring: the private owner contains this spelling.
case "$url" in
    https://github.com/Katakate/*|https://github.com/katakate/*) ok=0 ;;
esac
grep -qxF "$base" <<<"$assets" || ok=0
grep -qxF SHA256SUMS <<<"$assets" || ok=0

if [[ "$ok" -ne 1 ]]; then
    echo "publish-draft-release: draft ${tag} failed verification" >&2
    # The public org already returned above. This delete stays on the
    # repository just written, so a bad draft is not left behind.
    case "$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')" in
        katakate/*) die "refusing to delete a release on ${repo}" ;;
    esac
    gh release delete "$tag" --repo "$repo" --yes --cleanup-tag || true
    exit 1
fi

echo "draft release ${tag}"
