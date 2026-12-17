#!/usr/bin/env bash
set -euo pipefail

release_tag="${1:-}"
if [[ -z "$release_tag" ]] || ! git check-ref-format "refs/tags/$release_tag"; then
  printf 'Supply a valid Git release tag (got %q).\n' "$release_tag" >&2
  exit 1
fi

if ! git fetch --no-tags origin "refs/tags/$release_tag"; then
  printf 'Cannot fetch release tag %q from origin. Check that the tag was pushed.\n' "$release_tag" >&2
  exit 1
fi

revision="$(git rev-parse HEAD)"
if ! tagged_revision="$(git rev-parse --verify 'FETCH_HEAD^{commit}' 2>/dev/null)"; then
  printf 'Release tag %q must point to a commit.\n' "$release_tag" >&2
  exit 1
fi
if [[ "$tagged_revision" != "$revision" ]]; then
  printf 'Release tag %q points to %s. The checked-out commit is %s.\n' \
    "$release_tag" "$tagged_revision" "$revision" >&2
  exit 1
fi

printf '%s\n' "$release_tag"
