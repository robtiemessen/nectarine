#!/usr/bin/env bash
# Usage: prune-images.sh ghcr.io/OWNER/NAME TAG...
# Deletes every version of the package that the given tags do not use.
#
# A multi-platform tag points to an index, which points to one image per
# platform. GitHub lists those as separate, untagged versions, so "delete all
# untagged versions" would break the images. Hence the explicit keep list.
set -euo pipefail
image=$1
shift
path=${image#ghcr.io/}
api="/users/${path%%/*}/packages/container/${path#*/}/versions"

keep=$(mktemp)
for tag in "$@"; do
  docker buildx imagetools inspect "$image:$tag" --format '{{println .Manifest.Digest}}' >>"$keep"
  docker buildx imagetools inspect "$image:$tag" --raw | jq -er '.manifests[].digest' >>"$keep"
done
sed -i '/^$/d' "$keep"
if grep -vqE '^sha256:[0-9a-f]{64}$' "$keep"; then
  echo "unexpected digest, deleting nothing"
  cat "$keep"
  exit 1
fi

versions=$(gh api --paginate "$api?per_page=100" --jq '.[] | "\(.id) \(.name)"')
while read -r id digest; do
  if grep -qxF "$digest" "$keep"; then
    echo "keep   $digest"
  else
    echo "delete $digest"
    gh api --method DELETE "$api/$id"
  fi
done <<<"$versions"
