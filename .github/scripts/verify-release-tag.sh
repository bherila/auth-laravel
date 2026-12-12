#!/usr/bin/env bash
# Read-only check. Run from a full checkout of main, including annotated tags.
set -euo pipefail

[[ $GITHUB_REF_NAME =~ ^v[0-9]+\.[0-9]+\.[0-9]+([+-][a-zA-Z0-9.-]+)?$ ]]
ref="refs/tags/$GITHUB_REF_NAME"
tag=$(git rev-parse --verify "$ref^{tag}")
[[ $(git rev-parse --verify "$ref") == "$tag" ]]
[[ $(git rev-parse --verify "$ref^{commit}") == "$GITHUB_SHA" ]]
git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main
repo="repos/$GITHUB_REPOSITORY/git"
[[ $(gh api "$repo/ref/tags/$GITHUB_REF_NAME" --jq '.object.sha') == "$tag" ]]
gh api "$repo/tags/$tag" | jq -e --arg name "$GITHUB_REF_NAME" --arg commit "$GITHUB_SHA" '
  .verification.verified == true and .tag == $name and
  .object.type == "commit" and .object.sha == $commit' >/dev/null

# Trust only the package maintainer's published signing keys. No ambient keyring.
export GNUPGHOME
GNUPGHOME=$(mktemp -d)
trap 'rm -rf -- "$GNUPGHOME"' EXIT
case "$(git cat-file tag "$tag" | grep '^-----BEGIN .*SIGNATURE-----$')" in
  '-----BEGIN SSH SIGNATURE-----')
    gh api --paginate users/bherila/ssh_signing_keys --jq '.[] | "bherila " + .key' > "$GNUPGHOME/signers"
    git -c gpg.ssh.allowedSignersFile="$GNUPGHOME/signers" verify-tag "$tag"
    ;;
  '-----BEGIN PGP SIGNATURE-----')
    gh api --paginate users/bherila/gpg_keys --jq '.[] | select(.revoked == false) | .raw_key' |
      gpg --batch --quiet --import
    git verify-tag "$tag"
    ;;
  *) exit 1 ;;
esac
printf 'tag=%s\n' "$tag" >> "$GITHUB_OUTPUT"
