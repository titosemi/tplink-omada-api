#!/bin/sh
set -eu
umask 077

: "${GITHUB_MIRROR_KEY:?}"
: "${GITHUB_MIRROR_KNOWN_HOSTS:?}"
test "$(git rev-parse HEAD)" = "$CI_COMMIT_SHA"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
printf '%s\n' "$GITHUB_MIRROR_KEY" > "$scratch/identity"
printf '%s\n' "$GITHUB_MIRROR_KNOWN_HOSTS" > "$scratch/known_hosts"
unset GITHUB_MIRROR_KEY GITHUB_MIRROR_KNOWN_HOSTS
export GIT_SSH_COMMAND="ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$scratch/known_hosts -i $scratch/identity"
git push git@github.com:titosemi/tplink-omada-api.git "$CI_COMMIT_SHA:refs/heads/gitea-mirror"
