#!/usr/bin/env bash
# Publishes a tag's signed npm tree to the repository owner's Forgejo npm
# registry and, when NPM_TEST_REGISTRY names one, to the test registry users
# install from: the platform packages first, then the @vbcdx/keyhole meta
# package that depends on them.
#   ci/release-ci-publish.sh VERSION NPMDIR
#     env: NPM_PUBLISH_TOKEN; GITHUB_SERVER_URL (set by the runner) and
#     GITHUB_REPOSITORY_OWNER (passed by the publish step); optional
#     NPM_TEST_REGISTRY + NPM_TEST_REGISTRY_TOKEN
# The tokens are never written down: npm's config names the variables.
# The tree must verify under release/minisign.pub before anything is published.
set -euo pipefail

version=${1:?usage: ci/release-ci-publish.sh VERSION NPMDIR}
npm=${2:?usage: ci/release-ci-publish.sh VERSION NPMDIR}
fail() { echo "release-ci-publish: $*" >&2; exit 1; }

[ "${GITHUB_EVENT_NAME:-}" = push ] && [[ ${GITHUB_REF:-} == refs/tags/v* ]] \
  || fail "only a v* tag push is published (event ${GITHUB_EVENT_NAME:-none}, ref ${GITHUB_REF:-none})"
[ -n "${NPM_PUBLISH_TOKEN:-}" ] || fail "the NPM_PUBLISH_TOKEN secret is empty"
[ -s "$npm/@vbcdx/keyhole/checksums.json.minisig" ] || fail "the tree is not signed; nothing is published unsigned"
[ -s release/minisign.pub ] || fail "release/minisign.pub is missing"
# A signature file that exists is not a signature that verifies: the installer's own
# verifier checks the tree under the pinned key, before anything is published.
node ci/installer-verifier/verify.mjs "$npm" "$(sed -n 2p release/minisign.pub)" "$version" \
  || fail "the tree does not verify under release/minisign.pub (version $version)"
server=${GITHUB_SERVER_URL:?GITHUB_SERVER_URL is not set}
owner=${GITHUB_REPOSITORY_OWNER:-}
# Check in order, so each refusal names its own reason; together they accept
# exactly what ^[A-Za-z0-9][A-Za-z0-9._-]*$ accepts.
[ -n "$owner" ] || fail "GITHUB_REPOSITORY_OWNER is not set"
[[ $owner != *$'\n'* ]] || fail "GITHUB_REPOSITORY_OWNER must be a single line"
[ "$owner" != ".." ] || fail "GITHUB_REPOSITORY_OWNER must not be '..'"
[[ $owner != -* ]] || fail "GITHUB_REPOSITORY_OWNER must not start with '-'"
[[ $owner != .* ]] || fail "GITHUB_REPOSITORY_OWNER must not start with '.'"
[[ $owner =~ ^[A-Za-z0-9] ]] || fail "GITHUB_REPOSITORY_OWNER must start with a letter or digit"
[[ $owner != *[!A-Za-z0-9._-]* ]] || fail "GITHUB_REPOSITORY_OWNER may only contain letters, digits, '.', '_' and '-'"
registry="$server/api/packages/$owner/npm/"
# The test registry is checked before anything is published, so a bad setting publishes nothing.
# Its value is never printed: a URL can carry credentials.
test_registry=${NPM_TEST_REGISTRY:-}
if [ -n "$test_registry" ]; then
  [[ $test_registry == https://*/ ]] || fail "NPM_TEST_REGISTRY must be an https URL ending in /"
  authority=${test_registry#https://}; authority=${authority%%/*}
  [[ $authority != *@* ]] || fail "NPM_TEST_REGISTRY must not carry credentials in the URL"
  [ "$test_registry" != "$registry" ] || fail "NPM_TEST_REGISTRY is the Forgejo registry; it must be a different one"
  # A public registry is a release decision, never a test registry.
  case ${authority%%:*} in
    registry.npmjs.org|npm.pkg.github.com) fail "NPM_TEST_REGISTRY names a public registry; that is a release decision, not this variable";;
  esac
  [ -n "${NPM_TEST_REGISTRY_TOKEN:-}" ] || fail "NPM_TEST_REGISTRY is set but the NPM_TEST_REGISTRY_TOKEN secret is empty"
fi

conf=$(mktemp -d)
trap 'rm -rf "$conf"' EXIT
chmod 0700 "$conf"

# A pre-release must not become `latest`.
tag=latest
[[ $version == *-* ]] && tag=next

# A missing platform directory leaves the glob unexpanded: its package.json check fails.
dirs=("$npm"/@vbcdx/keyhole-*/ "$npm/@vbcdx/keyhole/")
for dir in "${dirs[@]}"; do
  [ -f "$dir/package.json" ] || fail "$dir has no package.json"
  [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$dir/package.json")" = "$version" ] \
    || fail "$dir is not version $version"
done

# The npm scope is @vbcdx, the keyhole packages' own scope, not read from the
# package name: the release tree (the @vbcdx/keyhole-* platform dirs above) is
# keyhole-specific, so a scope taken from package.json would still not make this
# script generic. A scope-generic publisher would be a separate change.
# publish_to URL TOKENVAR: npm takes a scoped package's registry from `@scope:registry` before
# `--registry`, and a project .npmrc in the working directory outranks --userconfig. So the scope is
# also given on the command line, which outranks every config file. The userconfig is per registry
# and holds only that registry's token; npm expands ${TOKENVAR} from the environment.
publish_to() {
  local to=$1 var=$2 published=0 dir rc
  rc="$conf/npmrc-$var"
  {
    printf '@vbcdx:registry=%s\n' "$to"
    printf '//%s:_authToken=${%s}\n' "${to#*://}" "$var"
  } > "$rc"
  for dir in "${dirs[@]}"; do
    npm publish "$dir" --registry "$to" "--@vbcdx:registry=$to" --userconfig "$rc" --tag "$tag"
    published=$((published + 1))
  done
  local host=${to#*://}
  echo "release-ci-publish: $published packages of $version published to ${host%%/*}"
}
publish_to "$registry" NPM_PUBLISH_TOKEN
if [ -n "$test_registry" ]; then
  publish_to "$test_registry" NPM_TEST_REGISTRY_TOKEN
else
  echo "release-ci-publish: NPM_TEST_REGISTRY is not set, so the test registry gets nothing"
fi
