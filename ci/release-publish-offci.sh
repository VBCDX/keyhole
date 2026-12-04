#!/usr/bin/env bash
# Publishes a signed, pre-packed npm tree off CI: the bytes the release key signed,
# never a repack, so Forgejo and the test registry serve the same dist.integrity and
# the public step later publishes those same files.
#   ci/release-publish-offci.sh [--token-file FILE] VERSION TREE
#     env: NPM_PUBLISH_REGISTRY (the Forgejo npm registry URL: required)
#          NPM_PUBLISH_TOKEN (unless --token-file names a 0600 file)
#          optional NPM_TEST_REGISTRY + NPM_TEST_REGISTRY_TOKEN
# TREE holds one .tgz per package and the signed checksums.json(.minisig); the run
# leaves SHA512SUMS there, npm's dist.integrity per package, for the public step.
# Run it inside the clean checkout of the release tag's commit: it gates the checkout
# with ci/release-tag.sh, and refuses a tree whose binaries are not that build's.
set -euo pipefail

usage() { echo "usage: ci/release-publish-offci.sh [--token-file FILE] VERSION TREE" >&2; exit 2; }
fail() { echo "release-publish-offci: $*" >&2; exit 1; }

token_file=
while [ $# -gt 0 ]; do
  case $1 in
    --token-file) [ $# -ge 2 ] || usage; token_file=$2; shift 2;;
    -*) usage;;
    *) break;;
  esac
done
[ $# -eq 2 ] || usage
version=$1
tree=$2

# The tree is resolved against where the caller stands, before the cd: a path given from
# a subdirectory must not turn into "is not a directory" once the checkout has changed dir.
case $tree in
  /*) ;;
  *) tree=$PWD/$tree;;
esac
checkout=$(git rev-parse --show-toplevel) || fail "not inside the checkout you packed the tree in"
cd "$checkout"
[ -x ci/release-tag.sh ] || fail "$checkout is not the keyhole checkout (ci/release-tag.sh is missing)"

# The checkout must be the release tag's commit: the same gate CI runs, then a clean
# tree. Anything else and the bytes published would not be the tagged commit's.
[ -z "$(git status --porcelain)" ] \
  || fail "the checkout has uncommitted or untracked changes; the tree must be the release tag's commit"
gate=$(ci/release-tag.sh "v$version" "$(git rev-parse HEAD)") \
  || fail "the checkout is not the release tag's commit: release-tag refused v$version"
[ "$gate" = "$version" ] || fail "release-tag reported $gate for v$version"

[ -d "$tree" ] || fail "$tree is not a directory"
[ -f "$tree/checksums.json" ] && [ -f "$tree/checksums.json.minisig" ] \
  || fail "the tree is not signed; nothing is published unsigned"
[ -s dist/SHA256SUMS ] || fail "dist/SHA256SUMS is missing; pack the tree in this checkout first"

conf=$(mktemp -d)
trap 'rm -rf "$conf"' EXIT
chmod 0700 "$conf"
root=$conf/root
mkdir -p "$root"

shopt -s nullglob
tgzs=("$tree"/*.tgz)
shopt -u nullglob
[ ${#tgzs[@]} -gt 0 ] || fail "$tree holds no .tgz; pack the tree first"

# A .tgz is what it says it is inside: the name and version come from its package.json,
# never from its file name.
meta=
platforms=()
platform_names=()
declare -A tgz_of
declare -A manifest_of
manifests=0
for tgz in "${tgzs[@]}"; do
  base=$(basename "$tgz")
  tar -xzOf "$tgz" package/package.json > "$conf/package.json" 2> "$conf/tar.err" \
    || fail "$base is not a package: no package/package.json"
  namever=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["name"], d["version"])' "$conf/package.json") \
    || fail "$base is not a package: package/package.json has no name and version"
  name=${namever%% *}
  tgz_version=${namever##* }
  [ "$tgz_version" = "$version" ] || fail "$base is not version $version (its package.json says $tgz_version)"
  case $name in
    "@vbcdx/keyhole") [ -z "$meta" ] || fail "the tree has two @vbcdx/keyhole meta packages"; meta=$tgz;;
    "@vbcdx/keyhole-"*) platforms+=("$tgz"); platform_names+=("$name");;
    *) fail "$base is $name, not a @vbcdx/keyhole package";;
  esac
  tgz_of["$name"]=$tgz
  manifest_of["$tgz"]=$conf/manifest.$manifests.json
  cp "$conf/package.json" "${manifest_of[$tgz]}"
  manifests=$((manifests + 1))
done
[ -n "$meta" ] || fail "the tree has no @vbcdx/keyhole meta package"

# checksums.json names the platform packages: the tree must hold exactly those.
start=$conf/expected
python3 - "$tree/checksums.json" > "$start" <<'PY' || fail "the tree's checksums.json is not readable"
import json, sys
d = json.load(open(sys.argv[1]))
print("\n".join(sorted({k.split("/bin/")[0] for k in d["files"]})))
PY
mapfile -t expected < "$start"
[ ${#expected[@]} -gt 0 ] || fail "the tree's checksums.json lists no package"
found=$(printf '%s\n' "${platform_names[@]}" | sort)
[ "$found" = "$(printf '%s\n' "${expected[@]}" | sort)" ] \
  || fail "the tree's platform packages are $(echo "$found"), checksums.json names $(echo "${expected[*]}")"

# Before any digest is taken or registry named: each .tgz's member list is exactly the
# files the tree declares, and its package.json carries no field that runs code at a
# consumer's install time. A tarball published verbatim is what npm installs, so a
# manifest with `scripts` or `bin`, or a member the tree never declared, is refused here.
# The same check runs on the CI path; both share ci/release-assert-package.sh.
for tgz in "${tgzs[@]}"; do
  base=$(basename "$tgz")
  tar -tzf "$tgz" > "$conf/members"
  kind=platform
  if [ "$tgz" = "$meta" ]; then kind=meta; fi
  ci/release-assert-package.sh --kind "$kind" --version "$version" \
    --manifest "${manifest_of[$tgz]}" --members "$conf/members" --form tar \
    --platforms "$start" \
    || fail "$base is not the package the tree declares"
done

# Each platform .tgz must carry the binary dist/SHA256SUMS was written for: the pack
# step checked the tree against that file, so this ties the .tgz back to this build.
dist_sha=$(awk 'NF >= 2 { f = $2; sub(/^.*\//, "", f); if (f == "keyhole") print $1 }' dist/SHA256SUMS)
[ -n "$dist_sha" ] || fail "dist/SHA256SUMS names no keyhole binary"
for i in "${!platforms[@]}"; do
  tgz=${platforms[i]}
  name=${platform_names[i]}
  rel=${name#@vbcdx/}
  mkdir -p "$root/@vbcdx/$rel/bin"
  tar -xzOf "$tgz" package/bin/keyhole > "$root/@vbcdx/$rel/bin/keyhole" 2> "$conf/tar.err" \
    || fail "$(basename "$tgz") has no package/bin/keyhole"
  got=$(sha256sum "$root/@vbcdx/$rel/bin/keyhole" | cut -d' ' -f1)
  [ "$got" = "$dist_sha" ] \
    || fail "$(basename "$tgz") carries a keyhole binary that is not this build's (dist/SHA256SUMS says $dist_sha, the .tgz has $got)"
done

# The meta package must carry the very signed files this tree holds: checksums.json and
# its checksums.json.minisig, both byte-identical. The installer checks the signature
# inside the meta too, so a meta packed from another signing run must never publish.
tar -xzOf "$meta" package/checksums.json > "$conf/meta-checksums.json" 2> "$conf/tar.err" \
  || fail "the meta package does not carry checksums.json"
cmp -s "$conf/meta-checksums.json" "$tree/checksums.json" \
  || fail "the meta package does not carry the tree's signed checksums.json"
tar -xzOf "$meta" package/checksums.json.minisig > "$conf/meta-checksums.json.minisig" 2> "$conf/tar.err" \
  || fail "the meta package does not carry checksums.json.minisig"
cmp -s "$conf/meta-checksums.json.minisig" "$tree/checksums.json.minisig" \
  || fail "the meta package does not carry the tree's checksums.json.minisig"

# The signature must be the installer's contract, under the pinned key, before any
# registry is contacted: a tree swapped after signing is refused here.
cp "$tree/checksums.json" "$tree/checksums.json.minisig" "$root/"
key=$(sed -n 2p release/minisign.pub)
[ -n "$key" ] || fail "release/minisign.pub has no public key line"
node ci/installer-verifier/verify.mjs "$root" "$key" "$version" \
  || fail "the tree does not verify under release/minisign.pub (version $version)"

registry=${NPM_PUBLISH_REGISTRY:-}
[ -n "$registry" ] || fail "NPM_PUBLISH_REGISTRY is not set"
[[ $registry == https://*/ ]] || fail "NPM_PUBLISH_REGISTRY must be an https URL ending in /"
authority=${registry#https://}
authority=${authority%%/*}
[[ $authority != *@* ]] || fail "NPM_PUBLISH_REGISTRY must not carry credentials in the URL"
case ${authority%%:*} in
  registry.npmjs.org|npm.pkg.github.com) fail "NPM_PUBLISH_REGISTRY names a public registry; the public step is a release decision, not this script";;
esac

test_registry=${NPM_TEST_REGISTRY:-}
if [ -n "$test_registry" ]; then
  [[ $test_registry == https://*/ ]] || fail "NPM_TEST_REGISTRY must be an https URL ending in /"
  authority=${test_registry#https://}
  authority=${authority%%/*}
  [[ $authority != *@* ]] || fail "NPM_TEST_REGISTRY must not carry credentials in the URL"
  [ "$test_registry" != "$registry" ] || fail "NPM_TEST_REGISTRY is the Forgejo registry; it must be a different one"
  case ${authority%%:*} in
    registry.npmjs.org|npm.pkg.github.com) fail "NPM_TEST_REGISTRY names a public registry; that is a release decision, not this variable";;
  esac
  [ -n "${NPM_TEST_REGISTRY_TOKEN:-}" ] || fail "NPM_TEST_REGISTRY is set but the NPM_TEST_REGISTRY_TOKEN secret is empty"
fi

if [ -n "$token_file" ]; then
  [ -f "$token_file" ] || fail "--token-file $token_file is not a regular file"
  [ -z "$(find "$token_file" -perm /077 -print -quit)" ] \
    || fail "--token-file must not be readable by group or other (chmod 600)"
  NPM_PUBLISH_TOKEN=$(cat "$token_file")
fi
[ -n "${NPM_PUBLISH_TOKEN:-}" ] || fail "the publish token is empty: export NPM_PUBLISH_TOKEN or pass --token-file"
export NPM_PUBLISH_TOKEN

# npm's own dist.integrity form, recorded once per .tgz before anything is published.
integrity() {
  python3 - "$1" <<'PY'
import base64, hashlib, sys
h = hashlib.sha512()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
print("sha512-" + base64.b64encode(h.digest()).decode())
PY
}

sums=$tree/SHA512SUMS
: > "$sums"
publish_order=()
for name in "${expected[@]}"; do publish_order+=("${tgz_of[$name]}"); done
publish_order+=("$meta")
{
  for name in "${expected[@]}"; do printf '%s %s\n' "$name" "$(integrity "${tgz_of[$name]}")"; done
  printf '%s %s\n' @vbcdx/keyhole "$(integrity "$meta")"
} > "$sums"

# publish_to URL TOKENVAR: the platform packages first, then the meta package, the exact
# .tgz files, as `next`. The scope is also given on the command line, which outranks any
# config file; the userconfig is per registry and holds only that registry's token, read
# from the environment, never written down.
publish_to() {
  local to=$1 var=$2 rc=$conf/npmrc-$2 host=${1#*://} name want got tgz
  host=${host%%/*}
  {
    printf '@vbcdx:registry=%s\n' "$to"
    printf '//%s:_authToken=${%s}\n' "${to#*://}" "$var"
  } > "$rc"
  for tgz in "${publish_order[@]}"; do
    npm publish "$tgz" --registry "$to" "--@vbcdx:registry=$to" --userconfig "$rc" --tag next --ignore-scripts
  done
  while read -r name want; do
    got=$(npm view "$name@$version" dist.integrity --registry "$to" --userconfig "$rc") \
      || fail "$name@$version: $host did not report a dist.integrity"
    got=$(printf '%s' "$got" | tr -d '[:space:]')
    [ "$got" = "$want" ] \
      || fail "$name@$version on $host reports dist.integrity $got, the packed tree is $want"
  done < "$sums"
  echo "release-publish-offci: ${#publish_order[@]} packages of $version published to $host as next, every dist.integrity checked"
}

publish_to "$registry" NPM_PUBLISH_TOKEN
if [ -n "$test_registry" ]; then
  publish_to "$test_registry" NPM_TEST_REGISTRY_TOKEN
else
  echo "release-publish-offci: NPM_TEST_REGISTRY is not set, so the test registry gets nothing"
fi
echo "release-publish-offci: $sums is left for the public step; publish the same .tgz files there"
