#!/usr/bin/env bash
# Tests for the off-CI publish step: ci/release-publish-offci.sh publishes a signed,
# pre-packed tree with fake npm and node, from a real git checkout whose annotated tag is
# the gate. Every refusal must make zero npm calls, and the verifier must run before the
# first publish: both are checked from the recorded order, not from prose.
set -uo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failed=1; }

bin=$tmp/bin log=$tmp/log
mkdir -p "$bin"
fake() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$bin/$1"; chmod 0755 "$bin/$1"; }

# node: records its argv and refuses when FAIL_VERIFY exists. It also checks that it was
# handed a packed root (checksums.json and both platform binaries), so a run that skipped
# the repack-from-.tgz step fails here rather than passing silently.
fake node "echo \"node \$*\" >> '$log'
[ -e '$tmp/FAIL_VERIFY' ] && { echo 'node: the verifier refused the tree' >&2; exit 1; }
root=\$2
[ -f \"\$root/checksums.json\" ] || { echo 'node: no checksums.json at the packed root' >&2; exit 3; }
for p in linux-x64-gnu linux-x64-musl; do
  [ -s \"\$root/@vbcdx/keyhole-\$p/bin/keyhole\" ] || { echo \"node: the packed root has no \$p binary\" >&2; exit 3; }
done
exit 0"

# npm: publish stores the .tgz it was given under the registry npm would resolve (the
# command-line scope, then a project .npmrc, then the userconfig, then --registry), keyed
# by the name@version its package.json says; view answers dist.integrity from that store,
# computed from the stored bytes. ALTER_INTEGRITY names a registry whose view lies.
npm_body=$(cat <<'EOF'
echo "npm $*" >> '@LOG@'
args=("$@") uc= cli= reg= eff=
for ((i = 0; i < ${#args[@]}; i++)); do
  case ${args[i]} in
    --userconfig) uc=${args[i+1]};;
    --registry) reg=${args[i+1]};;
    --@vbcdx:registry=*) cli=${args[i]#--@vbcdx:registry=};;
  esac
done
[ -n "$uc" ] && cp "$uc" '@TMP@/npmrc-seen'
scope() { [ -f "$1" ] && sed -n 's/^@vbcdx:registry=//p' "$1" | tail -n 1; }
eff=$cli
[ -n "$eff" ] || eff=$(scope .npmrc)
[ -n "$eff" ] || eff=$(scope "$uc")
[ -n "$eff" ] || eff=$reg
host=${eff#*://}
auth=$(grep -F "//$host:_authToken=" "$uc" | sed -n 's/.*_authToken=\${\(.*\)}$/\1/p' | tail -n 1)
echo "npm-effective ${1:-} ${2:-} $eff auth=${auth:-none}" >> '@LOG@'
key=$(printf '%s' "$eff" | tr -c 'A-Za-z0-9' '_')
store='@TMP@/store'
mkdir -p "$store/$key"
case ${1:-} in
  publish)
    file=$2
    pkgver=$(tar -xzOf "$file" package/package.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["name"]+"@"+d["version"])')
    integ=$(python3 -c 'import base64,hashlib,sys;h=hashlib.sha512();f=open(sys.argv[1],"rb");[h.update(b) for b in iter(lambda: f.read(1<<20), b"")];print("sha512-"+base64.b64encode(h.digest()).decode())' "$file")
    printf '%s %s\n' "$pkgver" "$integ" >> "$store/$key/published"
    exit 0;;
  view)
    spec=$2
    line=$(grep -F "$spec " "$store/$key/published" 2>/dev/null | tail -n 1)
    [ -n "$line" ] || { echo "npm: 404 $spec on $eff" >&2; exit 1; }
    integ=${line#* }
    integ=${integ%% *}
    if [ -e '@TMP@/ALTER_INTEGRITY' ] && [ "$eff" = "$(cat '@TMP@/ALTER_INTEGRITY')" ]; then integ=sha512-WRONG; fi
    echo "$integ"
    exit 0;;
esac
exit 0
EOF
)
npm_body=${npm_body//@LOG@/$log}
fake npm "${npm_body//@TMP@/$tmp}"

REG=https://forge.example/api/packages/example-org/npm/
TREG=https://npm.test.example/
TOKEN=$(printf '%s-%s' TOKEN "CANARY")
TTOKEN=$(printf '%s-%s' TEST-TOKEN "CANARY")
work=$tmp/work

# A real checkout: ci/release-tag.sh is the gate the publish runs, the tag is annotated and
# on main, and origin is a bare repository so the gate's own fetch works offline.
newrepo() {
  rm -rf "$tmp/origin" "$tmp/repo" "$tmp/store"
  git init -q --bare "$tmp/origin"
  git init -q "$tmp/repo"
  (
    cd "$tmp/repo"
    git config user.email release-test@example.invalid
    git config user.name release-test
    git config commit.gpgsign false
    mkdir -p ci release
    cp "$repo/ci/release-tag.sh" "$repo/ci/release-publish-offci.sh" "$repo/ci/release-assert-package.sh" ci/
    chmod 0755 ci/*.sh
    printf 'untrusted comment: test key\nRWTESTPUBLICKEY\n' > release/minisign.pub
    printf '**/dist/*\n/npm/\n' > .gitignore
    git add -A
    git commit -qm 'the release commit'
    git branch -M main
    git tag -a v1.2.3 -m v1.2.3
    git remote add origin "$tmp/origin"
    git push -q origin main refs/tags/v1.2.3
  )
}

# The signed, pre-packed tree: one .tgz per package (the binary inside both platform
# packages), the signed checksums.json(.minisig), and the checkout's dist/SHA256SUMS that
# `keyhole-release pack` derived checksums.json from.
mktree() {
  local v=${1:-1.2.3} bindata=${2:-one} plat h
  rm -rf "$work" "$tmp/stage"
  mkdir -p "$work/npm" "$tmp/repo/dist"
  printf 'keyhole binary %s\n' "$bindata" > "$tmp/repo/dist/keyhole"
  ( cd "$tmp/repo/dist" && sha256sum keyhole > SHA256SUMS )
  h=$(cut -d' ' -f1 < "$tmp/repo/dist/SHA256SUMS")
  for plat in keyhole-linux-x64-gnu keyhole-linux-x64-musl; do
    mkdir -p "$tmp/stage/$plat/package/bin"
    cp "$tmp/repo/dist/keyhole" "$tmp/stage/$plat/package/bin/keyhole"
    printf '{"name":"@vbcdx/%s","version":"%s","files":["bin/"]}\n' "$plat" "$v" > "$tmp/stage/$plat/package/package.json"
    tar -C "$tmp/stage/$plat" -czf "$work/npm/$plat-$v.tgz" package
  done
  printf '{"schema":1,"package":"@vbcdx/keyhole","version":"%s","files":{"@vbcdx/keyhole-linux-x64-gnu/bin/keyhole":"%s","@vbcdx/keyhole-linux-x64-musl/bin/keyhole":"%s"}}\n' \
    "$v" "$h" "$h" > "$work/npm/checksums.json"
  printf 'untrusted comment: signature from the vbcdx release key\nRWTESTSIG\n' > "$work/npm/checksums.json.minisig"
  mkdir -p "$tmp/stage/meta/package"
  cp "$work/npm/checksums.json" "$work/npm/checksums.json.minisig" "$tmp/stage/meta/package/"
  printf '# @vbcdx/keyhole\n\nthe package README the tree declares\n' > "$tmp/stage/meta/package/README.md"
  printf '{"name":"@vbcdx/keyhole","version":"%s","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"%s","@vbcdx/keyhole-linux-x64-musl":"%s"}}\n' \
    "$v" "$v" "$v" > "$tmp/stage/meta/package/package.json"
  tar -C "$tmp/stage/meta" -czf "$work/npm/keyhole-$v.tgz" package
  : > "$log"
  rm -f "$tmp/FAIL_VERIFY" "$tmp/ALTER_INTEGRITY" "$tmp/npmrc-seen"
}

# run [VAR=value …] -- ARGS…, from the checkout, with the fakes first on PATH.
run() {
  local vars=()
  while [ "$1" != -- ]; do vars+=("$1"); shift; done
  shift
  ( cd "$tmp/repo" && env PATH="$bin:$PATH" "${vars[@]}" ci/release-publish-offci.sh "$@" ) > "$tmp/out.txt" 2> "$tmp/err.txt"
}
# pub REG TOKEN [TESTREG TESTTOKEN]: one publish run.
pub() {
  local reg=$1 tok=$2 treg=${3-} ttok=${4-}
  if [ -n "$treg" ]; then
    run NPM_PUBLISH_REGISTRY="$reg" NPM_PUBLISH_TOKEN="$tok" NPM_TEST_REGISTRY="$treg" NPM_TEST_REGISTRY_TOKEN="$ttok" \
      -- "${VERSION:-1.2.3}" "$work/npm"
  else
    run NPM_PUBLISH_REGISTRY="$reg" NPM_PUBLISH_TOKEN="$tok" -- "${VERSION:-1.2.3}" "$work/npm"
  fi
}
integrity() {
  python3 -c 'import base64,hashlib,sys;h=hashlib.sha512();f=open(sys.argv[1],"rb");[h.update(b) for b in iter(lambda: f.read(1<<20), b"")];print("sha512-"+base64.b64encode(h.digest()).decode())' "$1"
}
# mutate TGZ: flip one byte of the binary inside the .tgz and repack it, so the container is
# a valid tarball whose contents are no longer the signed ones.
mutate() {
  local tgz=$1 dir=$tmp/mutate
  rm -rf "$dir"
  mkdir -p "$dir"
  tar -C "$dir" -xzf "$tgz"
  python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[0] ^= 0xff; open(p,"wb").write(b)' "$dir/package/bin/keyhole"
  tar -C "$dir" -czf "$tgz" package
}

# mutate_meta FILE [rm]: repack the meta .tgz with FILE changed the way a meta packed from
# another signing run differs. checksums.json stays valid JSON with another digest, the
# .minisig gets another signature, and rm leaves FILE out entirely.
mutate_meta() {
  local file=$1 mode=${2:-change} tgz=$work/npm/keyhole-1.2.3.tgz dir=$tmp/mutate-meta
  rm -rf "$dir"
  mkdir -p "$dir"
  tar -C "$dir" -xzf "$tgz"
  case $file:$mode in
    *:rm) rm "$dir/package/$file";;
    checksums.json:*)
      python3 - "$dir/package/checksums.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["files"][sorted(d["files"])[0]] = "0" * 64
json.dump(d, open(p, "w"))
PY
      ;;
    *) printf 'untrusted comment: signature from another signing run\nRWTESTSIG2\n' > "$dir/package/$file";;
  esac
  tar -C "$dir" -czf "$tgz" package
}

# repack_manifest TGZ JSON: repack the .tgz with package.json replaced by JSON and, when
# that manifest admits x.js through its `files`, x.js added beside it, so the tarball is a
# valid, self-consistent package whose only fault is the field the tree does not declare.
repack_manifest() {
  local tgz=$1 json=$2 dir=$tmp/repack
  rm -rf "$dir"
  mkdir -p "$dir"
  tar -C "$dir" -xzf "$tgz"
  printf '%s\n' "$json" > "$dir/package/package.json"
  case $json in
    *x.js*) printf 'process.exit(0)\n' > "$dir/package/x.js";;
  esac
  tar -C "$dir" -czf "$tgz" package
}

# add_member TGZ MEMBER: repack with one more member, the manifest unchanged.
add_member() {
  local tgz=$1 member=$2 dir=$tmp/add-member
  rm -rf "$dir"
  mkdir -p "$dir"
  tar -C "$dir" -xzf "$tgz"
  mkdir -p "$(dirname "$dir/$member")"
  printf 'not part of the tree\n' > "$dir/$member"
  tar -C "$dir" -czf "$tgz" package
}

# drop_member TGZ MEMBER: repack without one declared member, the manifest unchanged.
drop_member() {
  local tgz=$1 member=$2 dir=$tmp/drop-member
  rm -rf "$dir"
  mkdir -p "$dir"
  tar -C "$dir" -xzf "$tgz"
  rm -f "$dir/$member"
  tar -C "$dir" -czf "$tgz" package
}

# meta_manifest EXTRA: the meta package.json the tree declares, with EXTRA appended (a JSON
# member and its leading comma), so a test changes exactly one field.
meta_manifest() {
  printf '{"name":"@vbcdx/keyhole","version":"1.2.3","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"1.2.3","@vbcdx/keyhole-linux-x64-musl":"1.2.3"}%s}\n' "$1"
}
# platform_manifest EXTRA: the platform package.json the tree declares, with EXTRA appended,
# so a dependency-field test changes exactly one field.
platform_manifest() {
  printf '{"name":"@vbcdx/keyhole-linux-x64-gnu","version":"1.2.3","files":["bin/"]%s}\n' "$1"
}

# --- the happy path --------------------------------------------------------------------------
newrepo; mktree
if pub "$REG" "$TOKEN"; then ok "a signed pre-packed tree is published"; else bad "publish: $(tail -n 1 "$tmp/err.txt")"; fi
mapfile -t pubs < <(grep '^npm publish' "$log")
[ "${#pubs[@]}" = 3 ] && ok "the tree's three packages are published" || bad "publish calls: ${#pubs[@]}"
alltgz=1
for l in "${pubs[@]}"; do
  f=$(printf '%s\n' "$l" | cut -d' ' -f3)
  [[ $f == *.tgz ]] && [[ $l == *" --tag next"* ]] && [[ $l == *" --ignore-scripts"* ]] || alltgz=0
done
[ "$alltgz" = 1 ] && ok "each publish is a packed .tgz, as next, with no scripts" || bad "publish argv: ${pubs[*]}"
order=$(grep '^npm publish' "$log" | cut -d' ' -f3 | xargs -n1 basename | tr '\n' ' ')
[ "$order" = "keyhole-linux-x64-gnu-1.2.3.tgz keyhole-linux-x64-musl-1.2.3.tgz keyhole-1.2.3.tgz " ] \
  && ok "the platform packages go first, the meta package last" || bad "order: $order"
# The control for the manifest and member checks: the tree the pack step writes passes them,
# so a refusal below is the mutation and not the check refusing everything.
[ "$(grep -c '^release-assert-package: ' "$tmp/out.txt")" = 3 ] \
  && ok "the unmodified tree passes the member and manifest check, for each of the three packages" \
  || bad "member check runs on the control tree: $(grep -c '^release-assert-package: ' "$tmp/out.txt")"
[ "$(grep -c '^npm view ' "$log")" = 3 ] && ok "every package's dist.integrity is read back" || bad "views: $(grep '^npm view' "$log")"
for p in @vbcdx/keyhole-linux-x64-gnu @vbcdx/keyhole-linux-x64-musl @vbcdx/keyhole; do
  grep -q "^npm view $p@1.2.3 dist.integrity" "$log" || bad "no dist.integrity read for $p"
done
[ -s "$work/npm/SHA512SUMS" ] && [ "$(wc -l < "$work/npm/SHA512SUMS")" = 3 ] \
  && ok "SHA512SUMS records one dist.integrity per package" || bad "SHA512SUMS: $(cat "$work/npm/SHA512SUMS" 2>/dev/null)"
sums_ok=1
while read -r p sum; do
  case $p in
    @vbcdx/keyhole) f=$work/npm/keyhole-1.2.3.tgz;;
    *) f=$work/npm/${p#@vbcdx/}-1.2.3.tgz;;
  esac
  [ "$sum" = "$(integrity "$f")" ] || sums_ok=0
done < "$work/npm/SHA512SUMS"
[ "$sums_ok" = 1 ] && ok "each recorded integrity is the .tgz's own sha512" || bad "SHA512SUMS contents: $(cat "$work/npm/SHA512SUMS")"
[ "$(grep -c '^node ' "$log")" = 1 ] && ok "the installer's verifier runs once" || bad "node calls: $(grep '^node ' "$log")"
grep -q '^node ci/installer-verifier/verify.mjs ' "$log" && grep -q ' RWTESTPUBLICKEY 1.2.3$' "$log" \
  && ok "the verifier is given the packed root, the pinned key and the version" || bad "verifier argv: $(grep '^node ' "$log")"
[ "$(grep -n -m1 '^npm publish' "$log" | cut -d: -f1)" -gt "$(grep -n '^node ' "$log" | tail -n 1 | cut -d: -f1)" ] \
  && ok "nothing is published before the verifier accepts the tree" || bad "order: verifier after the first publish"
! grep -rqs -e CANARY "$log" "$tmp/out.txt" "$tmp/err.txt" "$tmp/npmrc-seen" \
  && ok "the token is in no argv, file, log or output" || bad "the token leaked"
conf=$(grep -m1 -o -- '--userconfig [^ ]*' "$log" | cut -d' ' -f2)
[ ! -e "$conf" ] && ok "the userconfig is removed afterwards" || bad "the userconfig is left at $conf"
grep -q '^release-publish-offci: NPM_TEST_REGISTRY is not set, so the test registry gets nothing$' "$tmp/out.txt" \
  && ok "with no test registry set, it says so and publishes to Forgejo only" || bad "no test registry: $(cat "$tmp/out.txt")"

# --- both registries: the same bytes, each with its own token --------------------------------
newrepo; mktree
if pub "$REG" "$TOKEN" "$TREG" "$TTOKEN"; then ok "a tree is published to both registries"; else bad "both registries: $(tail -n 1 "$tmp/err.txt")"; fi
[ "$(grep -c '^npm publish' "$log")" = 6 ] && [ "$(grep -c '^npm view ' "$log")" = 6 ] \
  && ok "three packages and three integrity checks per registry" || bad "both registries: $(grep -c '^npm publish' "$log") publishes, $(grep -c '^npm view ' "$log") views"
want=()
for r in "$REG auth=NPM_PUBLISH_TOKEN" "$TREG auth=NPM_TEST_REGISTRY_TOKEN"; do for i in 1 2 3; do want+=("$r"); done; done
mapfile -t eff < <(grep '^npm-effective publish ' "$log" | cut -d' ' -f4-)
[ "$(printf '%s|' "${eff[@]}")" = "$(printf '%s|' "${want[@]}")" ] \
  && ok "Forgejo's three with its token, then the test registry's three with its own" || bad "effective: $(printf '%s|' "${eff[@]}")"
! grep -rqs -e CANARY "$log" "$tmp/out.txt" "$tmp/err.txt" "$tmp/npmrc-seen" \
  && ok "neither token is in any argv, file, log or output" || bad "a token leaked"

# --- the integrity check across both registries ---------------------------------------------
newrepo; mktree; printf '%s' "$TREG" > "$tmp/ALTER_INTEGRITY"
if pub "$REG" "$TOKEN" "$TREG" "$TTOKEN"; then bad "a registry serving other bytes: the run passed"; else
  [ "$(grep '^npm publish' "$log" | grep -cF -- "--registry $REG")" = 3 ] \
    && grep -q 'reports dist.integrity' "$tmp/err.txt" \
    && ok "a registry whose dist.integrity differs fails the run, after Forgejo's three" \
    || bad "integrity mismatch: $(tail -n 1 "$tmp/err.txt")"
fi

# --- refusals: no npm call, ever --------------------------------------------------------------
refuses() {
  local name=$1 want=$2
  shift 2
  if "$@"; then bad "$name: it published"; return; fi
  if grep -q '^npm ' "$log"; then bad "$name: npm ran"; return; fi
  grep -q -- "$want" "$tmp/err.txt" && ok "refuses $name" || bad "refuses $name: $(tail -n 2 "$tmp/err.txt" | tr '\n' ' ')"
}

newrepo; mktree
refuses "a version with no tag" "is not the release tag's commit" \
  run NPM_PUBLISH_REGISTRY="$REG" NPM_PUBLISH_TOKEN="$TOKEN" -- 1.2.4 "$work/npm"
newrepo; mktree; ( cd "$tmp/repo" && git commit -qm 'after the tag' --allow-empty )
refuses "a checkout that moved past the tag" "is not the release tag's commit" pub "$REG" "$TOKEN"
newrepo; mktree; printf 'x\n' >> "$tmp/repo/.gitignore"
refuses "a dirty checkout" "has uncommitted or untracked changes" pub "$REG" "$TOKEN"
newrepo; mktree; cp -a "$work/npm" "$tmp/repo/release-1.2.3"
refuses "a tree built inside the checkout" "has uncommitted or untracked changes" \
  run NPM_PUBLISH_REGISTRY="$REG" NPM_PUBLISH_TOKEN="$TOKEN" -- 1.2.3 "$tmp/repo/release-1.2.3"
newrepo; mktree; mutate "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz"
refuses "a .tgz whose binary is not this build's" "is not this build's" pub "$REG" "$TOKEN"
[ "$(grep -c '^node ' "$log")" = 0 ] && ok "a .tgz that is not the build's is refused before the verifier" || bad "the verifier ran on a mutated .tgz"
newrepo; mktree; : > "$tmp/FAIL_VERIFY"
refuses "a tree the verifier rejects" "does not verify under release/minisign.pub" pub "$REG" "$TOKEN"
[ "$(grep -c '^node ' "$log")" = 1 ] && ok "the bad-signature refusal comes from the verifier" || bad "the verifier did not run"
newrepo; mktree; rm "$work/npm/checksums.json.minisig"
refuses "an unsigned tree" "the tree is not signed" pub "$REG" "$TOKEN"
newrepo; mktree; rm "$tmp/repo/dist/SHA256SUMS"
refuses "a checkout with no dist/SHA256SUMS" "dist/SHA256SUMS is missing" pub "$REG" "$TOKEN"
newrepo; mktree 1.2.4
refuses "a .tgz of another version" "is not version 1.2.3" pub "$REG" "$TOKEN"
newrepo; mktree; rm "$work/npm/keyhole-linux-x64-musl-1.2.3.tgz"
refuses "a tree missing a platform package" "the tree's platform packages are" pub "$REG" "$TOKEN"
newrepo; mktree; rm "$work/npm/checksums.json"
refuses "a tree with no checksums.json" "the tree is not signed" pub "$REG" "$TOKEN"
newrepo; mktree; mutate_meta checksums.json
refuses "a meta packed with another checksums.json" "does not carry the tree's signed checksums.json" pub "$REG" "$TOKEN"
newrepo; mktree; mutate_meta checksums.json.minisig
refuses "a meta whose checksums.json.minisig is another signature" "does not carry the tree's checksums.json.minisig" pub "$REG" "$TOKEN"
# A dropped member is the declared-member refusal, which runs before the checksums compare.
newrepo; mktree; mutate_meta checksums.json.minisig rm
refuses "a meta with no checksums.json.minisig" "the declared member checksums.json.minisig is missing" pub "$REG" "$TOKEN"

# --- the install-time-execution path: manifests and packed member lists ------------------------
# A platform tarball whose package.json carries postinstall, with a `files` entry that admits
# the added script and x.js in the tarball beside it: a valid, self-consistent package. The
# refusal is the field, it names the package, and no npm call is made.
newrepo; mktree
repack_manifest "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole-linux-x64-gnu","version":"1.2.3","files":["bin/","x.js"],"scripts":{"postinstall":"node x.js"}}'
refuses "a platform manifest carrying postinstall" "package.json carries scripts" pub "$REG" "$TOKEN"
grep -q '@vbcdx/keyhole-linux-x64-gnu: package.json carries scripts' "$tmp/err.txt" \
  && ok "the postinstall refusal names the package and the field" || bad "postinstall refusal: $(cat "$tmp/err.txt")"

# directories.bin is npm's other way to declare an executable. The manifest is an allow-list of
# the keys the packer writes, so a key it does not write is refused however it is spelled, and
# `bin` is not even needed for it.
newrepo; mktree
repack_manifest "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" "$(platform_manifest ',"directories":{"bin":"bin"}')"
refuses "a platform manifest carrying directories" "package.json carries directories" pub "$REG" "$TOKEN"
grep -q '@vbcdx/keyhole-linux-x64-gnu: package.json carries directories' "$tmp/err.txt" \
  && ok "the directories refusal names the package and the field" || bad "directories refusal: $(cat "$tmp/err.txt")"
newrepo; mktree
repack_manifest "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole-linux-x64-gnu","version":"1.2.3","files":["bin/"],"bin":{"keyhole":"bin/keyhole"}}'
refuses "a platform manifest carrying bin" "package.json carries bin" pub "$REG" "$TOKEN"
# A platform package carries no dependency field at all: the meta's optionalDependencies
# are the only way the binaries arrive, and a platform one would resolve a dependency (and
# run its install scripts) at the consumer's install.
for field in dependencies optionalDependencies peerDependencies; do
  newrepo; mktree
  repack_manifest "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" "$(platform_manifest ",\"$field\":{\"x\":\"1.0.0\"}")"
  refuses "a platform manifest carrying $field" "package.json carries $field" pub "$REG" "$TOKEN"
  grep -q "@vbcdx/keyhole-linux-x64-gnu: package.json carries $field" "$tmp/err.txt" \
    && ok "the platform $field refusal names the package and the field" || bad "platform $field refusal: $(cat "$tmp/err.txt")"
done
for field in scripts bin peerDependencies; do
  case $field in
    scripts) val='{"postinstall":"node x.js"}';;
    bin) val='{"keyhole":"keyhole"}';;
    *) val='{"x":"1.0.0"}';;
  esac
  newrepo; mktree
  repack_manifest "$work/npm/keyhole-1.2.3.tgz" "$(meta_manifest ",\"$field\":$val")"
  refuses "a meta manifest carrying $field" "package.json carries $field" pub "$REG" "$TOKEN"
  grep -q "@vbcdx/keyhole: package.json carries $field" "$tmp/err.txt" \
    && ok "the meta $field refusal names the package and the field" || bad "meta $field refusal: $(cat "$tmp/err.txt")"
done
# A dependency is the same install-time execution path as a script, one hop away, and the tree
# declares none on the meta: refused by name here too, with no npm call.
newrepo; mktree
repack_manifest "$work/npm/keyhole-1.2.3.tgz" "$(meta_manifest ',"dependencies":{"x":"1.0.0"}')"
refuses "a meta manifest carrying dependencies" "package.json carries dependencies" pub "$REG" "$TOKEN"
grep -q '@vbcdx/keyhole: package.json carries dependencies' "$tmp/err.txt" \
  && ok "the meta dependencies refusal names the package and the field" || bad "meta dependencies refusal: $(cat "$tmp/err.txt")"

# An extra member with the manifest unchanged: named by the refusal, and no npm call.
newrepo; mktree
add_member "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" package/x.js
refuses "an extra member with an unchanged manifest" "x.js is not in the declared set" pub "$REG" "$TOKEN"
grep -q '@vbcdx/keyhole-linux-x64-gnu: x.js is not in the declared set' "$tmp/err.txt" \
  && ok "the extra-member refusal names the package and the member" || bad "extra member: $(cat "$tmp/err.txt")"
newrepo; mktree
add_member "$work/npm/keyhole-1.2.3.tgz" package/checksums.json.asc
refuses "an extra member in the meta package" "checksums.json.asc is not in the declared set" pub "$REG" "$TOKEN"

# A member named like a declared one plus a trailing space is another file. The name is not
# trimmed into the declared set: npm extracts the names it is given, so `bin/keyhole ` is not
# bin/keyhole and must never compare equal to it.
newrepo; mktree
add_member "$work/npm/keyhole-linux-x64-gnu-1.2.3.tgz" "package/bin/keyhole "
refuses "a member whose name has a trailing space" "is not one the tree writes" pub "$REG" "$TOKEN"
grep -q '@vbcdx/keyhole-linux-x64-gnu: the member name' "$tmp/err.txt" \
  && ok "the member-name refusal names the package and the name" || bad "member name: $(cat "$tmp/err.txt")"

# The meta package's member set is declared, README.md included: the package page's text is a
# member like the signed files, so a meta packed without it is refused by name and nothing is
# published. (The extra-member case above is the other direction: undeclared files still fail.)
newrepo; mktree
drop_member "$work/npm/keyhole-1.2.3.tgz" package/README.md
refuses "a meta tarball with no README.md" "the declared member README.md is missing" pub "$REG" "$TOKEN"

# A declared member that is missing is refused too, by name.
newrepo; mktree
drop_member "$work/npm/keyhole-linux-x64-musl-1.2.3.tgz" package/bin/keyhole
refuses "a tarball missing a declared member" "the declared member bin/keyhole is missing" pub "$REG" "$TOKEN"

# The helper's own refusals, called directly: a manifest that names no package, one that is
# not JSON, one that is not an object, a meta with no platform list, and npm's output without
# a files array are each refused rather than read as an empty package.
assert_refuses() {
  local name=$1 want=$2
  shift 2
  if "$@" > /dev/null 2> "$tmp/err.txt"; then bad "$name: it passed"; else
    grep -q -- "$want" "$tmp/err.txt" && ok "the helper refuses $name" \
      || bad "$name: $(tail -n 1 "$tmp/err.txt")"
  fi
}
newrepo; mktree
printf 'package/package.json\n' > "$tmp/assert-members"
printf '{}\n' > "$tmp/assert-empty.json"
assert_refuses "a manifest that names no package" 'names no package' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-empty.json" --members "$tmp/assert-members" --form tar
printf 'not json\n' > "$tmp/assert-bad.json"
assert_refuses "a manifest that is not JSON" 'is not readable JSON' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-bad.json" --members "$tmp/assert-members" --form tar
printf '[]\n' > "$tmp/assert-list.json"
assert_refuses "a manifest that is not an object" 'is not a package.json' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-list.json" --members "$tmp/assert-members" --form tar
printf '{"name":"@vbcdx/keyhole","version":"1.2.3"}\n' > "$tmp/assert-meta.json"
: > "$tmp/assert-no-platforms"
assert_refuses "a meta whose platform list is empty" 'lists no platform package' \
  "$repo/ci/release-assert-package.sh" --kind meta --version 1.2.3 \
  --manifest "$tmp/assert-meta.json" --members "$tmp/assert-members" --form tar \
  --platforms "$tmp/assert-no-platforms"
printf '{"name":"@vbcdx/keyhole-linux-x64-gnu","version":"1.2.3","files":["bin/"]}\n' > "$tmp/assert-plat.json"
printf '[{"name":"x","version":"1.2.3","files":"nope"}]\n' > "$tmp/assert-npm.json"
assert_refuses "an npm files field that is not a list" 'printed no files array' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-plat.json" --members "$tmp/assert-npm.json" --form npm
# A member list written with ./ prefixes is the same set: tar and npm disagree on that, the
# helper normalizes both to the paths the tree declares.
printf './package/\n./package/package.json\n./package/bin/keyhole\n' > "$tmp/assert-dot-members"
if out=$("$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
    --manifest "$tmp/assert-plat.json" --members "$tmp/assert-dot-members" --form tar 2>&1); then
  case $out in *'manifest and members are the declared set'*) ok "a ./ member list is the declared set";;
    *) bad "dot members: $out";; esac
else bad "dot members: $out"; fi
# A member name that is not already canonical is refused, not repaired: a doubled separator or
# a "." / ".." segment is a different path from the declared one, and npm extracts what it is
# given.
printf 'package/package.json\npackage/bin//keyhole\n' > "$tmp/assert-double-members"
assert_refuses "a member name with a doubled separator" 'is not one the tree writes' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-plat.json" --members "$tmp/assert-double-members" --form tar
printf 'package/package.json\npackage/bin/../bin/keyhole\n' > "$tmp/assert-dotdot-members"
assert_refuses "a member name with a .. segment" 'is not one the tree writes' \
  "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-plat.json" --members "$tmp/assert-dotdot-members" --form tar
# The invocation itself: an unknown kind or form, a missing members file, or a meta with no
# platform list is a usage error rather than a check that passes.
assert_usage() {
  local name=$1 rc=0
  shift
  "$@" > /dev/null 2> "$tmp/err.txt" || rc=$?
  if [ "$rc" = 0 ]; then bad "$name: it passed"
  elif [ "$rc" = 2 ] && grep -q '^usage: ' "$tmp/err.txt"; then ok "the helper refuses $name (exit 2)"
  else bad "$name: exit $rc, $(tail -n 1 "$tmp/err.txt")"; fi
}
assert_usage "an unknown --kind" "$repo/ci/release-assert-package.sh" --kind other --version 1.2.3 \
  --manifest "$tmp/assert-plat.json" --members "$tmp/assert-members" --form tar
assert_usage "an unknown --form" "$repo/ci/release-assert-package.sh" --kind platform --version 1.2.3 \
  --manifest "$tmp/assert-plat.json" --members "$tmp/assert-members" --form xml
assert_usage "a members file that does not exist" "$repo/ci/release-assert-package.sh" --kind platform \
  --version 1.2.3 --manifest "$tmp/assert-plat.json" --members "$tmp/assert-absent" --form tar
assert_usage "a meta with no --platforms" "$repo/ci/release-assert-package.sh" --kind meta \
  --version 1.2.3 --manifest "$tmp/assert-meta.json" --members "$tmp/assert-members" --form tar

# The meta package's pins are exactly the platform packages checksums.json lists, at this version.
newrepo; mktree
repack_manifest "$work/npm/keyhole-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole","version":"1.2.3","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"9.9.9","@vbcdx/keyhole-linux-x64-musl":"1.2.3"}}'
refuses "a meta pin to another version" "optionalDependencies pins @vbcdx/keyhole-linux-x64-gnu to 9.9.9, want 1.2.3" pub "$REG" "$TOKEN"
newrepo; mktree
repack_manifest "$work/npm/keyhole-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole","version":"1.2.3","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"1.2.3","@vbcdx/keyhole-linux-x64-musl":"1.2.3","@vbcdx/keyhole-other":"1.2.3"}}'
refuses "a meta pin to a package checksums.json does not list" "optionalDependencies names @vbcdx/keyhole-other, which checksums.json does not list" pub "$REG" "$TOKEN"
newrepo; mktree
repack_manifest "$work/npm/keyhole-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole","version":"1.2.3","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"1.2.3"}}'
refuses "a meta that pins only one platform package" "optionalDependencies does not name @vbcdx/keyhole-linux-x64-musl" pub "$REG" "$TOKEN"
newrepo; mktree
repack_manifest "$work/npm/keyhole-1.2.3.tgz" \
  '{"name":"@vbcdx/keyhole","version":"1.2.3","files":["checksums.json","checksums.json.minisig","README.md"]}'
refuses "a meta with no optionalDependencies" "package.json carries no optionalDependencies" pub "$REG" "$TOKEN"

newrepo; mktree; refuses "a cleartext registry" "must be an https URL ending in /" pub "http://forge.example/npm/" "$TOKEN"
newrepo; mktree; refuses "a registry URL with no trailing /" "must be an https URL ending in /" pub "https://forge.example/npm" "$TOKEN"
newrepo; mktree; refuses "npmjs as the registry" "names a public registry" pub "https://registry.npmjs.org/" "$TOKEN"
newrepo; mktree; refuses "credentials in the registry URL" "must not carry credentials" pub "https://u:${TOKEN}@forge.example/npm/" "$TOKEN"
newrepo; mktree; refuses "a test registry that is the Forgejo registry" "is the Forgejo registry" pub "$REG" "$TOKEN" "$REG" "$TTOKEN"
newrepo; mktree; refuses "a cleartext test registry" "NPM_TEST_REGISTRY must be an https URL" pub "$REG" "$TOKEN" "http://npm.test.example/" "$TTOKEN"
newrepo; mktree; refuses "a test registry with an empty token" "NPM_TEST_REGISTRY_TOKEN secret is empty" pub "$REG" "$TOKEN" "$TREG" ""
newrepo; mktree; refuses "an empty publish token" "the publish token is empty" pub "$REG" ""
newrepo; mktree
run NPM_PUBLISH_REGISTRY="$REG" -- --token "$TOKEN" 1.2.3 "$work/npm"; rc=$?
[ "$rc" = 2 ] && [ "$(grep -c '^npm ' "$log")" = 0 ] && ok "a token on the command line is a usage error (exit 2)" || bad "a token in argv: exit $rc"
newrepo; mktree; printf '%s\n' "$TOKEN" > "$tmp/tok"; chmod 0644 "$tmp/tok"
refuses "a --token-file other users can read" "--token-file must not be readable by group or other" \
  run NPM_PUBLISH_REGISTRY="$REG" -- --token-file "$tmp/tok" 1.2.3 "$work/npm"
newrepo; mktree; printf '%s\n' "$TOKEN" > "$tmp/tok"; chmod 0600 "$tmp/tok"
if run NPM_PUBLISH_REGISTRY="$REG" -- --token-file "$tmp/tok" 1.2.3 "$work/npm"; then
  [ "$(grep -c '^npm publish' "$log")" = 3 ] && ! grep -qs -e CANARY "$log" "$tmp/out.txt" "$tmp/err.txt" \
    && ok "a 0600 --token-file publishes without the token entering argv" || bad "0600 token file: $(tail -n 1 "$tmp/err.txt")"
else bad "a 0600 --token-file: $(tail -n 1 "$tmp/err.txt")"; fi

exit "$failed"
