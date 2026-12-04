#!/usr/bin/env bash
# Tests for the CI release steps: ci/release-ci-sign.sh and ci/release-ci-publish.sh, run from
# a scratch directory with fake keyhole-release, node and npm that record what they were given; plus a
# check that the workflow uses each secret in one tag-only step and nowhere else.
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
# keyhole-release sign: records its argv, its stdin and whether the key is in its environment, and
# writes a signature beside each checksums file. XFAIL makes it fail.
fake keyhole-release "echo \"keyhole-release \$*\" >> '$log'
cat > '$tmp/keyhole-release-stdin'
echo \"keyhole-release-env key=\${MINISIGN_SECRET_KEY:+present}\" >> '$log'
[ -e '$tmp/XFAIL' ] && exit 1
shift 3; for f in \"\$@\"; do echo sig > \"\$f.minisig\"; done"
fake node "echo \"node \$*\" >> '$log'
[ -e '$tmp/FAIL_VERIFY' ] && { echo 'node: the verifier refused the tree' >&2; exit 1; }
[ \"\$(cat \"\$2/@vbcdx/keyhole/checksums.json.minisig\")\" = sig ] || { echo 'node: the signature does not verify under release/minisign.pub' >&2; exit 1; }
exit 0"
# npm publish: records its argv and the userconfig it was given, and resolves the registry a scoped
# package goes to the way npm does: `--@vbcdx:registry=` on the command line, then a project .npmrc
# in the working directory, then the userconfig's `@vbcdx:registry`, and only then `--registry`. It
# records that registry and which token variable the userconfig's auth line for it names. A
# registry named in FAIL_REGISTRY fails its publish.
# npm pack --dry-run --json: prints the JSON npm 10 prints for the package directory, listing
# package.json plus everything the manifest's `files` admits, and nothing else; NO_FILES makes it
# print an entry with no `files` array, which the publish path must refuse rather than trust.
npm_body=$(cat <<'EOF'
if [ "${1:-}" = pack ]; then
  printf 'npm-pack %s\n' "${@: -1}" >> '@LOG@'
  if [ -e '@TMP@/NO_FILES' ]; then
    printf '[{"name":"no-files","version":"0.0.0"}]\n'
    exit 0
  fi
  python3 - "${@: -1}" <<'PY'
import json, os, sys
d = sys.argv[1].rstrip("/")
m = json.load(open(os.path.join(d, "package.json")))
paths = {"package.json"}
for entry in m.get("files", []):
    p = os.path.join(d, entry)
    if entry.endswith("/") and os.path.isdir(p):
        for root, _, names in os.walk(p):
            for n in names:
                paths.add(os.path.relpath(os.path.join(root, n), d))
    elif os.path.isfile(p):
        paths.add(entry)
print(json.dumps([{"name": m.get("name"), "version": m.get("version"),
                   "files": [{"path": p} for p in sorted(paths)]}]))
PY
  exit 0
fi
echo "npm $*" >> '@LOG@'
args=("$@") uc= cli= reg=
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
echo "npm-effective $2 $eff auth=${auth:-none}" >> '@LOG@'
echo "npm-env token=${NPM_PUBLISH_TOKEN:+present} test-token=${NPM_TEST_REGISTRY_TOKEN:+present}" >> '@LOG@'
if [ -e '@TMP@/FAIL_REGISTRY' ] && [ "$eff" = "$(cat '@TMP@/FAIL_REGISTRY')" ]; then echo "npm: E500 from $eff" >&2; exit 1; fi
exit 0
EOF
)
npm_body=${npm_body//@LOG@/$log}
fake npm "${npm_body//@TMP@/$tmp}"

# The fakes with a secret's shape (a canary key and token that must never reach a log) are
# put together at run time, so the tree holds none of them whole.
kind=secret
KEY=$'untrusted comment: minisign encrypted '"$kind"$' key\n'"SECRET""-KEY-LINE-CANARY"
TOKEN=$(printf '%s-%s' TOKEN "CANARY-0123456789")
work=$tmp/work
# The tree keyhole-release pack writes: one binary per platform package, a manifest that
# declares exactly its members, and the meta package's two signed files and its pins.
setup() {
  local v=${1:-1.2.3}
  rm -rf "$work"
  mkdir -p "$work/release" "$work/npm/@vbcdx/keyhole" \
    "$work/npm/@vbcdx/keyhole-linux-x64-gnu/bin" "$work/npm/@vbcdx/keyhole-linux-x64-musl/bin"
  printf 'untrusted comment: test key\nRWTESTPUBLICKEY\n' > "$work/release/minisign.pub"
  for p in linux-x64-gnu linux-x64-musl; do
    printf 'keyhole binary for %s\n' "$p" > "$work/npm/@vbcdx/keyhole-$p/bin/keyhole"
    printf '{"name":"@vbcdx/keyhole-%s","version":"%s","files":["bin/"]}\n' "$p" "$v" \
      > "$work/npm/@vbcdx/keyhole-$p/package.json"
  done
  printf '{"schema":1,"package":"@vbcdx/keyhole","version":"%s","files":{"@vbcdx/keyhole-linux-x64-gnu/bin/keyhole":"aa","@vbcdx/keyhole-linux-x64-musl/bin/keyhole":"bb"}}\n' "$v" \
    > "$work/npm/checksums.json"
  cp "$work/npm/checksums.json" "$work/npm/@vbcdx/keyhole/checksums.json"
  # No checksums.json.minisig here: setup() builds the unsigned tree it always did, and `sign`
  # writes the signature. A placeholder in setup() would make the "nothing is published
  # unsigned" case pass its -s guard and test nothing.
  printf '{"name":"@vbcdx/keyhole","version":"%s","files":["checksums.json","checksums.json.minisig","README.md"],"optionalDependencies":{"@vbcdx/keyhole-linux-x64-gnu":"%s","@vbcdx/keyhole-linux-x64-musl":"%s"}}\n' "$v" "$v" "$v" \
    > "$work/npm/@vbcdx/keyhole/package.json"
  # The package page's text: a declared member of the meta package, written by the packer.
  printf '# @vbcdx/keyhole\n\nthe package README the tree declares\n' > "$work/npm/@vbcdx/keyhole/README.md"
  : > "$log"
  rm -f "$tmp/keyhole-release-stdin" "$tmp/npmrc-seen" "$tmp/XFAIL" "$tmp/FAIL_REGISTRY" "$tmp/FAIL_VERIFY" "$tmp/NO_FILES"
}
# run SCRIPT [VAR=value …] -- ARGS…: one run as a v* tag push (override with EVENT/REF), in the
# scratch tree, with only the given extra variables; stderr goes to err.txt.
run() {
  local script=$1 vars=()
  shift
  while [ "$1" != -- ]; do vars+=("$1"); shift; done
  shift
  (cd "$work" && env PATH="$bin:$PATH" KEYHOLE_RELEASE="$bin/keyhole-release" GITHUB_EVENT_NAME="${EVENT:-push}" GITHUB_REF="${REF:-refs/tags/v1.2.3}" \
    GITHUB_SERVER_URL=https://forge.example GITHUB_REPOSITORY_OWNER="${OWNER-example-org}" "${vars[@]}" "$repo/ci/$script" "$@") > "$tmp/out.txt" 2> "$tmp/err.txt"
}
sign() { run release-ci-sign.sh MINISIGN_SECRET_KEY="${SKEY-$KEY}" "$@" -- 1.2.3 npm; }
TTOKEN_DEFAULT=TEST-TOKEN-CANARY-0123456789
# TREG set: also publish to that test registry, with TTOKEN (default TTOKEN_DEFAULT) as its token.
publish() {
  run release-ci-publish.sh NPM_PUBLISH_TOKEN="${PTOKEN-$TOKEN}" \
    ${TREG+"NPM_TEST_REGISTRY=$TREG"} ${TREG+"NPM_TEST_REGISTRY_TOKEN=${TTOKEN-$TTOKEN_DEFAULT}"} -- "${VERSION:-1.2.3}" npm
}
nocanary() { ! grep -rqs -e CANARY "$log" "$tmp/out.txt" "$tmp/err.txt" "$tmp/npmrc-seen"; }

# --- sign ------------------------------------------------------------------------------------
setup
if sign; then ok "a v* tag push signs"; else bad "a v* tag push signs: $(tail -n 1 "$tmp/err.txt")"; fi
grep -qx "keyhole-release sign --public-key release/minisign.pub npm/checksums.json npm/@vbcdx/keyhole/checksums.json" "$log" \
  && ok "keyhole-release signs both checksums copies under release/minisign.pub" || bad "keyhole-release argv: $(grep '^keyhole-release ' "$log")"
[ "$(cat "$tmp/keyhole-release-stdin")" = $'\n'"$KEY" ] && ok "the key reaches keyhole-release on stdin after an empty password line" \
  || bad "keyhole-release stdin: $(od -c "$tmp/keyhole-release-stdin" | head -n 2)"
grep -qx "keyhole-release-env key=" "$log" && ok "the key is not in keyhole-release's environment" || bad "keyhole-release env: $(grep keyhole-release-env "$log")"
grep -qx "node ci/installer-verifier/verify.mjs npm RWTESTPUBLICKEY 1.2.3" "$log" && ok "the installer's verifier checks the result under the pinned key" \
  || bad "verifier: $(grep '^node' "$log")"
[ "$(grep -n -m1 '^keyhole-release ' "$log" | cut -d: -f1)" -lt "$(grep -n -m1 '^node ' "$log" | cut -d: -f1)" ] && ok "verify runs after sign" || bad "order: $(cat "$log")"
nocanary && ok "the key is in no argv, log or output" || bad "the key leaked: $(grep -rl CANARY "$log" "$tmp/out.txt" "$tmp/err.txt")"

refuses_sign() {
  local name=$1 want=$2
  shift 2
  if "$@"; then bad "$name: it signed"; return; fi
  if grep -q '^keyhole-release ' "$log"; then bad "$name: keyhole-release ran"; return; fi
  grep -q -- "$want" "$tmp/err.txt" && ok "sign refuses $name" || bad "sign refuses $name: $(tail -n 1 "$tmp/err.txt")"
}
setup; EVENT=pull_request refuses_sign "a pull request" "only a v\* tag push is signed" sign
setup; REF=refs/heads/main refuses_sign "a push to main" "only a v\* tag push is signed" sign
setup; REF=refs/tags/x1.2.3 refuses_sign "a tag that isn't v*" "only a v\* tag push is signed" sign
setup; SKEY= refuses_sign "an empty key secret" "MINISIGN_SECRET_KEY secret is empty" sign
setup; rm "$work/release/minisign.pub"; refuses_sign "without a pinned public key" "release/minisign.pub is missing" sign
setup; refuses_sign "an unbuilt keyhole-release" "is not built" sign KEYHOLE_RELEASE="$tmp/none"
setup; touch "$tmp/XFAIL"
if sign; then bad "a failed sign: it went on"; else
  grep -q '^node ' "$log" && bad "a failed sign: the verifier ran anyway" || ok "a failed sign stops before the verifier"
fi

# --- publish ---------------------------------------------------------------------------------
setup; sign
if publish; then ok "a signed tag tree is published"; else bad "a signed tag tree is published: $(tail -n 1 "$tmp/err.txt")"; fi
reg=https://forge.example/api/packages/example-org/npm/
mapfile -t pubs < <(grep '^npm publish' "$log" | sed 's/ --userconfig [^ ]*//')
[ "${pubs[*]}" = "npm publish npm/@vbcdx/keyhole-linux-x64-gnu/ --registry $reg --@vbcdx:registry=$reg --tag latest npm publish npm/@vbcdx/keyhole-linux-x64-musl/ --registry $reg --@vbcdx:registry=$reg --tag latest npm publish npm/@vbcdx/keyhole/ --registry $reg --@vbcdx:registry=$reg --tag latest" ] \
  && ok "the platform packages, then the meta package, to the org registry, as latest" || bad "publish calls: ${pubs[*]}"
# Where npm actually sends each one, and with which token (the fake resolves it as npm does).
effective() { grep '^npm-effective ' "$log" | cut -d' ' -f3-; }
want=()
for d in keyhole-linux-x64-gnu keyhole-linux-x64-musl keyhole; do want+=("$reg auth=NPM_PUBLISH_TOKEN"); done
mapfile -t eff < <(effective)
[ "$(printf '%s|' "${eff[@]}")" = "$(printf '%s|' "${want[@]}")" ] && ok "npm resolves all three to Forgejo, with Forgejo's token" || bad "effective: $(printf '%s|' "${eff[@]}")"
[ "$(grep -c '^npm-env token=present test-token=$' "$log")" = 3 ] && ok "npm has the token in its environment" || bad "npm env: $(grep npm-env "$log")"
grep -qxF '@vbcdx:registry=https://forge.example/api/packages/example-org/npm/' "$tmp/npmrc-seen" \
  && grep -qxF '//forge.example/api/packages/example-org/npm/:_authToken=${NPM_PUBLISH_TOKEN}' "$tmp/npmrc-seen" \
  && ok "the userconfig names the token's variable, not its value" || bad "npmrc: $(cat "$tmp/npmrc-seen")"
nocanary && ok "the token is in no argv, file, log or output" || bad "the token leaked"
conf=$(grep -m1 -o -- '--userconfig [^ ]*' "$log" | cut -d' ' -f2)
[ ! -e "$conf" ] && ok "the userconfig is removed afterwards" || bad "the userconfig is left at $conf"
grep -q '^release-ci-publish: NPM_TEST_REGISTRY is not set, so the test registry gets nothing$' "$tmp/out.txt" \
  && ok "with no test registry set, it says so and publishes to Forgejo only" || bad "no test registry: $(cat "$tmp/out.txt")"
[ "$(grep -n -m1 '^npm publish' "$log" | cut -d: -f1)" -gt "$(grep -n '^node ' "$log" | tail -n 1 | cut -d: -f1)" ] \
  && ok "the tree is verified before the first publish" || bad "the verifier runs after the first publish"
[ "$(grep -c '^npm-pack ' "$log")" = 3 ] \
  && [ "$(grep -n '^npm-pack ' "$log" | tail -n 1 | cut -d: -f1)" -lt "$(grep -n -m1 '^npm publish' "$log" | cut -d: -f1)" ] \
  && ok "npm's packed member list is read for all three packages before the first publish" \
  || bad "member check order: $(grep -n -e '^npm-pack ' -e '^npm publish' "$log" | tr '\n' ' ')"

# The test registry: the same packages, after Forgejo's, with its own token's variable.
treg=https://npm.test.example/
setup; sign; TREG=$treg publish && ok "a tag tree is published to both registries" || bad "both registries: $(tail -n 1 "$tmp/err.txt")"
want=()
for r in "$reg auth=NPM_PUBLISH_TOKEN" "$treg auth=NPM_TEST_REGISTRY_TOKEN"; do for d in 1 2 3; do want+=("$r"); done; done
mapfile -t eff < <(effective)
[ "$(printf '%s|' "${eff[@]}")" = "$(printf '%s|' "${want[@]}")" ] \
  && ok "npm sends three to Forgejo with its token, then three to the test registry with the test token" || bad "effective: $(printf '%s|' "${eff[@]}")"
mapfile -t dirs < <(grep '^npm-effective ' "$log" | cut -d' ' -f2)
[ "${dirs[*]}" = "npm/@vbcdx/keyhole-linux-x64-gnu/ npm/@vbcdx/keyhole-linux-x64-musl/ npm/@vbcdx/keyhole/ npm/@vbcdx/keyhole-linux-x64-gnu/ npm/@vbcdx/keyhole-linux-x64-musl/ npm/@vbcdx/keyhole/" ] \
  && ok "each registry gets the platform packages, then the meta package" || bad "order: ${dirs[*]}"
grep -q NPM_PUBLISH_TOKEN "$tmp/npmrc-seen" && bad "the test registry's userconfig holds the Forgejo token's line" \
  || ok "the test registry's userconfig holds only its own token's line"
[ "$(grep -c '^npm-env token=present test-token=present$' "$log")" = 6 ] && ok "npm has both tokens in its environment" || bad "npm env: $(grep npm-env "$log")"
grep -qxF '//npm.test.example/:_authToken=${NPM_TEST_REGISTRY_TOKEN}' "$tmp/npmrc-seen" \
  && ok "the userconfig names the test token's variable, not its value" || bad "npmrc: $(cat "$tmp/npmrc-seen")"
nocanary && ok "neither token is in any argv, file, log or output" || bad "a token leaked"
grep -q 'npm.test.example' "$tmp/out.txt" && grep -q 'published to npm.test.example$' "$tmp/out.txt" \
  && ok "the log names the host only" || bad "log: $(cat "$tmp/out.txt")"

# A project .npmrc in the working directory outranks --userconfig: the command-line scope still wins.
setup; sign; printf '@vbcdx:registry=https://wrong.example/\n' > "$work/.npmrc"; TREG=$treg publish
grep -q 'wrong.example' "$log" && bad "a project .npmrc redirected a publish: $(effective | sort -u)" \
  || ok "a project .npmrc can't redirect either registry's publish"
rm -f "$work/.npmrc"

# The test registry failing after Forgejo succeeded: Forgejo is complete, the job is red.
setup; sign; printf '%s' "$treg" > "$tmp/FAIL_REGISTRY"
if TREG=$treg publish; then bad "a failing test registry: the job passed"
else
  [ "$(effective | grep -c "^$reg auth=NPM_PUBLISH_TOKEN$")" = 3 ] && [ "$(effective | grep -c "^$treg ")" = 1 ] \
    && ok "a failing test registry: Forgejo has all three, the job fails at the first test-registry publish" || bad "after a test-registry failure: $(effective | tr '\n' '|')"
fi

setup 1.3.0-rc.1; sign; VERSION=1.3.0-rc.1 publish
[ "$(grep -c -- '--tag next' "$log")" = 3 ] && ok "a pre-release is published as next, never latest" || bad "pre-release tag: $(grep '^npm publish' "$log")"

refuses_publish() {
  local name=$1 want=$2
  shift 2
  if "$@"; then bad "$name: it published"; return; fi
  if grep -q '^npm ' "$log"; then bad "$name: npm ran"; return; fi
  grep -q -- "$want" "$tmp/err.txt" && ok "publish refuses $name" || bad "publish refuses $name: $(tail -n 1 "$tmp/err.txt")"
}

setup; sign; : > "$log"; EVENT=pull_request refuses_publish "a pull request" "only a v\* tag push is published" publish
setup; sign; : > "$log"; REF=refs/heads/main refuses_publish "a push to main" "only a v\* tag push is published" publish
setup; sign; : > "$log"; PTOKEN= refuses_publish "an empty token secret" "NPM_PUBLISH_TOKEN secret is empty" publish
setup; sign; : > "$log"; OWNER= refuses_publish "no repository owner" "GITHUB_REPOSITORY_OWNER is not set" publish
setup; sign; : > "$log"; OWNER='a/../b' refuses_publish "an owner that isn't a name" "GITHUB_REPOSITORY_OWNER may only contain letters, digits, '.', '_' and '-'" publish
setup; sign; : > "$log"; OWNER=$'ok\nbad' refuses_publish "an owner with a newline" "GITHUB_REPOSITORY_OWNER must be a single line" publish
setup; sign; : > "$log"; OWNER='..' refuses_publish "an owner of .." "GITHUB_REPOSITORY_OWNER must not be '..'" publish
setup; sign; : > "$log"; OWNER='a@b' refuses_publish "an owner with @" "GITHUB_REPOSITORY_OWNER may only contain letters, digits, '.', '_' and '-'" publish
setup; sign; : > "$log"; OWNER='-bad' refuses_publish "an owner with a leading -" "GITHUB_REPOSITORY_OWNER must not start with '-'" publish
setup; sign; : > "$log"; OWNER='.bad' refuses_publish "an owner with a leading ." "GITHUB_REPOSITORY_OWNER must not start with '.'" publish
setup; sign; : > "$log"; OWNER='_bad' refuses_publish "an owner with a leading _" "GITHUB_REPOSITORY_OWNER must start with a letter or digit" publish
# The signature pair, pinned as two separate cases: (a) no checksums.json.minisig at all is
# refused by the presence check before any verifier runs; (b) a signature file that exists but
# is not the one this run wrote is refused by the verifier. (b) writes its placeholder in the
# case itself, never in setup(), so neither half can be disarmed by a shared fixture.
setup; refuses_publish "an unsigned tree" "the tree is not signed" publish
setup; sign
printf 'untrusted comment: signature from another signing run\nOTHER-SIG\n' \
  > "$work/npm/@vbcdx/keyhole/checksums.json.minisig"
: > "$log"
refuses_publish "a signature that does not verify" "does not verify under release/minisign.pub" publish
setup; sign; : > "$log"; rm "$work/release/minisign.pub"
refuses_publish "a tree with no pinned public key" "release/minisign.pub is missing" publish
setup; sign; : > "$log"; TREG=$treg TTOKEN= refuses_publish "a test registry with an empty token" "NPM_TEST_REGISTRY_TOKEN secret is empty" publish
setup; sign; : > "$log"; TREG=http://npm.test.example/ refuses_publish "a cleartext test registry" "must be an https URL ending in /" publish
setup; sign; : > "$log"; TREG=https://npm.test.example refuses_publish "a test registry URL with no trailing /" "must be an https URL ending in /" publish
setup; sign; : > "$log"; TREG=$reg refuses_publish "a test registry that is the Forgejo registry" "is the Forgejo registry" publish
url_pw=URL-PW-CANARY
setup; sign; : > "$log"; TREG="https://u:${url_pw}@npm.test.example/" refuses_publish "credentials in the test registry URL" "must not carry credentials" publish
grep -q URL-PW-CANARY "$tmp/err.txt" "$tmp/out.txt" "$log" && bad "the refused URL's credentials reached the output" || ok "a refused URL is not printed"
setup; sign; : > "$log"; TREG=https://registry.npmjs.org/ refuses_publish "npmjs as the test registry" "names a public registry" publish
setup; sign; : > "$log"; TREG=https://npm.pkg.github.com/ refuses_publish "GitHub's registry as the test registry" "names a public registry" publish
setup; sign; : > "$log"; VERSION=9.9.9 refuses_publish "a package of another version" "is not version 9.9.9" publish
setup; sign; : > "$log"; rm -r "$work/npm/@vbcdx/keyhole-linux-x64-gnu" "$work/npm/@vbcdx/keyhole-linux-x64-musl"
refuses_publish "a tree with no platform package" "has no package.json" publish

# --- the install-time-execution path: the manifest fields and the packed member list -----------
# The control is the published tree above; below, each case changes one thing. npm's pack runs,
# so the assertion is that no publish did.
refuses_after_pack() {
  local name=$1 want=$2
  shift 2
  if "$@"; then bad "$name: it published"; return; fi
  if grep -q '^npm publish' "$log"; then bad "$name: npm publish ran"; return; fi
  grep -q -- "$want" "$tmp/err.txt" && ok "publish refuses $name" || bad "publish refuses $name: $(tail -n 1 "$tmp/err.txt")"
}

# A platform manifest carrying postinstall, with a files entry that admits x.js and x.js written
# beside it: a valid, self-consistent package, refused on the field with no publish.
setup; sign
python3 - "$work/npm/@vbcdx/keyhole-linux-x64-gnu" <<'PY'
import json, os, sys
d = sys.argv[1]
m = json.load(open(os.path.join(d, "package.json")))
m["files"] = ["bin/", "x.js"]
m["scripts"] = {"postinstall": "node x.js"}
json.dump(m, open(os.path.join(d, "package.json"), "w"))
with open(os.path.join(d, "x.js"), "w") as f:
    f.write("process.exit(0)\n")
PY
: > "$log"
refuses_after_pack "a platform manifest carrying postinstall" "package.json carries scripts" publish
grep -q '@vbcdx/keyhole-linux-x64-gnu: package.json carries scripts' "$tmp/err.txt" \
  && ok "the refusal names the platform package and the field" || bad "manifest refusal: $(cat "$tmp/err.txt")"

# An extra member with the manifest unchanged: a second file under `bin/`, which the manifest's
# `files` admits and the tree does not declare.
setup; sign; printf 'extra\n' > "$work/npm/@vbcdx/keyhole-linux-x64-musl/bin/x"; : > "$log"
refuses_after_pack "an extra member with an unchanged manifest" "bin/x is not in the declared set" publish
grep -q '@vbcdx/keyhole-linux-x64-musl: bin/x is not in the declared set' "$tmp/err.txt" \
  && ok "the CI refusal names the package and the extra member" || bad "extra member: $(cat "$tmp/err.txt")"

# The meta package's member set is declared too, README.md included: a file the tree does not
# declare is refused even when the manifest's `files` admits it, and the refusal names it.
setup; sign
python3 - "$work/npm/@vbcdx/keyhole" <<'PY'
import json, os, sys
d = sys.argv[1]
m = json.load(open(os.path.join(d, "package.json")))
m["files"].append("NOTICE.md")
json.dump(m, open(os.path.join(d, "package.json"), "w"))
with open(os.path.join(d, "NOTICE.md"), "w") as f:
    f.write("not part of the tree\n")
PY
: > "$log"
refuses_after_pack "a meta member the tree does not declare" "NOTICE.md is not in the declared set" publish
grep -q '@vbcdx/keyhole: NOTICE.md is not in the declared set' "$tmp/err.txt" \
  && ok "the CI refusal names the meta package and the member" || bad "meta extra member: $(cat "$tmp/err.txt")"

# And README.md is a declared member, not an optional extra: a meta tree without it is refused
# by name, from the file list npm printed.
setup; sign; rm "$work/npm/@vbcdx/keyhole/README.md"; : > "$log"
refuses_after_pack "a meta tree with no README.md" "the declared member README.md is missing" publish

# A member whose name only differs from a declared one by whitespace is another file:
# the name is compared exactly as it is packed, never trimmed into the declared set.
setup; sign
python3 - "$work/npm/@vbcdx/keyhole" <<'PY'
import json, os, sys
d = sys.argv[1]
m = json.load(open(os.path.join(d, "package.json")))
m["files"].append("README.md ")
json.dump(m, open(os.path.join(d, "package.json"), "w"))
with open(os.path.join(d, "README.md "), "w") as f:
    f.write("undeclared\n")
PY
: > "$log"
refuses_after_pack "a meta member whose name only differs by a trailing space" "is not one the tree writes" publish

# directories.bin is npm's other way to declare an executable. The manifest is an
# allow-list of the keys the packer writes, so the key is refused even though `bin`
# is not what it is spelled.
setup; sign
python3 - "$work/npm/@vbcdx/keyhole-linux-x64-gnu/package.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["directories"] = {"bin": "bin"}
json.dump(m, open(sys.argv[1], "w"))
PY
: > "$log"
refuses_after_pack "a platform manifest carrying directories" "package.json carries directories" publish

# A platform manifest carrying a dependency field of its own. optionalDependencies resolve
# and install at the consumer exactly as dependencies do (a failure is tolerated, not
# skipped), and npm 7+ installs peers; both run that dependency's install scripts.
for field in optionalDependencies peerDependencies; do
  setup; sign
  python3 - "$work/npm/@vbcdx/keyhole-linux-x64-gnu/package.json" "$field" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m[sys.argv[2]] = {"x": "1.0.0"}
json.dump(m, open(sys.argv[1], "w"))
PY
  : > "$log"
  refuses_after_pack "a platform manifest carrying $field" "package.json carries $field" publish
  grep -q "@vbcdx/keyhole-linux-x64-gnu: package.json carries $field" "$tmp/err.txt" \
    && ok "the CI refusal names the platform package and $field" || bad "platform $field refusal: $(cat "$tmp/err.txt")"
done

# A meta manifest carrying scripts, a dependency field of its own, and one pinning another
# version: the meta's own fields. `dependencies` and `peerDependencies` are the same
# install-time execution path one hop away, so both paths refuse them, and each refusal names
# the package and the field.
setup; sign
python3 - "$work/npm/@vbcdx/keyhole/package.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["scripts"] = {"postinstall": "node x.js"}
json.dump(m, open(sys.argv[1], "w"))
PY
: > "$log"
refuses_after_pack "a meta manifest carrying postinstall" "package.json carries scripts" publish
setup; sign
python3 - "$work/npm/@vbcdx/keyhole/package.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["dependencies"] = {"x": "1.0.0"}
json.dump(m, open(sys.argv[1], "w"))
PY
: > "$log"
refuses_after_pack "a meta manifest carrying dependencies" "package.json carries dependencies" publish
grep -q '@vbcdx/keyhole: package.json carries dependencies' "$tmp/err.txt" \
  && ok "the CI refusal names the meta package and dependencies" || bad "meta dependencies refusal: $(cat "$tmp/err.txt")"
setup; sign
python3 - "$work/npm/@vbcdx/keyhole/package.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["peerDependencies"] = {"x": "1.0.0"}
json.dump(m, open(sys.argv[1], "w"))
PY
: > "$log"
refuses_after_pack "a meta manifest carrying peerDependencies" "package.json carries peerDependencies" publish
grep -q '@vbcdx/keyhole: package.json carries peerDependencies' "$tmp/err.txt" \
  && ok "the CI refusal names the meta package and peerDependencies" || bad "meta peerDependencies refusal: $(cat "$tmp/err.txt")"
setup; sign
python3 - "$work/npm/@vbcdx/keyhole/package.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["optionalDependencies"]["@vbcdx/keyhole-linux-x64-gnu"] = "9.9.9"
json.dump(m, open(sys.argv[1], "w"))
PY
: > "$log"
refuses_after_pack "a meta pin to another version" "optionalDependencies pins @vbcdx/keyhole-linux-x64-gnu to 9.9.9, want 1.2.3" publish

# The tree's own inputs: no checksums.json, an empty platform list, npm's output with no files
# array, and a publish without the helper are each refused before anything is published.
setup; sign; : > "$log"; rm "$work/npm/checksums.json"
refuses_after_pack "a tree with no checksums.json" "checksums.json is missing" publish
setup; sign; : > "$log"; echo '{"schema":1,"package":"@vbcdx/keyhole","version":"1.2.3","files":{}}' > "$work/npm/checksums.json"
refuses_after_pack "a checksums.json listing no package" "checksums.json lists no package" publish
setup; sign; : > "$log"; touch "$tmp/NO_FILES"
refuses_after_pack "npm pack output with no files array" "printed no files array" publish
setup; sign; : > "$log"; cp "$repo/ci/release-ci-publish.sh" "$tmp/without-helper.sh"
if ( cd "$work" && env PATH="$bin:$PATH" KEYHOLE_RELEASE="$bin/keyhole-release" GITHUB_EVENT_NAME=push \
    GITHUB_REF=refs/tags/v1.2.3 GITHUB_SERVER_URL=https://forge.example GITHUB_REPOSITORY_OWNER=example-org \
    NPM_PUBLISH_TOKEN="$TOKEN" "$tmp/without-helper.sh" 1.2.3 npm ) > "$tmp/out.txt" 2> "$tmp/err.txt"; then
  bad "a publish without the member-check helper: it published"
elif grep -q '^npm publish' "$log"; then bad "a publish without the helper: npm publish ran"
elif grep -q 'release-assert-package.sh is missing' "$tmp/err.txt"; then ok "publish refuses to run without its member check"
else bad "no helper: $(tail -n 1 "$tmp/err.txt")"; fi

# --- the workflow ----------------------------------------------------------------------------
# Each secret is used in exactly one step, and that step runs on v* tag pushes only; keyhole-release
# is built in a step of its own before the key's step, and the token's step comes after signing.
python3 - "$repo/.forgejo/workflows/ci.yml" <<'PY' && ok "each secret is in one v*-tag-only step; build, sign, publish in that order" || bad "the workflow's secret steps"
import re, sys
text = open(sys.argv[1]).read()
steps = re.split(r"\n(?=      - )", text)
tag_if = "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
names = ("MINISIGN_SECRET_KEY", "NPM_PUBLISH_TOKEN", "NPM_TEST_REGISTRY_TOKEN")
uses = {name: [i for i, s in enumerate(steps) if f"secrets.{name}" in s] for name in names}
all_secret_refs = re.findall(r"secrets\.(\w+)", text)
assert sorted(set(all_secret_refs)) == sorted(names), all_secret_refs
assert all(len(v) == 1 for v in uses.values()), uses
sign, pub = uses["MINISIGN_SECRET_KEY"][0], uses["NPM_PUBLISH_TOKEN"][0]
# The test registry's token rides in the same publish step, never another.
assert uses["NPM_TEST_REGISTRY_TOKEN"] == [pub], uses
assert tag_if in steps[sign] and "ci/release-ci-sign.sh" in steps[sign], steps[sign]
assert tag_if in steps[pub] and "ci/release-ci-publish.sh" in steps[pub], steps[pub]
build = [i for i, s in enumerate(steps) if "go build -o .release/keyhole-release ./cmd/keyhole-release" in s and tag_if in s]
assert build and build[0] < sign < pub, (build, sign, pub)
assert "secrets." not in steps[build[0]], steps[build[0]]
# The off-CI publish script is never run by a workflow; only its test is, and that step
# carries no secret. The test's own name is removed first, since it contains the script's.
offci = [s for i, s in enumerate(steps) if "ci/test-release-publish-offci.sh" in s]
assert len(offci) == 1, offci
assert "secrets." not in offci[0] and "env:" not in offci[0], offci[0]
assert "release-publish-offci.sh" not in text.replace("test-release-publish-offci.sh", ""), \
    "a workflow step runs the off-CI publish script"
PY

# No job a v* tag run reaches restores a cache a PR run could have written. The workflow triggers on v* tags, and no job has an event `if:`, so that is
# every job. setup-go must say `cache: false`, or (go/web only) the exact tag-off expression;
# setup-node names no cache, or the exact tag-off expression; the release job is cold on every
# run; a step has at most one `cache:` key; no actions/cache step; no run step touches a
# cache directory or cache variable.
python3 - "$repo/.forgejo/workflows/ci.yml" <<'PY' && ok "no job a v* run reaches restores a PR-writable cache" || bad "a job a v* run reaches restores a cache"
import re, sys
text = open(sys.argv[1]).read()
GO_OFF = "${{ !startsWith(github.ref, 'refs/tags/') }}"
NODE_OFF = "${{ !startsWith(github.ref, 'refs/tags/') && 'npm' || '' }}"
body = text[text.index("\njobs:\n"):]
jobs = re.findall(r"\n  ([A-Za-z0-9_-]+):\n(.*?)(?=\n  [A-Za-z0-9_-]+:\n|\Z)", body, re.S)
names = [n for n, _ in jobs]
assert {"go", "web", "release"} <= set(names), names
for name, job in jobs:
    # An event filter would change which jobs a tag run reaches: then this check must change too.
    assert not re.search(r"^    if:", job, re.M), f"{name}: a job-level if: (update this check)"
    for step in re.split(r"\n(?=      - )", job):
        caches = re.findall(r"^          cache: *(.*?) *$", step, re.M)
        assert len(caches) <= 1, f"{name}: a step with {len(caches)} cache: keys"
        cache = caches[0] if caches else None
        if re.search(r"uses: \S*/setup-go@", step):
            ok = cache == "false" or (name != "release" and cache == GO_OFF)
            assert ok, f"{name}: setup-go cache: {cache!r}"
        elif re.search(r"uses: \S*/setup-node@", step):
            ok = cache is None or (name != "release" and cache == NODE_OFF)
            assert ok, f"{name}: setup-node cache: {cache!r}"
        else:
            assert cache is None, f"{name}: a cache: key on another step"
        assert not re.search(r"uses: \S*/cache(@|/)", step), f"{name}: an actions/cache step"
        assert not re.search(r"\.cache\b|go/pkg/mod|/\.npm\b|\bGOCACHE\b|\bGOMODCACHE\b|npm_config_cache|--cache\b", step), \
            f"{name}: a step touches a cache directory or variable"
PY

exit "$failed"
