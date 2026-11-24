#!/usr/bin/env bash
# Tests ci/coverage/checker.sh against a real git remote: on a pull request
# whose own covercheck always passes, the gate still fails, because the base
# branch's checker runs. Run by CI; needs git and go.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
fail() { echo "test-checker: FAIL: $*" >&2; exit 1; }
ok() { echo "ok    $*"; }

git init --quiet --bare "$tmp/origin.git"
git -c init.defaultBranch=main init --quiet "$tmp/work"
cd "$tmp/work"
git config user.email test@example.invalid
git config user.name test
git remote add origin "$tmp/origin.git"
mkdir -p ci/coverage/covercheck
cp -- "$root/ci/coverage/checker.sh" ci/coverage/checker.sh
cp -- "$root/ci/coverage/covercheck/main.go" ci/coverage/covercheck/main.go
printf '90\n' > ci/coverage/floor
printf '# none\n' > ci/coverage/exclusions
git add -A && git commit --quiet -m base && git push --quiet origin HEAD:refs/heads/main

# The pull request weakens the checker: main returns at once, so it always
# passes.
git switch --quiet -c pr
cat > ci/coverage/covercheck/main.go <<'GO'
package main

func main() {}
GO
git commit --quiet -am "a weakened checker"

# A profile at 50%, under the floor of 90.
printf 'mode: set\nexample.com/m/a.go:1.1,2.2 1 1\nexample.com/m/a.go:3.1,4.2 1 0\n' > "$tmp/cover.out"
gate() { go run "$1" -profile "$tmp/cover.out" -floor ci/coverage/floor -exclusions ci/coverage/exclusions -module example.com/m; }

# The control: the PR's own checker passes the low profile.
gate ci/coverage/covercheck/main.go > "$tmp/own.log" 2>&1 || fail "the weakened checker didn't pass (the test is vacuous)"
ok "the PR's own (weakened) checker passes a 50% profile"

EVENT=pull_request BASE=main ci/coverage/checker.sh "$tmp/picked.go" > "$tmp/pick.log"
grep -q "main's ci/coverage/covercheck/main.go" "$tmp/pick.log" || fail "the pull request didn't take the base's checker: $(cat "$tmp/pick.log")"
if gate "$tmp/picked.go" > "$tmp/gate.log" 2>&1; then
  fail "the gate passed a 50% profile on a pull request with a weakened checker"
fi
grep -q "below the floor 90.0%" "$tmp/gate.log" || fail "the gate failed for another reason: $(cat "$tmp/gate.log")"
ok "on a pull request, the base's checker runs and the gate fails below the floor"

# A push runs the tree's own checker (main's, once merged).
EVENT=push ci/coverage/checker.sh "$tmp/push.go" > "$tmp/push.log"
cmp -s "$tmp/push.go" ci/coverage/covercheck/main.go || fail "a push didn't take the tree's checker"
ok "a push takes the tree's own checker"

# A base with no checker yet (the PR that adds the gate) takes the PR's own.
git switch --quiet --orphan empty && git commit --quiet --allow-empty -m empty && git push --quiet origin HEAD:refs/heads/bare
git switch --quiet pr
EVENT=pull_request BASE=bare ci/coverage/checker.sh "$tmp/boot.go" > "$tmp/boot.log"
grep -q "has none yet" "$tmp/boot.log" && cmp -s "$tmp/boot.go" ci/coverage/covercheck/main.go || fail "bootstrap: $(cat "$tmp/boot.log")"
ok "a base with no checker takes the pull request's own, and says so"

# A base that can't be fetched fails: never a fallback to the PR's copy.
if EVENT=pull_request BASE=no-such-branch ci/coverage/checker.sh "$tmp/none.go" > "$tmp/none.log" 2>&1; then
  fail "an unfetchable base fell back"
fi
ok "an unfetchable base fails"
