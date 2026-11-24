#!/usr/bin/env bash
# Picks the coverage checker CI runs, and writes its source to OUT:
#   ci/coverage/checker.sh OUT
# On a pull request (EVENT=pull_request), it is the BASE branch's
# ci/coverage/covercheck/main.go, so a PR can't weaken the checker it is
# judged by. Only when the base has no checker yet (the PR that adds the
# gate) does it take the PR's own, and says so. On any other event (a push to
# main, a tag) it is the tree's own copy: that is already the reviewed one.
# covercheck is standard library only, so `go run OUT` runs it as one file.
# A fetch or read error fails: it never falls back to the PR's copy.
set -euo pipefail

out=${1:?usage: ci/coverage/checker.sh OUT}
path=ci/coverage/covercheck/main.go

if [ "${EVENT:-}" != pull_request ]; then
  cp -- "$path" "$out"
  echo "coverage checker: this tree's $path (event ${EVENT:-unset})"
  exit 0
fi
base=${BASE:?BASE, the base branch of the pull request, is not set}
git fetch --quiet --no-tags --depth=1 origin "+refs/heads/$base:refs/remotes/origin/$base"
# ls-tree fails on an error and prints nothing for a missing path.
have=$(git ls-tree --name-only "refs/remotes/origin/$base" -- "$path")
if [ -z "$have" ]; then
  cp -- "$path" "$out"
  echo "coverage checker: $base has none yet, so this pull request's own (the one that adds it)"
  exit 0
fi
git show "refs/remotes/origin/$base:$path" > "$out"
echo "coverage checker: $base's $path ($(git rev-parse --short "refs/remotes/origin/$base"))"
