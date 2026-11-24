# Coverage gate

CI fails when Go test coverage drops below the floor. The target is 100%,
reached from behavioural tests.

## What is measured

- **Go statements.** The `go` job runs the whole suite a second time,
  without the race detector, on SQLite and Postgres, with
  `-covermode=atomic -coverpkg=./... -coverprofile=cover.out`. `covercheck` reads that profile, drops the files
  in `exclusions`, and fails when what's left is below the percentage in
  `floor`. It rounds down to a tenth of a percent.
- **Branches in Go.** Go's coverage tool counts statements, not branches: a
  condition whose other outcome is never taken can still show as covered.
  The branch evidence is a **mutation pass on every condition** in each test
  batch: flip, drop or short-circuit the condition and a test must fail. A
  surviving condition mutant is a finding, fixed in the same batch. Each batch
  PR lists its mutants.

## The rules

- **The floor is a ratchet.** It is never lowered. Each test batch PR raises
  it to the coverage it reaches, until it is 100.0. CI enforces it: on a pull
  request, `covercheck ratchet` fails if the floor is below the base branch's.
- **Exclusions are reviewed, one exact file each, with a reason.**
  `covercheck` refuses globs, directories and absolute paths, and an entry
  naming a file that isn't in the profile (a stale one). On a pull request,
  `covercheck ratchet` also fails when the PR adds an exclusion the base
  branch doesn't have, unless the PR carries the `coverage-exclusion` label:
  a new exclusion gets its own reviewed PR. Removing one is always allowed.
- **Test-only exclusions stay test-only.** An entry whose reason starts with
  `test-only` must be a package that no other package imports in a non-test
  build. `covercheck testonly` checks this on every run from `go list`, so a
  production import can't put real code under an exclusion.
- **Tests test behaviour.** A test that only executes code without checking
  what it did, or that tests a mock of this repository's own code, doesn't
  count toward the target.
- **It fails closed.** A missing, empty or malformed profile, or a floor or
  exclusions file that doesn't parse, fails the job.

## Limits

On a pull request, all three steps (the gate, `testonly` and the ratchet) run
the **base branch's** `covercheck`, picked by `ci/coverage/checker.sh`, so a
PR that weakens `covercheck` is still judged by the reviewed one.
`ci/coverage/test-checker.sh` proves it in CI: on a real git remote, a PR
whose `covercheck` always passes still fails the gate. What a PR can still
change is the workflow and `checker.sh` themselves: any change under
`ci/coverage/` or `.forgejo/workflows/` is a gate change that reviewers check
on its own. The `coverage-exclusion` label can be set by the PR's author: it
marks the PR for that review, it doesn't approve it. Adding the label doesn't
re-run CI (`pull_request` runs on pushes, not on labels): push again, or
re-run the job, after labelling. `go list ./...` sees the imports of the
default build only, so an import behind a build constraint isn't checked by
`testonly`.

## Running it locally

```
go test -count=1 -covermode=atomic -coverpkg=./... -coverprofile=cover.out ./...
go run ./ci/coverage/covercheck -profile cover.out -floor ci/coverage/floor \
  -exclusions ci/coverage/exclusions -module github.com/VBCDX/keyhole
go list -f '{{.ImportPath}}{{range .Imports}} {{.}}{{end}}' ./... \
  | go run ./ci/coverage/covercheck testonly -exclusions ci/coverage/exclusions \
      -module github.com/VBCDX/keyhole
```

Without a Postgres URL the store tests run on SQLite only, so a local number
can be lower than CI's.
