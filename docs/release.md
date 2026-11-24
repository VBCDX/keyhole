# Releasing Keyhole (npm)

The Keyhole server ships as the npm package `@vbcdx/keyhole`, in the same
signed layout as `@vbcdx/sidecar` (vbcdx-core). The vbcdx service installer
verifies that layout before it copies anything to a host. The package never
runs from `node_modules`: it has no `scripts` and no `bin`.

## What a release is

```text
npm/checksums.json(.minisig)                  what `--from npm` verifies
npm/@vbcdx/keyhole/                           the meta package (the same checksums.json + signature)
npm/@vbcdx/keyhole-linux-x64-gnu/bin/keyhole  one package per platform
npm/@vbcdx/keyhole-linux-x64-musl/bin/keyhole
```

- `keyhole` is one static binary (`CGO_ENABLED=0`, `-trimpath`), so the glibc and
  musl packages carry the same file. npm installs only the one whose `libc`
  matches the host. The names are the installer's `hostPlatform()` ids.
- `checksums.json` is `{"schema":1,"package":"@vbcdx/keyhole","version","files"}`,
  with `files` keyed `@vbcdx/keyhole-<platform>/bin/keyhole` (SHA-256).
- Its minisign signature is prehashed (Ed25519 over BLAKE2b-512). Its trusted
  comment is exactly `vbcdx-release @vbcdx/keyhole <version>`, so a signature
  can't be replayed under another package or version.
- `keyhole --version` prints `keyhole <version>`, stamped at build time with
  `-ldflags -X main.version=<version>`. CI fails a build whose binary prints
  anything else.

## The CI release job (`.forgejo/workflows/ci.yml`, job `release`)

Every run:

1. tests the release scripts: `ci/test-release-tag.sh` and `ci/test-release-ci.sh`;
2. builds the web app and the static binary **cold**, restoring no Go or npm cache, at version `0.0.0-ci.<run>` or, on a `v*` tag, the tag's version. The go and web jobs restore their caches on PR and main runs only, never on a tag run: any PR's run can write those caches, so a PR must never be able to seed what a tag builds, tests or signs. `ci/test-release-ci.sh` checks every job. (The docker and compose jobs build on the runner's shared Docker daemon, whose layer cache this doesn't cover.)
3. checks that the binary is static and that it reports that version;
4. packs the tree (`go run ./cmd/keyhole-release pack VERSION dist npm`);
5. runs the contract test: the installer's own minisign verifier
   (`ci/installer-verifier`, vendored from VBCDX/vbcdx and pinned by
   `SHA256SUMS`) must accept the tree signed with a throwaway key, and must refuse
   it under another key or with one byte of the binary changed;
6. keeps `dist/` and `npm/` as run artifacts.

On a `v*` tag push only:

1. `ci/release-tag.sh` gates the tag. It must be `v<semver>` and annotated, name
   itself, point at the commit, and be on `main`. Once `main` has a
   `release/allowed_signers`, the tag must also be signed by a key in it.
2. `keyhole-release` is built **before** any secret is in the environment.
3. `ci/release-ci-sign.sh` signs with the DEV release key. It reads the
   `MINISIGN_SECRET_KEY` secret (a passwordless minisign key) on stdin only, and
   refuses a key that isn't `release/minisign.pub`'s. The installer's verifier
   then checks the result under that pinned key.
4. `ci/release-ci-publish.sh` publishes the platform packages, then the meta
   package, to the org's Forgejo npm registry (`NPM_PUBLISH_TOKEN`) and, when
   the `NPM_TEST_REGISTRY` variable is set, to the test registry
   (`NPM_TEST_REGISTRY_TOKEN`). It publishes nothing unsigned, and a pre-release
   goes out as `next`, never `latest`. It refuses a public registry, an http URL
   and credentials in the URL.

Each secret appears in exactly one tag-only step, and `ci/test-release-ci.sh`
fails CI if that ever changes. A repository secret can be read by any writer's
workflow run: that is accepted for the DEV key, which is replaced before any
public publish.

## Off CI with the release key

The candidate that goes to the internal registries is built, signed and published
off CI, on the signing host, so the bytes tested are the bytes released. The key is
a passwordless minisign key in a 0600 file on that host: it is never a repository
secret, and it is never the DEV key the CI job uses.

Run this from a fresh clone, checked out at the release tag's commit. The release
tree is built beside the clone, not in it: `ci/release-publish-offci.sh` refuses a
checkout that is not clean, and the tree it publishes is not repository content.

```sh
git clone https://<forgejo host>/<owner>/keyhole.git && cd keyhole
git checkout "v$VERSION"                     # the tag, never a branch
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o dist/keyhole ./cmd/keyhole
(cd dist && sha256sum keyhole > SHA256SUMS)
go run ./cmd/keyhole-release pack "$VERSION" dist npm
TREE="../release-$VERSION"                   # outside the checkout, so the publish step sees a clean tree
mkdir -p "$TREE"
printf '\n' | cat - "$KEYFILE" | go run ./cmd/keyhole-release sign --public-key release/minisign.pub \
  npm/checksums.json npm/@vbcdx/keyhole/checksums.json
node ci/installer-verifier/verify.mjs npm "$(sed -n 2p release/minisign.pub)" "$VERSION"   # the signed tree, before anything is published
for d in npm/@vbcdx/keyhole-linux-x64-gnu npm/@vbcdx/keyhole-linux-x64-musl npm/@vbcdx/keyhole; do
  npm pack --ignore-scripts --pack-destination "$TREE" "$d"
done
cp npm/checksums.json npm/checksums.json.minisig "$TREE"/
NPM_PUBLISH_REGISTRY=https://<forgejo host>/api/packages/<owner>/npm/ \
  ci/release-publish-offci.sh --token-file "$TOKENFILE" "$VERSION" "$TREE"
```

`release-publish-offci.sh` checks the tree before it contacts any registry, and
refuses with nothing published when a check fails:

1. **the checkout is the release tag's commit** — `ci/release-tag.sh "v$VERSION"
   "$(git rev-parse HEAD)"` passes: the tag is annotated, names itself, points at
   HEAD and is on `main`, and once `main` has a `release/allowed_signers` it must
   also be signed by a key in it (until then the script says the signature is not
   checked); the same gate the CI job runs. `git status --porcelain` is empty;
2. **the tree is the tree that was signed** — the installer's own verifier accepts
   it under `release/minisign.pub`, the meta package carries that same
   `checksums.json` and `checksums.json.minisig` byte for byte, and every `.tgz`'s
   `bin/keyhole` is the binary in `dist/SHA256SUMS`;
3. **the registries are the internal ones** — `NPM_PUBLISH_REGISTRY` (Forgejo) and,
   when `NPM_TEST_REGISTRY` names one, the test registry; never a public one, never
   an http URL, never credentials in the URL.

What that signature covers, and what it does not: `checksums.json` lists each
`@vbcdx/keyhole-<platform>/bin/keyhole` and its SHA-256, so the two platform
binaries are signed. Each package's `package.json` is not signed, including the
meta package's `optionalDependencies` pins that select the platform packages.

It publishes the packed `.tgz` files themselves, never a repack, as `next`, base
packages first and the meta package last. It records npm's `dist.integrity` for each
package in `$TREE/SHA512SUMS` and then compares every registry's
`npm view … dist.integrity` against it, so a registry that serves other bytes fails
the run.

The public step later publishes **the same files**, with a granular npm token and
2FA, in the same order — platform packages first, the meta package last, so
`latest` never resolves to a meta package whose platforms are not up yet — and
compares npmjs the same way, against the tree's own `SHA512SUMS`:

```sh
for f in "$TREE"/vbcdx-keyhole-linux-x64-gnu-"$VERSION".tgz "$TREE"/vbcdx-keyhole-linux-x64-musl-"$VERSION".tgz "$TREE"/vbcdx-keyhole-"$VERSION".tgz; do
  npm publish "$f" --registry https://registry.npmjs.org/ --tag latest --otp "$OTP"
done
while read -r name want; do
  got=$(npm view "$name@$VERSION" dist.integrity --registry https://registry.npmjs.org/)
  [ "$got" = "$want" ] || { echo "$name@$VERSION on npmjs is $got, the packed tree is $want" >&2; exit 1; }
done < "$TREE/SHA512SUMS"
```

The file names are the ones `npm pack` writes: the package name with the
leading `@` dropped and its `/` turned into a `-` (`@vbcdx/keyhole` →
`vbcdx-keyhole-<version>.tgz`).

`next` on the internal registries moves back for all three packages, each of which
carries its own tag:

```sh
for p in @vbcdx/keyhole-linux-x64-gnu @vbcdx/keyhole-linux-x64-musl @vbcdx/keyhole; do
  npm dist-tag add "$p@<previous>" next --registry <registry>
done
```

## Locally

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=0.1.0-dev.1" -o dist/keyhole ./cmd/keyhole
(cd dist && sha256sum keyhole > SHA256SUMS)
go run ./cmd/keyhole-release pack 0.1.0-dev.1 dist npm
rm -f /tmp/key.pub   # contract-sign refuses an existing --public-key-out
go run ./cmd/keyhole-release contract-sign --public-key-out /tmp/key.pub npm/checksums.json npm/@vbcdx/keyhole/checksums.json
go run ./cmd/keyhole-release verify npm /tmp/key.pub 0.1.0-dev.1
```

Installing on a host is the installer's side: `vbcdx install service keyhole-server`,
documented in the vbcdx installer's `docs/keyhole-server.md` (and summarised in this repo's
README, "Install").
