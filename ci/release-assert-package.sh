#!/usr/bin/env bash
# Asserts one packed package before it is published: its member list is exactly the
# set the tree declares, and its manifest carries no field that runs code at a
# consumer's install time. Both publish paths call it before their first `npm
# publish` — ci/release-publish-offci.sh with a tarball's members (`tar -tzf`),
# ci/release-ci-publish.sh with npm's own list (`npm pack --dry-run --json`) — so
# the two paths cannot drift.
#   ci/release-assert-package.sh --kind platform|meta --version VERSION \
#     --manifest FILE --members FILE --form tar|npm [--platforms FILE]
#     --manifest   the package's package.json
#     --members    a tarball listing (--form tar), or the JSON `npm pack
#                  --dry-run --json` printed for the package (--form npm)
#     --platforms  the platform package names checksums.json lists (meta only)
# The declared sets are the ones `keyhole-release pack` writes
# (internal/release/release.go): a platform package is `package.json` and
# `bin/keyhole`; the meta package is `package.json`, `checksums.json`,
# `checksums.json.minisig` and `README.md`, the text npm shows on the package's
# page. The manifest is checked the same way: an allow-list of the keys the
# packer writes, so a field it does not write is refused by default. Member
# names are compared exactly as they are packed. A mismatch, or a field or name
# the tree does not write, names the package and the field or member.
set -euo pipefail

usage() {
  echo "usage: ci/release-assert-package.sh --kind platform|meta --version VERSION --manifest FILE --members FILE --form tar|npm [--platforms FILE]" >&2
  exit 2
}

kind= version= manifest= members= form= platforms=
while [ $# -gt 0 ]; do
  case $1 in
    --kind) [ $# -ge 2 ] || usage; kind=$2; shift 2;;
    --version) [ $# -ge 2 ] || usage; version=$2; shift 2;;
    --manifest) [ $# -ge 2 ] || usage; manifest=$2; shift 2;;
    --members) [ $# -ge 2 ] || usage; members=$2; shift 2;;
    --form) [ $# -ge 2 ] || usage; form=$2; shift 2;;
    --platforms) [ $# -ge 2 ] || usage; platforms=$2; shift 2;;
    *) usage;;
  esac
done
case $kind in platform|meta) ;; *) usage;; esac
case $form in tar|npm) ;; *) usage;; esac
[ -n "$version" ] || usage
[ -f "$manifest" ] || usage
[ -f "$members" ] || usage
if [ "$kind" = meta ] && [ ! -f "$platforms" ]; then usage; fi

python3 - "$kind" "$version" "$manifest" "$members" "$form" "${platforms:-}" <<'PY'
import json
import sys

kind, version, manifest, members, form, platforms_file = sys.argv[1:7]


def refuse(message):
    print(f"release-assert-package: {message}", file=sys.stderr)
    sys.exit(1)


try:
    with open(manifest) as f:
        doc = json.load(f)
except (OSError, ValueError) as exc:
    refuse(f"{manifest} is not readable JSON: {exc}")
if not isinstance(doc, dict):
    refuse(f"{manifest} is not a package.json")
name = doc.get("name")
if not isinstance(name, str) or not name:
    refuse(f"{manifest} names no package")

# The manifest is an allow-list, not a deny-list: only the keys `keyhole-release pack`
# writes may appear, so the next npm field that can make a package do something at a
# consumer's `npm install` is refused by default. Besides `scripts` (the lifecycle
# hooks) this closes `bin` and `directories.bin` (a link npm creates), `dependencies`,
# `optionalDependencies` (on a platform package) and `peerDependencies` (install-time
# execution one hop away, because npm resolves those and runs the dependency's own
# install scripts; a failed optional dependency is tolerated, not skipped), and
# `bundledDependencies`/`bundleDependencies` (another package's files). The keys below
# are exactly the ones internal/release/release.go writes.
allowed = {"name", "version", "description", "license", "files"}
if kind == "platform":
    allowed |= {"os", "cpu", "libc"}
else:
    allowed |= {"optionalDependencies"}
for field in doc:
    if field not in allowed:
        refuse(f"{name}: package.json carries {field}, which the tree does not write ({', '.join(sorted(allowed))})")

# The meta package's optionalDependencies are exactly the platform packages
# checksums.json lists, each pinned to this version.
if kind == "meta":
    with open(platforms_file) as f:
        expected = [line.strip() for line in f if line.strip()]
    if not expected:
        refuse(f"{name}: checksums.json lists no platform package, so the meta pins nothing")
    pins = doc.get("optionalDependencies")
    if not isinstance(pins, dict):
        refuse(f"{name}: package.json carries no optionalDependencies, which the tree declares")
    for want in expected:
        if want not in pins:
            refuse(f"{name}: optionalDependencies does not name {want}, which checksums.json lists")
    for got, pin in pins.items():
        if got not in expected:
            refuse(f"{name}: optionalDependencies names {got}, which checksums.json does not list")
        if pin != version:
            refuse(f"{name}: optionalDependencies pins {got} to {pin}, want {version}")

# The member list: exactly the declared files, nothing more and nothing missing.
if kind == "platform":
    declared = {"package.json", "bin/keyhole"}
else:
    declared = {"package.json", "checksums.json", "checksums.json.minisig", "README.md"}

if form == "tar":
    with open(members) as f:
        lines = f.read().splitlines()
else:
    try:
        with open(members) as f:
            packed = json.load(f)
        files = packed[0]["files"]
        if not isinstance(files, list):
            raise ValueError("files is not a list")
        lines = [entry["path"] for entry in files]
    except (OSError, ValueError, IndexError, KeyError, TypeError):
        refuse(f"{name}: `npm pack --dry-run --json` printed no files array, so the member list is unknown")

# The member names are used exactly as they are packed: npm extracts the names it is
# given, so two spellings of a declared name must never compare equal. Only the
# tarball's own "package/" prefix and a leading "./" are removed; a name carrying
# whitespace, a doubled separator, a backslash or a "." / ".." segment is refused
# rather than normalised, because `package/bin/keyhole ` is another file, not
# bin/keyhole.
seen = set()
for line in lines:
    # npm writes the package directory itself, and tar writes directories, as names
    # that end in "/": not members.
    if not line or line.endswith("/"):
        continue
    member = line
    while member.startswith("./"):
        member = member[2:]
    if member.startswith("package/"):
        member = member[len("package/"):]
    if (not member or any(c.isspace() for c in member) or "\\" in member
            or "//" in member or member.startswith("/")
            or any(part in (".", "..") for part in member.split("/"))):
        refuse(f"{name}: the member name {line!r} is not one the tree writes; member names are compared exactly as they are packed")
    seen.add(member)

extra = sorted(seen - declared)
if extra:
    refuse(f"{name}: {extra[0]} is not in the declared set ({', '.join(sorted(declared))}); the tree does not declare it")
missing = sorted(declared - seen)
if missing:
    refuse(f"{name}: the declared member {missing[0]} is missing")

print(f"release-assert-package: {name}: manifest and members are the declared set")
PY
