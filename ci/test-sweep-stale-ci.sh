#!/usr/bin/env bash
# Table test for ci/sweep-stale-ci.sh, run by CI: a fake `docker` on PATH serves a made-up
# daemon (names and creation times from files in a scratch dir) and records what is removed.
# Each rule has its own case, so removing the prefix check, the age check or a failure check
# fails this test.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/docker" << 'FAKE'
#!/usr/bin/env bash
# The fake daemon: $FAKE/<kind> holds "<name> <created>" lines (the created time as the real
# daemon stores it); removals go to $FAKE/removed. As strict as the real one: only the
# templates the real objects answer, a running container goes only with -f, and a network's
# Created is a Go time that prints as "... +0000 UTC" unless the template formats it.
set -euo pipefail
kind=$1 verb=$2
[ "${FAKE_FAIL:-}" = "ls-$kind" ] && [ "$verb" = ls ] && { echo "fake: daemon gone" >&2; exit 1; }
case $verb in
  ls) awk '{print $1}' "$FAKE/$kind" ;;
  inspect)
    tmpl=$4 name=${*: -1}
    [ "${FAKE_FAIL:-}" = "inspect-$name" ] && { echo "fake: permission denied" >&2; exit 1; }
    [ "${FAKE_GONE:-}" = "$name" ] && { echo "Error: No such object: $name" >&2; exit 1; }
    raw=$(awk -v n="$name" '$1 == n {$1 = ""; sub(/^ /, ""); print; found=1} END {exit !found}' "$FAKE/$kind")
    case "$kind $tmpl" in
      "container {{.Created}}" | "volume {{.CreatedAt}}" | "network {{.Created}}") echo "$raw" ;;
      'network {{.Created.UTC.Format "2006-01-02T15:04:05Z"}}') date -u -d "${raw% UTC}" +%Y-%m-%dT%H:%M:%SZ ;;
      *) echo "fake: template $tmpl isn't one a $kind answers" >&2; exit 3 ;;
    esac ;;
  rm)
    name=${*: -1}
    # As the real daemon: a running container goes only with -f.
    if [ "$kind" = container ] && [ "$3" != -f ]; then
      echo "fake: cannot remove container $name: it is running" >&2; exit 1
    fi
    [ "${FAKE_FAIL:-}" = "rm-$name" ] && { echo "fake: permission denied" >&2; exit 1; }
    [ "${FAKE_GONE_RM:-}" = "$name" ] && { echo "Error response from daemon: No such $kind: $name" >&2; exit 1; }
    echo "$kind $name" >> "$FAKE/removed" ;;
  *) echo "fake: unexpected docker $*" >&2; exit 3 ;;
esac
FAKE
chmod +x "$tmp/bin/docker"

old=$(date -u -d '-2 days' +%Y-%m-%dT%H:%M:%S.123456789Z)
fresh=$(date -u -d '-10 minutes' +%Y-%m-%dT%H:%M:%S.123456789Z)
# A network's Created as the daemon holds it (a Go time.Time).
oldnet=$(date -u -d '-2 days' '+%Y-%m-%d %H:%M:%S.123456789 +0000 UTC')
freshnet=$(date -u -d '-10 minutes' '+%Y-%m-%d %H:%M:%S.123456789 +0000 UTC')
fails=0

# $1 = case name, $2 = the expected exit (0 or nonzero), $3 = the expected removals (sorted,
# one "kind name" per line), then env assignments. The daemon is set up by the caller.
check() {
  local name=$1 want_rc=$2 want=$3 rc=0 got
  shift 3
  : > "$FAKE/removed"
  env PATH="$tmp/bin:$PATH" "$@" bash "$here/sweep-stale-ci.sh" > "$tmp/out" 2>&1 || rc=$?
  got=$(sort "$FAKE/removed")
  if { [ "$want_rc" = 0 ] && [ "$rc" != 0 ]; } || { [ "$want_rc" != 0 ] && [ "$rc" = 0 ]; }; then
    echo "FAIL $name: exit $rc, want $want_rc"; sed 's/^/    /' "$tmp/out"; fails=$((fails + 1)); return
  fi
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: removed [$got], want [$want]"; sed 's/^/    /' "$tmp/out"; fails=$((fails + 1)); return
  fi
  echo "ok   $name"
}

daemon() { # $1 = container lines, $2 = volume lines, $3 = network lines
  export FAKE="$tmp/d$RANDOM"
  mkdir "$FAKE"
  printf '%s' "$1" > "$FAKE/container"
  printf '%s' "$2" > "$FAKE/volume"
  printf '%s' "$3" > "$FAKE/network"
}

daemon "keyhole-ci-17906-keyhole-1 $old
keyhole-ci-17906-postgres-1 $old
keyhole-ci-health-19611 $old
keyhole-ci-20000-keyhole-1 $fresh
dispatch-ci-1-api-1 $old
xkeyhole-ci-1 $old
" "keyhole-ci-17906_pgdata $old
keyhole-ci-20000_pgdata $fresh
other_data $old
" "keyhole-ci-17906_default $oldnet
keyhole-ci-20000_default $freshnet
bridge $oldnet
"
check "old keyhole-ci- objects go, fresh and foreign ones stay" 0 "$(printf '%s\n' \
  'container keyhole-ci-17906-keyhole-1' 'container keyhole-ci-17906-postgres-1' \
  'container keyhole-ci-health-19611' 'network keyhole-ci-17906_default' \
  'volume keyhole-ci-17906_pgdata' | sort)"
grep -q 'removing container keyhole-ci-17906-keyhole-1 ' "$tmp/out" || { echo "FAIL a removal isn't logged by name"; fails=$((fails + 1)); }
grep -q 'keeping container keyhole-ci-20000-keyhole-1 ' "$tmp/out" || { echo "FAIL a kept fresh object isn't logged"; fails=$((fails + 1)); }

check "a shorter cutoff takes the fresh ones too" 0 "$(printf '%s\n' \
  'container keyhole-ci-17906-keyhole-1' 'container keyhole-ci-17906-postgres-1' \
  'container keyhole-ci-20000-keyhole-1' 'container keyhole-ci-health-19611' \
  'network keyhole-ci-17906_default' 'network keyhole-ci-20000_default' \
  'volume keyhole-ci-17906_pgdata' 'volume keyhole-ci-20000_pgdata' | sort)" SWEEP_MAX_AGE_SECONDS=60
check "a cutoff that isn't a number fails" 1 "" SWEEP_MAX_AGE_SECONDS=6h
check "the container list failing fails" 1 "" FAKE_FAIL=ls-container
check "the volume list failing fails (after the containers)" 1 "$(printf '%s\n' \
  'container keyhole-ci-17906-keyhole-1' 'container keyhole-ci-17906-postgres-1' \
  'container keyhole-ci-health-19611' | sort)" FAKE_FAIL=ls-volume
check "the network list failing fails" 1 "$(printf '%s\n' \
  'container keyhole-ci-17906-keyhole-1' 'container keyhole-ci-17906-postgres-1' \
  'container keyhole-ci-health-19611' 'volume keyhole-ci-17906_pgdata' | sort)" FAKE_FAIL=ls-network
check "an object it can't inspect fails" 1 "" FAKE_FAIL=inspect-keyhole-ci-17906-keyhole-1
check "an object it can't remove fails" 1 "" FAKE_FAIL=rm-keyhole-ci-17906-keyhole-1
check "an object gone before its inspect counts as gone" 0 "$(printf '%s\n' \
  'container keyhole-ci-17906-postgres-1' 'container keyhole-ci-health-19611' \
  'network keyhole-ci-17906_default' 'volume keyhole-ci-17906_pgdata' | sort)" FAKE_GONE=keyhole-ci-17906-keyhole-1
grep -q 'container keyhole-ci-17906-keyhole-1 is already gone' "$tmp/out" || { echo "FAIL a gone object isn't logged"; fails=$((fails + 1)); }
check "an object gone before its removal counts as gone" 0 "$(printf '%s\n' \
  'container keyhole-ci-17906-postgres-1' 'container keyhole-ci-health-19611' \
  'network keyhole-ci-17906_default' 'volume keyhole-ci-17906_pgdata' | sort)" FAKE_GONE_RM=keyhole-ci-17906-keyhole-1

in6=$(date -u -d '-5 hours -50 minutes' +%Y-%m-%dT%H:%M:%SZ)
out6=$(date -u -d '-6 hours -10 minutes' +%Y-%m-%dT%H:%M:%SZ)
daemon "keyhole-ci-1-in-1 $in6
keyhole-ci-2-out-1 $out6
" "" ""
check "the default cutoff is 6 h" 0 "container keyhole-ci-2-out-1"

daemon "keyhole-ci-1-keyhole-1 not-a-time
" "" ""
check "a creation time it can't read fails" 1 ""

daemon "" "" ""
check "an empty daemon passes" 0 ""

daemon "dispatch-ci-1-api-1 $old
" "other_data $old
" "bridge $oldnet
"
check "a daemon with only foreign objects removes nothing" 0 ""

if [ "$fails" -gt 0 ]; then
  echo "test-sweep-stale-ci: $fails case(s) failed"
  exit 1
fi
echo "test-sweep-stale-ci: all cases passed"
