#!/usr/bin/env bash
# Removes the Docker objects that an earlier CI run left on this daemon: every container, then
# volume, then network whose name starts with keyhole-ci- and that is older than the cutoff.
# A cancelled or killed run never reaches its own cleanup (the EXIT traps in the docker job, the
# always() step in the compose job), so its objects stay, some with a restart policy.
# An object another sweep removed meanwhile ("No such ...") counts as gone, not as a failure.
#
#   ci/sweep-stale-ci.sh            # cutoff SWEEP_MAX_AGE_SECONDS, default 21600 (6 h)
#
# The cutoff, not runner capacity, keeps a job that shares the daemon safe: a running job's
# objects are younger than any job's time limit. Any other name is never touched. It fails
# when the daemon can't be listed or a creation time can't be read, rather than skipping.
set -euo pipefail

prefix=keyhole-ci-
max=${SWEEP_MAX_AGE_SECONDS:-21600}
case $max in '' | *[!0-9]*) echo "sweep: SWEEP_MAX_AGE_SECONDS must be a number of seconds, got '$max'" >&2; exit 2 ;; esac
now=$(date -u +%s)
removed=0
err=$(mktemp)
trap 'rm -f "$err"' EXIT

# $1 = kind (container, volume, network), $2 = the inspect template for its creation time,
# then the names to judge.
sweep() {
  local kind=$1 tmpl=$2 name created t
  shift 2
  for name in "$@"; do
    case $name in "$prefix"*) ;; *) continue ;; esac
    if ! created=$(docker "$kind" inspect -f "$tmpl" "$name" 2> "$err"); then
      if grep -q 'No such' "$err"; then
        echo "sweep: $kind $name is already gone"
        continue
      fi
      cat "$err" >&2
      echo "sweep: can't read when $kind $name was created" >&2
      return 1
    fi
    if ! t=$(date -u -d "$created" +%s); then
      echo "sweep: $kind $name has a creation time I can't read: '$created'" >&2
      return 1
    fi
    if [ $((now - t)) -le "$max" ]; then
      echo "sweep: keeping $kind $name (created $created, within ${max}s)"
      continue
    fi
    echo "sweep: removing $kind $name (created $created)"
    local rm=(docker "$kind" rm)
    [ "$kind" = container ] && rm=(docker container rm -f)
    if ! "${rm[@]}" "$name" > /dev/null 2> "$err"; then
      if grep -q 'No such' "$err"; then
        echo "sweep: $kind $name was already gone"
        continue
      fi
      cat "$err" >&2
      echo "sweep: can't remove $kind $name" >&2
      return 1
    fi
    removed=$((removed + 1))
  done
}

list() {
  local out
  if ! out=$(docker "$@"); then
    echo "sweep: can't list: docker $*" >&2
    return 1
  fi
  printf '%s' "$out"
}

containers=$(list container ls -a --format '{{.Names}}')
# shellcheck disable=SC2086 # Docker names have no whitespace; one per line.
sweep container '{{.Created}}' $containers
volumes=$(list volume ls -q)
# shellcheck disable=SC2086
sweep volume '{{.CreatedAt}}' $volumes
networks=$(list network ls --format '{{.Name}}')
# A network's Created is a Go time (it would print "... +0000 UTC", which date -d refuses);
# containers' Created and volumes' CreatedAt are already RFC 3339 strings.
# shellcheck disable=SC2086
sweep network '{{.Created.UTC.Format "2006-01-02T15:04:05Z"}}' $networks
echo "sweep: removed $removed stale keyhole-ci- object(s)"
