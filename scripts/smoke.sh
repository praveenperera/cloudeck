#!/usr/bin/env bash
#
# Drives the CloudDeck protocol against a real Workers runtime.
#
# The run boots `wrangler dev` on a throwaway persistence directory, drives
# every protocol flow, restarts the deployment on that same durable state, and
# drives the persistence flows. The restart is the point: it is the only way to
# exercise the Durable Object SQLite store and its schema migration, which
# cannot be hosted in a unit test.

set -euo pipefail

readonly WRANGLER_PACKAGE="wrangler@4.120.1"
readonly PORT="${CLOUDECK_SMOKE_PORT:-8799}"
readonly BASE="http://127.0.0.1:${PORT}"
readonly READY_ATTEMPTS=240

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/cloudeck-smoke.XXXXXX")"
persist_dir="$work_dir/smoke-state"
state_file="$work_dir/phase-state.json"
wrangler_log="$work_dir/wrangler.log"
wrangler_pid=""

stop_wrangler() {
  [ -n "$wrangler_pid" ] || return 0
  # wrangler supervises a workerd child, so the whole process group has to go
  kill -TERM -- "-${wrangler_pid}" 2>/dev/null || kill -TERM "$wrangler_pid" 2>/dev/null || true
  wait "$wrangler_pid" 2>/dev/null || true
  wrangler_pid=""
}

cleanup() {
  stop_wrangler
  rm -rf "$work_dir"
}
trap cleanup EXIT INT TERM

# Reads one value from .dev.vars without printing it
dev_var() {
  local name="$1" line
  line="$(grep -m1 "^${name}=" .dev.vars || true)"
  if [ -z "$line" ]; then
    echo "smoke: .dev.vars has no ${name}" >&2
    return 1
  fi
  printf '%s' "${line#*=}"
}

# Waits until the deployment authenticates an operator on /v1/ready
wait_for_ready() {
  local label="$1" attempt status
  for ((attempt = 1; attempt <= READY_ATTEMPTS; attempt++)); do
    if ! kill -0 "$wrangler_pid" 2>/dev/null; then
      echo "smoke: wrangler exited before ${label}" >&2
      tail -n 40 "$wrangler_log" >&2
      return 1
    fi
    status="$(curl --silent --output /dev/null --write-out '%{http_code}' \
      --header "Authorization: Bearer ${CLOUDECK_OPERATOR_TOKEN}" \
      "${BASE}/v1/ready" || true)"
    if [ "$status" = "200" ]; then
      echo "smoke: control plane is ready for ${label}"
      return 0
    fi
    sleep 1
  done
  echo "smoke: control plane never became ready for ${label}" >&2
  tail -n 40 "$wrangler_log" >&2
  return 1
}

start_wrangler() {
  local label="$1"
  echo "smoke: starting wrangler dev on ${BASE} for ${label}"
  # monitor mode puts wrangler in its own process group so cleanup can take the
  # whole tree down, including the workerd child it supervises
  set -m
  npx --yes "$WRANGLER_PACKAGE" dev --port "$PORT" --persist-to "$persist_dir" \
    >>"$wrangler_log" 2>&1 &
  wrangler_pid=$!
  set +m
  wait_for_ready "$label"
}

# Waits until the port stops answering so the next boot can take it
wait_for_port_release() {
  local attempt
  for ((attempt = 1; attempt <= 30; attempt++)); do
    if ! curl --silent --output /dev/null --max-time 1 "${BASE}/v1/ready"; then
      return 0
    fi
    sleep 1
  done
  echo "smoke: port ${PORT} is still in use after the deployment stopped" >&2
  return 1
}

if [ ! -f .dev.vars ]; then
  echo "smoke: .dev.vars is absent; writing one with generated development secrets"
  {
    echo "CLOUDECK_ADMIN_TOKEN=$(openssl rand -hex 32)"
    echo "CLOUDECK_OPERATOR_TOKEN=$(openssl rand -hex 32)"
    echo "CLOUDECK_BOOTSTRAP_SIGNING_KEY=$(openssl rand -hex 32)"
  } >.dev.vars
fi

CLOUDECK_ADMIN_TOKEN="$(dev_var CLOUDECK_ADMIN_TOKEN)"
CLOUDECK_OPERATOR_TOKEN="$(dev_var CLOUDECK_OPERATOR_TOKEN)"
export CLOUDECK_ADMIN_TOKEN CLOUDECK_OPERATOR_TOKEN

# building first keeps the phase runs off the target directory lock that
# wrangler's own worker-build step holds while it starts
echo "smoke: building the smoke driver"
cargo build --quiet --package cloudeck-smoke
smoke_binary="${CARGO_TARGET_DIR:-$repo_root/target}/debug/cloudeck-smoke"

start_wrangler "the full phase"
"$smoke_binary" --base "$BASE" --phase full --state-file "$state_file"
stop_wrangler
wait_for_port_release

start_wrangler "the post-restart phase"
"$smoke_binary" --base "$BASE" --phase post-restart --state-file "$state_file"
stop_wrangler

echo "smoke: both phases passed"
