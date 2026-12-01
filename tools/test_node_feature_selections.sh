#!/usr/bin/env bash
# Copyright 2026 Exochain Foundation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# #902: the exochain-node binary has two production feature selections.
#
#   default        cargo build -p exochain-node
#                  = trust-fabric + economy (unchanged node surface)
#   slim           cargo build -p exochain-node --no-default-features --features trust-fabric
#                  = gateway production DB path + DAG DB gateway proxy, and no
#                    economy/settlement layer anywhere in the dependency graph
#
# Usage:
#   bash tools/test_node_feature_selections.sh graph
#       Resolve both selections with `cargo tree` (no compilation) and fail if
#       the slim graph reaches exochain-economy by any path (direct or via the
#       SDK gateway-proxy path), or if the default graph lost it.
#   bash tools/test_node_feature_selections.sh smoke <exochain-binary> default|slim
#       Start the given node binary on loopback with a throwaway data dir, wait
#       for /health and /ready, hit the core governance API, and check that
#       /api/v1/economy/* is served (default) or is absent with a plain, empty
#       404 both unauthenticated and with the admin bearer (slim). Needs the
#       node's normal runtime: DATABASE_URL, EXO_DAGDB_TENANT_ID,
#       EXO_DAGDB_NAMESPACE.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

SLIM_FEATURES=(--no-default-features --features trust-fabric)

fail() {
  echo "node feature selection test failed: $*" >&2
  exit 1
}

# Enabled features of the node, the SDK, and the gateway for one selection,
# read from inverted feature trees (one "<pkg> feature \"<name>\"" per line).
features_of() {
  local pkg
  for pkg in exochain-node exochain-sdk exochain-gateway; do
    cargo tree --locked -p exochain-node -e features --prefix none -i "$pkg" "$@"
  done
}

graph() {
  local default_pkgs slim_pkgs default_feats slim_feats
  default_pkgs=$(cargo tree --locked -p exochain-node -e normal,build --prefix none --no-dedupe)
  slim_pkgs=$(cargo tree --locked -p exochain-node -e normal,build --prefix none --no-dedupe "${SLIM_FEATURES[@]}")
  default_feats=$(features_of)
  slim_feats=$(features_of "${SLIM_FEATURES[@]}")

  # Default selection keeps the economy layer, directly and through the SDK.
  grep -q '^exochain-economy v' <<<"$default_pkgs" \
    || fail "default selection no longer reaches exochain-economy"
  grep -q '^exochain-node feature "economy"' <<<"$default_feats" \
    || fail "default selection must enable exochain-node/economy"
  grep -q '^exochain-sdk feature "economy"' <<<"$default_feats" \
    || fail "default selection must keep exochain-sdk/economy on the proxy path"
  grep -q '^exochain-node feature "trust-fabric"' <<<"$default_feats" \
    || fail "default selection must include exochain-node/trust-fabric"

  # Slim selection: no economy by any path.
  if grep -q '^exochain-economy v' <<<"$slim_pkgs"; then
    fail "slim selection still reaches exochain-economy"
  fi
  if grep -qE '^exochain-(node|sdk) feature "economy"' <<<"$slim_feats"; then
    fail "slim selection enables an economy feature"
  fi

  # Slim selection still ships the trust-fabric surface: the gateway
  # production DB path and the DAG DB gateway proxy over the SDK HTTP client.
  grep -q '^exochain-gateway feature "production-db"' <<<"$slim_feats" \
    || fail "slim selection lost exochain-gateway/production-db"
  grep -q '^exochain-node feature "dagdb-gateway-proxy"' <<<"$slim_feats" \
    || fail "slim selection lost exochain-node/dagdb-gateway-proxy"
  grep -q '^exochain-sdk feature "http-client"' <<<"$slim_feats" \
    || fail "slim selection lost exochain-sdk/http-client"

  # The only package the slim selection drops is exochain-economy itself.
  local dropped added
  dropped=$(comm -23 <(sort -u <<<"$default_pkgs") <(sort -u <<<"$slim_pkgs") | sed -E 's/ \(.*//')
  added=$(comm -13 <(sort -u <<<"$default_pkgs") <(sort -u <<<"$slim_pkgs"))
  [ -z "$added" ] || fail "slim selection adds packages absent from default: $added"
  [ "$dropped" = "exochain-economy v$(cargo metadata --no-deps --format-version 1 \
    | jq -r '.packages[] | select(.name == "exochain-economy") | .version')" ] \
    || fail "slim selection must drop exactly exochain-economy, dropped: ${dropped:-<nothing>}"

  echo "node feature selections: default keeps economy; slim excludes it on every path"
}

SMOKE_PID=""
SMOKE_WORK=""
smoke_cleanup() {
  if [ -n "$SMOKE_PID" ]; then
    kill "$SMOKE_PID" 2>/dev/null || true
    wait "$SMOKE_PID" 2>/dev/null || true
  fi
  if [ -n "$SMOKE_WORK" ]; then rm -rf "$SMOKE_WORK"; fi
}

# Requires the same runtime the node always requires: DATABASE_URL pointing at
# a reachable Postgres, plus EXO_DAGDB_TENANT_ID / EXO_DAGDB_NAMESPACE.
smoke() {
  local bin="$1" mode="$2"
  [ -x "$bin" ] || fail "binary not executable: $bin"
  case "$mode" in default|slim) ;; *) fail "smoke mode must be default or slim" ;; esac
  : "${DATABASE_URL:?smoke needs DATABASE_URL (the node refuses to start without Postgres)}"
  : "${EXO_DAGDB_TENANT_ID:?smoke needs EXO_DAGDB_TENANT_ID}"
  : "${EXO_DAGDB_NAMESPACE:?smoke needs EXO_DAGDB_NAMESPACE}"

  local api_port p2p_port log status body token
  SMOKE_WORK=$(mktemp -d)
  chmod 700 "$SMOKE_WORK"
  trap smoke_cleanup EXIT
  log="$SMOKE_WORK/node.log"
  api_port=$((20000 + RANDOM % 20000))
  p2p_port=$((api_port + 1))
  token=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
  EXOCHAIN_ADMIN_BEARER_TOKEN="$token" "$bin" start --data-dir "$SMOKE_WORK/data" \
    --api-port "$api_port" --p2p-port "$p2p_port" >"$log" 2>&1 &
  SMOKE_PID=$!

  local url="http://127.0.0.1:$api_port"
  for _ in $(seq 1 120); do
    if curl -fsS --connect-timeout 5 --max-time 30 "$url/health" >/dev/null 2>&1; then break; fi
    kill -0 "$SMOKE_PID" 2>/dev/null || { cat "$log" >&2; fail "$mode node exited during startup"; }
    sleep 1
  done
  curl -fsS --connect-timeout 5 --max-time 30 "$url/health" >/dev/null || { cat "$log" >&2; fail "$mode node never became healthy"; }
  curl -fsS --connect-timeout 5 --max-time 30 "$url/ready" >/dev/null || { cat "$log" >&2; fail "$mode node /ready failed"; }
  curl -fsS --connect-timeout 5 --max-time 30 "$url/api/v1/governance/status" >/dev/null \
    || { cat "$log" >&2; fail "$mode node core governance API did not answer"; }

  # Bearer-auth rules are identical in both selections: an unauthenticated
  # read of a non-public economy path is refused before routing.
  status=$(curl -sS --connect-timeout 5 --max-time 30 -o /dev/null -w '%{http_code}' "$url/api/v1/economy/missions")
  [ "$status" = 401 ] || fail "$mode node must 401 unauthenticated economy reads, got $status"

  # Unauthenticated: the active economy policy is the one public economy read.
  status=$(curl -sS --connect-timeout 5 --max-time 30 -o "$SMOKE_WORK/body" -w '%{http_code}' "$url/api/v1/economy/policy/active")
  body=$(cat "$SMOKE_WORK/body")
  if [ "$mode" = default ]; then
    [ "$status" = 200 ] || { cat "$log" >&2; fail "default node must serve economy policy, got $status"; }
    grep -q 'Economy router ready' "$log" || fail "default node did not log the economy router"
  else
    [ "$status" = 404 ] || { cat "$log" >&2; fail "slim node must 404 economy policy, got $status: $body"; }
    [ ! -s "$SMOKE_WORK/body" ] || fail "slim node returned a body for an absent economy route: $body"
    # Authenticated, so the bearer layer cannot mask the answer: still 404.
    status=$(curl -sS --connect-timeout 5 --max-time 30 -o "$SMOKE_WORK/body" -w '%{http_code}' -X POST \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      --data '{}' "$url/api/v1/economy/quote")
    body=$(cat "$SMOKE_WORK/body")
    [ "$status" = 404 ] || fail "slim node must 404 authenticated economy quote, got $status: $body"
    [ ! -s "$SMOKE_WORK/body" ] || fail "slim node returned a body for an absent economy route: $body"
    grep -q 'Economy layer not compiled in' "$log" \
      || fail "slim node must log that the economy layer is not compiled in"
    if grep -q 'Economy router ready' "$log"; then
      fail "slim node claims an economy router"
    fi
  fi
  if [ -n "${SMOKE_LOG_OUT:-}" ]; then cp "$log" "$SMOKE_LOG_OUT"; fi
  echo "node smoke ($mode): /health, /ready, governance status OK; economy policy -> $( [ "$mode" = default ] && echo 200 || echo 404 )"
}

case "${1:-}" in
  graph) graph ;;
  smoke) [ $# -eq 3 ] || fail "usage: smoke <binary> default|slim"; smoke "$2" "$3" ;;
  *) fail "usage: $0 graph | smoke <binary> default|slim" ;;
esac
