#!/usr/bin/env bash
# Installs several nodes into ONE sandboxed server and checks they live side by side:
#   1. the default node (no --name), then --name node-eu-2, then --name node-eu-1 (so names are not alphabetical)
#   2. each has its own service, config, certificate, API key and CLI; the binaries are one copy
#   3. ports: 62050/62051, 62060/62061, 62070/62071 - whichever order the nodes were installed in
#   4. installing an existing name again keeps that node's ports and API key
#   5. a name that is an existing command, or malformed, is refused and nothing is written
# Runs test-installer.sh three times on one sandbox root; same stubs, nothing proxy-like is ever executed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(mktemp -d)/root
FAILED=0
ok() { echo "  OK   $*"; }
fail() { echo "  FAIL $*"; FAILED=$((FAILED + 1)); }
run() { # run <expected-exit> <args...>
  local want="$1"; shift
  local out rc=0
  out=$(SANDBOX_ROOT="$ROOT" INSTALLER_ARGS="$*" bash "$HERE/test-installer.sh" 2>&1) || rc=$?
  if [ "$rc" -ne "$want" ]; then
    fail "installer $*: exit $rc, expected $want"; echo "$out" | grep -E "FAIL|REFUSING|pg-node\]" | sed 's/^/         /'
  fi
}

echo "=== 1. three nodes on one server ==="
run 0
run 0 --name node-eu-2
run 0 --name node-eu-1

for n in pg-node node-eu-2 node-eu-1; do
  [ -f "$ROOT/etc/systemd/system/$n.service" ] && [ -f "$ROOT/etc/$n.env" ] && [ -x "$ROOT/usr/local/bin/$n" ] \
    && [ -f "$ROOT/var/lib/$n/certs/ssl_cert.pem" ] && [ -f "$ROOT/var/lib/$n/connection-string" ] \
    && ok "$n: unit, env, command, certificate and connection string" || fail "$n: something is missing"
done
[ -x "$ROOT/usr/local/bin/pg-node" ] && [ ! -e "$ROOT/usr/local/lib/pg-node-2" ] && [ "$(ls "$ROOT/usr/local/lib" | wc -l)" -eq 1 ] \
  && ok "the binaries are one shared copy" || fail "binaries are not shared"

echo "=== 2. ports are distinct and in install order ==="
ports() { sed -n "s/^$1=//p" "$ROOT/etc/$2.env"; }
[ "$(ports SERVICE_PORT pg-node)/$(ports API_PORT pg-node)" = "62050/62051" ] && ok "pg-node on 62050/62051" || fail "pg-node on $(ports SERVICE_PORT pg-node)/$(ports API_PORT pg-node)"
[ "$(ports SERVICE_PORT node-eu-2)/$(ports API_PORT node-eu-2)" = "62060/62061" ] && ok "node-eu-2 on 62060/62061" || fail "node-eu-2 on $(ports SERVICE_PORT node-eu-2)/$(ports API_PORT node-eu-2)"
[ "$(ports SERVICE_PORT node-eu-1)/$(ports API_PORT node-eu-1)" = "62070/62071" ] && ok "node-eu-1 on 62070/62071" || fail "node-eu-1 on $(ports SERVICE_PORT node-eu-1)/$(ports API_PORT node-eu-1)"
n=$(cat "$ROOT"/etc/pg-node.env "$ROOT"/etc/node-eu-*.env | sed -n 's/^API_KEY=//p' | sort -u | wc -l)
[ "$n" -eq 3 ] && ok "three different API keys" || fail "API keys are not all different ($n distinct)"
n=$(cat "$ROOT"/var/lib/*/certs/ssl_cert.pem | openssl x509 -outform DER 2>/dev/null; for f in "$ROOT"/var/lib/*/certs/ssl_cert.pem; do openssl x509 -in "$f" -outform DER 2>/dev/null | sha256sum; done | cut -c1-16 | sort -u | wc -l)
[ "$n" -eq 3 ] && ok "three different certificates" || fail "certificates are not all different"

echo "=== 3. each command prints its own node ==="
for n in pg-node node-eu-2 node-eu-1; do
  key=$(sed -n 's/^API_KEY=//p' "$ROOT/etc/$n.env")
  str=$(sed -e "s#^ENV_FILE=.*#ENV_FILE=$ROOT/etc/$n.env#" -e "s#/usr/local/lib/pg-node/connection-string.py#$ROOT/usr/local/lib/pg-node/connection-string.py#" "$ROOT/usr/local/bin/$n" | PATH="$PATH" bash 2>/dev/null)
  case "$str" in pasarguard://*) ;; *) fail "$n connection-string printed '$str'";; esac
done
grep -q "^ENV_FILE=$ROOT/etc/node-eu-2.env$" "$ROOT/usr/local/bin/node-eu-2" && ok "node-eu-2's command reads node-eu-2's env, not the default node's" || fail "a named node's command points at another env"
grep -q "^ENV_FILE=$ROOT/etc/pg-node.env$" "$ROOT/usr/local/bin/pg-node" && ok "the default command still reads the default env" || fail "the default command's env changed"

echo "=== 4. installing an existing name again keeps its ports and key ==="
key_before=$(sed -n 's/^API_KEY=//p' "$ROOT/etc/node-eu-2.env")
run 0 --name node-eu-2
[ "$(ports SERVICE_PORT node-eu-2)/$(ports API_PORT node-eu-2)" = "62060/62061" ] && ok "node-eu-2 kept 62060/62061" || fail "node-eu-2 changed ports on reinstall: $(ports SERVICE_PORT node-eu-2)/$(ports API_PORT node-eu-2)"
[ "$(sed -n 's/^API_KEY=//p' "$ROOT/etc/node-eu-2.env")" = "$key_before" ] && ok "node-eu-2 kept its API key" || fail "node-eu-2 got a new API key on reinstall"
[ "$(ports SERVICE_PORT node-eu-1)/$(ports API_PORT node-eu-1)" = "62070/62071" ] && ok "node-eu-1 untouched" || fail "node-eu-1's ports changed"

echo "=== 5. bad names are refused, nothing written ==="
before=$(find "$ROOT" -type f | sort | sha256sum)
run 1 --name ls
run 1 --name "bad name"
run 1 --name ../x
run 1 --nope
[ "$(find "$ROOT" -type f | sort | sha256sum)" = "$before" ] && ok "refused names wrote nothing" || fail "a refused name changed the server"

echo
if [ "$FAILED" -eq 0 ]; then echo "ALL ASSERTIONS PASSED"; else echo "$FAILED ASSERTION(S) FAILED"; fi
exit "$FAILED"
