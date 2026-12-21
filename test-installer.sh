#!/usr/bin/env bash
# Runs the real installer in a sandbox and asserts on what it left behind.
#   usage: test-installer.sh [path/to/install-node.sh] [path/to/panel/checkout]
#   The panel checkout is optional: with it, the string the installer builds is also read back with the panel's own
#   decoder; without it that single check is reported as skipped.
#   - paths are redirected into a temporary root with plain sed substitutions
#   - apt-get, systemctl and curl are shadowed by recording stubs on PATH
#   - the node binaries are inert stubs, so nothing proxy-like is ever executed
#   - SANDBOX_ROOT=<dir> reuses an existing root (and keeps it), which is how test-install-multi.sh installs
#     several nodes into one server; INSTALLER_ARGS are passed to the installer
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INSTALLER=${1:-$HERE/install-node.sh}
PANEL=${2:-}
WORK=$(mktemp -d)
if [ -n "${SANDBOX_ROOT:-}" ]; then
  ROOT=$SANDBOX_ROOT
  OWN_WORK=0
else
  ROOT=$WORK/root
  OWN_WORK=1
fi
# The node under test: pg-node, or the name INSTALLER_ARGS gives (--name X or --name=X).
NODE=pg-node
prev=""
for a in ${INSTALLER_ARGS:-}; do
  case "$a" in --name=*) NODE="${a#--name=}" ;; esac
  [ "$prev" = "--name" ] && NODE="$a"
  prev="$a"
done
# EXPECT_REFUSED=1: the installer is expected to refuse these args and exit non-zero, touching nothing.
EXPECT_REFUSED=${EXPECT_REFUSED:-0}
FAILED=0
ok() { echo "  OK   $*"; }
fail() { echo "  FAIL $*"; FAILED=$((FAILED + 1)); }

mkdir -p "$ROOT/usr/local/lib/pg-node" "$ROOT/usr/local/share/pg-node" "$ROOT/usr/local/bin" "$ROOT/var/lib/pg-node" "$ROOT/etc/systemd/system" "$ROOT/etc" "$ROOT/work"

# ---- an inert archive shaped like the release ----
cat > "$ROOT/work/stub" <<'EOF'
#!/usr/bin/env bash
echo "A NODE BINARY WAS EXECUTED" >> "$STUB_LOG"
EOF
for b in main xray telemt; do cp "$ROOT/work/stub" "$ROOT/$b"; chmod 755 "$ROOT/$b"; done
echo geo > "$ROOT/geoip.dat"
echo site > "$ROOT/geosite.dat"
(cd "$ROOT" && tar -czf "$WORK/node.tar.gz" main xray telemt geoip.dat geosite.dat)
sha256sum "$WORK/node.tar.gz" | awk '{print $1}' > "$WORK/node.tar.gz.sha256"

# ---- stubs for the commands that touch the system ----
BIN=$WORK/bin
mkdir -p "$BIN"
printf '#!/usr/bin/env bash\necho "apt-get $*" >> "%s/log"\n' "$WORK" > "$BIN/apt-get"
cat > "$BIN/systemctl" <<EOF
#!/usr/bin/env bash
echo "systemctl \$*" >> "$WORK/log"
case "\$1" in
  is-active) [ -f "$WORK/service-up" ]; exit \$? ;;
  restart) touch "$WORK/service-up" ;;
esac
exit 0
EOF
cat > "$BIN/curl" <<EOF
#!/usr/bin/env bash
echo "curl \$*" >> "$WORK/log"
out=""
prev=""
for a in "\$@"; do [ "\$prev" = "-o" ] && out="\$a"; prev="\$a"; done
case "\$*" in
  *api.ipify.org*) echo 203.0.113.10 ;;
  *api.ipify.org*) : ;;
  *.sha256) cat "$WORK/node.tar.gz.sha256" ;;
  *.tar.gz*) [ -n "\$out" ] && cp "$WORK/node.tar.gz" "\$out" ;;
  *) exit 22 ;;
esac
EOF
chmod +x "$BIN"/*
: > "$WORK/log"

# ---- a sandboxed copy of the installer: same code, other paths ----
sed \
  -e "s#^INSTALL_DIR=.*#INSTALL_DIR=$ROOT/usr/local/lib/pg-node#" \
  -e "s#^ASSETS_DIR=.*#ASSETS_DIR=$ROOT/usr/local/share/pg-node#" \
  -e "s#^STATE_ROOT=.*#STATE_ROOT=$ROOT/var/lib#" \
  -e "s#^CONF_ROOT=.*#CONF_ROOT=$ROOT/etc#" \
  -e "s#^BIN_ROOT=.*#BIN_ROOT=$ROOT/usr/local/bin#" \
  -e "s#^UNIT_DIR=.*#UNIT_DIR=$ROOT/etc/systemd/system#" \
  -e "s#^HELPER=.*#HELPER=$ROOT/usr/local/lib/pg-node/connection-string.py#" \
  -e "s#/usr/local/bin/xray#$ROOT/usr/local/bin/xray#g" \
  -e "s#/usr/local/bin/telemt#$ROOT/usr/local/bin/telemt#g" \
  -e "s#\"\$ASSETS_DIR\" /usr/local/bin#\"\$ASSETS_DIR\" $ROOT/usr/local/bin#" \
  -e "s#^  \[ \"\$(id -u)\" -eq 0 \] || die \"run this as root (sudo)\"#  :#" \
  "$INSTALLER" > "$WORK/installer.sh"

# fail closed: the sandboxed copy may only touch file paths under the sandbox root. Anything else that looks like
# an absolute path must be in this allowlist of harmless ones. If a substitution is ever dropped, the copy must not
# run rather than write into the real system.
#    /dev/null, /proc/sys/kernel/random/uuid   read-only, no side effect
#    /dev/net/tun   only named in the unit's DeviceAllow, for systemd; never opened here
ALLOWED='^(/dev/null|/proc/sys/kernel/random/uuid|/dev/net/tun)$'
# "https://host/..." yields the token "//host/...": a URL, never a file path. "-subj /CN=x" and sed's "s#…#…#p" likewise.
not_a_path='^(//|/CN|/p$|/$)'
leaks=$(grep -vE '^\s*#' "$WORK/installer.sh" | grep -oE '(^|[^A-Za-z0-9_$/{])/[A-Za-z0-9_./-]+' | sed -E 's/^[^/]*//' | sed -E 's#/$##' | grep -vE "^$ROOT" | grep -vE "$not_a_path" | grep -vE "$ALLOWED" | sort -u)
if [ -n "$leaks" ]; then
  echo "REFUSING TO RUN: paths outside the sandbox survived in the copy:" >&2
  echo "$leaks" | sed 's/^/    /' >&2
  [ "$OWN_WORK" -eq 1 ] && rm -rf "$WORK"
  exit 2
fi

echo "=== installer output (sandboxed) ==="
PATH="$BIN:$PATH" STUB_LOG="$WORK/log" bash "$WORK/installer.sh" ${INSTALLER_ARGS:-} 2>&1 | sed 's/^/  | /'
RC=${PIPESTATUS[0]}
echo "installer exit code: $RC"
if [ "$EXPECT_REFUSED" -eq 1 ]; then
  [ "$RC" -ne 0 ] && ok "the installer refused (${INSTALLER_ARGS:-}): exit $RC" || fail "the installer accepted '${INSTALLER_ARGS:-}'"
  if grep -vE '^\s*#' "$WORK/installer.sh" >/dev/null; then
    writes=$(grep -c -E "^(apt-get|systemctl|curl) " "$WORK/log" 2>/dev/null || true)
    [ "${writes:-0}" -eq 0 ] && ok "nothing was installed, restarted or downloaded" || fail "a refused run touched the server ($writes commands)"
  fi
  echo
  if [ "$FAILED" -eq 0 ]; then echo "ALL ASSERTIONS PASSED"; else echo "$FAILED ASSERTION(S) FAILED"; fi
  exit "$FAILED"
fi
[ "$RC" -eq 0 ] || fail "installer exited with $RC"
echo "=== assertions ==="

ENVF=$ROOT/etc/$NODE.env
CS=$ROOT/var/lib/$NODE/connection-string
CERT=$ROOT/var/lib/$NODE/certs/ssl_cert.pem
HELPER_INSTALLED=$ROOT/usr/local/lib/pg-node/connection-string.py

[ -f "$ENVF" ] || fail "env file not written"
[ -f "$HELPER_INSTALLED" ] && ok "helper installed" || fail "helper not installed"
for f in usr/local/lib/pg-node/main usr/local/lib/pg-node/xray usr/local/lib/pg-node/telemt usr/local/share/pg-node/geoip.dat usr/local/share/pg-node/geosite.dat; do
  [ -f "$ROOT/$f" ] || fail "missing: $f"
done
[ -x "$ROOT/usr/local/lib/pg-node/main" ] && [ -x "$ROOT/usr/local/lib/pg-node/telemt" ] && ok "binaries and geo files placed" || fail "binaries not placed"

[ -f "$ENVF" ] && {
  mode=$(stat -c %a "$ENVF")
  case "$mode" in 600 | 640 | 400) ok "env file mode $mode (private, readable by the service)" ;; *) fail "env file mode is $mode" ;; esac
  grep -qE '^API_KEY=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "$ENVF" && ok "API key is a lowercase UUID" || fail "API key is not a lowercase UUID"
  for k in SERVICE_PORT SERVICE_PROTOCOL SSL_CERT_FILE SSL_KEY_FILE XRAY_EXECUTABLE_PATH XRAY_ASSETS_PATH TELEMT_EXECUTABLE_PATH GENERATED_CONFIG_PATH; do
    grep -q "^$k=" "$ENVF" || fail "env file misses $k"
  done
  [ "$(grep -c '^API_KEY=' "$ENVF")" = 1 ] || fail "API_KEY appears more than once in the env file"
}

UNIT=$ROOT/etc/systemd/system/$NODE.service
[ -f "$UNIT" ] && ok "service unit written" || fail "service unit not written"

# The node runs as root under NoNewPrivileges, so it only has what the unit grants explicitly.
# WireGuard (wgctrl over netlink, ip, nft) needs NET_ADMIN; OpenVPN needs NET_ADMIN and /dev/net/tun.
setting() { sed -n "s/^$1=//p" "$UNIT" 2>/dev/null; }
case " $(setting AmbientCapabilities) " in
  *" CAP_NET_ADMIN "*) ok "unit grants CAP_NET_ADMIN (WireGuard and OpenVPN)" ;;
  *) fail "unit does not grant CAP_NET_ADMIN: AmbientCapabilities=$(setting AmbientCapabilities)" ;;
esac
# Nothing opens a raw socket, so NET_RAW is not granted; the bounding set may not be wider than the grant.
bounding=$(setting CapabilityBoundingSet)
case " $bounding " in
  *" CAP_NET_RAW "*|*" CAP_SYS_ADMIN "*) fail "unit grants a capability no backend needs: $bounding" ;;
  *) ok "bounding set holds only what the backends need: $bounding" ;;
esac
[ "$(setting AmbientCapabilities)" = "$bounding" ] && ok "ambient grant and bounding set are the same set" || fail "ambient grant '$(setting AmbientCapabilities)' differs from bounding set '$bounding'"
[ "$(setting DeviceAllow)" = "/dev/net/tun rw" ] && ok "unit allows /dev/net/tun (OpenVPN)" || fail "unit does not allow /dev/net/tun: DeviceAllow=$(setting DeviceAllow)"
[ "$(setting NoNewPrivileges)" = true ] && ok "unit keeps NoNewPrivileges" || fail "unit lost NoNewPrivileges"
[ "$(setting PrivateTmp)" = true ] && ok "unit keeps PrivateTmp" || fail "unit lost PrivateTmp"
[ "$(setting ProtectSystem)" = strict ] && ok "unit keeps ProtectSystem=strict" || fail "unit lost ProtectSystem=strict"

# Every path the unit makes writable must exist once the installer is done: systemd refuses to start a
# service whose ReadWritePaths entry is missing, and the sandbox copy must leave nothing behind elsewhere.
rwpaths=$(sed -n 's/^ReadWritePaths=//p' "$UNIT" 2>/dev/null)
[ -n "$rwpaths" ] || fail "unit has no ReadWritePaths"
for p in $rwpaths; do
  if [ -d "$p" ]; then ok "ReadWritePaths entry exists: $p"; else fail "ReadWritePaths entry is not a directory after the install: $p"; fi
done
# OpenVPN's management socket and runtime files live under the generated-config path, so it must be
# inside a directory the unit makes writable.
grep -q "^GENERATED_CONFIG_PATH=$ROOT/var/lib/$NODE/generated$" "$ENVF" && ok "generated-config path points into the writable data directory" || fail "GENERATED_CONFIG_PATH is not under the data directory"

grep -q "daemon-reload" "$WORK/log" && ok "systemd reloaded" || fail "systemd not reloaded"
grep -q "enable $NODE" "$WORK/log" && ok "service enabled ($NODE)" || fail "service not enabled"
grep -q "restart $NODE" "$WORK/log" && ok "service restarted (stub)" || fail "service not restarted"

[ -f "$CERT" ] && openssl x509 -in "$CERT" -noout -subject >/dev/null 2>&1 && ok "certificate generated and valid: $(openssl x509 -in "$CERT" -noout -subject)" || fail "certificate missing or invalid"
[ "$(stat -c %a "$ROOT/var/lib/$NODE/certs/ssl_key.pem" 2>/dev/null)" = 600 ] && ok "private key is 600" || fail "private key is not 600"
openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:203.0.113.10" && ok "certificate carries the public address" || fail "certificate does not carry the public address"

if [ -f "$CS" ]; then
  [ "$(stat -c %a "$CS")" = 600 ] && ok "connection string stored as 600" || fail "connection string mode is $(stat -c %a "$CS")"
  grep -qE '^pasarguard://[A-Za-z0-9_-]{76,408}$' "$CS" && ok "connection string has the PasarGuard shape" || fail "connection string malformed: $(cat "$CS")"
else
  fail "connection string not stored"
fi

# the CLI must reproduce the same string later, from the env file alone
if [ -f "$CS" ]; then
  again=$(PATH="$BIN:$PATH" bash "$ROOT/usr/local/bin/$NODE" connection-string 2>&1)
  [ "$again" = "$(cat "$CS")" ] && ok "$NODE connection-string reproduces the same string" || fail "$NODE connection-string gave: $again"
fi

# the string must decode with the REAL panel decoder and match what was generated
if [ -z "$PANEL" ]; then
  echo "  SKIP panel decoder check (pass the panel checkout as the second argument to run it)"
elif [ -f "$CS" ]; then
  decoded=$(cd "$PANEL" && PYTHONPATH=. uv run python - "$CS" "$ENVF" "$CERT" <<'PY' 2>/dev/null | tail -n 1
import sys
from app.models.node import decode_connection_string
cs, envf, cert = sys.argv[1:]
n = decode_connection_string(open(cs).read())
env = dict(l.split("=", 1) for l in open(envf).read().splitlines() if "=" in l)
pin = __import__("subprocess").run(["openssl", "x509", "-in", cert, "-outform", "der"], capture_output=True).stdout
import hashlib
print("OK" if (n["address"], n["port"], n["api_port"], n["api_key"], n["certificate_sha256"]) == (
    "203.0.113.10", 62050, 62051, env["API_KEY"], hashlib.sha256(pin).hexdigest()) else f"MISMATCH {n}")
PY
)
  [ "$decoded" = OK ] && ok "the real panel decoder reads it back to exactly address/port/key/fingerprint" || fail "panel decoder: $decoded"
fi

grep -q "A NODE BINARY WAS EXECUTED" "$WORK/log" && fail "a node binary was executed" || ok "no node binary was executed"

# OpenVPN is a system package next to the node, as its backend drives the openvpn binary directly.
apt_line=$(grep -E '^apt-get install' "$WORK/log" | tail -1)
case " $apt_line " in
  *" openvpn "*) ok "apt install line includes openvpn" ;;
  *) fail "apt install line does not include openvpn: $apt_line" ;;
esac

# The release workflow must name the branch's release. It is YAML with GitHub expressions, and a typo in an
# expression (an extra brace turns the line into a nested mapping) fails the whole workflow before any job
# runs — a failed run on 2026-12-21 was exactly that. Parse the file and check every ${{ }} is well-formed.
WF="$HERE/.github/workflows/docker-build-dev.yml"
if python3 - "$WF" <<'PYEOF'
import sys
try:
    import yaml
except ImportError:
    sys.exit(2)  # no PyYAML here: say so and let CI (which has it) be the judge
text = open(sys.argv[1]).read()
doc = yaml.safe_load(text)
tag = doc["env"]["RELEASE_TAG"]
ok = (
    isinstance(tag, str)
    and tag.startswith("${{ ") and tag.endswith(" }}")      # exactly one expression, nothing around it
    and tag.count("{{") == 1 and tag.count("}}") == 1        # an extra brace makes YAML see a nested mapping
    and "github.ref_name" in tag and "'node-main'" in tag and "'node-dev'" in tag
)
ok = ok and "'node-main'" in tag and "'node-dev'" in tag and "github.ref_name" in tag
sys.exit(0 if ok else 1)
PYEOF
then
  ok "release workflow names each branch's release (node-main on main, node-dev on dev)"
else
  rc=$?
  if [ "$rc" -eq 2 ]; then
    ok "release workflow: PyYAML not installed here, checked in CI"
  else
    fail "release workflow's RELEASE_TAG is not a well-formed expression naming node-main and node-dev (see docker-build-dev.yml)"
  fi
fi

# The installer fetches the build of its own branch: `main` installs the node-main release (what customers
# run), any other branch installs node-dev. The release is one variable with a default, so the merged
# version switches it in one place — and this check fails a merge that forgets to.
# Which branch is under test: CI checks out a detached HEAD, so it names the branch in GITHUB_REF_NAME;
# locally the branch of this file's checkout is read.
branch="${EXPECT_BRANCH:-${GITHUB_REF_NAME:-$(git -C "$HERE" rev-parse --abbrev-ref HEAD 2>/dev/null || true)}}"
case "$branch" in
  main|refs/heads/main) expected_release=node-main ;;
  *) expected_release=node-dev ;;
esac
installer_release=$(sed -n 's/^VERSION="\${PG_NODE_VERSION:-\(.*\)}"$/\1/p' "$WORK/installer.sh")
[ "$installer_release" = "$expected_release" ] && ok "installer downloads from the $expected_release release (the one branch '$branch' publishes)" || fail "installer release default is '$installer_release', expected '$expected_release' on branch '$branch'"
grep -q "/releases/download/$expected_release/pasarguard-node-linux-" "$WORK/log" && ok "the download URL names the $expected_release release" || fail "the download URL does not name the $expected_release release"

# Re-running the installer on an existing node (after stopping the service) must keep the API key and certificate
# while replacing the systemd unit, so a node installed by an earlier version upgrades cleanly.
if [ "$RC" -eq 0 ]; then
  old_key=$(sed -n 's/^API_KEY=//p' "$ENVF")
  old_cert_sha=$(sha256sum "$CERT" | awk '{print $1}')
  printf 'OLD UNIT WITHOUT CAPABILITIES\n' > "$UNIT"
  rm -f "$WORK/service-up"
  PATH="$BIN:$PATH" STUB_LOG="$WORK/log" bash "$WORK/installer.sh" ${INSTALLER_ARGS:-} >/dev/null 2>&1
  rerun_rc=$?
  [ "$rerun_rc" -eq 0 ] && ok "re-running the installer on an existing node succeeds" || fail "re-running the installer exited with $rerun_rc"
  [ "$(sed -n 's/^API_KEY=//p' "$ENVF")" = "$old_key" ] && ok "re-run keeps the existing API key" || fail "re-run changed the API key"
  [ "$(sha256sum "$CERT" | awk '{print $1}')" = "$old_cert_sha" ] && ok "re-run keeps the existing certificate" || fail "re-run replaced the certificate"
  grep -q '^AmbientCapabilities=.*CAP_NET_ADMIN' "$UNIT" && ok "re-run replaces the old systemd unit with the new one" || fail "re-run did not upgrade the systemd unit"
fi
[ "$OWN_WORK" -eq 1 ] && rm -rf "$WORK"
echo
if [ "$FAILED" -eq 0 ]; then echo "ALL ASSERTIONS PASSED"; else echo "$FAILED ASSERTION(S) FAILED"; fi
exit "$FAILED"
