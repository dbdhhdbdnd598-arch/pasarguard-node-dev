#!/usr/bin/env bash
# PasarGuard node installer.
#
# Installs a PasarGuard node (Xray + WireGuard + Telegram proxy + OpenVPN) on a fresh Ubuntu/Debian server and prints a
# PasarGuard connection string at the end. Paste it in the panel under Nodes > Add node > Paste connection string:
# the node is then registered with its address, port, certificate fingerprint and API key already filled in.
#
# Works on a plain server and inside an unprivileged LXC/OpenVZ container: no Docker, no kernel modules.
#
# More than one node on a server: --name, as in the official installer.
#   ... install-node.sh)" --name node-eu-2
# Each name gets its own service, config, certificate, API key and ports; the binaries are shared.
#
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-node.sh)"
#
# The connection string can be shown again later with:  pg-node connection-string

set -euo pipefail

REPO="${PG_NODE_REPO:-dbdhhdbdnd598-arch/pasarguard-node-dev}"
# The release this installer downloads is built from the branch that serves it.
VERSION="${PG_NODE_VERSION:-node-main}"
NAME=""
INSTALL_DIR=/usr/local/lib/pg-node
ASSETS_DIR=/usr/local/share/pg-node
STATE_ROOT=/var/lib
CONF_ROOT=/etc
BIN_ROOT=/usr/local/bin
UNIT_DIR=/etc/systemd/system
SERVICE_PORT=""
API_PORT=""
TMP_DIR=
HELPER="$INSTALL_DIR/connection-string.py"

log() { printf '\033[1;34m[pg-node]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[pg-node] %s\033[0m\n' "$*" >&2; exit 1; }

# --name <name>: this node's own name, as in the official installer. It becomes a directory name, a systemd
# unit, a command and a config file name, so it is limited to a safe character set.
while [ $# -gt 0 ]; do
  case "$1" in
    --name) [ $# -ge 2 ] || die "--name needs a value"; NAME="$2"; shift 2 ;;
    --name=*) NAME="${1#--name=}"; shift ;;
    -h|--help) sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (the only option is --name <name>)" ;;
  esac
done
if [ -z "$NAME" ]; then
  NAME=pg-node
elif ! printf '%s' "$NAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$'; then
  die "invalid --name '$NAME'. Use 1-63 chars: letters, digits, '_' or '-', starting with a letter or digit."
elif [ "$NAME" != pg-node ] && command -v "$NAME" >/dev/null 2>&1; then
  die "'$NAME' is an existing Linux command. Please choose a different --name."
fi
DATA_DIR="$STATE_ROOT/$NAME"
ENV_FILE="$CONF_ROOT/$NAME.env"
CLI="$BIN_ROOT/$NAME"
UNIT="$UNIT_DIR/$NAME.service"
# Two nodes on one server cannot share the node port or the API port. A node being installed again keeps the
# ports in its own env file; a new node takes the first free pair (62050/62051, then 62060/62061, ...) that no
# other node on this server uses.
pick_ports() {
  local candidate f
  if [ -f "$ENV_FILE" ]; then
    SERVICE_PORT=$(node_setting SERVICE_PORT); API_PORT=$(node_setting API_PORT)
    [ -n "$SERVICE_PORT" ] && [ -n "$API_PORT" ] && return
  fi
  candidate=62050
  while :; do
    for f in "$CONF_ROOT"/*.env; do
      [ -f "$f" ] || continue
      [ "$f" = "$ENV_FILE" ] && continue
      if grep -Eq "^SERVICE_PORT=${candidate}$" "$f"; then candidate=$((candidate + 10)); continue 2; fi
    done
    break
  done
  SERVICE_PORT="${PG_NODE_SERVICE_PORT:-$candidate}"
  API_PORT="${PG_NODE_API_PORT:-$((candidate + 1))}"
}

public_ipv4() {
  local ip url
  for url in https://api.ipify.org https://ipv4.icanhazip.com https://4.ifconfig.me; do
    ip=$(curl -4 -fsS --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then printf '%s' "$ip"; return 0; fi
  done
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  printf '%s' "$ip"
}

# Read one literal value from the node's environment file, without executing it.
node_setting() {
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" | tail -1 | tr -d '"\r' | sed 's/[[:space:]]*$//'
}

install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1 || true
  apt-get install -y -qq --no-install-recommends ca-certificates curl openssl python3 openvpn >/dev/null
}

download_binaries() {
  local arch base expected actual
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "$TMP_DIR"' EXIT
  base="https://github.com/$REPO/releases/download/$VERSION/pasarguard-node-linux-$arch.tar.gz"
  log "downloading the node ($arch)"
  curl -fsSL --retry 3 --max-time 600 -o "$TMP_DIR/node.tar.gz" "$base"
  expected=$(curl -fsSL --retry 3 --max-time 60 "$base.sha256" | awk '{print $1}')
  actual=$(sha256sum "$TMP_DIR/node.tar.gz" | awk '{print $1}')
  if [ "$expected" != "$actual" ]; then
    die "the downloaded file does not match its checksum (expected $expected, got $actual)"
  fi
  tar -xzf "$TMP_DIR/node.tar.gz" -C "$TMP_DIR"
  [ -x "$TMP_DIR/main" ] && [ -x "$TMP_DIR/xray" ] && [ -x "$TMP_DIR/telemt" ] || die "the archive does not hold the node binaries"
  install -m 755 "$TMP_DIR/main" "$INSTALL_DIR/main"
  install -m 755 "$TMP_DIR/xray" "$INSTALL_DIR/xray"
  install -m 755 "$TMP_DIR/telemt" "$INSTALL_DIR/telemt"
  install -m 644 "$TMP_DIR/geoip.dat" "$TMP_DIR/geosite.dat" "$ASSETS_DIR/"
}

# The connection string helper is installed next to the binaries. Both the installer and the pg-node command use it,
# so the layout lives in exactly one place.
write_helper() {
  install -d -m 755 "$INSTALL_DIR"
  cat > "$HELPER" <<'PY'
import base64, ipaddress, re, struct, sys, uuid

host, protocol, service, maintenance, pin = sys.argv[1:]
service, maintenance = int(service), int(maintenance)
key = sys.stdin.read().strip()
try:
    address = ipaddress.ip_address(host)
    kind, raw = (0 if address.version == 4 else 1), address.packed
except ValueError:
    if host.lower() != "localhost" and not re.fullmatch(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,14}", host):
        sys.exit("Invalid panel-facing node address")
    kind, raw = 2, host.lower().encode("ascii")
try:
    identity = uuid.UUID(key)
except ValueError:
    sys.exit("Invalid node API key")
if (not 1 <= service <= 65535 or not 0 <= maintenance <= 65535 or service == maintenance
        or protocol not in ("rest", "grpc") or "%" in host or len(host) > 253
        or not re.fullmatch("[a-f0-9]{64}", pin) or str(identity) != key):
    sys.exit("Invalid node configuration")
flags = kind | (4 if protocol == "rest" else 0) | (8 if maintenance == 0 else 0)
payload = bytes([flags]) + raw + struct.pack("!HH", service, maintenance) + identity.bytes + bytes.fromhex(pin)
print("pasarguard://" + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("="))
PY
  chmod 644 "$HELPER"
}

write_cli() {
  cat > "$CLI" <<'EOF'
#!/usr/bin/env bash
# __NAME__: print the connection string of this node, for the panel.
set -euo pipefail
ENV_FILE=__ENV_FILE__
setting() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" | tail -1 | tr -d '"\r' | sed 's/[[:space:]]*$//'; }
[ -f "$ENV_FILE" ] || { echo "__NAME__: this server has no configuration for this node" >&2; exit 1; }
address=$(curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null || true)
[ -n "$address" ] || address=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
pin=$(openssl x509 -in "$(setting SSL_CERT_FILE)" -outform DER | openssl dgst -sha256 | awk '{print tolower($NF)}')
port=$(setting SERVICE_PORT); port=${port:-62050}
protocol=$(setting SERVICE_PROTOCOL); protocol=${protocol:-grpc}
api_port=$(setting API_PORT); api_port=${api_port:-62051}
printf '%s\n' "$(setting API_KEY)" | python3 -I __HELPER__ "$address" "$protocol" "$port" "$api_port" "$pin"
EOF
  sed -i -e "s#__ENV_FILE__#$ENV_FILE#" -e "s#__HELPER__#$HELPER#" -e "s#__NAME__#$NAME#g" "$CLI"
  chmod 755 "$CLI"
}

configure_service() {
  local address api_key
  install -d -m 700 "$DATA_DIR/certs" "$DATA_DIR/generated"
  install -d -m 755 "$UNIT_DIR" "$BIN_ROOT"
  address=$(public_ipv4)
  if [ ! -f "$DATA_DIR/certs/ssl_cert.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$DATA_DIR/certs/ssl_key.pem" -out "$DATA_DIR/certs/ssl_cert.pem" \
      -days 3650 -subj "/CN=$address" -addext "subjectAltName=IP:$address,IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1
    chmod 600 "$DATA_DIR/certs/ssl_key.pem"
  fi
  api_key=$(cat /proc/sys/kernel/random/uuid)
  if [ -f "$ENV_FILE" ]; then api_key=$(node_setting API_KEY); fi
  install -d -m 755 "$(dirname "$ENV_FILE")"
  umask 077
  cat > "$ENV_FILE" <<EOF
SERVICE_PORT=$SERVICE_PORT
SERVICE_PROTOCOL=grpc
API_PORT=$API_PORT
API_KEY=$api_key
SSL_CERT_FILE=$DATA_DIR/certs/ssl_cert.pem
SSL_KEY_FILE=$DATA_DIR/certs/ssl_key.pem
XRAY_EXECUTABLE_PATH=$INSTALL_DIR/xray
XRAY_ASSETS_PATH=$ASSETS_DIR
TELEMT_EXECUTABLE_PATH=$INSTALL_DIR/telemt
GENERATED_CONFIG_PATH=$DATA_DIR/generated
EOF
  umask 022
  cat > "$UNIT" <<EOF
[Unit]
Description=PasarGuard node $NAME
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
WorkingDirectory=$DATA_DIR
ExecStart=$INSTALL_DIR/main
Restart=always
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR
ReadOnlyPaths=$INSTALL_DIR $ASSETS_DIR
# The backends configure the network themselves: WireGuard through wgctrl, ip and nft; OpenVPN the same
# plus the tun device. Running as root is not enough under NoNewPrivileges, so the one capability they
# need is granted explicitly and nothing else is. NET_BIND_SERVICE is kept because Xray listens on
# whatever ports the panel gives its inbounds, 80 and 443 included.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
DeviceAllow=/dev/net/tun rw

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$NAME" >/dev/null 2>&1
  systemctl restart "$NAME"
  for _ in $(seq 1 20); do systemctl is-active --quiet "$NAME" && break; sleep 1; done
  systemctl is-active --quiet "$NAME" || die "the node service did not start; see journalctl -u $NAME"
  printf '%s\n' "$("$CLI" connection-string)" > "$DATA_DIR/connection-string"
  chmod 600 "$DATA_DIR/connection-string"
}

main() {
  [ "$(id -u)" -eq 0 ] || die "run this as root (sudo)"
  pick_ports
  log "installing packages"; install_packages
  install -d -m 755 "$INSTALL_DIR" "$ASSETS_DIR" /usr/local/bin
  download_binaries
  ln -sf "$INSTALL_DIR/xray" /usr/local/bin/xray
  ln -sf "$INSTALL_DIR/telemt" /usr/local/bin/telemt
  write_helper
  write_cli
  log "configuring the service"; configure_service
  cat <<EOF

  The node is installed and running.

  In the panel: Nodes > Add node > Paste connection string, and paste this line:

    $(cat "$DATA_DIR/connection-string")

  It carries this node's address, port, certificate fingerprint and API key.
  Keep it private: anyone holding it can attach this node to a panel.

  To show it again:  $NAME connection-string
  service   systemctl status $NAME
  logs      journalctl -u $NAME -f
EOF
}

main "$@"
