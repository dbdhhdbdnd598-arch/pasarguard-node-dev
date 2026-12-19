#!/usr/bin/env bash
# PasarGuard panel installer.
#
# Runs the official PasarGuard panel installer (same questions, SSL and database setup) and then switches the panel
# image to ours, which adds per-admin My Hosts, Subscription pages and the Telegram proxy, and applies the matching
# database migrations.
#
# The official script is kept byte for byte, pinned to one commit and verified by its SHA-256. A small wrapper
# (pasarguard-command.sh, next to this file) is installed as the `pasarguard` command: it hands every command to
# the official script and keeps the panel image on ours afterwards, which `pasarguard update` would otherwise put
# back to the stock image.
#
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/install-panel.sh)"
#
# The panel image comes from this repository's public release (node-dev), so no sign-in is needed. A newer
# panel build is published there by the panel repository's CI; re-running this script picks it up.
#
# Environment variables:
#   PANEL_IMAGE        panel image (default: ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev)
#   PG_SCRIPT_COMMIT   PasarGuard/scripts commit to install (pinned below; change only together with its SHA-256)
#   WRAPPER_URL        where pasarguard-command.sh is downloaded from (default: next to this script on main)

set -euo pipefail

PANEL_IMAGE="${PANEL_IMAGE:-ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev}"
PANEL_IMAGE_URL="${PANEL_IMAGE_URL:-https://github.com/dbdhhdbdnd598-arch/pasarguard-node-dev/releases/download/node-dev/pasarguard-panel-linux-amd64.tar.gz}"
APP_DIR_DEFAULT="${APP_DIR_DEFAULT:-/opt/pasarguard}"
PG_SCRIPT_COMMIT="${PG_SCRIPT_COMMIT:-95845c7638dd02f59cbc88443424cf56f428c071}"
PG_SCRIPT_SHA256="${PG_SCRIPT_SHA256:-8125699258ba272b1fce5915c0f18f593fe1734a9961f2fad3579af3a8969743}"
OFFICIAL_URL="https://raw.githubusercontent.com/PasarGuard/scripts/${PG_SCRIPT_COMMIT}/pasarguard.sh"
WRAPPER_URL="${WRAPPER_URL:-https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/pasarguard-command.sh}"
WRAPPER_SHA256="${WRAPPER_SHA256:-1f7937d3f8eeba514fcd6511bd51ee54b5cfac60010456afeafc0f9869555bd1}"
LIB_DIR=/usr/local/lib/pasarguard-panel
OFFICIAL_DEST="$LIB_DIR/pasarguard.sh"
WRAPPER_DEST="$LIB_DIR/pasarguard-command"
COMMAND_PATH=/usr/local/bin/pasarguard

log() { printf '\033[1;34m[pasarguard-panel]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[pasarguard-panel] %s\033[0m\n' "$*" >&2; exit 1; }

# Download a file and verify it against an expected SHA-256 (when one is given).
fetch() {
  local url="$1" dest="$2" expected="${3:-}"
  curl -fsSL --retry 3 --max-time 120 -o "$dest" "$url" || die "could not download $url"
  if [ -n "$expected" ]; then
    printf '%s  %s\n' "$expected" "$dest" | sha256sum -c - >/dev/null || die "checksum mismatch for $url; not using it"
  fi
}

# Fill the four placeholders of the command wrapper and install it as /usr/local/bin/pasarguard.
install_command() {
  sed \
    -e "s#__OFFICIAL__#$OFFICIAL_DEST#" \
    -e "s#__SELF__#$WRAPPER_DEST#" \
    -e "s#__INSTALL_AT__#$COMMAND_PATH#" \
    -e "s#__PANEL_IMAGE__#$PANEL_IMAGE#" \
    -e "s#__APP_DIR__#$APP_DIR_DEFAULT#" \
    "$TMP_DIR/pasarguard-command.sh" > "$WRAPPER_DEST"
  chmod 755 "$WRAPPER_DEST"
  install -m 755 "$WRAPPER_DEST" "$COMMAND_PATH"
}

# Load the panel image from the public release into Docker and tag it under the name the compose file uses.
# The compose file then references an image that is already present, so nothing is pulled from a registry.
load_panel_image() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed; the official installer installs it, so run: $0 install"
  local have
  have=$(docker image inspect --format '{{.Id}}' "$PANEL_IMAGE" 2>/dev/null || true)
  if [ -n "$have" ]; then
    log "panel image is already loaded"
    return 0
  fi
  log "downloading the panel image"
  local name; name=$(basename "$PANEL_IMAGE_URL")
  fetch "$PANEL_IMAGE_URL" "$TMP_DIR/$name"
  fetch "$PANEL_IMAGE_URL.sha256" "$TMP_DIR/$name.sha256"
  # Accept a checksum file with or without the file name in it.
  local expected; expected=$(awk '{print $1}' "$TMP_DIR/$name.sha256")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "the checksum file for the panel image is malformed"
  printf '%s  %s\n' "$expected" "$name" > "$TMP_DIR/check.sha256"
  (cd "$TMP_DIR" && sha256sum -c check.sha256 >/dev/null) || die "the panel image does not match its checksum"
  docker load -i "$TMP_DIR/$name" >/dev/null || die "could not load the panel image into Docker"
  [ "$PANEL_IMAGE" = "ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev" ] \
    || docker tag ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev "$PANEL_IMAGE"
  docker image inspect --format '{{.Id}}' "$PANEL_IMAGE" >/dev/null 2>&1 || die "the panel image is not in Docker after loading it"
}

main() {
  [ "$(id -u)" -eq 0 ] || die "run this as root (sudo)"
  log "fetching the official PasarGuard script (${PG_SCRIPT_COMMIT:0:12}) and the command wrapper"
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "$TMP_DIR"' EXIT
  fetch "$OFFICIAL_URL" "$TMP_DIR/pasarguard.sh" "$PG_SCRIPT_SHA256"
  fetch "$WRAPPER_URL" "$TMP_DIR/pasarguard-command.sh" "$WRAPPER_SHA256"

  # docker is needed to load the image; the official installer would install it later, so do it now if missing
  if ! command -v docker >/dev/null 2>&1; then
    log "installing docker"
    "$OFFICIAL" --help >/dev/null 2>&1 || true
    curl -fsSL https://get.docker.com | sh >/dev/null 2>&1 || die "could not install docker automatically; install it and re-run"
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi
  install -d -m 755 "$LIB_DIR"
  install -m 755 "$TMP_DIR/pasarguard.sh" "$OFFICIAL_DEST"
  load_panel_image
  install_command
  # This script only installs. A leading "install" from the caller is dropped so it is not passed twice;
  # everything else (for example --no-ssl or --database mysql) goes to the official installer.
  [ "${1:-}" = install ] && shift
  log "handing over to the official installer"
  "$COMMAND_PATH" install "$@"
}

main "$@"
