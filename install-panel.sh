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
# The panel image is in a private GHCR package: it cannot be pulled anonymously. Sign in once before running
# this (the token is not part of the one-liner, so it never lands in a shell history), or pass PANEL_GHCR_TOKEN:
#   read -rs PANEL_GHCR_TOKEN; export PANEL_GHCR_TOKEN
#   echo "$PANEL_GHCR_TOKEN" | docker login ghcr.io -u <github user> --password-stdin; unset PANEL_GHCR_TOKEN
#
# Environment variables:
#   PANEL_IMAGE        panel image (default: ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev)
#   PANEL_GHCR_USER    GitHub user who owns the token (default: dbdhhdbdnd598-arch)
#   PANEL_GHCR_TOKEN   token with read:packages; when unset and the image cannot be pulled, asked for once
#   PG_SCRIPT_COMMIT   PasarGuard/scripts commit to install (pinned below; change only together with its SHA-256)
#   WRAPPER_URL        where pasarguard-command.sh is downloaded from (default: next to this script on main)

set -euo pipefail

PANEL_IMAGE="${PANEL_IMAGE:-ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:dev}"
PANEL_GHCR_USER="${PANEL_GHCR_USER:-dbdhhdbdnd598-arch}"
APP_DIR_DEFAULT="${APP_DIR_DEFAULT:-/opt/pasarguard}"
PG_SCRIPT_COMMIT="${PG_SCRIPT_COMMIT:-95845c7638dd02f59cbc88443424cf56f428c071}"
PG_SCRIPT_SHA256="${PG_SCRIPT_SHA256:-8125699258ba272b1fce5915c0f18f593fe1734a9961f2fad3579af3a8969743}"
OFFICIAL_URL="https://raw.githubusercontent.com/PasarGuard/scripts/${PG_SCRIPT_COMMIT}/pasarguard.sh"
WRAPPER_URL="${WRAPPER_URL:-https://raw.githubusercontent.com/dbdhhdbdnd598-arch/pasarguard-node-dev/main/pasarguard-command.sh}"
WRAPPER_SHA256="${WRAPPER_SHA256:-e24ae826fcd48cd38341ef29f76d8d3eeebb17a747bf4ee20ee2ec2864cbe910}"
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

# The panel image is in a private package: make sure it can be pulled before the installer needs it.
ensure_image_access() {
  command -v docker >/dev/null 2>&1 || return 0
  if docker pull -q "$PANEL_IMAGE" >/dev/null 2>&1; then return 0; fi
  if [ -z "${PANEL_GHCR_TOKEN:-}" ] && [ -t 0 ]; then
    read -r -s -p "GHCR token with read:packages for $PANEL_GHCR_USER: " PANEL_GHCR_TOKEN >&2
    echo >&2
  fi
  [ -n "${PANEL_GHCR_TOKEN:-}" ] || die "cannot pull $PANEL_IMAGE: the package is private. Sign in first with:
  echo \"\$TOKEN\" | docker login ghcr.io -u $PANEL_GHCR_USER --password-stdin"
  printf '%s\n' "$PANEL_GHCR_TOKEN" | docker login ghcr.io -u "$PANEL_GHCR_USER" --password-stdin >/dev/null \
    || die "GHCR refused the token for user $PANEL_GHCR_USER"
  docker pull -q "$PANEL_IMAGE" >/dev/null 2>&1 || die "still cannot pull $PANEL_IMAGE after signing in to GHCR"
}

main() {
  [ "$(id -u)" -eq 0 ] || die "run this as root (sudo)"
  log "fetching the official PasarGuard script (${PG_SCRIPT_COMMIT:0:12}) and the command wrapper"
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "$TMP_DIR"' EXIT
  fetch "$OFFICIAL_URL" "$TMP_DIR/pasarguard.sh" "$PG_SCRIPT_SHA256"
  fetch "$WRAPPER_URL" "$TMP_DIR/pasarguard-command.sh" "$WRAPPER_SHA256"

  install -d -m 755 "$LIB_DIR"
  install -m 755 "$TMP_DIR/pasarguard.sh" "$OFFICIAL_DEST"
  ensure_image_access
  install_command
  # This script only installs. A leading "install" from the caller is dropped so it is not passed twice;
  # everything else (for example --no-ssl or --database mysql) goes to the official installer.
  [ "${1:-}" = install ] && shift
  log "handing over to the official installer"
  "$COMMAND_PATH" install "$@"
}

main "$@"
