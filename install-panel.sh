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
# The panel image is public on GHCR and rebuilt on every push to the panel repository's main branch, so this
# installer always gets the newest released build and needs no sign-in. Set PANEL_IMAGE=…:dev to try the
# development branch.
#
# Environment variables:
#   PANEL_IMAGE        panel image (default: ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main, the
#                      panel's main branch; :dev tracks the development branch)
#   PG_SCRIPT_COMMIT   PasarGuard/scripts commit to install (pinned below; change only together with its SHA-256)
#   WRAPPER_URL        where pasarguard-command.sh is downloaded from (default: next to this script on main)

set -euo pipefail

PANEL_IMAGE="${PANEL_IMAGE:-ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main}"
APP_DIR_DEFAULT="${APP_DIR_DEFAULT:-/opt/pasarguard}"
# apt's lock files, consulted only while waiting for a busy package manager on a fresh box
APT_LOCKS="${APT_LOCKS:-/var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock}"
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

# Pull the panel image before the installer needs it: the official installer only pulls what its compose file
# names, and the compose file is switched to ours afterwards.
pull_panel_image() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed; the official installer installs it, so run: $0 install"
  log "pulling the panel image"
  docker pull -q "$PANEL_IMAGE" >/dev/null || die "could not pull $PANEL_IMAGE"
}

main() {
  [ "$(id -u)" -eq 0 ] || die "run this as root (sudo)"
  log "fetching the official PasarGuard script (${PG_SCRIPT_COMMIT:0:12}) and the command wrapper"
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "$TMP_DIR"' EXIT
  fetch "$OFFICIAL_URL" "$TMP_DIR/pasarguard.sh" "$PG_SCRIPT_SHA256"
  fetch "$WRAPPER_URL" "$TMP_DIR/pasarguard-command.sh" "$WRAPPER_SHA256"

  # docker is needed to load the image; the official installer would install it later, so do it now if missing.
  # On a fresh Ubuntu box unattended-upgrades holds the dpkg lock for the first minute or two, so wait for it
  # rather than letting get.docker.com fail on the lock; surface its output if it still fails.
  if ! command -v docker >/dev/null 2>&1; then
    log "installing docker"
    if command -v apt-get >/dev/null 2>&1; then
      log "waiting for apt/dpkg if busy"
      for _ in $(seq 1 90); do
        # shellcheck disable=SC2086  # a list of paths
        fuser $APT_LOCKS >/dev/null 2>&1 || break
        sleep 2
      done
    fi
    curl -fsSL https://get.docker.com -o "$TMP_DIR/get-docker.sh" || die "could not download get.docker.com"
    sh "$TMP_DIR/get-docker.sh" >/dev/null || die "could not install docker automatically; install it and re-run"
    systemctl enable --now docker >/dev/null 2>&1 || true
  fi
  install -d -m 755 "$LIB_DIR"
  install -m 755 "$TMP_DIR/pasarguard.sh" "$OFFICIAL_DEST"
  pull_panel_image
  install_command
  # This script only installs. A leading "install" from the caller is dropped so it is not passed twice;
  # everything else (for example --no-ssl or --database mysql) goes to the official installer.
  [ "${1:-}" = install ] && shift
  log "handing over to the official installer"
  "$COMMAND_PATH" install "$@"
}

main "$@"
