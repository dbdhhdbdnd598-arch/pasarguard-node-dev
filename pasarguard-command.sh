#!/usr/bin/env bash
# The `pasarguard` command installed by install-panel.sh.
#
# It hands every command to the pinned official PasarGuard script and keeps the panel image on ours afterwards:
# the official installer writes the stock image into docker-compose.yml and re-downloads the stock command over
# this file, so both are undone here. The four values below are filled in by the installer.
set -euo pipefail

OFFICIAL='__OFFICIAL__'
SELF='__SELF__'
INSTALL_AT='__INSTALL_AT__'
PANEL_IMAGE='__PANEL_IMAGE__'
COMPOSE_FILE="${APP_DIR:-__APP_DIR__}/docker-compose.yml"

# The official installer overwrites INSTALL_AT while this command may be running from exactly that file, and bash
# reads a script as it goes: the rest of this file would then be lost. So always run from the stable copy.
if [ -f "$SELF" ] && [ "$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || true)" != "$(readlink -f "$SELF" 2>/dev/null)" ]; then
  exec "$SELF" "$@"
fi

# Point every service that runs a panel image at ours. Prints the services it changed.
keep_our_image() {
  [ -f "$COMPOSE_FILE" ] || return 0
  if ! command -v yq >/dev/null 2>&1; then
    printf '\033[1;33m[pasarguard]\033[0m yq is not installed: the panel image in %s was left as it is.\n' "$COMPOSE_FILE" >&2
    return 0
  fi
  local service current changed=""
  while IFS= read -r service; do
    [ -z "$service" ] && continue
    current=$(yq eval -r ".services.\"${service}\".image // \"\"" "$COMPOSE_FILE" 2>/dev/null || true)
    case "$current" in
      pasarguard/panel* | ghcr.io/*/pasarguard-panel*)
        if [ "$current" != "$PANEL_IMAGE" ]; then
          yq -i ".services.\"${service}\".image = \"${PANEL_IMAGE}\"" "$COMPOSE_FILE"
          changed="$changed $service"
        fi
        ;;
    esac
  done < <(yq eval -r '.services | keys | .[]' "$COMPOSE_FILE" 2>/dev/null || true)
  [ -z "$changed" ] || printf '%s\n' "$changed"
}

set +e
"$OFFICIAL" "$@"
rc=$?
set -e

case "${1:-}" in
  install | update | restore)
    if [ "$rc" -eq 0 ]; then
      changed=$(keep_our_image)
      if [ -n "$changed" ]; then
        printf '\033[1;34m[pasarguard]\033[0m panel image set to %s (services:%s)\n' "$PANEL_IMAGE" "$changed"
        if command -v docker >/dev/null 2>&1; then
          (cd "$(dirname "$COMPOSE_FILE")" && docker compose -f "$COMPOSE_FILE" -p pasarguard up -d --remove-orphans) \
            || printf '\033[1;33m[pasarguard]\033[0m could not start the panel on the new image; run: cd %s && docker compose up -d\n' "$(dirname "$COMPOSE_FILE")"
        fi
      fi
    fi
    # The official install and update replace this command with the stock one. Put it back.
    if [ -f "$SELF" ] && ! grep -q 'keep_our_image' "$INSTALL_AT" 2>/dev/null; then
      install -m 755 "$SELF" "$INSTALL_AT"
    fi
    ;;
esac

exit "$rc"
