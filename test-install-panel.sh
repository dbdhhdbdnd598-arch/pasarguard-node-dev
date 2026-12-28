#!/usr/bin/env bash
# Runs install-panel.sh and the `pasarguard` command it installs, in a sandbox, and asserts on what they do.
#   - every system path is redirected under a temporary root
#   - curl, docker and the official script are replaced by recording stubs; yq by a small Python stand-in
#   - nothing is installed and no container is started
#   - fail-closed: if a system path survives unreplaced, it refuses to run
#
#   usage: test-install-panel.sh [path/to/install-panel.sh] [path/to/pasarguard-command.sh]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INSTALLER=${1:-$HERE/install-panel.sh}
WRAPPER=${2:-$HERE/pasarguard-command.sh}
WORK=$(mktemp -d)
ROOT=$WORK/root
FAILED=0
ok() { echo "  OK   $*"; }
fail() { echo "  FAIL $*"; FAILED=$((FAILED + 1)); }

mkdir -p "$ROOT/usr/local/lib/pasarguard-panel" "$ROOT/usr/local/bin" "$ROOT/opt/pasarguard" "$ROOT/work" "$WORK/bin"
: > "$WORK/official.log"; : > "$WORK/docker.log"; : > "$WORK/stock.log"

# ---- stub for the pinned official script ----
# It behaves the way the real one does where it matters here: `install` writes the stock image into the compose
# file and overwrites /usr/local/bin/pasarguard with the stock command; `update` refreshes the script the same way.
cat > "$ROOT/work/fake-official.sh" <<EOF
#!/usr/bin/env bash
echo "official \$*" >> "$WORK/official.log"
stock() { printf '#!/usr/bin/env bash\necho "STOCK-OFFICIAL \$*" >> "$WORK/stock.log"\n' > "$ROOT/usr/local/bin/pasarguard"; chmod 755 "$ROOT/usr/local/bin/pasarguard"; }
case "\${1:-}" in
  install) stock; cat > "$ROOT/opt/pasarguard/docker-compose.yml" <<'YAML'
services:
  pasarguard:
    image: pasarguard/panel:latest
    depends_on: [mysql]
  mysql:
    image: mysql:lts
  phpmyadmin:
    image: phpmyadmin:latest
YAML
    ;;
  update) stock; sed -i '/^  pasarguard:$/,/^  [a-z]/ s#^    image: .*#    image: pasarguard/panel:v5.6.0#' "$ROOT/opt/pasarguard/docker-compose.yml"; exit 0 ;;
  restore) stock; printf 'services:\n  pasarguard:\n    image: pasarguard/panel:latest\n' > "$ROOT/opt/pasarguard/docker-compose.yml" ;;
  fail-cmd) echo "simulated failure" >&2; exit 42 ;;
  status) echo "Status: running" ;;
esac
exit 0
EOF
chmod 755 "$ROOT/work/fake-official.sh"

# ---- stubs ----
cat > "$WORK/bin/curl" <<EOF
#!/usr/bin/env bash
out=""; prev=""
for a in "\$@"; do [ "\$prev" = "-o" ] && out="\$a"; prev="\$a"; done
case "\$*" in
  */pasarguard.sh) cp "$ROOT/work/fake-official.sh" "\$out" ;;
  */pasarguard-command.sh) cp "$WRAPPER" "\$out" ;;
  *get.docker.com*) echo "get-docker" >> "$WORK/curl.log"; cp "$WORK/fake-get-docker.sh" "\$out"; exit 0 ;;
  *) exit 22 ;;
esac
EOF
cat > "$WORK/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "systemctl \$*" >> "$WORK/systemctl.log"; exit 0
EOF
# apt's lock looks busy twice, as unattended-upgrades leaves it on a fresh box, then free
cat > "$WORK/bin/fuser" <<EOF
#!/usr/bin/env bash
n=\$(( \$(cat "$WORK/fuser.count" 2>/dev/null || echo 0) + 1 )); echo "\$n" > "$WORK/fuser.count"
[ "\$n" -le 2 ] && exit 0 || exit 1
EOF
# what get.docker.com leaves behind on a real box: the docker command
cat > "$WORK/fake-get-docker.sh" <<EOF
#!/usr/bin/env bash
cat > "$WORK/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
echo "docker \$*" >> "$WORK/docker.log"
exit 0
DOCKER
chmod 755 "$WORK/bin/docker"
EOF
cat > "$WORK/bin/docker" <<EOF
#!/usr/bin/env bash
echo "docker \$*" >> "$WORK/docker.log"
case "\$1 \$2" in
  "pull -q") touch "$WORK/image-pulled" ;;
esac
exit 0
EOF
cat > "$WORK/bin/yq" <<'PYEOF'
#!/usr/bin/env python3
# Supports the three yq calls the command wrapper makes: read one service's image, list services, set one image.
import re, sys
args = [a for a in sys.argv[1:] if a != "-i"]
inplace = "-i" in sys.argv[1:]
expr, path = args[-2], args[-1]
text = open(path).read()
def service(svc):
    m = re.search(rf'^  {re.escape(svc)}:\s*\n((?:    .*\n|\s*\n)*)', text, re.M)
    return m
if inplace:
    svc, img = re.match(r'\.services\."([^"]+)"\.image = "(.*)"', expr).groups()
    block = service(svc)
    new = re.sub(r'^    image:.*$', f'    image: {img}', block.group(1), count=1, flags=re.M)
    text = text[:block.start(1)] + new + text[block.end(1):]
    open(path, "w").write(text)
elif "keys" in expr:
    for m in re.finditer(r'^  ([A-Za-z0-9_-]+):\s*$', text, re.M):
        print(m.group(1))
else:
    svc = re.match(r'\.services\."([^"]+)"\.image', expr).group(1)
    block = service(svc)
    if block:
        im = re.search(r'^    image:\s*(\S+)', block.group(1), re.M)
        print(im.group(1) if im else 'null')
    else:
        print('null')
PYEOF
chmod 755 "$WORK/bin"/*

# ---- sandboxed installer ----
FAKE_SHA=$(sha256sum "$ROOT/work/fake-official.sh" | awk '{print $1}')
WRAP_SHA=$(sha256sum "$WRAPPER" | awk '{print $1}')
sed \
  -e "s#^LIB_DIR=.*#LIB_DIR=$ROOT/usr/local/lib/pasarguard-panel#" \
  -e "s#^COMMAND_PATH=.*#COMMAND_PATH=$ROOT/usr/local/bin/pasarguard#" \
  -e "s#^PG_SCRIPT_SHA256=.*#PG_SCRIPT_SHA256=$FAKE_SHA#" \
  -e "s#^WRAPPER_SHA256=.*#WRAPPER_SHA256=$WRAP_SHA#" \
  -e "s#^APP_DIR_DEFAULT=.*#APP_DIR_DEFAULT=$ROOT/opt/pasarguard#" \
  -e "s#^APT_LOCKS=.*#APT_LOCKS=$ROOT/var/lib/dpkg/lock-frontend#" \
  -e "s#^  \[ \"\$(id -u)\" -eq 0 \] || die \"run this as root (sudo)\"#  :#" \
  "$INSTALLER" > "$WORK/installer.sh"

# fail closed. Two checks:
#   1. none of the real system locations may appear in the sandboxed installer or in the command wrapper
#   2. nothing that looks like an absolute path may remain, except URL fragments and suffixes appended to a
#      variable (those are only safe because of check 1)
REAL_PATHS='^(/usr/local/lib/pasarguard-panel|/usr/local/bin|/opt/pasarguard|/etc/pasarguard)(/|$|")'
survivors=$(for f in "$WORK/installer.sh" "$WRAPPER"; do grep -vE '^\s*#' "$f" | grep -oE '(^|[^A-Za-z0-9_$/{])/[A-Za-z0-9_./-]+' | sed -E 's/^[^/]*//' | sed -E 's#/$##' | grep -E "$REAL_PATHS"; done | sort -u)
if [ -n "$survivors" ]; then
  echo "REFUSING TO RUN: a real system location survived:" >&2
  echo "$survivors" | sed 's/^/    /' >&2
  rm -rf "$WORK"; exit 2
fi
#    /dev/null, /usr/bin/env, /bin/bash   no side effect     //host/...   a URL     /   a bare slash
#    /pasarguard-panel, /pasarguard.sh, /pasarguard-command, /docker-compose.yml   suffixes appended to a variable
not_a_path='^(/dev/null|/usr/bin/env|/bin/bash|/pasarguard-panel|/pasarguard\.sh|/pasarguard-command|/docker-compose\.yml|/)$'
leaks=$(for f in "$WORK/installer.sh" "$WRAPPER"; do grep -vE '^\s*#' "$f" | grep -oE '(^|[^A-Za-z0-9_$/{])/[A-Za-z0-9_./-]+' | sed -E 's/^[^/]*//'; done | sed -E 's#/$##' | grep -vE "^$ROOT" | grep -vE '^//|^$' | grep -vE "$not_a_path" | sort -u)
if [ -n "$leaks" ]; then
  echo "REFUSING TO RUN: paths outside the sandbox survived:" >&2
  echo "$leaks" | sed 's/^/    /' >&2
  rm -rf "$WORK"; exit 2
fi

run() { PATH="$WORK/bin:$PATH" bash "$@"; }
compose() { cat "$ROOT/opt/pasarguard/docker-compose.yml"; }
ours='image: ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main'

echo "=== 1. install-panel.sh install ==="
run "$WORK/installer.sh" install 2>&1 | sed 's/^/  | /'
[ "${PIPESTATUS[0]}" -eq 0 ] && ok "installer exited 0" || fail "installer exited ${PIPESTATUS[0]}"
[ "$(grep -c "$ours" <(compose))" -eq 1 ] && ok "compose: the panel service now runs our image" || fail "compose: $(compose | grep image: | tr '\n' ' ')"
grep -q "image: mysql:lts" <(compose) && grep -q "image: phpmyadmin:latest" <(compose) && ok "compose: other services untouched" || fail "compose: a non-panel service was modified"
grep -q "depends_on: \[mysql\]" <(compose) && ok "compose: the rest of the panel service definition is intact" || fail "compose: the service definition was damaged"
grep -q -- "-p pasarguard up -d --remove-orphans" "$WORK/docker.log" && ok "panel started on our image (compose up -d)" || fail "docker compose up was not called"
grep -q "pull -q ghcr.io/dbdhhdbdnd598-arch/pasarguard-panel-dev:main" "$WORK/docker.log" && ok "panel image pulled from the public GHCR package" || fail "panel image was not pulled"
grep -q "login" "$WORK/docker.log" && fail "a registry sign-in happened (it must not be needed)" || ok "no registry sign-in anywhere"
grep -q "keep_our_image" "$ROOT/usr/local/bin/pasarguard" && ok "the command at /usr/local/bin/pasarguard is ours, not the stock one" || fail "the stock command overwrote ours"
[ ! -s "$WORK/stock.log" ] && ok "the stock command never ran" || fail "stock command ran: $(cat "$WORK/stock.log")"
bash -n "$ROOT/usr/local/bin/pasarguard" 2>/dev/null && ok "installed command parses" || fail "installed command does not parse"

echo "=== 2. pasarguard update (the official update re-downloads the stock script and image) ==="
: > "$WORK/docker.log"
run "$ROOT/usr/local/bin/pasarguard" update 2>&1 | sed 's/^/  | /'
[ "${PIPESTATUS[0]}" -eq 0 ] && ok "update exited 0" || fail "update exited ${PIPESTATUS[0]}"
grep -q "^official update$" "$WORK/official.log" && ok "update was handed to the official script" || fail "official script did not get 'update'"
[ ! -s "$WORK/stock.log" ] && ok "still our command after update; the stock one never ran" || fail "stock command ran: $(cat "$WORK/stock.log")"
grep -q "$ours" <(compose) && ok "update kept our image" || fail "update lost our image: $(compose | grep image:)"
grep -q -- "up -d" "$WORK/docker.log" && ok "panel restarted on our image" || fail "no restart after update"

echo "=== 3. pasarguard restore ==="
run "$ROOT/usr/local/bin/pasarguard" restore 2>&1 | sed 's/^/  | /'
grep -q "$ours" <(compose) && ok "restore: our image put back" || fail "restore: image is $(compose | grep image:)"
grep -q "keep_our_image" "$ROOT/usr/local/bin/pasarguard" && ok "restore: still our command" || fail "restore: stock command replaced ours"

echo "=== 4. other commands, and failures ==="
out=$(run "$ROOT/usr/local/bin/pasarguard" status 2>&1)
[ "$out" = "Status: running" ] && ok "other commands pass through unchanged" || fail "status gave: '$out'"
run "$ROOT/usr/local/bin/pasarguard" fail-cmd >/dev/null 2>&1; rc=$?
[ "$rc" -eq 42 ] && ok "the official exit code is preserved on failure (42)" || fail "expected 42, got $rc"
printf 'services:\n  pasarguard:\n    image: pasarguard/panel:latest\n' > "$ROOT/opt/pasarguard/docker-compose.yml"
run "$ROOT/usr/local/bin/pasarguard" fail-cmd >/dev/null 2>&1
grep -q "pasarguard/panel:latest" <(compose) && ok "a failed command does not touch the compose file" || fail "a failed command changed the compose file"

echo "=== 5. a fresh server without docker ==="
# The installer has to install docker itself before it can pull the image. It used to die on an unset
# variable in that branch, so the one-line install command never worked on a clean box. The sandbox
# has docker itself, so this runs on a PATH that holds only the tools a clean box has.
CLEAN="$WORK/clean-bin"; mkdir -p "$CLEAN"
for t in bash sh curl systemctl fuser sleep seq apt-get install sed mktemp sha256sum id printf env grep cat chmod rm cp mkdir trap; do
  p=$(command -v "$t" 2>/dev/null) && ln -sf "$p" "$CLEAN/$t"
done
mv "$WORK/bin/docker" "$WORK/docker-stub"
PATH="$WORK/bin:$CLEAN" bash "$WORK/installer.sh" install > "$WORK/nodocker.log" 2>&1; rc=$?
mv "$WORK/docker-stub" "$WORK/bin/docker"
[ "$rc" -eq 0 ] && ok "installer exited 0 on a box without docker" || fail "installer exited $rc without docker: $(tail -2 "$WORK/nodocker.log")"
grep -q "unbound variable" "$WORK/nodocker.log" && fail "installer died on an unbound variable" || ok "no unbound variable"
grep -q "get-docker" "$WORK/curl.log" && ok "docker was installed from get.docker.com" || fail "docker was not installed"
grep -q "enable --now docker" "$WORK/systemctl.log" && ok "docker was enabled and started" || fail "docker was not enabled"
grep -q "handing over to the official installer" "$WORK/nodocker.log" && ok "reached the official installer" || fail "never reached the official installer"
[ "$(cat "$WORK/fuser.count" 2>/dev/null || echo 0)" -ge 3 ] && ok "waited for the apt lock until it was free" || fail "did not wait for the apt lock"

echo "=== 6. a tampered download is refused ==="
sed "s#^PG_SCRIPT_SHA256=.*#PG_SCRIPT_SHA256=0000000000000000000000000000000000000000000000000000000000000000#" "$WORK/installer.sh" > "$WORK/installer-bad.sh"
run "$WORK/installer-bad.sh" install >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && ok "official script with a wrong checksum is refused (exit $rc)" || fail "a wrong checksum was accepted"
sed "s#^WRAPPER_SHA256=.*#WRAPPER_SHA256=0000000000000000000000000000000000000000000000000000000000000000#" "$WORK/installer.sh" > "$WORK/installer-bad.sh"
run "$WORK/installer-bad.sh" install >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && ok "command wrapper with a wrong checksum is refused (exit $rc)" || fail "a wrong wrapper checksum was accepted"

rm -rf "$WORK"
echo
if [ "$FAILED" -eq 0 ]; then echo "ALL ASSERTIONS PASSED"; else echo "$FAILED ASSERTION(S) FAILED"; fi
exit "$FAILED"
