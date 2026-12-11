#!/usr/bin/env bash
# Install glovebox from this folder.
#
#   ./install.sh               install (or repair) everything; safe to run again
#   ./install.sh --no-link     the same, without linking the glovebox command (for a second copy)
#   ./install.sh --uninstall   remove the glovebox link, keep data
#   ./install.sh --purge       uninstall and also delete all containers, volumes and secrets
#
# Afterwards: `claude` / `codex` start the normal tools as before;
# `glovebox claude` / `glovebox codex` start them inside the glovebox sandbox.
set -euo pipefail

GB_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
BIN_DIR="$HOME/.local/bin"
FISH_FN="${XDG_CONFIG_HOME:-$HOME/.config}/fish/functions/sandbox.fish"
MARK_BEGIN="# >>> glovebox >>>"
MARK_END="# <<< glovebox <<<"

envval() { [ -f "$GB_DIR/.env" ] && sed -n "s/^$1=//p" "$GB_DIR/.env"; }
compose() {
  local files=(-f "$GB_DIR/compose.yaml")
  [ -f "$GB_DIR/compose.local.yaml" ] && files+=(-f "$GB_DIR/compose.local.yaml")
  docker compose "${files[@]}" "$@"
}
say() { printf '\033[1m%s\033[0m\n' "$*"; }
die() { echo "install: $*" >&2; exit 1; }

remove_rc_block() {  # $1 = rc file
  [ -f "$1" ] || return 0
  if grep -qF "$MARK_BEGIN" "$1"; then
    python3 - "$1" "$MARK_BEGIN" "$MARK_END" <<'PY'
import re, sys
p, b, e = sys.argv[1:]
s = open(p).read()
s = re.sub(r"\n?" + re.escape(b) + r".*?" + re.escape(e) + r"\n?", "\n", s, flags=re.S)
open(p, "w").write(s)
PY
    echo "  removed glovebox block from $1"
  fi
}

uninstall() {
  say "Removing shell integration"
  if [ -f "$FISH_FN" ]; then rm -f "$FISH_FN" && echo "  removed $FISH_FN"; fi
  remove_rc_block "$HOME/.bashrc"
  remove_rc_block "$HOME/.zshrc"
  if [ "$(readlink -f "$BIN_DIR/glovebox" 2>/dev/null)" = "$GB_DIR/glovebox" ]; then
    rm -f "$BIN_DIR/glovebox" && echo "  removed $BIN_DIR/glovebox"
  fi
}

case "${1:-}" in
  --uninstall) uninstall; say "Done. Data and containers kept; ./install.sh --purge removes them."; exit 0 ;;
  --purge)
    uninstall
    say "Deleting containers, volumes, images and secrets"
    # Proxies and networks of --allow sessions are not part of the Compose project; remove them
    # and any sandbox still on such a network, so that `down` can remove the shared networks.
    gbp="$(envval COMPOSE_PROJECT_NAME || true)"; gbp="${gbp:-glovebox}"
    for n in $(docker network ls -q --filter "label=glovebox.project=$gbp" 2>/dev/null || true); do
      for c in $(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$n" 2>/dev/null || true); do
        case "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c" 2>/dev/null || true)" in
          agent) docker rm -f "$c" >/dev/null 2>&1 || true ;;
          *) docker network disconnect -f "$n" "$c" >/dev/null 2>&1 || true ;;
        esac
      done
    done
    docker ps -aq --filter "label=glovebox.project=$gbp" | xargs -r docker rm -f >/dev/null 2>&1 || true
    compose --profile demo --profile agent down -v --rmi local --remove-orphans || true
    docker network ls -q --filter "label=glovebox.project=$gbp" | xargs -r docker network rm >/dev/null 2>&1 || true
    # `down -v` skips volumes no service uses in this file set, such as agent-home-allow.
    docker volume ls -q --filter "label=com.docker.compose.project=$gbp" | xargs -r docker volume rm >/dev/null 2>&1 || true
    project="$(envval COMPOSE_PROJECT_NAME || true)"
    rm -f "$GB_DIR/.env"; rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/${project:-glovebox}"
    say "Done."; exit 0 ;;
  ""|--no-link) ;;
  *) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

say "Checking requirements"
for c in docker curl python3 openssl; do command -v "$c" >/dev/null || die "missing '$c'"; done
docker compose version >/dev/null 2>&1 || die "missing 'docker compose' (Compose v2 plugin)"
docker info >/dev/null 2>&1 || die "cannot talk to Docker; is it running and can your user use it?"
echo "  docker, compose, curl, python3, openssl: ok"

say "Secrets"
if [ -f "$GB_DIR/.env" ]; then
  echo "  keeping existing $GB_DIR/.env"
else
  ( umask 077
    { echo "WARPGATE_ADMIN_PASSWORD=$(openssl rand -hex 16)"
      echo "WARPGATE_ADMIN_TOKEN=$(openssl rand -hex 32)"
      echo "PANEL_PASSWORD=$(openssl rand -hex 12)"; } > "$GB_DIR/.env" )
  echo "  generated $GB_DIR/.env (mode 600)"
fi

say "Building images (first time takes a few minutes)"
compose build -q
compose --profile agent build -q agent
say "Starting OpenBao, Warpgate, panel and egress proxy"
compose up -d 2>&1 | { grep -vE '^ *(Container|Network|Volume) ' || true; }
# The proxy reads the allowlist only when it starts, and `up` leaves a running proxy alone.
compose restart egress >/dev/null 2>&1
PANEL_PASSWORD=$(envval PANEL_PASSWORD)
PANEL_PORT=$(envval GLOVEBOX_PANEL_PORT || true); PANEL_PORT=${PANEL_PORT:-8090}
for i in $(seq 1 60); do
  curl -fs -o /dev/null -u "admin:$PANEL_PASSWORD" "http://127.0.0.1:$PANEL_PORT/api/services" && break
  [ "$i" = 60 ] && die "panel did not start; see: $GB_DIR/glovebox logs panel"
  sleep 2
done
echo "  all services up"

chmod +x "$GB_DIR/glovebox"
if [ "${1:-}" = "--no-link" ]; then
  say "Not linking the glovebox command; run $GB_DIR/glovebox"
else
  say "Linking the glovebox command"
  mkdir -p "$BIN_DIR"
  ln -sfn "$GB_DIR/glovebox" "$BIN_DIR/glovebox"
  echo "  linked $BIN_DIR/glovebox"
fi

# Earlier versions installed a `sandbox` shell function; `glovebox claude` replaces it.
if [ -f "$FISH_FN" ]; then rm -f "$FISH_FN" && echo "  removed old $FISH_FN"; fi
remove_rc_block "$HOME/.bashrc"
remove_rc_block "$HOME/.zshrc"

say "Installed."
cat <<MSG

  Open a new terminal, then:
    claude / codex               the normal tools, unchanged
    glovebox claude              Claude Code in the sandbox, with all your services
    glovebox codex               Codex in the sandbox
    glovebox --services db1 claude
    glovebox list | panel | status | help

  Add services:   http://127.0.0.1:$PANEL_PORT   admin / $PANEL_PASSWORD
  First run only: log in inside the sandbox (Claude: /login, Codex: glovebox codex login --device-auth).
MSG
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "  Note: add $BIN_DIR to your PATH to use the 'glovebox' command." ;; esac
