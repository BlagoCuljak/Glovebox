#!/usr/bin/env bash
# Install glovebox from this folder.
#
#   ./install.sh               install (or repair) everything; safe to run again
#   ./install.sh --uninstall   remove the shell functions and the glovebox link, keep data
#   ./install.sh --purge       uninstall and also delete all containers, volumes and secrets
#
# Afterwards: `claude` / `codex` start the normal tools as before;
# `sandbox claude` / `sandbox codex` start them inside the glovebox sandbox.
set -euo pipefail

GB_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
BIN_DIR="$HOME/.local/bin"
FISH_FN="${XDG_CONFIG_HOME:-$HOME/.config}/fish/functions/sandbox.fish"
MARK_BEGIN="# >>> glovebox >>>"
MARK_END="# <<< glovebox <<<"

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
  rm -f "$FISH_FN" && echo "  removed $FISH_FN"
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
    docker compose -f "$GB_DIR/compose.yaml" --profile demo --profile agent down -v --rmi local --remove-orphans || true
    rm -f "$GB_DIR/.env"; rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/glovebox"
    say "Done."; exit 0 ;;
  "") ;;
  *) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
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
docker compose -f "$GB_DIR/compose.yaml" build -q
docker compose -f "$GB_DIR/compose.yaml" --profile agent build -q agent
say "Starting OpenBao, Warpgate, panel and egress proxy"
docker compose -f "$GB_DIR/compose.yaml" up -d 2>&1 | grep -vE '^ *(Container|Network|Volume) ' || true
PANEL_PASSWORD=$(sed -n 's/^PANEL_PASSWORD=//p' "$GB_DIR/.env")
for i in $(seq 1 60); do
  curl -fs -o /dev/null -u "admin:$PANEL_PASSWORD" http://127.0.0.1:8090/api/services && break
  [ "$i" = 60 ] && die "panel did not start; see: $GB_DIR/glovebox logs panel"
  sleep 2
done
echo "  all services up"

say "Shell integration"
chmod +x "$GB_DIR/glovebox"
mkdir -p "$BIN_DIR"
ln -sfn "$GB_DIR/glovebox" "$BIN_DIR/glovebox"
echo "  linked $BIN_DIR/glovebox"

if command -v fish >/dev/null 2>&1; then
  mkdir -p "$(dirname "$FISH_FN")"
  cat > "$FISH_FN" <<EOF
# Installed by glovebox ($GB_DIR). Run AI agents in the glovebox sandbox:
#   sandbox claude | sandbox codex | sandbox --services a,b claude | sandbox bash
function sandbox --description 'Run an AI agent inside the glovebox sandbox'
    "$GB_DIR/glovebox" run \$argv
end
EOF
  echo "  fish: $FISH_FN"
fi
for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
  shell=$(basename "$rc" | tr -d '.' | sed 's/rc$//')
  if [ -f "$rc" ] || command -v "$shell" >/dev/null 2>&1; then
    remove_rc_block "$rc" >/dev/null
    cat >> "$rc" <<EOF
$MARK_BEGIN
# Run AI agents in the glovebox sandbox: sandbox claude | sandbox codex
sandbox() { "$GB_DIR/glovebox" run "\$@"; }
$MARK_END
EOF
    echo "  $shell: $rc"
  fi
done

say "Installed."
cat <<MSG

  Open a new terminal, then:
    claude / codex               the normal tools, unchanged
    sandbox claude               Claude Code in the sandbox, with all your services
    sandbox codex                Codex in the sandbox
    sandbox --services db1 claude
    glovebox list | panel | status | help

  Add services:   http://127.0.0.1:8090   admin / $PANEL_PASSWORD
  First run only: log in inside the sandbox (Claude: /login, Codex: codex login --device-auth).
MSG
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "  Note: add $BIN_DIR to your PATH to use the 'glovebox' command." ;; esac
