#!/usr/bin/env bash
# Start a second, separate copy of glovebox from this checkout, for development.
#
#   tests/devstack.sh N        N = 1..9; picks the name, ports and network ranges
#   ./install.sh --purge       removes it again
#
# The copy is named gbdevN, serves the panel on 127.0.0.1:1809N and Warpgate on 1888N, and
# uses the fixed ranges 10.213.(N*8 .. N*8+3).0/24, so Docker does not pick a range that
# clashes with your LAN; --allow sessions take /28s from 10.213.(N*8+4 .. N*8+7).0/24.
# It does not touch the glovebox command or another installation.
# Afterwards use ./glovebox, tests/e2e.sh and tests/panel_ui.py from this folder.
set -euo pipefail
n="${1:?usage: tests/devstack.sh N   (1..9)}"
case "$n" in [1-9]) ;; *) echo "N must be 1..9" >&2; exit 2 ;; esac
cd "$(dirname "$(readlink -f "$0")")/.."
if [ ! -f .env ]; then
  ( umask 077
    { echo "COMPOSE_PROJECT_NAME=gbdev$n"
      echo "GLOVEBOX_PANEL_PORT=1809$n"
      echo "GLOVEBOX_WARPGATE_PORT=1888$n"
      echo "GLOVEBOX_SESSION_SUBNETS=10.213.$((n * 8 + 4)).0/22"   # --allow sessions; see README
      echo "WARPGATE_ADMIN_PASSWORD=$(openssl rand -hex 16)"
      echo "WARPGATE_ADMIN_TOKEN=$(openssl rand -hex 32)"
      echo "PANEL_PASSWORD=$(openssl rand -hex 12)"; } > .env )
fi
b=$((n * 8))
cat > compose.local.yaml <<EOF
networks:
  backend:  {ipam: {config: [{subnet: 10.213.$b.0/24}]}}
  agentnet: {ipam: {config: [{subnet: 10.213.$((b + 1)).0/24}]}}
  outside:  {ipam: {config: [{subnet: 10.213.$((b + 2)).0/24}]}}
  panelui:  {ipam: {config: [{subnet: 10.213.$((b + 3)).0/24}]}}
EOF
exec ./install.sh --no-link
