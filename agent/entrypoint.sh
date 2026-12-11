#!/bin/bash
# Wire the session bundle (mounted read-only at /broker) into the agent's tools.
set -e
if [ -d /broker ]; then
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  [ -f /broker/ssh_config ] && cp /broker/ssh_config ~/.ssh/config && chmod 600 ~/.ssh/config
  [ -f /broker/pg_service.conf ] && export PGSERVICEFILE=/broker/pg_service.conf
  # The MariaDB client reads $MYSQL_HOME/my.cnf: one option group per MySQL service.
  [ -f /broker/my.cnf ] && export MYSQL_HOME=/broker
  [ -f /broker/kubeconfig ] && export KUBECONFIG=/broker/kubeconfig
  # shellcheck source=/dev/null
  [ -f /broker/env ] && set -a && . /broker/env && set +a
  mkdir -p ~/.claude
  mkdir -p ~/.codex
  # Tell both agents which services exist (Claude reads CLAUDE.md, Codex reads AGENTS.md).
  [ -f /broker/BROKER.md ] && cp /broker/BROKER.md ~/.claude/CLAUDE.md && cp /broker/BROKER.md ~/.codex/AGENTS.md
  # The local forwarder gives HTTP services plain http://127.0.0.1 URLs and adds the ticket
  # header itself, for tools that cannot (see agent/forward.js). It must not go to the proxy.
  if [ -f /broker/forward.json ]; then
    export NO_PROXY="${NO_PROXY:+$NO_PROXY,}localhost,127.0.0.1"
    export no_proxy="$NO_PROXY"
    rm -f /tmp/broker-forward.ready
    node /usr/local/lib/broker-forward.js /broker/forward.json /tmp/broker-forward.ready >/tmp/broker-forward.log 2>&1 &
    for _ in $(seq 50); do [ -e /tmp/broker-forward.ready ] && break; sleep 0.1; done
  fi
fi
export SSH_ASKPASS=/usr/local/bin/broker-askpass SSH_ASKPASS_REQUIRE=force DISPLAY=none
exec "$@"
