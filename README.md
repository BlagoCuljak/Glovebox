# Glovebox

Let AI coding agents such as Claude Code and Codex use your SSH servers, databases and APIs from a
locked-down sandbox, without ever seeing the passwords, keys or tokens.

A glovebox is a sealed box where you handle dangerous material through gloves without touching it.
Here the agent works with your infrastructure but can never touch the credentials, even if it is
prompt-injected or turns hostile.

- **OpenBao** stores the secrets.
- **Warpgate** sits between the agent and your servers. It fetches the secret from OpenBao when a
  connection starts and logs in on the agent's behalf. It also records every session.
- **The panel** (`http://127.0.0.1:8090`) is a web page for adding, changing and removing services.
- **`sandbox`** runs Claude Code or Codex in a container that can reach only Warpgate and an
  allowlist of websites.

```
 sandbox container (non-root, no capabilities, no internet, only the project folder)
   ssh build-box / scp / git / psql service=prod-db / curl + ticket
        │  short-lived ticket only
        ▼
   Warpgate ── reads secret ──► OpenBao        (the sandbox can't reach OpenBao or the panel)
        │  real password or key, pinned host key
        ▼
   your servers
```

## Install

You need Docker with Compose v2, plus curl, python3 and openssl.

```sh
git clone https://github.com/BlagoCuljak/Glovebox && cd Glovebox
./install.sh
```

The installer:
- generates secrets into `.env`
- builds and starts everything
- links the `glovebox` command into `~/.local/bin`
- adds a `sandbox` shell function for fish, bash and zsh

Running it again is safe. `./install.sh --uninstall` removes the shell integration;
`./install.sh --purge` also deletes containers, data and secrets.

## Use

```sh
claude                           # the normal Claude Code, unchanged
codex                            # the normal Codex, unchanged

cd ~/projects/myapp
sandbox claude                   # Claude Code in the sandbox, with all your services
sandbox codex                    # Codex in the sandbox
sandbox --services prod-db claude    # only some services
sandbox --no-services claude     # sandbox with no services
sandbox bash                     # a shell in the sandbox, to look around
```

The first time, log in inside the sandbox: `/login` in Claude Code, or
`sandbox codex login --device-auth` for Codex. The login is kept in the sandbox's own volume,
separate from your normal one.

Then prompt as usual and refer to services by name, for example "check disk usage on build-box"
or "how many orders came in today in prod-db". The agent reads a generated `CLAUDE.md` or
`AGENTS.md` that lists the services, and uses ordinary tools:

| Service type | What the agent runs |
|---|---|
| SSH | `ssh build-box 'cmd'`, `scp`, `rsync`, `git` over SSH |
| PostgreSQL | `psql service=prod-db` |
| HTTP API | `curl -k -H "X-Warpgate-Ticket: $WG_TICKET_BILLING" https://warpgate:8888/path` |

Other commands: `glovebox list`, `glovebox panel` (addresses and passwords),
`glovebox status`, `glovebox logs warpgate`, `glovebox update` (newer Claude Code or Codex),
`glovebox help`.

## Add a service

Open `http://127.0.0.1:8090` (run `glovebox panel` for the password) and choose **Add service**:

- **SSH, password or private key.** For a key, paste it in OpenSSH or PEM format, without a
  passphrase. It is stored in OpenBao, and Warpgate loads it per session. The panel then shows the
  server's host-key fingerprint. Compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
  on the server, and click **Trust**. Warpgate rejects unknown or changed host keys.
- **PostgreSQL.** Enter the host, user, password and database, and choose a TLS mode.
- **HTTP API.** Enter the base URL, a header name such as `Authorization`, a prefix such as
  `Bearer `, and the token.
- **Require my approval.** Tick this for sensitive services. Every connection then waits until you
  click Approve in Warpgate (`https://127.0.0.1:8888/@warpgate/admin`).

**Change secret** rotates a password, key or token. New sessions pick it up immediately.
**Delete** removes the service, its secret, its pinned host key and its open tickets.

Every `sandbox` session gets a ticket for each service, valid for 4 hours (`--ttl` to change).
Tickets are revoked when the agent exits. **Agent sessions → Revoke all** cuts access immediately.

### Try it without real servers

```sh
glovebox demo
```

This starts a password SSH server, a key-only SSH server and a PostgreSQL server, and prints what
to enter in the panel.

## Security, checked by a hostile-agent test

These commands ran inside the sandbox:

| Attempt | Result |
|---|---|
| Use SSH (password and key), scp, and PostgreSQL | works |
| Find passwords or private keys in env, files, ssh config, or the session files | not present |
| Reach OpenBao or the panel | no route (separate internal network) |
| Reach the internet directly | no route |
| Reach a site that isn't on the allowlist, through the proxy | 403 |
| Reach the Warpgate admin API without credentials | 401 |
| Write `.git/hooks`, so you'd later run the agent's code | read-only |
| Gain privileges | uid 1000, no capabilities, `no_new_privs` |
| Tickets left over after exit | none |

## What you must configure on your servers

1. **Turn off SSH forwarding for the broker's account.** Warpgate allows
   `ssh -L 15432:other-host:5432 build-box`, which lets the agent use the server as a stepping
   stone to reach other machines. On each SSH server:
   ```
   # /etc/ssh/sshd_config
   Match User agent-svc
       DisableForwarding yes
   ```
2. **Give every service its own least-privilege account.** That means a read-only or limited
   database role with no superuser rights, and an SSH user without sudo. The broker hides the
   credential. It can't stop misuse of what that credential is allowed to do. With a superuser
   role, the agent could read password hashes from `pg_shadow`.

## Limits

- **HTTP tokens are also kept in Warpgate's database.** Warpgate doesn't resolve OpenBao
  references in HTTP headers, so the panel stores the token in OpenBao and copies it into
  Warpgate's internal database. That database is on the backend network only. An API that echoes
  request headers would show the token to the agent, so don't register echo or debug endpoints.
- **HTTP clients must send the ticket header.** `curl` works. Tools that can't add a header, such
  as `gh`, don't yet.
- **OpenBao unseals itself on startup.** The panel unseals it with the unseal key and root token
  kept in the `bao-init` volume. That's convenient on a workstation, but anyone with Docker access
  on this machine can read them.
- **The model provider sees what the agent sees.** The agent can also send data out through
  anything on the allowlist, including the model API. Keep `egress/allowlist.txt` short.
- **Whoever controls your login controls Glovebox.** Anyone who can run `docker` as you, or read
  `.env`, controls the broker. The sandboxed agent can do neither. `sandbox` refuses to mount this
  folder or your home folder.
- **Agents running outside the sandbox can't use services.** That's deliberate. An unsandboxed
  agent could read `.env` or use Docker, so it can't be protected.
- **Codex's own sandbox.** If its built-in sandbox fails inside the container, run
  `sandbox codex --sandbox danger-full-access`. The Glovebox container is then the boundary.
- **Warpgate is pre-1.0.** Update it promptly. Only its SSH, PostgreSQL and HTTP listeners are
  enabled.

## Files

```
install.sh            install, uninstall, purge
glovebox              the CLI (sandbox = glovebox run)
compose.yaml          services and networks
panel/app.py          the web UI (FastAPI, one file)
agent/                sandbox image: Claude Code, Codex, ssh, psql, git
egress/allowlist.txt  domains the sandbox may reach
openbao/bao.hcl       OpenBao config
```
