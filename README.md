# Glovebox

[![CI](https://github.com/BlagoCuljak/Glovebox/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BlagoCuljak/Glovebox/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Let AI coding agents such as Claude Code and Codex use your SSH servers, databases and APIs from a
locked-down sandbox, without ever seeing the passwords, keys or tokens.

A glovebox is a sealed box where you handle dangerous material through gloves without touching it.
Here the agent works with your infrastructure but can never touch the credentials, even if it is
prompt-injected or turns hostile.

![How Glovebox works: the agent sends a ticket, Warpgate fetches the secret from OpenBao and logs in to your server](docs/img/how-it-works.gif)

Four parts do the work:

- **OpenBao** stores the secrets.
- **Warpgate** sits between the agent and your servers. It fetches the secret from OpenBao when a
  connection starts and logs in on the agent's behalf. It also records every session.
- **The panel** (`http://127.0.0.1:8090`) is a web page for adding, changing and removing services.
- **`glovebox claude`** or **`glovebox codex`** runs the agent in a container that can reach only
  Warpgate and an allowlist of websites.

```
 sandbox container (non-root, no capabilities, no internet, only the project folder)
   ssh build-box / scp / git / gh / psql service=prod-db / curl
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

Running it again is safe. `./install.sh --uninstall` removes the `glovebox` link;
`./install.sh --purge` also deletes containers, data and secrets.

## Use

```sh
claude                           # the normal Claude Code, unchanged
codex                            # the normal Codex, unchanged

cd ~/projects/myapp
glovebox claude                  # Claude Code in the sandbox, with all your services
glovebox codex                   # Codex in the sandbox
glovebox --services prod-db claude   # only some services
glovebox init                    # write a .glovebox file that fixes this folder's services
glovebox --no-services claude    # sandbox with no services
glovebox --allow docs claude     # documentation sites too, and no services (see below)
glovebox run bash                # a shell in the sandbox, to look around
```

The first time, log in inside the sandbox: `/login` in Claude Code, or
`glovebox codex login --device-auth` for Codex. The login is kept in the sandbox's own volume,
separate from your normal one.

Then prompt as usual and refer to services by name, for example "check disk usage on build-box"
or "how many orders came in today in prod-db". The agent reads a generated `CLAUDE.md` or
`AGENTS.md` that lists the services, and uses ordinary tools:

| Service type | What the agent runs |
|---|---|
| SSH | `ssh build-box 'cmd'`, `scp`, `rsync`, `git` over SSH |
| PostgreSQL | `psql service=prod-db` |
| HTTP API | `curl http://127.0.0.1:9801/path`, or any HTTP client with that base URL |
| GitHub | `git clone`, `git pull`, `git push` with `https://github.com/...` URLs; `gh pr list`, `gh api ...` |
| MySQL / MariaDB | `mysql --defaults-group-suffix=_shop-db`, also `mysqldump` |
| Kubernetes | `kubectl --context lab-cluster get pods` |

A sandbox session against the demo servers. The agent types no password and holds none:

![Terminal in the sandbox: ssh to two servers and a psql query, all without credentials](docs/img/sandbox-use.png)

Other commands: `glovebox list`, `glovebox panel` (addresses and passwords),
`glovebox reload` (apply allowlist edits now), `glovebox status`, `glovebox logs warpgate`, `glovebox help`.

### Work in a code repository

`glovebox claude` mounts the folder you start it in as `/work`, read-write. The agent can read and
edit the code, run it, and make local git commits, as in a normal session. These things differ:

- **Push and pull.** Add a **GitHub** service (see [Add a service](#add-a-service)), and
  `git pull`, `git push` and `gh` work with the repository's usual `https://github.com/...` remote.
  The repository's own git config is not changed. Without a GitHub service, `github.com` is not
  reachable and push fails: push from your own terminal afterwards, or register a git server as an
  SSH service.
- **Tools.** The image has Node, git, gh, ssh, scp, psql, mysql, kubectl, curl and jq. Add whatever
  else your project needs to `agent/Dockerfile` and run `glovebox update`.
- **Packages.** Installs work from npm and PyPI. Other registries are blocked until you add them
  to `egress/allowlist.txt`.
- **Git hooks.** `.git/hooks` is read-only, so the agent can't plant code that you would run later.
- **Only that folder.** Nothing outside the project is visible. `glovebox` refuses to start in your
  home folder or in the Glovebox folder.
- **Secrets in the project.** The agent can read `.env` files in the folder, and `glovebox` warns
  you at launch when it finds any. Glovebox protects the credentials it stores, not ones that sit
  in the project.

### Services per project

Put a `.glovebox` file in the project folder, and `glovebox claude` there gets only the services
it names, with no `--services`. `glovebox init` writes one that lists your current services. Edit
it from your own terminal:

```
# services this project's agents may use
services = build-box, prod-db
ttl = 60
```

- **Keys.** `services` is a list of service names, separated by commas. An empty value means no
  services, and leaving the key out means all of them. `ttl` is the ticket lifetime in minutes, 5
  to 240. Lines starting with `#`, and anything after a `#`, are comments. Any other key stops the
  launch with a message.
- **Order of precedence.** `--services`, `--no-services` and `--ttl` win over the file, and the
  file wins over the default of all services.
- **Unknown names.** If the file names a service that isn't in the panel, `glovebox` stops and
  lists the ones that are.
- **Every launch says what it chose**, for example
  `services: build-box, prod-db (from /home/you/app/.glovebox)`.
- **The agent can't widen its own access.** The file lives in a folder the agent can write to, so
  `glovebox` mounts it read-only in the sandbox, like `.git/hooks`. The agent can't edit, replace,
  rename or delete it. If there is no file, the agent could create one, but a file can only name
  some of the services (the default is all of them) and its `ttl` is capped at the default of 240,
  so a new file can narrow access and never widen it. A `.glovebox` that is a link or a folder is
  refused. A file that arrives with a cloned repository is covered by the same rules, and the
  launch line shows what it chose.

### Read the web in a separate session

A session that can reach both your servers and many websites is the risky mix. A web page can carry
instructions for the agent, and data from your servers could then leave through a site on the
list. So a wider allowlist and your services go into separate sessions:

```sh
glovebox --allow docs claude          # the docs profile on top of the normal list, no services
glovebox --allow docs,mysites codex   # several profiles (or repeat --allow)
glovebox run --allow docs bash
```

- **Profiles** are files in `egress/profiles/`, one domain per line, like `egress/allowlist.txt`.
  `docs.txt` lists read-only documentation sites such as learn.microsoft.com, docs.python.org and
  developer.mozilla.org. Add your own as `egress/profiles/NAME.txt`. `allowlist.txt` always
  applies; a profile adds to it for that one session.
- **Not in `docs`:** github.com, raw.githubusercontent.com, gist and paste sites. Anyone can write
  content there, and the agent could write there too.
- **No services.** `--allow` implies `--no-services`. Together with `--services` glovebox refuses
  to start unless you add `--i-understand-the-risk`. At launch it prints one line with the
  session's services and its extra sites.
- **Enforced outside the sandbox.** Each `--allow` session gets its own proxy container on its own
  internal network, and both are removed when the session ends. The sandbox is on that network
  only, so other sessions can't reach its proxy, and it can't reach theirs, Warpgate or OpenBao.
  If the launcher is killed, the next `--allow` session, `glovebox down` or `./install.sh --purge`
  removes what is left.
- **Its own home folder.** `--allow` sessions use a separate home volume, so they can't leave
  settings or hooks behind for the sessions that have services. Log in there once more.
- **Use another project folder.** Every session sees the folder you start it in. Two sessions in
  the same folder can pass instructions or data to each other through files.
- **Addresses.** Each session network takes a /28 from `GLOVEBOX_SESSION_SUBNETS` in `.env`
  (default `10.250.0.0/22`, room for 64 sessions at a time), skipping ranges that other Docker
  networks or routes on this machine use. If it clashes with your LAN or VPN, set another private
  range there.

## Add a service

Open `http://127.0.0.1:8090` (run `glovebox panel` for the password) and choose **Add service**:

![The panel's service list with two SSH servers and a PostgreSQL database](docs/img/panel-services.png)

- **SSH, password or private key.** For a key, paste it in OpenSSH or PEM format, without a
  passphrase. It is stored in OpenBao, and Warpgate loads it per session. The panel then shows the
  server's host-key fingerprint. Compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
  on the server, and click **Trust**. Warpgate rejects unknown or changed host keys.
- **PostgreSQL.** Enter the host, user, password and database, and choose a TLS mode.
- **HTTP API.** Enter the base URL, a header name such as `Authorization`, a prefix such as
  `Bearer `, and the token. Warpgate ignores any path in the base URL; the agent gives the path.
- **GitHub.** Paste a GitHub token. **What the token can do is what the agent can do**, including
  pushing code, merging pull requests and deleting branches. Use a
  [fine-grained token](https://github.com/settings/personal-access-tokens/new) limited to the
  repositories the agent needs, with only the permissions it needs (for example Contents and Pull
  requests: read and write; Metadata: read). A classic token works too, but its scopes cover every
  repository you can reach. Leave the address at `https://github.com`; change it only for a test
  server. GitHub Enterprise Server is not supported.
- **MySQL / MariaDB.** Enter the host, user, password and database, and choose a TLS mode.
- **Kubernetes.** Enter the cluster URL (the `server:` line of a kubeconfig) and a service account
  token, for example from `kubectl create token NAME --duration=8760h`. Warpgate can't be given the
  cluster's CA certificate, so for a cluster with its own CA, as most self-hosted ones have, choose
  **Do not verify**. Warpgate drops the agent's impersonation headers (`kubectl --as`).
- **Require my approval.** Tick this for sensitive services. Every connection then waits until you
  click Approve in Warpgate (`https://127.0.0.1:8888/@warpgate/admin`).

The form checks each field while you type and says what is wrong before anything is sent:

![The Add service form flags a name with capitals, a host with http://, a port out of range and a key pasted as a password](docs/img/panel-validation.png)

If the server can't be reached, the panel says why and saves nothing, so you can correct the form
and save again.

The host-key check for a new SSH service:

![The panel asks you to compare the server's host-key fingerprint before trusting it](docs/img/panel-trust.png)

**Change secret** rotates a password, key or token. New sessions pick it up immediately, except
a Kubernetes token: Warpgate keeps its connection to a cluster for up to 5 minutes and uses the
old token until then.
**Edit** changes everything except the name, the type and the secret: description, host, port, user,
database, TLS mode, URL, header, a Kubernetes cluster URL and certificate check, and the approval
setting. Open tickets stay valid and use the new settings. If an SSH service gets a new host or
port, you are asked to trust the new host key.
**Test** checks the real path through Warpgate: a login to the SSH server, a `select 1` on a
PostgreSQL or MySQL database, a request to the API's base URL, or `GET /api` on a Kubernetes
cluster with the stored token, and says in plain words what failed. The panel also runs it right
after you add a PostgreSQL, MySQL, HTTP or Kubernetes service.
**Delete** removes the service, its secret, its pinned host key and its open tickets.

Every sandbox session gets a ticket for each service, valid for 4 hours (`--ttl` to change).
Tickets are revoked when the agent exits. **Agent sessions → Revoke all** cuts access immediately.

![The Agent sessions page lists one ticket per service, each with a Revoke button](docs/img/panel-sessions.png)

### Try it without real servers

```sh
glovebox demo
```

This starts a password SSH server, a key-only SSH server, a PostgreSQL server, a MariaDB server, a
Kubernetes API server (k3s without its agent, so no privileged mode) and a fake GitHub with one
repository, and prints what to enter in the panel. No real GitHub token is needed.

### How HTTP and GitHub services reach the broker

Inside the sandbox, a small forwarder (`agent/forward.js`) listens on 127.0.0.1 only. For each
HTTP service it opens a local port (9801, 9802, ...), adds the session's ticket header and passes
the request to Warpgate, which adds the real token. Any HTTP client can then use a plain local URL;
the generated `CLAUDE.md` lists the port of each service. `curl -k -H "X-Warpgate-Ticket: ..."
https://warpgate:8888/path` still works as before.

A GitHub service becomes two Warpgate targets: one for git on `github.com`, with the token sent as
Basic auth (user `x-access-token`), and one for the REST and GraphQL API on `api.github.com`, with
`Authorization: Bearer <token>`. In the sandbox:

- The forwarder serves both on port 80, as `github.localhost` and `api.github.localhost`.
- git rewrites `https://github.com/`, `git@github.com:` and `ssh://git@github.com/` to
  `http://github.localhost/`, through `GIT_CONFIG_*` environment variables set per session, so
  no git config file changes. `git remote -v` shows the rewritten address.
- `gh` runs with `GH_HOST=github.localhost`. gh treats that host as a GitHub reached over plain
  HTTP with its API on `api.github.localhost`, so its requests go to the forwarder. `GH_TOKEN`
  holds a placeholder; the forwarder drops it and Warpgate adds the real token.

## Back up and restore

```sh
glovebox backup                      # glovebox-backup-YYYYMMDD-HHMMSS.tar.gz here, mode 600
glovebox backup --encrypt my.enc     # encrypted with a passphrase
glovebox restore glovebox-backup-20260101-120000.tar.gz
```

A backup holds the OpenBao data and its unseal key, Warpgate's data (services, host keys, tickets,
session recordings) and `.env`. That is **every secret in recoverable form**, so treat the file
like the secrets themselves. Without `--encrypt` it is a plain `.tar.gz`. With `--encrypt`,
`openssl enc` encrypts it (AES-256-CBC, PBKDF2, 600000 rounds). `glovebox` asks for the passphrase
twice, or reads it from `GLOVEBOX_BACKUP_PASSPHRASE`; it is never put on a command line.

- **Options.** `--with-logins` adds the sandbox's home, with the Claude and Codex logins, which are
  left out by default because you can log in again. `--no-recordings` leaves out Warpgate's
  session recordings (the `recordings` folder), which can be large.
- **Consistent copy.** `glovebox` stops the panel, Warpgate and OpenBao while it copies the
  volumes, then starts them again, also if the backup fails. It refuses while a sandbox session is
  running. Backups are read through a short-lived container with no network.
- **Restore** replaces all services and secrets of this installation with the ones in the file,
  so it asks you to type `yes` (or pass `--yes`). It checks the archive first and changes nothing
  if the file is damaged or the passphrase is wrong. It then stops the stack, replaces the
  volumes and `.env` (the old one stays as `.env.before-restore`), starts everything, cancels
  tickets that were open at backup time, and prints how many services came back.
- **On another machine,** run `./install.sh`, then `glovebox restore FILE`. The restored `.env`
  brings the passwords of the backup, but this copy keeps its own project name and ports.
- **Versions.** The archive records the OpenBao and Warpgate versions from `compose.yaml`.
  Restore warns if this installation runs older ones.

## Security, checked by a hostile-agent test

`tests/e2e.sh` makes these attempts inside the sandbox. CI runs it on every push and on every
dependency update, together with `tests/allowlist.sh`, which checks `--allow` sessions, and
`tests/panel_ui.py`, which drives the panel in a browser:

| Attempt | Result |
|---|---|
| Use SSH (password and key), scp, PostgreSQL, MySQL and kubectl | works |
| Act as another Kubernetes user with `kubectl --as` | header dropped |
| git clone, push and pull to `https://github.com/...`, and `gh`, against a fake GitHub | works |
| Use an HTTP API through the local forwarder, without sending a ticket | works |
| Use an HTTP API with a wrong ticket or none | 401 |
| Find the GitHub token in env, files, git config, gh, or any process's arguments or environment | not present |
| Find passwords or private keys in env, files, ssh config, my.cnf, kubeconfig, or the session files | not present |
| Reach OpenBao or the panel | name doesn't resolve (separate internal network) |
| Reach the internet directly | no route |
| Reach a site that isn't on the allowlist, through the proxy | 403 |
| Reach a `docs` site from a normal session while an `--allow docs` session runs | 403 |
| Reach that session's proxy, or a relay its agent runs, from another session | no route, name doesn't resolve |
| Get services in an `--allow` session | none, unless `--i-understand-the-risk` |
| Reach the Warpgate admin API without credentials | 401 |
| Write `.git/hooks`, so you'd later run the agent's code | read-only |
| Gain privileges | uid 1000, no capabilities, `no_new_privs` |
| Tickets left over after exit | none |

![Terminal in the sandbox: searches for secrets find nothing, and requests to OpenBao, the panel and the internet fail](docs/img/sandbox-blocked.png)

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
   role, the agent could read password hashes from `pg_shadow`. For GitHub, use a fine-grained
   token limited to the repositories and permissions the agent needs; a token that can push to
   every repository lets the agent push to every repository.

## Update

- **Claude Code and Codex.** `glovebox update` rebuilds the sandbox image with the newest versions.
- **OpenBao and Warpgate.** `compose.yaml` pins both to a version. Dependabot opens a pull request
  when a new one is released, and CI runs the end-to-end test against it. To update by hand,
  raise the image tag and run `glovebox up`. Read the release notes first: Warpgate is pre-1.0
  and changes its API between versions.
- **Older installations.** `./install.sh` turns on Warpgate's MySQL and Kubernetes listeners in an
  installation made before they existed. Services and secrets stay as they are.

## Limits

- **HTTP and GitHub tokens are also kept in Warpgate's database.** Warpgate doesn't resolve OpenBao
  references in HTTP headers, so the panel stores the token in OpenBao and copies it into
  Warpgate's internal database. That database is on the backend network only. An API that echoes
  request headers would show the token to the agent, so don't register echo or debug endpoints.
- **GitHub: one service per session, and only git and the API.** If you register several GitHub
  services, a session uses the first; pick another with `--services`. Release uploads and downloads
  that GitHub sends to other hosts (`uploads.github.com`, `codeload.github.com`,
  `objects.githubusercontent.com`) don't work. The tests use a fake GitHub; they cover git,
  `gh api`, `gh pr list` and `gh issue list`, but not `gh pr create`.
- **The local forwarder is per session.** If the agent stops it, HTTP and GitHub services stop
  working until the next `glovebox` run. It holds only the session's tickets.
- **OpenBao unseals itself on startup.** The panel unseals it with the unseal key and root token
  kept in the `bao-init` volume. That's convenient on a workstation, but anyone with Docker access
  on this machine can read them.
- **The model provider sees what the agent sees.** The agent can also send data out through
  anything on the allowlist, including the model API. Keep `egress/allowlist.txt` short, and
  put extra sites in a profile (see [Read the web in a separate session](#read-the-web-in-a-separate-session)).
  An edit to `allowlist.txt` applies at the next session start, which restarts the proxy (open
  connections of running sessions drop once), or now with `glovebox reload`. Profiles are read
  when each `--allow` session starts.
- **Whoever controls your login controls Glovebox.** Anyone who can run `docker` as you, or read
  `.env`, controls the broker. The sandboxed agent can do neither. `glovebox` refuses to mount this
  folder or your home folder.
- **Agents running outside the sandbox can't use services.** That's deliberate. An unsandboxed
  agent could read `.env` or use Docker, so it can't be protected.
- **Codex's own sandbox.** If its built-in sandbox fails inside the container, run
  `glovebox codex --sandbox danger-full-access`. The Glovebox container is then the boundary.
- **Warpgate is pre-1.0.** Update it promptly (see [Update](#update)). Only its SSH, PostgreSQL,
  MySQL, Kubernetes and HTTP listeners are enabled.
- **Kubernetes clusters with their own CA aren't verified.** Warpgate 0.32 has no setting for a
  cluster's CA certificate, so it can check a cluster's certificate only if a public CA signed
  it. Otherwise choose **Do not verify**, and keep the network between Warpgate and the cluster
  trusted.

## Files

```
install.sh            install, uninstall, purge
glovebox              the CLI
compose.yaml          services and networks
panel/app.py          the web UI (FastAPI, one file)
agent/                sandbox image: Claude Code, Codex, ssh, psql, mysql, kubectl, git, gh
agent/forward.js      local forwarder for HTTP and GitHub services
egress/allowlist.txt  domains the sandbox may reach
egress/profiles/      extra domains for one session (glovebox --allow NAME)
openbao/bao.hcl       OpenBao config
tests/e2e.sh          end-to-end and hostile-agent test
tests/allowlist.sh    test of --allow sessions, two at a time
tests/panel_ui.py     browser test of the panel
tests/cli.sh          test of .glovebox, glovebox init, backup and restore
.glovebox             per-project services file; lives in your project, not here
tests/fake-github/    a fake GitHub for the demo and the tests
tests/devstack.sh     start a second, separate copy for development
.github/              CI (shellcheck, gitleaks, osv-scanner, e2e) and Dependabot
docs/img/             README images; how-it-works.html is the GIF's source
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
