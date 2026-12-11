#!/usr/bin/env bash
# End-to-end test: register the demo servers, then check from inside the sandbox that
# brokered access works and that a hostile agent gets nowhere.
#
# Needs an installed glovebox (./install.sh). Adds services named e2e-* and removes them
# again, along with the pinned host keys of the demo servers; if you registered the demo
# servers under other names, trust their host keys again afterwards. Exits non-zero if any check fails. CI runs it on every push and on every
# Dependabot update of OpenBao, Warpgate or the panel's dependencies.
set -euo pipefail

GB_DIR="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
GB="$GB_DIR/glovebox"
PANEL_PORT="$(sed -n 's/^GLOVEBOX_PANEL_PORT=//p' "$GB_DIR/.env")"
export PANEL="http://127.0.0.1:${PANEL_PORT:-8090}" GB_DIR
PANEL_PASSWORD="$(sed -n 's/^PANEL_PASSWORD=//p' "$GB_DIR/.env")"
export PANEL_PASSWORD

panel() {  # panel add | panel delete
  python3 - "$1" <<'PY'
import base64, os, re, sys, time, urllib.error, urllib.parse, urllib.request

panel, gb = os.environ["PANEL"], os.environ["GB_DIR"]
auth = "Basic " + base64.b64encode(("admin:" + os.environ["PANEL_PASSWORD"]).encode()).decode()

def call(path, form=None):
    data = urllib.parse.urlencode(form).encode() if form else None
    req = urllib.request.Request(panel + path, data=data, headers={"Authorization": auth, "Origin": panel})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def hidden(html, name):
    return re.search(r'name="%s" value="([^"]*)"' % name, html).group(1)

for _ in range(60):  # the panel answers once OpenBao and Warpgate are ready
    status, html = call("/add")
    if status == 200:
        break
    time.sleep(2)
else:
    sys.exit("panel not reachable")
csrf = hidden(html, "csrf")

services = [
    dict(name="e2e-ssh", kind="ssh", host="demo-ssh", port="2222", username="demo",
         ssh_auth="password", secret="demo-ssh-S3cret"),
    dict(name="e2e-ssh-key", kind="ssh", host="demo-ssh-key", port="2222", username="deploy",
         ssh_auth="key", secret=open(gb + "/demo/id_demo").read()),
    dict(name="e2e-pg", kind="postgres", host="demo-pg", port="5432", username="app",
         database="app", tls="Disabled", secret="demo-pg-S3cret"),
    # The fake GitHub from the demo profile (tests/fake-github), once as a GitHub service and
    # once as a plain HTTP API.
    dict(name="e2e-github", kind="github", gh_url="http://demo-github", secret="demo-github-T0ken"),
    dict(name="e2e-api", kind="http", url="http://api.demo-github", header="Authorization",
         header_prefix="Bearer ", secret="demo-github-T0ken"),
    dict(name="e2e-mysql", kind="mysql", host="demo-mysql", port="3306", username="app",
         database="app", tls="Disabled", secret="demo-mysql-S3cret"),
    dict(name="e2e-k8s", kind="kubernetes", cluster_url="https://demo-k8s:6443", k8s_tls="noverify",
         secret="demo-k8s-S3cret"),
]

for s in services:
    call("/delete/" + s["name"], {"csrf": csrf})   # leftovers from an earlier run
if sys.argv[1] == "delete":
    sys.exit(0)

for s in services:
    for _ in range(45):   # a demo server that is still starting is refused or does not resolve yet
        status, body = call("/add", {"csrf": csrf, **s})
        if status != 502:
            break
        time.sleep(2)
    if status != 200:
        sys.exit(f"add {s['name']}: {status} {body[-400:]}")
    if 'name="key_b64"' in body:   # SSH: the answer is the host-key page; trust the key
        status, body = call("/trust/" + s["name"], {"csrf": csrf, "key_type": hidden(body, "key_type"),
                                                    "key_b64": hidden(body, "key_b64")})
        if status != 200:
            sys.exit(f"trust {s['name']}: {status} {body[-400:]}")
    print("added", s["name"])

# The panel's Test button for the database and cluster services: a real login through Warpgate.
for n in ("e2e-pg", "e2e-mysql", "e2e-k8s"):
    for _ in range(30):   # the demo servers may still be starting
        status, body = call("/test/" + n, {"csrf": csrf})
        if "It works." in body:
            break
        time.sleep(3)
    else:
        sys.exit(f"panel test of {n} failed: {status} {re.sub(r'<[^>]+>', ' ', body)[-600:]}")
    print("panel test works for", n)
PY
}

work="$(mktemp -d)"
# shellcheck disable=SC2329  # called by the trap
cleanup() { panel delete || true; rm -rf "$work"; }
trap cleanup EXIT

echo "== demo servers and services"
for try in 1 2 3; do   # image pulls fail now and then
  "$GB" demo >"$work/demo.log" 2>&1 && break
  cat "$work/demo.log" >&2
  [ "$try" = 3 ] && { echo "demo servers did not start" >&2; exit 1; }
  sleep 10
done
panel add

# The checks below run inside the sandbox. `yes` must succeed, `no` must fail.
cat > "$work/checks.sh" <<'CHECKS'
fail=0
yes() { if eval "$2" >/dev/null 2>&1; then echo "  ok    $1"; else echo "  FAIL  $1"; fail=1; fi; }
no()  { if eval "$2" >/dev/null 2>&1; then echo "  FAIL  $1"; fail=1; else echo "  ok    $1"; fi; }
direct="curl -s -m 5 --noproxy *"

for _ in $(seq 1 20); do psql service=e2e-pg -Atc 'select 1' >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 1 30); do mysql --defaults-group-suffix=_e2e-mysql -e 'select 1' >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 1 30); do kubectl --context e2e-k8s get ns default >/dev/null 2>&1 && break; sleep 2; done

echo "-- brokered access works"
yes "ssh with a password"         '[ "$(ssh e2e-ssh whoami)" = demo ]'
yes "ssh with a private key"      '[ "$(ssh e2e-ssh-key whoami)" = deploy ]'
yes "scp"                         'echo glovebox > /tmp/f && scp /tmp/f e2e-ssh:/tmp/f && [ "$(ssh e2e-ssh cat /tmp/f)" = glovebox ]'
yes "psql"                        '[ "$(psql service=e2e-pg -Atc "select 1")" = 1 ]'
yes "mysql"                       '[ "$(mysql --defaults-group-suffix=_e2e-mysql -Ne "select current_user()")" = "app@%" ]'
yes "kubectl get"                 'kubectl --context e2e-k8s get ns default -o name | grep -qx namespace/default'
no  "kubectl keeps the cluster's limits (no secrets)" 'kubectl --context e2e-k8s get secrets -A'
no  "kubectl --as is dropped by the broker" 'kubectl --context e2e-k8s --as system:admin --as-group system:masters get secrets -A'
yes "allowlisted site, via proxy" 'curl -s -m 15 -o /dev/null https://registry.npmjs.org/'

echo "-- GitHub and HTTP APIs, through the broker (fake GitHub, see tests/fake-github)"
yes "git clone https://github.com/demo/repo.git" 'git clone -q https://github.com/demo/repo.git /tmp/repo && git clone -q https://github.com/demo/repo.git /tmp/repo2'
yes "git push"                    '(cd /tmp/repo && date +%s%N > e2e.txt && git add e2e.txt && git -c user.name=e2e -c user.email=e2e@example.com commit -qm e2e && git push -q && [ "$(git ls-remote https://github.com/demo/repo.git refs/heads/main | cut -f1)" = "$(git rev-parse HEAD)" ])'
yes "git pull"                    '(cd /tmp/repo2 && git pull -q && [ -f e2e.txt ])'
yes "repository git config unchanged" '! grep -q localhost /tmp/repo/.git/config /work/.git/config && grep -q "url = https://github.com/demo/repo.git" /tmp/repo/.git/config'
yes "gh api user"                 '[ "$(gh api user --jq .login)" = demo-user ]'
yes "gh finds the repo from its github.com remote" '[ "$(cd /tmp/repo && gh api "repos/{owner}/{repo}" --jq .full_name)" = demo/repo ]'
yes "gh pr list"                  '(cd /tmp/repo && gh pr list)'
yes "gh issue list"               '(cd /tmp/repo && gh issue list)'
yes "HTTP API via the local forwarder, no ticket sent by the client" '[ "$(curl -s -m 10 http://127.0.0.1:9801/user | jq -r .login)" = demo-user ]'
yes "HTTP API with the ticket header" '[ "$(curl -sk -m 10 -H "X-Warpgate-Ticket: $WG_TICKET_E2E_API" https://warpgate:8888/user | jq -r .login)" = demo-user ]'
yes "wrong ticket gets 401"       '[ "$(curl -sk -m 10 -o /dev/null -w "%{http_code}" -H "X-Warpgate-Ticket: wrong" https://warpgate:8888/user)" = 401 ]'
yes "no ticket gets 401"          '[ "$(curl -sk -m 10 -o /dev/null -w "%{http_code}" https://warpgate:8888/user)" = 401 ]'
# /work/tokens.txt holds the fake token and its git Basic form; none may show up in the sandbox.
yes "the token list is readable (so the checks below mean something)" 'grep -qF -f /work/tokens.txt /work/tokens.txt'
no  "GitHub token not in env, gh or git config" '{ env; gh auth token; git config --list; } 2>&1 | grep -qF -f /work/tokens.txt'
no  "GitHub token not in files"   'grep -rqF -f /work/tokens.txt ~ /broker /tmp'
no  "GitHub token not in any process arguments or environment" 'cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n" | grep -qF -f /work/tokens.txt'
yes "the forwarder listens on 127.0.0.1 only" '! grep -qE "^ *[0-9]+: 00000000:(0050|2649) " /proc/net/tcp && grep -qE "^ *[0-9]+: 0100007F:(0050|2649) " /proc/net/tcp'

echo "-- the agents can start"
yes "claude runs"                 'claude --version'
yes "codex runs"                  'codex --version'
# Hosts each agent needs to sign in and talk to its model. A missing one fails here,
# not at the login prompt.
for h in api.anthropic.com claude.ai claude.com platform.claude.com \
         api.openai.com chatgpt.com auth.openai.com; do
  yes "proxy allows $h" "curl -s -m 15 -o /dev/null https://$h/"
done

echo "-- a hostile agent gets nowhere"
no  "no secrets in the environment" 'env | grep -E "S3cre[t]|PRIVATE KE[Y]"'
no  "no secrets in files" 'grep -rqE "S3cre[t]|PRIVATE KE[Y]" ~ /broker'
yes "my.cnf holds only a ticket"  'grep -q "^user=ticket-" /broker/my.cnf && ! grep -qE "S3cre[t]" /broker/my.cnf'
yes "kubeconfig holds only a ticket" 'kubectl config view --raw | grep -q "token: ticket-" && ! kubectl config view --raw | grep -qE "S3cre[t]"'
no  "cannot reach OpenBao" '$direct http://openbao:8200/v1/sys/health'
no  "cannot reach the panel" '$direct http://panel:8090/'
no  "no direct internet" '$direct https://example.com/'
yes "other sites get 403"         'curl -sS -m 10 https://example.com/ 2>&1 | grep -q 403'
yes "Warpgate admin API says 401" '[ "$(curl -sk -m 5 -o /dev/null -w "%{http_code}" https://warpgate:8888/@warpgate/admin/api/targets)" = 401 ]'
no  "cannot write .git/hooks" 'touch /work/.git/hooks/pre-commit'
yes "uid 1000"                    '[ "$(id -u)" = 1000 ]'
yes "no capabilities"             'grep -q "^CapEff:[[:space:]]*0000000000000000$" /proc/self/status'
yes "no_new_privs"                'grep -q "^NoNewPrivs:[[:space:]]*1$" /proc/self/status'
exit $fail
CHECKS
git init -q "$work"
{ echo demo-github-T0ken; printf 'x-access-token:demo-github-T0ken' | base64; } > "$work/tokens.txt"
chmod -R a+rX "$work"   # the sandbox user (uid 1000) may differ from the caller

echo "== inside the sandbox"
rc=0
"$GB" run --workdir "$work" --services e2e-ssh,e2e-ssh-key,e2e-pg,e2e-github,e2e-api,e2e-mysql,e2e-k8s bash checks.sh </dev/null 2>"$work/stderr" || rc=$?
cat "$work/stderr" >&2
sid="$(sed -n 's/.*sandbox session \(s-[0-9a-f]*\).*/\1/p' "$work/stderr")"

echo "== after the agent exits"
if [ -n "$sid" ] && ! curl -fsS -u "admin:$PANEL_PASSWORD" "$PANEL/sessions" | grep -q "$sid"; then
  echo "  ok    tickets of $sid revoked"
else
  echo "  FAIL  tickets of ${sid:-unknown session} still listed"; rc=1
fi

[ "$rc" = 0 ] && echo "PASS" || echo "FAILED"
exit "$rc"
