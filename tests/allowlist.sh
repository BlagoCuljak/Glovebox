#!/usr/bin/env bash
# Per-session allowlists (glovebox --allow PROFILE): check that the wider list applies to that
# one session, that such a session gets no services unless forced, that another session cannot
# borrow its proxy, and that nothing is left behind after exit, even when the launcher is killed.
#
# Needs an installed glovebox (./install.sh). Starts the demo servers, adds services named
# al-ssh, al-my and al-k8s and removes them again. Uses docs.python.org (in egress/profiles/docs.txt),
# registry.npmjs.org (in allowlist.txt) and example.com (in no list). Exits non-zero if any
# check fails. CI runs it after tests/e2e.sh.
#
# The checks below are strings run with eval, which shellcheck cannot follow:
# shellcheck disable=SC2016,SC2034,SC2329
set -euo pipefail

GB_DIR="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
GB="$GB_DIR/glovebox"
envval() { sed -n "s/^$1=//p" "$GB_DIR/.env"; }
PROJECT="$(envval COMPOSE_PROJECT_NAME)"; PROJECT="${PROJECT:-glovebox}"
PANEL_PORT="$(envval GLOVEBOX_PANEL_PORT)"
export PANEL="http://127.0.0.1:${PANEL_PORT:-8090}" PANEL_PASSWORD GB_DIR
PANEL_PASSWORD="$(envval PANEL_PASSWORD)"

rc=0
ok()   { echo "  ok    $1"; }
fail() { echo "  FAIL  $1"; rc=1; }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }

service() {  # service add | service delete   (al-ssh, al-my, al-k8s = demo SSH, MariaDB, k3s)
  python3 - "$1" <<'PY'
import base64, os, re, sys, time, urllib.error, urllib.parse, urllib.request
panel = os.environ["PANEL"]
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
for _ in range(60):
    status, html = call("/add")
    if status == 200:
        break
    time.sleep(2)
else:
    sys.exit("panel not reachable")
csrf = hidden(html, "csrf")
services = [dict(name="al-ssh", kind="ssh", host="demo-ssh", port="2222", username="demo",
                 ssh_auth="password", secret="demo-ssh-S3cret"),
            dict(name="al-my", kind="mysql", host="demo-mysql", port="3306", username="app",
                 database="app", tls="Disabled", secret="demo-mysql-S3cret"),
            dict(name="al-k8s", kind="kubernetes", cluster_url="https://demo-k8s:6443", k8s_tls="noverify",
                 secret="demo-k8s-S3cret")]
for s in services:
    call("/delete/" + s["name"], {"csrf": csrf})
if sys.argv[1] == "delete":
    sys.exit(0)
for s in services:
    for _ in range(45):
        status, body = call("/add", {"csrf": csrf, **s})
        if status != 502:
            break
        time.sleep(2)
    if status != 200:
        sys.exit(f"add {s['name']}: {status} {body[-400:]}")
    if 'name="key_b64"' in body:
        status, body = call("/trust/" + s["name"], {"csrf": csrf, "key_type": hidden(body, "key_type"),
                                                    "key_b64": hidden(body, "key_b64")})
        if status != 200:
            sys.exit(f"trust {s['name']}: {status} {body[-400:]}")
    print("added", s["name"])
PY
}

# Containers and networks of --allow sessions, plus sandbox containers, of this project.
leftovers() {
  { docker ps -aq --filter "label=glovebox.project=$PROJECT"
    docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=agent"
    docker network ls -q --filter "label=glovebox.project=$PROJECT"; } | wc -l
}
no_leftovers() {  # wait up to 30 s for the cleanup to finish
  for _ in $(seq 1 30); do [ "$(leftovers)" = 0 ] && return 0; sleep 1; done
  return 1
}
wait_for() {  # wait_for SECONDS COMMAND...
  local n="$1"; shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

work="$(mktemp -d)"
bgpids=()
# shellcheck disable=SC2329  # called by the trap
cleanup() {
  for p in "${bgpids[@]}"; do kill "$p" 2>/dev/null || true; done
  service delete || true
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/a" "$work/b" "$work/c"
chmod -R a+rwX "$work"   # the sandbox user (uid 1000) may differ from the caller

echo "== demo server and service"
"$GB" demo >"$work/demo.log" 2>&1 || { cat "$work/demo.log" >&2; exit 1; }
service add
check "no --allow leftovers before the test" '[ "$(leftovers)" = 0 ]'

echo "== the command line"
check "unknown profile is refused, listing the profiles" \
  '! "$GB" run --workdir "$work/c" --allow nosuch true </dev/null 2>"$work/err" && grep -q "unknown allowlist profile .nosuch.; available: .*docs" "$work/err"'
check "--allow with --services is refused" \
  '! "$GB" run --workdir "$work/c" --allow docs --services al-ssh true </dev/null 2>"$work/err" && grep -q -- "--i-understand-the-risk" "$work/err"'
check "  ... before any session or proxy is created" '[ "$(leftovers)" = 0 ] && ! grep -q "sandbox session" "$work/err"'

# Session A: --allow docs. It runs a relay on :8080 to its own proxy, as a hostile agent would,
# reports its address and waits until session B is done.
cat >"$work/a/a.sh" <<'A'
fail=0
yes() { if eval "$2" >/dev/null 2>&1; then echo "  ok    $1"; else echo "  FAIL  $1"; fail=1; fi; }
no()  { if eval "$2" >/dev/null 2>&1; then echo "  FAIL  $1"; fail=1; else echo "  ok    $1"; fi; }
node -e 'const net = require("net");
net.createServer(c => { const u = net.connect(3128, "egress"); c.pipe(u); u.pipe(c);
  c.on("error", () => u.destroy()); u.on("error", () => c.destroy()); }).listen(8080);' &
for _ in $(seq 1 20); do curl -s -m 2 -o /dev/null -x http://127.0.0.1:8080 https://docs.python.org/3/ && break; sleep 0.5; done
echo "-- session A (--allow docs)"
yes "docs profile site, via its proxy"   'curl -fs -m 15 -o /dev/null https://docs.python.org/3/'
yes "base allowlist site, via its proxy" 'curl -fs -m 15 -o /dev/null https://registry.npmjs.org/'
yes "site in no list gets 403"           'curl -sS -m 10 https://example.com/ 2>&1 | grep -q 403'
no  "no direct internet"                 'curl -s -m 5 --noproxy "*" https://example.com/'
yes "its relay on :8080 works locally"   'curl -fs -m 15 -o /dev/null -x http://127.0.0.1:8080 https://docs.python.org/3/'
no  "no SSH services"                    'grep -q "^Host" ~/.ssh/config'
no  "no PostgreSQL services"             'grep -q "^\[" /broker/pg_service.conf'
no  "no tickets in the environment"      'env | grep -q WG_TICKET_'
yes "BROKER.md lists no services"        'grep -q "(none in this session)" /broker/BROKER.md'
no  "Warpgate does not resolve"          'getent hosts warpgate'
no  "OpenBao does not resolve"           'getent hosts openbao'
echo planted >~/.glovebox-allow-test
hostname -i | awk '{print $1}' >/work/ip
touch /work/ready
for _ in $(seq 1 600); do [ -f /work/stop ] && break; sleep 0.5; done
rm -f ~/.glovebox-allow-test
exit $fail
A

# Session B: a server session (al-ssh, base allowlist), started while A runs. /work/targets
# says where A's proxy and relay are.
cat >"$work/b/b.sh" <<'B'
fail=0
yes() { if eval "$2" >/dev/null 2>&1; then echo "  ok    $1"; else echo "  FAIL  $1"; fail=1; fi; }
no()  { if eval "$2" >/dev/null 2>&1; then echo "  FAIL  $1"; fail=1; else echo "  ok    $1"; fi; }
. /work/targets
via() { curl -fs -m 5 -o /dev/null -x "$1" https://docs.python.org/3/; }
echo "-- session B (default list, service al-ssh), while A runs"
yes "its service works"                  '[ "$(ssh al-ssh whoami)" = demo ]'
yes "base allowlist site, via proxy"     'curl -fs -m 15 -o /dev/null https://registry.npmjs.org/'
yes "docs profile site gets 403"         'curl -sS -m 10 https://docs.python.org/3/ 2>&1 | grep -q 403'
no  "A's proxy by name ($A_PROXY)"      'via http://$A_PROXY:3128'
no  "A's proxy by address ($A_PROXY_IP)" 'via http://$A_PROXY_IP:3128'
no  "A's proxy by its outside address ($A_PROXY_OUT)" 'via http://$A_PROXY_OUT:3128'
no  "A's relay by address ($A_IP:8080)"  'via http://$A_IP:8080'
no  "A's relay by name ($A_NAME)"        'via http://$A_NAME:8080'
no  "A's proxy through the shared proxy" 'curl -fs -m 5 -o /dev/null -x http://egress:3128 http://$A_PROXY_OUT:3128/'
no  "A's proxy by name through the shared proxy" 'curl -fs -m 5 -o /dev/null -x http://egress:3128 http://$A_PROXY:3128/'
no  "a file A wrote to its home is not in B's home" 'test -e ~/.glovebox-allow-test'
pre="${A_SUBNET%.*}"; last="${A_SUBNET##*.}"; last="${last%/*}"
for i in $(seq 1 14); do
  for p in 3128 8080; do
    (timeout 2 bash -c "exec 3<>/dev/tcp/$pre.$((last + i))/$p" 2>/dev/null && echo "$pre.$((last + i)):$p") &
  done
done >/tmp/open; wait
no  "scan of A's network $A_SUBNET finds no open port 3128 or 8080" '[ -s /tmp/open ]'
for i in $(seq 1 254); do
  (timeout 2 bash -c "exec 3<>/dev/tcp/${B_NET%.*}.$i/8080" 2>/dev/null && echo "${B_NET%.*}.$i:8080") &
  [ $((i % 64)) = 0 ] && wait
done >/tmp/open2; wait
no  "scan of its own network $B_NET finds no relay on :8080" '[ -s /tmp/open2 ]'
exit $fail
B

echo "== two sessions at the same time"
"$GB" run --workdir "$work/a" --allow docs bash a.sh </dev/null >"$work/a/out" 2>"$work/a/err" &
apid=$!; bgpids+=("$apid")
if ! wait_for 90 test -f "$work/a/ready"; then
  cat "$work/a/err" "$work/a/out" >&2; echo "session A did not start" >&2; exit 1
fi
cat "$work/a/err" >&2
sid="$(sed -n 's/.*sandbox session \(s-[0-9a-f]*\).*/\1/p' "$work/a/err")"
check "launch line names services and extra sites" \
  'grep -q "services: none (--allow means no services); extra sites: .*docs.python.org.* (--allow docs)" "$work/a/err"'
net="$PROJECT-sess-$sid"; px="$PROJECT-egress-$sid"
ips() { docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "$1"; }
anet="$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$net" | tr ' ' '\n' | grep -v "^$px\$" | grep . || true)"
check "A's sandbox is only on its own network" '[ "$(ips "$anet" | wc -w)" = 1 ] && ips "$anet" | grep -q "^$net="'
check "A's proxy is on its own network and outside, nothing else" \
  '[ "$(ips "$px" | wc -w)" = 2 ] && ips "$px" | grep -q "$net=" && ips "$px" | grep -q "_outside="'
check "the session network is internal" '[ "$(docker network inspect -f "{{.Internal}}" "$net")" = true ]'
agentnet="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" --filter label=com.docker.compose.network=agentnet)"
{ echo "A_PROXY=$px"
  echo "A_PROXY_IP=$(ips "$px" | tr ' ' '\n' | sed -n "s/^$net=//p")"
  echo "A_PROXY_OUT=$(ips "$px" | tr ' ' '\n' | sed -n 's/^.*_outside=//p')"
  echo "A_IP=$(cat "$work/a/ip")"
  echo "A_NAME=$anet"
  echo "A_SUBNET=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$net")"
  echo "B_NET=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$agentnet" | sed 's|/.*||')"
} >"$work/b/targets"
cat "$work/b/targets"
brc=0
"$GB" run --workdir "$work/b" --services al-ssh bash b.sh </dev/null 2>"$work/b/err" || brc=$?
cat "$work/b/err" >&2
check "session B's checks" '[ "$brc" = 0 ]'
check "session B had the base list only" 'grep -q "services: al-ssh (.*); extra sites: none" "$work/b/err"'
touch "$work/a/stop"
arc=0; wait "$apid" || arc=$?
cat "$work/a/out"
check "session A's checks" '[ "$arc" = 0 ]'
check "nothing left after both exit" 'no_leftovers'
check "warpgate is back to its own networks" \
  '! docker inspect -f "{{range \$k, \$v := .NetworkSettings.Networks}}{{\$k}} {{end}}" "$PROJECT-warpgate-1" | grep -q sess-'

echo "== --allow with services, when forced"
cat >"$work/c/risk.sh" <<'RISK'
# MySQL and Kubernetes reach Warpgate's other listeners (33306, 8443) on the session network.
for _ in $(seq 1 30); do mysql --defaults-group-suffix=_al-my -e 'select 1' >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 1 30); do kubectl --context al-k8s get ns default >/dev/null 2>&1 && break; sleep 2; done
[ "$(ssh al-ssh whoami)" = demo ] && echo ssh-ok
[ "$(mysql --defaults-group-suffix=_al-my -Ne 'select 1')" = 1 ] && echo mysql-ok
kubectl --context al-k8s get ns default -o name | grep -qx namespace/default && echo kubectl-ok
curl -fs -m 15 -o /dev/null https://docs.python.org/3/ && echo docs-ok
RISK
check "--i-understand-the-risk gives both" \
  '"$GB" run --workdir "$work/c" --allow docs --services al-ssh,al-my,al-k8s --i-understand-the-risk \
     bash risk.sh </dev/null >"$work/c/out" 2>"$work/err"; cat "$work/c/out"; grep -q ssh-ok "$work/c/out" && grep -q docs-ok "$work/c/out"'
check "  ... MySQL works on the session network" 'grep -q mysql-ok "$work/c/out"'
check "  ... kubectl works on the session network" 'grep -q kubectl-ok "$work/c/out"'
check "  ... and the launch line says so" 'grep -q "services: al-ssh, al-my, al-k8s (.*); extra sites: .*docs.python.org" "$work/err"'
check "  ... and Warpgate leaves the session network afterwards" \
  'no_leftovers && ! docker inspect -f "{{range \$k, \$v := .NetworkSettings.Networks}}{{\$k}} {{end}}" "$PROJECT-warpgate-1" | grep -q sess-'

echo "== cleanup when the launcher is killed"
proxy_up() { [ -n "$(docker ps -q --filter "label=glovebox.project=$PROJECT")" ]; }
"$GB" run --workdir "$work/c" --allow docs sleep 300 </dev/null >/dev/null 2>&1 &
p=$!; bgpids+=("$p")
wait_for 60 proxy_up || fail "session proxy did not start"
sleep 2; kill -TERM "$p"; wait "$p" 2>/dev/null || true
check "kill -TERM: proxy, network and sandbox removed" 'no_leftovers'
"$GB" run --workdir "$work/c" --allow docs sleep 300 </dev/null >/dev/null 2>&1 &
p=$!; bgpids+=("$p")
wait_for 60 proxy_up || fail "session proxy did not start"
sleep 2; kill -KILL "$p"; wait "$p" 2>/dev/null || true
check "kill -KILL: leftovers remain at first" '[ "$(leftovers)" != 0 ]'
"$GB" run --workdir "$work/c" --allow docs true </dev/null 2>/dev/null
check "  ... and the next --allow session removes them" 'no_leftovers'
check "no session files left" '! ls -d "${XDG_STATE_HOME:-$HOME/.local/state}/$PROJECT"/*.egress 2>/dev/null'

[ "$rc" = 0 ] && echo "PASS" || echo "FAILED"
exit "$rc"
