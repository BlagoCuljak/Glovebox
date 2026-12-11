#!/usr/bin/env bash
# Test of the launcher's project file (.glovebox) and of backup and restore.
#
# Needs an installed glovebox (./install.sh); run tests/e2e.sh first or after, not at the same
# time. Adds services named cli-* and removes them again. The backup tests stop the stack for a
# moment and then replace its data with a backup made seconds earlier, so run it against a
# development copy (tests/devstack.sh) or a CI machine, not an installation in daily use.
# Exits non-zero if any check fails.
# shellcheck disable=SC2015,SC2016  # checks are written as `A && ok || bad`; sandbox scripts are single-quoted on purpose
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

services = [
    dict(name="cli-ssh", kind="ssh", host="demo-ssh", port="2222", username="demo",
         ssh_auth="password", secret="demo-ssh-S3cret"),
    dict(name="cli-pg", kind="postgres", host="demo-pg", port="5432", username="app",
         database="app", tls="Disabled", secret="demo-pg-S3cret"),
    dict(name="cli-my", kind="mysql", host="demo-mysql", port="3306", username="app",
         database="app", tls="Disabled", secret="demo-mysql-S3cret"),
]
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
PY
}

fail=0
ok()   { echo "  ok    $1"; }
bad()  { echo "  FAIL  $1"; fail=1; }
yes()  { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
no()   { if eval "$2" >/dev/null 2>&1; then bad "$1"; else ok "$1"; fi; }

work="$(mktemp -d)"
# shellcheck disable=SC2329  # called by the trap
cleanup() { panel delete >/dev/null 2>&1 || true; rm -rf "$work" "$GB_DIR/.env.before-restore"; }
trap cleanup EXIT
chmod 755 "$work"

for try in 1 2 3; do
  "$GB" demo >"$work/demo.log" 2>&1 && break
  [ "$try" = 3 ] && { cat "$work/demo.log" >&2; echo "demo servers did not start" >&2; exit 1; }
  sleep 10
done
panel add

# Starts a sandbox in folder $1 with the options in $2.. and prints, one per line, the services
# the session got. The launcher's own messages go to $work/err.
session() {
  local dir="$1"; shift
  "$GB" run --workdir "$dir" "$@" sh -c "grep '^Host ' /broker/ssh_config; grep '^\\[' /broker/pg_service.conf; true" </dev/null 2>"$work/err"
}
newproj() { rm -rf "${work:?}/p"; mkdir "$work/p"; chmod 755 "$work/p"; }

echo "== project file"
newproj
printf '# only ssh\nservices = cli-ssh   # one service\n' > "$work/p/.glovebox"
chmod 644 "$work/p/.glovebox"
out=$(session "$work/p") || true
[ "$out" = "Host cli-ssh" ] && ok "the file limits the session to one service" || bad "the file limits the session to one service (got: $out)"
yes "the launcher says where the list came from" "grep -q 'services: cli-ssh (from $work/p/.glovebox)' $work/err"

out=$(session "$work/p" --services cli-pg) || true
[ "$out" = "[cli-pg]" ] && ok "--services overrides the file" || bad "--services overrides the file (got: $out)"
yes "the launcher says the command line won" "grep -q 'from the command line' $work/err"

out=$(session "$work/p" --no-services) || true
[ -z "$out" ] && ok "--no-services overrides the file" || bad "--no-services overrides the file (got: $out)"

printf 'services =\n' > "$work/p/.glovebox"
out=$(session "$work/p") || true
[ -z "$out" ] && ok "an empty services value means none" || bad "an empty services value means none (got: $out)"
yes "the launcher says none" "grep -q 'services: none' $work/err"

printf 'ttl = 30\n' > "$work/p/.glovebox"
out=$(session "$work/p") || true
yes "a file with only ttl keeps all services" "[ \"\$(printf '%s\n' \"$out\" | grep -c 'cli-')\" = 2 ] && grep -q 'services: .*cli-my' $work/err"
yes "ttl from the file is used" "grep -q 'expires in 30m' $work/err"
session "$work/p" --ttl 45 >/dev/null || true
yes "--ttl overrides the file" "grep -q 'expires in 45m' $work/err"

echo "-- bad files stop the launch"
printf 'services = cli-ssh, cli-nope\n' > "$work/p/.glovebox"
if session "$work/p" >/dev/null; then bad "an unknown service stops the launch"; else ok "an unknown service stops the launch"; fi
yes "the message names the file, the service and the available ones" \
  "grep -q '$work/p/.glovebox names the service \"cli-nope\".*Available: .*cli-ssh' $work/err"
printf 'service = cli-ssh\n' > "$work/p/.glovebox"
if session "$work/p" >/dev/null; then bad "an unknown key stops the launch"; else ok "an unknown key stops the launch"; fi
yes "the message names the key and the allowed ones" "grep -q 'line 1: unknown key \"service\" (allowed: services, ttl)' $work/err"
printf 'ttl = 99999\n' > "$work/p/.glovebox"
if session "$work/p" >/dev/null; then bad "a ttl above the default stops the launch"; else ok "a ttl above the default stops the launch"; fi
rm -f "$work/p/.glovebox"; printf 'services = cli-ssh\n' > "$work/real"; ln -s real "$work/p/.glovebox"
if session "$work/p" >/dev/null; then bad "a linked .glovebox stops the launch"; else ok "a linked .glovebox stops the launch"; fi

echo "-- the file is read-only in the sandbox"
rm -f "$work/p/.glovebox"
printf 'services = cli-ssh\n' > "$work/p/.glovebox"; chmod 666 "$work/p/.glovebox"
cp "$work/p/.glovebox" "$work/orig"
"$GB" run --workdir "$work/p" --no-services sh -c '
  fail=0
  echo "services =" >> /work/.glovebox 2>/dev/null && { echo "  FAIL  append"; fail=1; }
  echo "services =" > /work/.glovebox 2>/dev/null && { echo "  FAIL  overwrite"; fail=1; }
  rm -f /work/.glovebox 2>/dev/null; [ -e /work/.glovebox ] || { echo "  FAIL  remove"; fail=1; }
  mv /work/.glovebox /work/x 2>/dev/null && { echo "  FAIL  rename"; fail=1; }
  exit $fail' </dev/null 2>"$work/err" && ok "append, overwrite, remove and rename all fail" || { bad "the sandbox could change .glovebox"; }
yes "the file on the host is unchanged" "cmp $work/p/.glovebox $work/orig"

echo "-- glovebox init"
newproj
( cd "$work/p" && "$GB" init ) 2>"$work/err" && ok "init writes a file" || bad "init writes a file"
yes "it lists the registered services" "grep -q '^services = .*cli-ssh' $work/p/.glovebox && grep -q cli-pg $work/p/.glovebox"
out=$(session "$work/p") || true
yes "the file it wrote is valid and gives the sessions those services" "grep -q 'services: .*cli-pg.*(from ' $work/err"
cp "$work/p/.glovebox" "$work/orig"
if ( cd "$work/p" && "$GB" init ) 2>"$work/err"; then bad "init refuses to overwrite"; else ok "init refuses to overwrite"; fi
yes "and says so" "grep -q 'already exists' $work/err"
yes "and leaves the file alone" "cmp $work/p/.glovebox $work/orig"

echo "== backup and restore"
rm -rf "${work:?}/p"; mkdir "$work/p"; chmod 755 "$work/p"
# one real session first, so Warpgate has a recording to put in the backup
"$GB" run --workdir "$work/p" --services cli-ssh ssh cli-ssh true </dev/null 2>/dev/null || true

list() { "$GB" list 2>/dev/null | awk '{print $1}' | grep '^cli-' | sort | tr '\n' ' '; }
# shellcheck disable=SC2329  # called through eval by yes()
works() {  # a brokered connection to each service works, in a fresh session
  "$GB" run --workdir "$work/p" --services cli-ssh,cli-pg,cli-my sh -c '
    for _ in $(seq 1 20); do psql service=cli-pg -Atc "select 1" >/dev/null 2>&1 && break; sleep 2; done
    for _ in $(seq 1 20); do mysql --defaults-group-suffix=_cli-my -e "select 1" >/dev/null 2>&1 && break; sleep 2; done
    [ "$(ssh cli-ssh whoami)" = demo ] && [ "$(psql service=cli-pg -Atc "select 1")" = 1 ] &&
    [ "$(mysql --defaults-group-suffix=_cli-my -Ne "select 1")" = 1 ]' </dev/null 2>/dev/null
}
yes "connections work before the backup" works

bk="$work/plain.tar.gz"
"$GB" backup "$bk" >/dev/null 2>"$work/err" && ok "backup runs" || { bad "backup runs"; cat "$work/err"; }
yes "the archive has mode 600" "[ \"\$(stat -c %a $bk)\" = 600 ]"
yes "the warning about secrets is printed" "grep -q 'holds every secret' $work/err"
yes "the archive has the volumes, .env and the version marker" \
  "tar -tzf $bk >$work/list && grep -q 'volumes/bao-init.tar' $work/list && grep -q 'volumes/bao-data.tar' $work/list && grep -q 'volumes/warpgate-data.tar' $work/list && grep -q '/env\$' $work/list && tar -xzOf $bk glovebox-backup/VERSION >$work/ver && grep -q '^openbao_image=.*:' $work/ver"
no  "agent-home is left out by default" "tar -tzf $bk >$work/list && grep -q agent-home $work/list"
yes "the stack runs again after the backup" "curl -fs -o /dev/null -u admin:$PANEL_PASSWORD $PANEL/api/services"
yes "recordings are in the archive" "tar -xzOf $bk glovebox-backup/volumes/warpgate-data.tar | tar -t >$work/list && grep -q recordings/ $work/list"
"$GB" backup --no-recordings "$work/norec.tar.gz" >/dev/null 2>&1 || bad "backup --no-recordings runs"
yes "--no-recordings leaves them out" "tar -xzOf $work/norec.tar.gz glovebox-backup/volumes/warpgate-data.tar | tar -t >$work/list && ! grep -q recordings $work/list"
# A real home folder has symbolic links in it; Codex creates some.
mkdir -p "$work/home-links" && chmod a+rx "$work" "$work/home-links"
"$GB" run --no-services --workdir "$work/home-links" bash -c 'mkdir -p ~/.linktest && ln -sf /bin/true ~/.linktest/link' \
  </dev/null >/dev/null 2>&1 || bad "a link can be made in the sandbox home"
"$GB" backup --with-logins "$work/logins.tar.gz" >/dev/null 2>&1 || bad "backup --with-logins runs"
yes "--with-logins adds agent-home" "tar -tzf $work/logins.tar.gz >$work/list && grep -q volumes/agent-home.tar $work/list"
rm -f "$work/norec.tar.gz" "$work/logins.tar.gz"

echo "-- restore"
panel delete
[ "$(list)" = "" ] && ok "the services are gone" || bad "the services are gone (got: $(list))"
if "$GB" restore "$bk" </dev/null 2>"$work/err"; then bad "restore without --yes or a terminal refuses"; else ok "restore without --yes or a terminal refuses"; fi
[ "$(list)" = "" ] && ok "and changed nothing" || bad "and changed nothing"
echo "this is not a backup" > "$work/junk"
if "$GB" restore --yes "$work/junk" 2>"$work/err"; then bad "a file that is not a backup is refused"; else ok "a file that is not a backup is refused"; fi
yes "with a plain message" "grep -q 'not a usable Glovebox backup' $work/err"
"$GB" restore --yes "$bk" >/dev/null 2>"$work/err" && ok "restore runs" || { bad "restore runs"; cat "$work/err"; }
[ "$(list)" = "cli-my cli-pg cli-ssh " ] && ok "the services are back" || bad "the services are back (got: $(list))"
yes "the old .env was kept" "[ -f $GB_DIR/.env.before-restore ]"
yes "a brokered connection works again, so the secrets came back" works
rm -f "$GB_DIR/.env.before-restore"

echo "-- encrypted backup"
export GLOVEBOX_BACKUP_PASSPHRASE='correct horse battery staple'
enc="$work/enc.tar.gz.enc"
"$GB" backup --encrypt "$enc" >/dev/null 2>"$work/err" && ok "backup --encrypt runs" || { bad "backup --encrypt runs"; cat "$work/err"; }
yes "the file is encrypted" "[ \"\$(head -c 8 $enc)\" = Salted__ ]"
no  "it holds no readable archive" "tar -tzf $enc"
panel delete
env_sum=$(sha256sum "$GB_DIR/.env")
GLOVEBOX_BACKUP_PASSPHRASE='wrong one' "$GB" restore --yes "$enc" >/dev/null 2>"$work/err" && bad "a wrong passphrase is refused" || ok "a wrong passphrase is refused"
yes "with a plain message" "grep -q 'could not decrypt' $work/err"
yes "and .env is untouched, no .env.before-restore" "[ \"\$(sha256sum $GB_DIR/.env)\" = \"$env_sum\" ] && [ ! -e $GB_DIR/.env.before-restore ]"
[ "$(list)" = "" ] && ok "and the stack was not touched (services still deleted)" || bad "and the stack was not touched"
yes "and the panel is still up" "curl -fs -o /dev/null -u admin:$PANEL_PASSWORD $PANEL/api/services"
"$GB" restore --yes "$enc" >/dev/null 2>"$work/err" && ok "the right passphrase restores" || { bad "the right passphrase restores"; cat "$work/err"; }
[ "$(list)" = "cli-my cli-pg cli-ssh " ] && ok "the services are back" || bad "the services are back (got: $(list))"
yes "a brokered connection works again" works

echo
[ "$fail" = 0 ] && echo "PASS" || echo "FAILED"
exit "$fail"
