"""agent-broker panel: one place to add/remove credentials and services.

Secrets go to OpenBao (kv/targets/<name>). Warpgate targets reference them with
secret://bao/kv/targets/<name>#<field>, so Warpgate fetches them per session and
the agent only ever holds short-lived Warpgate tickets.
"""
import base64
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import struct
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
import paramiko
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from jinja2 import Environment, DictLoader, select_autoescape
from starlette.exceptions import HTTPException as StarletteHTTPException

BAO = os.environ.get("BAO_ADDR", "http://openbao:8200")
WG = os.environ.get("WARPGATE_URL", "https://warpgate:8888") + "/@warpgate/admin/api"
WG_TOKEN = os.environ["WARPGATE_ADMIN_TOKEN"]
PANEL_PASSWORD = os.environ["PANEL_PASSWORD"]
WG_PUBLIC = "https://127.0.0.1:" + os.environ.get("WARPGATE_PUBLIC_PORT", "8888") + "/@warpgate/admin"
STATE = Path(os.environ.get("STATE_DIR", "/state"))
AGENT_USER = "agent"
KV = "kv"
PREFIX = "targets"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
CSRF_KEY = hashlib.sha256(("csrf:" + PANEL_PASSWORD).encode()).digest()

# Warpgate gives up on an SSH handshake after 30 seconds; wait a little longer for its answer.
HOST_KEY_SECONDS = 45
wg = httpx.Client(base_url=WG, verify=False, timeout=30,
                  headers={"X-Warpgate-Token": WG_TOKEN})
bao = httpx.Client(base_url=BAO + "/v1", timeout=30)


# ---------------------------------------------------------------- bootstrap
def _state_file(name):
    return STATE / name


def bao_token():
    return json.loads(_state_file("bao-init.json").read_text())["root_token"]


def baoreq(method, path, **kw):
    r = bao.request(method, path, headers={"X-Vault-Token": bao_token()}, **kw)
    if r.status_code >= 400:
        raise HTTPException(502, f"OpenBao {method} {path}: {r.status_code} {r.text[:300]}")
    return r.json() if r.content else {}


def wgreq(method, path, ok=(200, 201, 204), **kw):
    try:
        r = wg.request(method, path, **kw)
    except httpx.TimeoutException:
        raise HTTPException(504, f"Warpgate {method} {path}: timed out")
    except httpx.HTTPError as e:
        raise HTTPException(502, f"Warpgate {method} {path}: {type(e).__name__}")
    if r.status_code not in ok:
        raise HTTPException(502, f"Warpgate {method} {path}: {r.status_code} {r.text[:300]}")
    return r.json() if r.content and "json" in r.headers.get("content-type", "") else None


def wait_for(fn, what, tries=60):
    for _ in range(tries):
        try:
            fn()
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError(f"{what} not reachable")


def bootstrap():
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    wait_for(lambda: bao.get("/sys/health", params={"uninitcode": 200, "sealedcode": 200}).raise_for_status(), "OpenBao")
    st = bao.get("/sys/seal-status").json()
    initf = _state_file("bao-init.json")
    if not st["initialized"]:
        r = bao.put("/sys/init", json={"secret_shares": 1, "secret_threshold": 1}).json()
        initf.write_text(json.dumps(r))
        os.chmod(initf, 0o600)
        st = bao.get("/sys/seal-status").json()
    if st["sealed"]:
        key = json.loads(initf.read_text())["keys_base64"][0]
        bao.put("/sys/unseal", json={"key": key}).raise_for_status()

    mounts = baoreq("GET", "/sys/mounts")
    if f"{KV}/" not in mounts.get("data", mounts):
        baoreq("POST", f"/sys/mounts/{KV}", json={"type": "kv", "options": {"version": "2"}})
    policy = (f'path "{KV}/data/{PREFIX}/*" {{ capabilities = ["read"] }}\n'
              f'path "{KV}/metadata/{PREFIX}/*" {{ capabilities = ["read"] }}\n')
    baoreq("PUT", "/sys/policies/acl/warpgate-read", json={"policy": policy})

    wait_for(lambda: wgreq("GET", "/targets"), "Warpgate")
    backends = wgreq("GET", "/secret-backends") or []
    if not any(b["name"] == "bao" for b in backends):
        tok = baoreq("POST", "/auth/token/create-orphan",
                     json={"policies": ["warpgate-read"], "period": "768h",
                           "display_name": "warpgate"})["auth"]["client_token"]
        wgreq("POST", "/secret-backends", json={
            "name": "bao", "backend_type": "openbao", "address": BAO,
            "auth": {"method": "Token", "token": tok}, "allowed_paths": [f"{KV}/{PREFIX}"]})
    # Hardening: never trust unknown target host keys, no browser terminals.
    wgreq("PUT", "/parameters", json={"ssh_host_key_verification": "AutoReject",
                                      "web_clients_enabled": False,
                                      "ticket_self_service_enabled": False})
    if not any(u["username"] == AGENT_USER for u in wgreq("GET", "/users") or []):
        wgreq("POST", "/users", json={"username": AGENT_USER, "description": "AI agent sandbox"})


# ---------------------------------------------------------------- helpers
security = HTTPBasic()


def auth(c: HTTPBasicCredentials = Depends(security)):
    if not (hmac.compare_digest(c.username, "admin") and hmac.compare_digest(c.password, PANEL_PASSWORD)):
        raise HTTPException(401, "bad credentials", headers={"WWW-Authenticate": "Basic"})


def csrf_token():
    return hmac.new(CSRF_KEY, b"form", hashlib.sha256).hexdigest()


def check_csrf(request: Request, token: str):
    origin = request.headers.get("origin")
    if origin and not re.match(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$", origin):
        raise HTTPException(403, "bad origin")
    if not hmac.compare_digest(token, csrf_token()):
        raise HTTPException(403, "bad csrf token")


def fingerprint(key_b64):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key_b64)).digest()).decode().rstrip("=")


def kv_put(name, data):
    baoreq("POST", f"/{KV}/data/{PREFIX}/{name}", json={"data": data})


def kv_delete(name):
    bao.request("DELETE", f"/{KV}/metadata/{PREFIX}/{name}", headers={"X-Vault-Token": bao_token()})


def ref(name, field):
    return f"secret://bao/{KV}/{PREFIX}/{name}#{field}"


def check_k8s_token(secret):
    t = secret.strip()
    if "PRIVATE KEY-----" in t or re.match(r"(?i)bearer\s", t) or re.search(r"\s", t) or not t:
        raise HTTPException(400, "Paste only the service account token: one line, without \"Bearer \".")


def targets():
    out = []
    for t in wgreq("GET", "/targets") or []:
        o = t["options"]
        if o["kind"] not in ("Ssh", "Postgres", "Http", "MySql", "Kubernetes"):
            continue
        where = o.get("url") or f'{o.get("username")}@{o.get("host")}:{o.get("port")}'
        if o["kind"] == "Kubernetes":
            where = o.get("cluster_url")
        out.append({"id": t["id"], "name": t["name"], "kind": o["kind"], "where": where,
                    "approval": t["require_approval"], "description": t.get("description", ""),
                    "db": o.get("default_database_name")})
    # A GitHub service is two Http targets: <name> for git and <name>.api for the API.
    # Service names cannot contain a dot, so a .api target always belongs to one.
    names = {t["name"] for t in out}
    out = [t for t in out if not (t["name"].endswith(GITHUB_API) and t["name"][:-len(GITHUB_API)] in names)]
    for t in out:
        if t["kind"] == "Http" and t["name"] + GITHUB_API in names:
            t["kind"] = "GitHub"
    return sorted(out, key=lambda x: x["name"])


GITHUB_API = ".api"


def github_targets(git_url, token):
    """Warpgate target options for a GitHub service: git wants Basic auth with the token as the
    password (user x-access-token, as GitHub Actions does); the REST and GraphQL API want a
    Bearer token. Warpgate ignores any path in a target URL, so the API is a host of its own:
    https://github.com -> https://api.github.com."""
    scheme, host = git_url.rstrip("/").split("://", 1)
    tls = {"mode": "Required" if scheme == "https" else "Disabled", "verify": scheme == "https"}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return ({"kind": "Http", "url": f"{scheme}://{host}", "tls": tls, "headers": {"Authorization": "Basic " + basic}},
            {"kind": "Http", "url": f"{scheme}://api.{host}", "tls": tls, "headers": {"Authorization": "Bearer " + token}})


def target_by_name(name):
    for t in wgreq("GET", "/targets") or []:
        if t["name"] == name:
            return t
    raise HTTPException(404, f"no service {name}")


def tickets():
    return [t for t in (wgreq("GET", "/tickets") or []) if t["username"] == AGENT_USER]


def to_request(t):
    keep = ["name", "description", "options", "rate_limit_bytes_per_second", "group_id",
            "ticket_max_duration_seconds", "ticket_requests_disabled", "ticket_require_approval",
            "require_approval", "ticket_max_uses"]
    return {k: t[k] for k in keep if t.get(k) is not None}


# ---------------------------------------------------------------- templates
VALIDATE = r"""
// Checks each field while you type. A message under the field says what is wrong;
// the same message blocks Save, so nothing invalid is sent.
const list=cs=>[...new Set(cs)].map(c=>c===' '?'space':c).join(', ');
const RULES={
 name:v=>{const bad=v.replace(/[a-z0-9-]/g,'');
  if(/[A-Z]/.test(bad))return 'Use lowercase letters. Not allowed: '+list(bad)+'.';
  if(bad)return 'Not allowed: '+list(bad)+'. Use lowercase letters, digits and dashes.';
  return v.startsWith('-')?'Start with a letter or digit, not a dash.':''},
 host:v=>{const m=v.match(/^([a-z][a-z0-9+.-]*:\/\/)/i);
  if(m)return 'Enter only the host name or IP address, without '+m[1]+'.';
  if(/^[^:\s]+:\d+$/.test(v))return 'Put the port in the Port field.';
  if(/\//.test(v))return 'Enter only the host name or IP address, without a path.';
  const bad=v.replace(/[A-Za-z0-9.:_-]/g,'');
  return bad?'Not allowed in a host name: '+list(bad)+'.':''},
 port:v=>v===''||(/^\d+$/.test(v)&&+v>=1&&+v<=65535)?'':'A port is a number from 1 to 65535.',
 username:v=>/\s/.test(v)?'A username cannot contain spaces.':'',
 database:v=>/\s/.test(v)?'A database name cannot contain spaces.':'',
 url:v=>!/^https?:\/\//i.test(v)?'Start with https:// or http://.':/\s/.test(v)?'A URL cannot contain spaces.':
  /^https?:\/\/[^\/]+$|^https?:\/\/[^\/]+\//i.test(v)?'':'Add a host name after '+v.match(/^https?:\/\//i)[0]+'.',
 gh_url:v=>/^https?:\/\/[A-Za-z0-9.-]+(:\d+)?\/?$/i.test(v)?'':'Enter only https:// and a host name, for example https://github.com.',
 header:v=>{const bad=v.replace(/[A-Za-z0-9-]/g,'');
  return bad?'Not allowed in a header name: '+list(bad)+'. Example: Authorization.':''},
 cluster_url:v=>!/^https:\/\//i.test(v)?'Start with https://, as in the server: line of your kubeconfig.':/\s/.test(v)?'A URL cannot contain spaces.':
  /^https:\/\/[^\/]+/i.test(v)?'':'Add a host name after https://.',
 secret:(v,f)=>{const mode=f.dataset.secret||(f.kind&&f.kind.value==='ssh'?f.ssh_auth.value:'other');
  const key=/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v);
  if(mode==='key'){
   if(!key)return 'This is not a private key. A key file starts with a "BEGIN ... PRIVATE KEY" line.';
   if(!/-----END [A-Z ]*PRIVATE KEY-----/.test(v))return 'The key is cut off: its last line, "END ... PRIVATE KEY", is missing.';
   if(/ENCRYPTED/.test(v))return 'This key has a passphrase. Paste a key without one.';}
  if(mode==='password'&&key)return 'This is a private key. Choose "Private key" under SSH authentication.';
  if(mode==='token'||(f.kind&&f.kind.value==='kubernetes')){const t=v.trim();
   if(key)return 'This is a private key. Paste a service account token.';
   if(/^bearer\s/i.test(t))return 'Paste only the token, without "Bearer ".';
   if(/^apiVersion:|\nkind:/.test(t))return 'This is a kubeconfig file. Paste only the token.';
   if(/\s/.test(t))return 'A token cannot contain spaces or line breaks.';}
  return ''}
};
document.querySelectorAll('form').forEach(f=>{
 const fields=[...f.elements].filter(e=>e.name&&(RULES[e.name]||e.required||e.dataset.req));
 const hint=e=>{let h=e.nextElementSibling;
  if(!h||!h.classList.contains('hint')){h=document.createElement('div');h.className='hint';h.setAttribute('role','alert');e.after(h);}return h};
 const check=e=>{let msg='';
  if(e.offsetParent!==null){
   if(e.value==='')msg=e.required?'Required.':'';
   else if(RULES[e.name])msg=RULES[e.name](e.name==='secret'?e.value:e.value.trim(),f);}
  e.setCustomValidity(msg);
  const show=e.dataset.touched&&msg;
  hint(e).textContent=show?msg:'';e.classList.toggle('bad',!!show);};
 const all=()=>fields.forEach(check);
 fields.forEach(e=>{
  e.addEventListener('input',()=>{e.dataset.touched=1;all()});
  e.addEventListener('blur',()=>{if(e.value!==''){e.dataset.touched=1;check(e)}});});
 f.addEventListener('change',all);
 f.addEventListener('invalid',ev=>{ev.target.dataset.touched=1;check(ev.target)},true);
 f.validateAll=all;all();
});
"""

BASE = """<!doctype html><html><head><meta charset="utf-8"><title>Glovebox</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1d1d1f;background:#fafafa}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}a{color:#0b5cad}
table{border-collapse:collapse;width:100%;background:#fff}th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #e3e3e3;vertical-align:top}
th{font-weight:600;font-size:.85rem;color:#555}code{background:#f0f0f0;padding:.1rem .3rem;border-radius:3px;font-size:.85em}
form.inline{display:inline}button{font:inherit;padding:.3rem .8rem;border:1px solid #bbb;border-radius:4px;background:#fff;cursor:pointer}
button.danger{border-color:#c33;color:#c33}button.primary{background:#0b5cad;color:#fff;border-color:#0b5cad}
label{display:block;margin:.7rem 0 .2rem;font-weight:600;font-size:.9rem}input,select,textarea{font:inherit;padding:.35rem;width:100%;box-sizing:border-box;border:1px solid #bbb;border-radius:4px}
.card{background:#fff;border:1px solid #e3e3e3;border-radius:6px;padding:1rem 1.2rem;margin:1rem 0}.muted{color:#666;font-size:.9rem}
.warn{background:#fff6e0;border-color:#e8c060}.ok{background:#eaf7ea;border-color:#8c8}
nav a{margin-right:1rem}
.hint{color:#b3261e;font-size:.88rem;min-height:1.2em;margin-top:.15rem}
input.bad,textarea.bad{border-color:#b3261e;outline:1px solid #b3261e}
</style></head><body>
<nav><a href="/">Services</a><a href="/add">Add service</a><a href="/sessions">Agent sessions</a>
<a href="{{wg_public}}" target="_blank" rel="noopener">Warpgate (approvals, recordings, audit) ↗</a></nav>
{% block body %}{% endblock %}
<script>""" + VALIDATE + """if(window.sw)sw();</script></body></html>"""

INDEX = """{% extends "base" %}{% block body %}
<h1>Services</h1>
<p class="muted">Credentials live in OpenBao. Agents connect through Warpgate with short-lived tickets and never see them.</p>
{% if notice %}<div class="card {{ 'ok' if notice.ok else 'warn' }}"><p>{{notice.text}}</p>
<form class="inline" method="post" action="/test/{{notice.name}}"><input type="hidden" name="csrf" value="{{csrf}}"><button>Test again</button></form></div>{% endif %}
<table><tr><th>Name</th><th>Type</th><th>Target</th><th>Approval</th><th></th></tr>
{% for t in targets %}<tr><td><b>{{t.name}}</b><div class="muted">{{t.description}}</div></td><td>{{t.kind}}</td><td><code>{{t.where}}</code></td>
<td>{{ "every connection" if t.approval else "no" }}</td>
<td>{% if t.kind != "GitHub" %}<a href="/edit/{{t.name}}">Edit</a> · {% endif %}<a href="/rotate/{{t.name}}">Change secret</a>{% if t.kind == "Ssh" %} · <a href="/hostkey/{{t.name}}">Host key</a>{% endif %}
<form class="inline" method="post" action="/test/{{t.name}}"><input type="hidden" name="csrf" value="{{csrf}}"><button>Test</button></form>
<form class="inline" method="post" action="/delete/{{t.name}}" onsubmit="return confirm('Delete {{t.name}} and its secret?')">
<input type="hidden" name="csrf" value="{{csrf}}"><button class="danger">Delete</button></form></td></tr>
{% else %}<tr><td colspan="5" class="muted">No services yet. <a href="/add">Add one</a>.</td></tr>{% endfor %}</table>
{% endblock %}"""

ADD = """{% extends "base" %}{% block body %}
<h1>Add service</h1>
<form method="post" action="/add" class="card"><input type="hidden" name="csrf" value="{{csrf}}">
<label>Name (what the agent uses, e.g. <code>prod-db</code>). Lowercase letters, digits and dashes.</label>
<input name="name" required maxlength="41" pattern="[a-z0-9][a-z0-9\\-]*" title="Lowercase letters, digits and dashes, starting with a letter or digit" autocapitalize="none" spellcheck="false" autofocus>
<label>Type</label><select name="kind" id="kind" onchange="sw()">
<option value="ssh">SSH server</option><option value="postgres">PostgreSQL</option><option value="http">HTTP API</option><option value="github">GitHub</option>
<option value="mysql">MySQL / MariaDB</option><option value="kubernetes">Kubernetes</option></select>
<label>Description (shown to you and the agent)</label><input name="description">
<div id="f-hostport"><label>Host (name or IP address)</label><input name="host" data-req="1" autocapitalize="none" spellcheck="false">
<label>Port</label><input name="port" inputmode="numeric" maxlength="5"></div>
<div id="f-user"><label>Username on the target</label><input name="username" data-req="1" autocapitalize="none" spellcheck="false"></div>
<div id="f-ssh"><label>SSH authentication</label><select name="ssh_auth">
<option value="password">Password</option><option value="key">Private key (PEM / OpenSSH)</option></select></div>
<div id="f-pg"><label>Database</label><input name="database"><label>TLS to the database</label>
<select name="tls"><option value="Required">Required, verify certificate</option><option value="Preferred">Preferred, no verification</option><option value="Disabled">Disabled (lab only)</option></select></div>
<div id="f-http"><label>Base URL</label><input name="url" data-req="1" placeholder="https://api.example.com" autocapitalize="none" spellcheck="false">
<label>Header name</label><input name="header" data-req="1" value="Authorization">
<label>Header value prefix</label><input name="header_prefix" value="Bearer "></div>
<div id="f-github"><label>GitHub address</label><input name="gh_url" data-req="1" value="https://github.com" autocapitalize="none" spellcheck="false">
<p class="muted">Paste a GitHub token below. The agent can do everything this token allows: use a fine-grained token limited to the repositories and permissions it needs.</p></div>
<div id="f-k8s"><label>Cluster URL (the <code>server:</code> line of a kubeconfig)</label><input name="cluster_url" data-req="1" placeholder="https://k8s.example.com:6443" autocapitalize="none" spellcheck="false">
<label>Cluster certificate</label><select name="k8s_tls"><option value="verify">Verify it (the cluster has a certificate from a public CA)</option>
<option value="noverify">Do not verify it (the cluster has its own CA, like most self-hosted clusters)</option></select>
<p class="muted">Secret: a service account token, e.g. from <code>kubectl create token NAME --duration=8760h</code>.
Give that account only the access the agent needs.</p></div>
<label>Secret (password, private key or API token)</label><textarea name="secret" rows="4" required autocomplete="off"></textarea>
<label><input type="checkbox" name="approval" style="width:auto"> Require my approval in Warpgate for every connection</label>
<p><button class="primary">Save</button></p></form>
<script>
function sw(){const k=document.getElementById('kind').value;
const show=(id,on)=>document.getElementById(id).style.display=on?'':'none';
show('f-hostport',k!=='http');show('f-user',k!=='http');show('f-ssh',k==='ssh');show('f-pg',k==='postgres');show('f-http',k==='http');
show('f-github',k==='github');if(k==='github'){show('f-hostport',0);show('f-user',0);}
document.querySelector('[name=port]').placeholder=k==='ssh'?'22':'5432';
if(k==='mysql'){show('f-pg',true);document.querySelector('[name=port]').placeholder='3306';}
show('f-k8s',k==='kubernetes');if(k==='kubernetes'){show('f-hostport',false);show('f-user',false);}
document.querySelectorAll('[data-req]').forEach(e=>e.required=e.offsetParent!==null);
const f=document.querySelector('form.card');if(f.validateAll)f.validateAll();}sw();
</script>{% endblock %}"""

TRUST = """{% extends "base" %}{% block body %}
<h1>Trust host key for {{name}}?</h1>
{% if pinned == fp %}<div class="card ok"><p>The server's key matches the trusted key. Nothing to do.</p>
<p><code>{{host}}:{{port}}</code> &nbsp; {{key_type}}<br><b><code>{{fp}}</code></b></p><a href="/">Back</a></div>
{% else %}
<div class="card warn">{% if pinned %}<p><b>The server's host key has changed.</b> This happens when a server is
reinstalled, but it is also what an attack looks like. Only trust the new key if you know why it changed.</p>
<p>Trusted until now: <code>{{pinned}}</code></p>{% else %}<p>Warpgate rejects unknown host keys.</p>{% endif %}
<p>Compare with the server's real fingerprint
(<code>ssh-keygen -lf /etc/ssh/ssh_host_{{short}}_key.pub</code> on the server) before trusting it.</p>
<p><code>{{host}}:{{port}}</code> &nbsp; {{key_type}}<br><b><code>{{fp}}</code></b></p>
<form class="inline" method="post" action="/trust/{{name}}"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="key_type" value="{{key_type}}"><input type="hidden" name="key_b64" value="{{key_b64}}">
<button class="primary">Trust this key</button></form>
{% if not pinned and editing %}<a href="/edit/{{name}}">Back to the edit form</a>{% elif not pinned %}<form class="inline" method="post" action="/delete/{{name}}"><input type="hidden" name="csrf" value="{{csrf}}"><button class="danger">Cancel and delete</button></form>{% else %}<a href="/">Cancel</a>{% endif %}</div>
{% endif %}
{% endblock %}"""

ROTATE = """{% extends "base" %}{% block body %}
<h1>Change secret for {{name}}</h1>
<form method="post" action="/rotate/{{name}}" class="card" data-secret="{{mode}}"><input type="hidden" name="csrf" value="{{csrf}}">
<label>New {{ {"key": "private key (PEM / OpenSSH, no passphrase)", "password": "password", "token": "service account token"}.get(mode, "secret") }}</label><textarea name="secret" rows="4" required autocomplete="off"></textarea>
{% if mode == "token" %}<p class="muted">Warpgate keeps its connection to the cluster for up to 5 minutes and uses the old token until then. Revoke the old token after that.</p>{% endif %}
<p><button class="primary">Save</button></p></form>{% endblock %}"""

SESSIONS = """{% extends "base" %}{% block body %}
<h1>Agent sessions</h1>
<p class="muted">Start agents with <code>glovebox claude</code> or <code>glovebox --services a,b claude</code>. Each session gets one ticket per service; they expire on their own and are revoked when the agent exits.</p>
<form method="post" action="/revoke-all" onsubmit="return confirm('Revoke every agent ticket?')"><input type="hidden" name="csrf" value="{{csrf}}">
<button class="danger">Revoke all agent access now</button></form>
<table><tr><th>Session</th><th>Service</th><th>Created</th><th>Expires</th><th></th></tr>
{% for t in tickets %}<tr><td><code>{{t.description}}</code></td><td>{{t.target}}</td><td>{{t.created[:19]}}</td><td>{{(t.expiry or '')[:19]}}</td>
<td><form class="inline" method="post" action="/revoke/{{t.id}}"><input type="hidden" name="csrf" value="{{csrf}}"><button class="danger">Revoke</button></form></td></tr>
{% else %}<tr><td colspan="5" class="muted">No active agent tickets.</td></tr>{% endfor %}</table>{% endblock %}"""

ERROR = """{% extends "base" %}{% block body %}
<h1>That didn't work</h1>
<div class="card warn"><p>{{message}}</p>
<p><button class="primary" onclick="history.back()">Back to the form</button></p>
<p class="muted">Your entries are still there. Paste the secret again if the field is empty.</p></div>
{% endblock %}"""

EDIT = """{% extends "base" %}{% block body %}
<h1>Edit {{name}}</h1>
<p class="muted">{{label}}. The name and the type cannot be changed. The secret is not shown here:
<a href="/rotate/{{name}}">change the secret</a>.</p>
<form method="post" action="/edit/{{name}}" class="card"><input type="hidden" name="csrf" value="{{csrf}}">
<label>Description (shown to you and the agent)</label><input name="description" value="{{v.description}}">
{% if kind in ("Ssh", "Postgres", "MySql") %}
<label>Host (name or IP address)</label><input name="host" required value="{{v.host}}" autocapitalize="none" spellcheck="false">
<label>Port</label><input name="port" inputmode="numeric" maxlength="5" value="{{v.port}}">
<label>Username on the target</label><input name="username" required value="{{v.username}}" autocapitalize="none" spellcheck="false">
{% endif %}
{% if kind == "Ssh" %}<p class="muted">If you change the host or the port, you will be asked to trust the new server's host key.</p>{% endif %}
{% if kind in ("Postgres", "MySql") %}
<label>Database</label><input name="database" value="{{v.database}}">
<label>TLS to the database</label><select name="tls">
{% for val, text in [("Required", "Required, verify certificate"), ("Preferred", "Preferred, no verification"), ("Disabled", "Disabled (lab only)")] %}
<option value="{{val}}"{{ " selected" if v.tls == val else "" }}>{{text}}</option>{% endfor %}</select>
{% endif %}
{% if kind == "Http" %}
<label>Base URL</label><input name="url" required value="{{v.url}}" autocapitalize="none" spellcheck="false">
<label>Header name</label><input name="header" required value="{{v.header}}">
<label>Header value prefix</label><input name="header_prefix" value="{{v.prefix}}">
{% endif %}
{% if kind == "Kubernetes" %}
<label>Cluster URL (the <code>server:</code> line of a kubeconfig)</label><input name="cluster_url" required value="{{v.cluster_url}}" autocapitalize="none" spellcheck="false">
<label>Cluster certificate</label><select name="k8s_tls">
{% for val, text in [("verify", "Verify it (the cluster has a certificate from a public CA)"), ("noverify", "Do not verify it (the cluster has its own CA, like most self-hosted clusters)")] %}
<option value="{{val}}"{{ " selected" if v.k8s_tls == val else "" }}>{{text}}</option>{% endfor %}</select>
<p class="muted">Warpgate always drops the agent's impersonation headers (<code>kubectl --as</code>) for this service; that is not a setting.</p>
{% endif %}
<label><input type="checkbox" name="approval" style="width:auto"{{ " checked" if v.approval else "" }}> Require my approval in Warpgate for every connection</label>
<p><button class="primary">Save</button> <a href="/">Cancel</a></p></form>
<form method="post" action="/test/{{name}}"><input type="hidden" name="csrf" value="{{csrf}}">
<button>Test connection</button> <span class="muted">Tests the saved settings, not the unsaved form.</span></form>
{% endblock %}"""

RESULT = """{% extends "base" %}{% block body %}
<h1>Test connection: {{name}}</h1>
<div class="card {{ 'ok' if ok else 'warn' }}"><p><b>{{ "It works." if ok else "It does not work." }}</b></p>
{% for line in lines %}<p>{{line}}</p>{% endfor %}</div>
<p><a href="/">Back to services</a> · <a href="/edit/{{name}}">Edit</a></p>
<form method="post" action="/test/{{name}}"><input type="hidden" name="csrf" value="{{csrf}}"><button>Test again</button></form>
{% endblock %}"""

env = Environment(loader=DictLoader({"error": ERROR, "base": BASE, "index": INDEX, "add": ADD, "trust": TRUST,
                                     "rotate": ROTATE, "sessions": SESSIONS, "edit": EDIT, "result": RESULT}),
                  autoescape=select_autoescape(default=True))


def page(tpl, **ctx):
    return HTMLResponse(env.get_template(tpl).render(csrf=csrf_token(), wg_public=WG_PUBLIC, **ctx),
                        headers={"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                                 "X-Frame-Options": "DENY", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- app
app = FastAPI(dependencies=[Depends(auth)], docs_url=None, redoc_url=None, openapi_url=None)


MESSAGES = {"name: lowercase letters, digits and dashes":
            "The name may contain only lowercase letters, digits and dashes, and must start with a "
            "letter or digit. For example: prod-db.",
            "a service with that name exists": "A service with that name already exists. Choose another name."}


@app.exception_handler(StarletteHTTPException)
async def html_errors(request: Request, exc: StarletteHTTPException):
    # The launcher API and failed logins keep their plain responses.
    if request.url.path.startswith("/api/") or exc.status_code == 401:
        return await http_exception_handler(request, exc)
    r = page("error", message=MESSAGES.get(exc.detail, exc.detail))
    r.status_code = exc.status_code
    return r


@app.on_event("startup")
def _startup():
    bootstrap()


@app.get("/")
def index(added: str = ""):
    return page("index", targets=targets(), notice=NOTICES.pop(added, None))


@app.get("/add")
def add_form():
    return page("add")


@app.post("/add")
def add(request: Request, csrf: str = Form(...), name: str = Form(...), kind: str = Form(...),
        secret: str = Form(...), description: str = Form(""), host: str = Form(""),
        port: str = Form(""), username: str = Form(""), ssh_auth: str = Form("password"),
        database: str = Form(""), tls: str = Form("Required"), url: str = Form(""),
        header: str = Form("Authorization"), header_prefix: str = Form(""),
        approval: str = Form(None), gh_url: str = Form("https://github.com"),
        cluster_url: str = Form(""), k8s_tls: str = Form("verify")):
    check_csrf(request, csrf)
    if not NAME_RE.match(name):
        raise HTTPException(400, "name: lowercase letters, digits and dashes")
    if any(t["name"] == name for t in targets()):
        raise HTTPException(400, "a service with that name exists")
    host, username, url, header = host.strip(), username.strip(), url.strip(), header.strip()
    cluster_url = cluster_url.strip().rstrip("/")   # with a trailing slash, kubectl's paths start with //
    check_fields(kind, host, port, username, cluster_url if kind == "kubernetes" else url, header)
    if kind == "ssh" and ssh_auth == "key" and "PRIVATE KEY-----" not in secret:
        raise HTTPException(400, "That secret is not a private key. Paste the whole key file, "
                                 "from -----BEGIN to -----END.")
    if kind == "kubernetes":
        check_k8s_token(secret)
    secret = secret.strip() + ("\n" if "PRIVATE KEY" in secret else "")
    common = {"name": name, "description": description, "ticket_requests_disabled": True,
              "ticket_require_approval": False, "require_approval": bool(approval)}

    if kind == "ssh":
        kv_put(name, {"secret": secret})
        if ssh_auth == "key":
            key = wgreq("POST", "/ssh/own-keys/reference",
                        json={"label": f"svc-{name}", "reference": ref(name, "secret"), "is_default": False})
            auth_opt = {"kind": "PublicKey", "key_id": key["id"]}
        else:
            auth_opt = {"kind": "Password", "password": ref(name, "secret")}
        t = wgreq("POST", "/targets", json={**common, "options": {
            "kind": "Ssh", "host": host, "port": int(port or 22), "username": username,
            "allow_insecure_algos": False, "auth": auth_opt}})
        try:
            return trust_page(t)
        except HTTPException as e:
            # Don't keep a service that never connected: saving the corrected form would
            # otherwise fail with "a service with that name exists".
            remove_target(t, forget_host=False)
            raise HTTPException(e.status_code, e.detail + " Nothing was saved; correct the form and save again.")

    if kind == "postgres":
        kv_put(name, {"secret": secret})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "Postgres", "host": host, "port": int(port or 5432), "username": username,
            "auth": {"kind": "Password", "password": ref(name, "secret")},
            "tls": {"mode": tls, "verify": tls == "Required"},
            "protocol_version": "3.0", "default_database_name": database or None}})
    elif kind == "http":
        # Warpgate does not resolve secret:// inside HTTP headers, so the value is copied
        # into Warpgate's own database too (backend network only). OpenBao stays the record.
        kv_put(name, {"secret": secret, "header": header, "prefix": header_prefix})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "Http", "url": url, "tls": {"mode": "Required" if url.startswith("https") else "Disabled",
                                                 "verify": url.startswith("https")},
            "headers": {header: header_prefix + secret}}})
    elif kind == "mysql":
        kv_put(name, {"secret": secret})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "MySql", "host": host, "port": int(port or 3306), "username": username,
            "auth": {"kind": "Password", "password": ref(name, "secret")},
            "tls": {"mode": tls, "verify": tls == "Required"},
            "default_database_name": database or None}})
    elif kind == "kubernetes":
        # Warpgate 0.32 has no field for the cluster's CA certificate, so a cluster with its
        # own CA can only be reached without verifying its certificate.
        kv_put(name, {"secret": secret})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "Kubernetes", "cluster_url": cluster_url,
            "tls": {"mode": "Required", "verify": k8s_tls != "noverify"},
            "auth": {"kind": "Token", "token": ref(name, "secret")},
            # Drop Impersonate-* headers from the agent, so it can't act as another user.
            "impersonation": "Off"}})
    elif kind == "github":
        # Like HTTP API, the token is also copied into Warpgate's database (see the README).
        gh_url = gh_url.strip()
        if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?/?", gh_url):
            raise HTTPException(400, "Enter the GitHub address as https:// and a host name, for example https://github.com.")
        if not secret or re.search(r"\s", secret):
            raise HTTPException(400, "Paste the GitHub token, without spaces.")
        kv_put(name, {"secret": secret, "kind": "github", "url": gh_url})
        git_opt, api_opt = github_targets(gh_url, secret)
        t = wgreq("POST", "/targets", json={**common, "options": git_opt})
        try:
            wgreq("POST", "/targets", json={**common, "name": name + GITHUB_API, "options": api_opt})
        except HTTPException:
            remove_target(t)
            raise
    else:
        raise HTTPException(400, "unknown type")
    return RedirectResponse(after_add(name), 303)


@app.post("/trust/{name}")
def trust(request: Request, name: str, csrf: str = Form(...), key_type: str = Form(...), key_b64: str = Form(...)):
    check_csrf(request, csrf)
    o = target_by_name(name)["options"]
    for kh in known_hosts(o["host"], o["port"]):  # replace, never accumulate, trusted keys
        wgreq("DELETE", f"/ssh/known-hosts/{kh['id']}", ok=(200, 204, 404))
    wgreq("POST", "/ssh/known-hosts", json={"host": o["host"], "port": o["port"], "key_type": key_type, "key_base64": key_b64})
    return RedirectResponse("/", 303)


@app.get("/hostkey/{name}")
def hostkey(name: str):
    t = target_by_name(name)
    if t["options"]["kind"] != "Ssh":
        raise HTTPException(400, "not an SSH service")
    return trust_page(t)


def known_hosts(host, port):
    return [kh for kh in (wgreq("GET", "/ssh/known-hosts") or []) if kh["host"] == host and kh["port"] == port]


def explain_unreachable(o, detail):
    where, d = f"{o['host']}:{o['port']}", detail.lower()
    try_it = f"Check that `ssh -p {o['port']} {o['username']}@{o['host']}` works from your own terminal."
    if "timed out" in d:
        return (f"No answer from {where} within 30 seconds. Check the address and port, and that this "
                f"machine can reach that network (is a VPN needed?). {try_it}")
    if "lookup address" in d or "name resolution" in d or "not known" in d:
        return f"The name {o['host']} does not resolve from this machine. Check the spelling, or use the IP address."
    if "refused" in d:
        return f"{o['host']} refused the connection on port {o['port']}. Check the port. {try_it}"
    return f"Could not reach {where} to read its host key: {detail}"


def remove_target(t, forget_host=True):
    for tk in tickets():
        if tk["target_id"] == t["id"]:
            wgreq("DELETE", f"/tickets/{tk['id']}", ok=(204, 404))
    wgreq("DELETE", f"/targets/{t['id']}", ok=(200, 204, 404))
    o = t["options"]
    if o["kind"] == "Ssh":
        if forget_host:
            for kh in known_hosts(o["host"], o["port"]):
                wgreq("DELETE", f"/ssh/known-hosts/{kh['id']}", ok=(200, 204, 404))
        if o["auth"].get("kind") == "PublicKey" and o["auth"].get("key_id"):
            wgreq("DELETE", f"/ssh/own-keys/{o['auth']['key_id']}", ok=(200, 204, 404, 409))
    for api in [a for a in wgreq("GET", "/targets") or [] if a["name"] == t["name"] + GITHUB_API]:
        remove_target(api)   # the API half of a GitHub service
    kv_delete(t["name"])


def trust_page(t, **extra):
    o = t["options"]
    try:
        k = wgreq("POST", "/ssh/check-host-key", json={"target_id": t["id"]}, timeout=HOST_KEY_SECONDS)
    except HTTPException as e:
        raise HTTPException(502, explain_unreachable(o, str(e.detail)))
    kt, kb = k["remote_key_type"], k["remote_key_base64"]
    pinned = [fingerprint(kh["key_base64"]) for kh in known_hosts(o["host"], o["port"]) if kh["key_type"] == kt]
    return page("trust", name=t["name"], host=o["host"], port=o["port"], key_type=kt, key_b64=kb,
                fp=fingerprint(kb), pinned=pinned[0] if pinned else None,
                short=kt.replace("ssh-", "").split("-")[0], **extra)


@app.post("/delete/{name}")
def delete(request: Request, name: str, csrf: str = Form(...)):
    check_csrf(request, csrf)
    remove_target(target_by_name(name))
    return RedirectResponse("/", 303)


@app.get("/rotate/{name}")
def rotate_form(name: str):
    o = target_by_name(name)["options"]
    mode = "other"
    if o["kind"] == "Ssh":
        mode = "key" if o["auth"].get("kind") == "PublicKey" else "password"
    if o["kind"] == "Kubernetes":
        mode = "token"
    return page("rotate", name=name, mode=mode)


@app.post("/rotate/{name}")
def rotate(request: Request, name: str, csrf: str = Form(...), secret: str = Form(...)):
    check_csrf(request, csrf)
    t = target_by_name(name)
    secret = secret.strip() + ("\n" if "PRIVATE KEY" in secret else "")
    if t["options"]["kind"] == "Kubernetes":
        check_k8s_token(secret)
    api = [a for a in wgreq("GET", "/targets") or [] if a["name"] == name + GITHUB_API]
    if api:   # GitHub: both targets carry the token
        cur = baoreq("GET", f"/{KV}/data/{PREFIX}/{name}")["data"]["data"]
        kv_put(name, {**cur, "secret": secret})
        for target, opt in zip((t, api[0]), github_targets(cur["url"], secret)):
            req = to_request(target)
            req["options"]["headers"] = opt["headers"]
            wgreq("PUT", f"/targets/{target['id']}", json=req)
        return RedirectResponse("/", 303)
    if t["options"]["kind"] == "Http":
        cur = baoreq("GET", f"/{KV}/data/{PREFIX}/{name}")["data"]["data"]
        kv_put(name, {**cur, "secret": secret})
        req = to_request(t)
        req["options"]["headers"][cur["header"]] = cur.get("prefix", "") + secret
        wgreq("PUT", f"/targets/{t['id']}", json=req)
    else:
        kv_put(name, {"secret": secret})
    return RedirectResponse("/", 303)


@app.get("/sessions")
def sessions():
    return page("sessions", tickets=tickets())


@app.post("/revoke/{ticket_id}")
def revoke(request: Request, ticket_id: str, csrf: str = Form(...)):
    check_csrf(request, csrf)
    wgreq("DELETE", f"/tickets/{ticket_id}", ok=(204, 404))
    return RedirectResponse("/sessions", 303)


@app.post("/revoke-all")
def revoke_all(request: Request, csrf: str = Form(...)):
    check_csrf(request, csrf)
    for tk in tickets():
        wgreq("DELETE", f"/tickets/{tk['id']}", ok=(204, 404))
    return RedirectResponse("/sessions", 303)


# ---------------------------------------------------------------- shared rules
def check_fields(kind, host, port, username, url, header):
    """The server-side rules for the fields of a service, shared by Add and Edit."""
    if kind in ("ssh", "postgres", "mysql"):
        if not re.fullmatch(r"[A-Za-z0-9.:_-]+", host):
            raise HTTPException(400, "Enter the host as a name or IP address, without a scheme, port or path.")
        if port and not (port.isdigit() and 1 <= int(port) <= 65535):
            raise HTTPException(400, "The port must be a number from 1 to 65535.")
        if not username or re.search(r"\s", username):
            raise HTTPException(400, "Enter the username on the target, without spaces.")
    if kind == "http":
        if not re.match(r"https?://[^/\s]+", url):
            raise HTTPException(400, "The base URL must start with https:// or http://.")
        if not re.fullmatch(r"[A-Za-z0-9-]+", header):
            raise HTTPException(400, "The header name may contain only letters, digits and dashes.")
    if kind == "kubernetes":   # url is the cluster URL
        if not re.match(r"https://[^/\s]+", url) or re.search(r"\s", url):
            raise HTTPException(400, "The cluster URL must start with https://, as in the server: line of a kubeconfig.")


# ---------------------------------------------------------------- edit a service
# One block per service type, keyed by the kind Warpgate reports. A new type adds an entry to
# FORM_KIND (its name in check_fields), EDITORS (how its saved options change), EDIT_VALUES
# (what the form shows) and TESTS (how it is tested, below).
FORM_KIND = {"Ssh": "ssh", "Postgres": "postgres", "Http": "http", "MySql": "mysql", "Kubernetes": "kubernetes"}
KIND_LABEL = {"Ssh": "SSH server", "Postgres": "PostgreSQL", "Http": "HTTP API", "MySql": "MySQL / MariaDB",
              "Kubernetes": "Kubernetes"}
DEFAULT_PORT = {"Ssh": 22, "Postgres": 5432, "MySql": 3306}


def bao_data(name):
    return baoreq("GET", f"/{KV}/data/{PREFIX}/{name}")["data"]["data"]


def values_ssh(t):
    o = t["options"]
    return {"host": o["host"], "port": o["port"], "username": o["username"]}


def values_postgres(t):
    o = t["options"]
    return {**values_ssh(t), "database": o.get("default_database_name") or "",
            "tls": o.get("tls", {}).get("mode", "Required")}


def values_http(t):
    cur = bao_data(t["name"])   # the header name and prefix, never the token
    return {"url": t["options"]["url"], "header": cur.get("header", "Authorization"),
            "prefix": cur.get("prefix", "")}


def values_kubernetes(t):
    o = t["options"]
    return {"cluster_url": o["cluster_url"],
            "k8s_tls": "verify" if o.get("tls", {}).get("verify", True) else "noverify"}


# MySQL has the same fields as PostgreSQL: host, port, user, database and TLS mode.
EDIT_VALUES = {"Ssh": values_ssh, "Postgres": values_postgres, "Http": values_http,
               "MySql": values_postgres, "Kubernetes": values_kubernetes}


def edit_ssh(t, req, f):
    o = req["options"]
    old = (o["host"], o["port"])
    o.update(host=f["host"], port=f["port"], username=f["username"])
    wgreq("PUT", f"/targets/{t['id']}", json=req)
    if old == (f["host"], f["port"]):
        return None
    # The pinned key belonged to the old address. Keep it only while another service uses it.
    if not any(x["id"] != t["id"] and x["options"]["kind"] == "Ssh"
               and (x["options"]["host"], x["options"]["port"]) == old for x in wgreq("GET", "/targets") or []):
        for kh in known_hosts(*old):
            wgreq("DELETE", f"/ssh/known-hosts/{kh['id']}", ok=(200, 204, 404))
    t = target_by_name(t["name"])
    try:
        return trust_page(t, editing=True)
    except HTTPException as e:
        raise HTTPException(e.status_code, "The changes are saved. " + e.detail +
                            " The new server's host key is not trusted yet; use Host key on the Services page once it answers.")


def edit_postgres(t, req, f):
    o = req["options"]
    o.update(host=f["host"], port=f["port"], username=f["username"],
             tls={**o.get("tls", {}), "mode": f["tls"], "verify": f["tls"] == "Required"})
    if f["database"]:
        o["default_database_name"] = f["database"]
    else:
        o.pop("default_database_name", None)
    wgreq("PUT", f"/targets/{t['id']}", json=req)


def edit_http(t, req, f):
    # The header value (prefix + token) is also stored in Warpgate. Rebuild it from the token
    # kept in OpenBao, and put the old header back in OpenBao if Warpgate refuses the change.
    cur = bao_data(t["name"])
    o = req["options"]
    headers = {k: v for k, v in o["headers"].items() if k != cur.get("header")}
    headers[f["header"]] = f["prefix"] + cur["secret"]
    o.update(url=f["url"], headers=headers,
             tls={**o.get("tls", {}), "mode": "Required" if f["url"].startswith("https") else "Disabled",
                  "verify": f["url"].startswith("https")})
    kv_put(t["name"], {**cur, "header": f["header"], "prefix": f["prefix"]})
    try:
        wgreq("PUT", f"/targets/{t['id']}", json=req)
    except Exception:
        kv_put(t["name"], cur)
        raise


def edit_kubernetes(t, req, f):
    # The token stays a secret:// reference, and impersonation stays off: neither is in the form.
    o = req["options"]
    o.update(cluster_url=f["url"], tls={**o.get("tls", {}), "mode": "Required", "verify": f["k8s_tls"] != "noverify"},
             impersonation="Off")
    wgreq("PUT", f"/targets/{t['id']}", json=req)


EDITORS = {"Ssh": edit_ssh, "Postgres": edit_postgres, "Http": edit_http,
           "MySql": edit_postgres, "Kubernetes": edit_kubernetes}


def github_api_target(name):
    """The API half of a GitHub service, or None for any other service."""
    for t in wgreq("GET", "/targets") or []:
        if t["name"] == name + GITHUB_API:
            return t
    return None


def no_github_edit(name):
    if github_api_target(name):
        raise HTTPException(400, "A GitHub service has only an address and a token. Change the token with "
                                 "Change secret. To change the address, delete the service and add it again.")


@app.get("/edit/{name}")
def edit_form(name: str):
    no_github_edit(name)
    t = target_by_name(name)
    kind = t["options"]["kind"]
    if kind not in EDITORS:
        raise HTTPException(400, "this type of service cannot be edited here")
    v = {"description": t.get("description", ""), "approval": t["require_approval"], **EDIT_VALUES[kind](t)}
    return page("edit", name=name, kind=kind, label=KIND_LABEL[kind], v=v)


@app.post("/edit/{name}")
def edit(request: Request, name: str, csrf: str = Form(...), description: str = Form(""),
         host: str = Form(""), port: str = Form(""), username: str = Form(""), database: str = Form(""),
         tls: str = Form("Required"), url: str = Form(""), header: str = Form("Authorization"),
         header_prefix: str = Form(""), approval: str = Form(None), cluster_url: str = Form(""),
         k8s_tls: str = Form("verify")):
    no_github_edit(name)
    check_csrf(request, csrf)
    t = target_by_name(name)
    kind = t["options"]["kind"]
    if kind not in EDITORS:
        raise HTTPException(400, "this type of service cannot be edited here")
    host, username, url, header = host.strip(), username.strip(), url.strip(), header.strip()
    if kind == "Kubernetes":
        url = cluster_url.strip().rstrip("/")
    check_fields(FORM_KIND[kind], host, port, username, url, header)
    if tls not in ("Required", "Preferred", "Disabled"):
        raise HTTPException(400, "Choose a TLS mode from the list.")
    req = to_request(t)
    req["description"], req["require_approval"] = description, bool(approval)
    f = {"host": host, "port": int(port or DEFAULT_PORT.get(kind, 0)), "username": username,
         "database": database.strip(), "tls": tls, "url": url, "header": header, "prefix": header_prefix,
         "k8s_tls": k8s_tls}
    return EDITORS[kind](t, req, f) or RedirectResponse("/", 303)


# ---------------------------------------------------------------- test a service
# The test goes the way the agent goes: a ticket that lives for a few minutes, a connection to
# Warpgate on the backend network, and Warpgate's own login to the target. The panel never gets
# a route to the target. Each test returns (ok, lines of plain text).
WG_HOST = urlparse(os.environ.get("WARPGATE_URL", "https://warpgate:8888")).hostname
WG_SSH_PORT, WG_PG_PORT, WG_MYSQL_PORT, WG_K8S_PORT = 2222, 55432, 33306, 8443
TEST_SECONDS, ADD_TEST_SECONDS = 25, 8
NOTICES = {}   # a one-line result for the Services page right after Add


class ProbeError(Exception):
    pass


@contextlib.contextmanager
def probe_ticket(t, single_use):
    expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"username": AGENT_USER, "target_name": t["name"], "expiry": expiry, "description": "panel test"}
    if single_use:
        body["number_of_uses"] = 1
    r = wgreq("POST", "/tickets", json=body)
    try:
        yield r["secret"]
    finally:
        wgreq("DELETE", f"/tickets/{r['ticket']['id']}", ok=(200, 204, 404))


def pg_recv(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise ProbeError("Warpgate closed the connection.")
        buf += d
    return buf


def pg_message(sock):
    head = pg_recv(sock, 5)
    return head[:1], pg_recv(sock, struct.unpack("!i", head[1:])[0] - 4)


def pg_error_text(body):
    fields = {p[:1]: p[1:].decode(errors="replace") for p in body.split(b"\0") if p}
    return fields.get(b"M", "unknown error")


def pg_select_one(ticket, database, timeout):
    """Log in through Warpgate's PostgreSQL listener with a ticket and run `select 1`."""
    try:
        raw = socket.create_connection((WG_HOST, WG_PG_PORT), timeout=timeout)
        raw.settimeout(timeout)
        raw.sendall(struct.pack("!ii", 8, 80877103))             # SSLRequest
        if raw.recv(1) == b"S":
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # Warpgate's own certificate, backend network
            sock = ctx.wrap_socket(raw, server_hostname=WG_HOST)
        else:
            sock = raw
        with sock:
            body = struct.pack("!i", 196608) + f"user\0ticket-{ticket}\0database\0{database}\0\0".encode()
            sock.sendall(struct.pack("!i", len(body) + 4) + body)
            while True:
                kind, data = pg_message(sock)
                if kind == b"R" and data[:4] == b"\0\0\0\3":      # Warpgate asks for a password; the ticket is the login
                    sock.sendall(b"p" + struct.pack("!i", 11) + b"ticket\0")
                elif kind == b"R" and data[:4] != b"\0\0\0\0":
                    raise ProbeError("Warpgate asked for a login method this test does not support.")
                elif kind == b"E":
                    raise ProbeError(pg_error_text(data))
                elif kind == b"Z":
                    break
            sock.sendall(b"Q" + struct.pack("!i", 13) + b"select 1\0")
            value = None
            while True:
                kind, data = pg_message(sock)
                if kind == b"D":
                    value = data[6:]
                elif kind == b"E":
                    raise ProbeError(pg_error_text(data))
                elif kind == b"Z":
                    break
            sock.sendall(b"X" + struct.pack("!i", 4))
            return value == b"1"
    except socket.timeout:
        raise ProbeError("timeout")
    except (ConnectionError, ssl.SSLError, OSError) as e:
        raise ProbeError(str(e) or type(e).__name__)


def test_postgres(t, seconds):
    o = t["options"]
    where = f"{o['host']}:{o['port']}"
    with probe_ticket(t, True) as ticket:
        try:
            ok = pg_select_one(ticket, o.get("default_database_name") or "postgres", seconds)
        except ProbeError as e:
            if str(e) == "timeout":
                return False, [f"No answer within {seconds} seconds. Warpgate did not manage to log in to {where}. "
                               "Check the address and port, and that Glovebox can reach that network (is a VPN needed?)."
                               + (" This service needs your approval in Warpgate for every connection: approve the "
                                  "waiting connection there and test again." if t["require_approval"] else "")]
            return False, [f"Warpgate could not log in to the database at {where}. It reports only that the connection "
                           "to the target failed. Likely causes: the host name or port is wrong, the host cannot be "
                           "reached from Glovebox, or the user, password or database is wrong. "
                           "The exact reason is in the Warpgate log: glovebox logs warpgate."]
    if not ok:
        return False, [f"Warpgate logged in to {where}, but `select 1` did not return 1."]
    return True, [f"Warpgate logged in to the database at {where} as {o['username']} with the stored password "
                  "and `select 1` returned 1."]


def test_http(t, seconds):
    o = t["options"]
    with probe_ticket(t, False) as ticket:
        try:
            r = httpx.get(f"https://{WG_HOST}:8888/", headers={"X-Warpgate-Ticket": ticket},
                          verify=False, timeout=seconds, follow_redirects=False)
        except httpx.TimeoutException:
            return False, [f"No answer within {seconds} seconds from {o['url']}. Check the address, and that "
                           "Glovebox can reach that network (is a VPN needed?)."]
        except httpx.HTTPError as e:
            return False, ["The test could not talk to Warpgate: " + type(e).__name__ + "."]
    if r.status_code == 502 and r.text.startswith("Bad Gateway"):
        return False, [f"Warpgate could not reach {o['url']}. The name may not resolve, the port may be closed, "
                       "there may be a TLS problem (an expired or unknown certificate), or the host may not be "
                       "reachable from Glovebox. The exact reason is in the Warpgate log: glovebox logs warpgate."]
    if r.status_code in (401, 403):
        return False, [f"{o['url']} answered, so it was reached, but it refused the token (status {r.status_code}). "
                       "Check the token with Change secret, and the header name and prefix with Edit."]
    if r.status_code >= 500:
        return False, [f"{o['url']} answered with a server error (status {r.status_code}). It was reached, "
                       "so the address and the TLS settings are right."]
    note = " Many APIs answer 404 for their base URL; that is normal." if r.status_code == 404 else ""
    return True, [f"{o['url']} answered with status {r.status_code} through Warpgate, with the stored header added.{note}"]


def test_ssh(t, seconds):
    o = t["options"]
    where = f"{o['host']}:{o['port']}"
    try:
        k = wgreq("POST", "/ssh/check-host-key", json={"target_id": t["id"]}, timeout=HOST_KEY_SECONDS)
    except HTTPException as e:
        return False, [explain_unreachable(o, str(e.detail))]
    pinned = [kh for kh in known_hosts(o["host"], o["port"]) if kh["key_type"] == k["remote_key_type"]]
    if not pinned:
        return False, [f"{where} answered, but its host key is not trusted yet, so Warpgate would refuse the "
                       "connection. Use Host key on the Services page and compare the fingerprint."]
    if pinned[0]["key_base64"] != k["remote_key_base64"]:
        return False, [f"{where} answered with a different host key than the one you trusted. Open Host key "
                       "and compare the fingerprint before trusting it."]
    with probe_ticket(t, True) as ticket:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())   # Warpgate's own key, backend network
        try:
            c.connect(WG_HOST, port=WG_SSH_PORT, username="ticket-" + ticket, password="ticket",
                      look_for_keys=False, allow_agent=False, timeout=seconds, banner_timeout=seconds,
                      auth_timeout=seconds)
            _, out, _ = c.exec_command("true", timeout=seconds)
            code = out.channel.recv_exit_status()
        except TimeoutError:
            return False, [f"{where} answered, but the login through Warpgate did not finish within {seconds} seconds."]
        except paramiko.AuthenticationException:
            return False, [f"{where} answered and its host key is trusted, but Warpgate refused the ticket. "
                           "The service may have been changed while the test ran; test again."]
        except (paramiko.SSHException, EOFError, OSError) as e:
            return False, [f"{where} answered and its host key is trusted, but the login through Warpgate failed "
                           f"({type(e).__name__}). The exact reason is in the Warpgate log: glovebox logs warpgate."]
        finally:
            c.close()
    if code == -1:
        # Warpgate accepts the ticket first and then logs in to the server; if that fails the command never runs.
        return False, [f"Warpgate accepted the ticket, but could not log in to {where} as {o['username']}. "
                       "The password or key is probably wrong: use Change secret, or check the username with Edit. "
                       "The exact reason is in the Warpgate log: glovebox logs warpgate."]
    if code != 0:
        return False, [f"Warpgate logged in to {where} as {o['username']}, but the command `true` ended with status {code}."]
    return True, [f"The host key of {where} is trusted, and Warpgate logged in as {o['username']} "
                  "with the stored password or key and ran a command."]


def my_packet(sock):
    head = pg_recv(sock, 4)
    return head[3], pg_recv(sock, int.from_bytes(head[:3], "little"))


def my_send(sock, seq, payload):
    sock.sendall(len(payload).to_bytes(3, "little") + bytes([seq & 0xff]) + payload)


def my_error_text(body):
    # ERR packet: 0xff, a 2-byte code, "#" and a 5-character SQL state, then the message.
    msg = body[9:] if body[3:4] == b"#" else body[3:]
    return msg.decode(errors="replace")[:200] or "unknown error"


def my_auth(plugin, password, nonce):
    pw = password.encode()
    if plugin == b"mysql_native_password":
        h = hashlib.sha1(pw).digest()
        return bytes(a ^ b for a, b in zip(h, hashlib.sha1(nonce + hashlib.sha1(h).digest()).digest()))
    if plugin == b"caching_sha2_password":
        h = hashlib.sha256(pw).digest()
        return bytes(a ^ b for a, b in zip(h, hashlib.sha256(hashlib.sha256(h).digest() + nonce).digest()))
    if plugin == b"mysql_clear_password":
        return pw + b"\0"
    raise ProbeError(f"Warpgate asked for the login method {plugin.decode(errors='replace')}, which this test does not support.")


def my_select_one(ticket, database, timeout):
    """Log in through Warpgate's MySQL listener with a ticket, over TLS as Warpgate requires,
    and run `select 1`. The client side of the MySQL protocol, as far as this needs it."""
    caps = (0x1 | 0x200 | 0x800 | 0x2000 | 0x8000 | 0x80000   # long password, 4.1, SSL, transactions,
            | (0x8 if database else 0))                       # secure connection, plugin auth, [database]
    try:
        raw = socket.create_connection((WG_HOST, WG_MYSQL_PORT), timeout=timeout)
        raw.settimeout(timeout)
        seq, hello = my_packet(raw)
        if hello[:1] == b"\xff":
            raise ProbeError(my_error_text(hello))
        p = hello.index(b"\0", 1) + 1 + 4                    # protocol version, server version, thread id
        nonce = hello[p:p + 8]
        p += 8 + 1
        server_caps = int.from_bytes(hello[p:p + 2], "little") | int.from_bytes(hello[p + 5:p + 7], "little") << 16
        if not server_caps & 0x800:
            raise ProbeError("Warpgate did not offer TLS.")
        p += 2 + 1 + 2 + 2 + 1 + 10
        nonce += hello[p:p + 12]
        plugin = hello[p + 13:].split(b"\0")[0] or b"mysql_native_password"
        fixed = struct.pack("<IIB", caps, 1 << 24, 45) + bytes(23)   # 45: utf8mb4
        my_send(raw, seq + 1, fixed)                                  # SSLRequest
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # Warpgate's own certificate, backend network
        sock = ctx.wrap_socket(raw, server_hostname=WG_HOST)
        with sock:
            auth = my_auth(plugin, "ticket", nonce)   # the ticket is in the user name; the password is ignored
            body = (fixed + f"ticket-{ticket}".encode() + b"\0" + bytes([len(auth)]) + auth
                    + (database.encode() + b"\0" if database else b"") + plugin + b"\0")
            my_send(sock, seq + 2, body)
            while True:
                seq, data = my_packet(sock)
                if data[:1] == b"\x00":
                    break
                if data[:1] == b"\xff":
                    raise ProbeError(my_error_text(data))
                if data[:1] == b"\xfe":                                  # switch to another login method
                    plugin, _, rest = data[1:].partition(b"\0")
                    my_send(sock, seq + 1, my_auth(plugin, "ticket", rest.rstrip(b"\0")))
                elif data[:2] == b"\x01\x04":                            # caching_sha2: send the password itself
                    my_send(sock, seq + 1, b"ticket\0")
                elif data[:1] != b"\x01":
                    raise ProbeError("Warpgate sent a login answer this test does not understand.")
            my_send(sock, 0, b"\x03select 1")
            value, eofs = None, 0
            while eofs < 2:   # column count, column definitions, EOF, rows, EOF
                _, data = my_packet(sock)
                if data[:1] == b"\xff":
                    raise ProbeError(my_error_text(data))
                if data[:1] == b"\xfe" and len(data) < 9:
                    eofs += 1
                elif eofs == 1 and value is None:
                    value = data[1:1 + data[0]]
            my_send(sock, 0, b"\x01")                                 # COM_QUIT
            return value == b"1"
    except socket.timeout:
        raise ProbeError("timeout")
    except (ConnectionError, ssl.SSLError, OSError, ValueError, IndexError) as e:
        raise ProbeError(str(e) or type(e).__name__)


def test_mysql(t, seconds):
    o = t["options"]
    where = f"{o['host']}:{o['port']}"
    with probe_ticket(t, True) as ticket:
        try:
            ok = my_select_one(ticket, o.get("default_database_name") or "", seconds)
        except ProbeError as e:
            if str(e) == "timeout":
                return False, [f"No answer within {seconds} seconds. Warpgate did not manage to log in to {where}. "
                               "Check the address and port, and that Glovebox can reach that network (is a VPN needed?)."
                               + (" This service needs your approval in Warpgate for every connection: approve the "
                                  "waiting connection there and test again." if t["require_approval"] else "")]
            return False, [f"Warpgate could not log in to the database at {where}. It reports only \"{e}\", "
                           "for any failure on the way to the target. Likely causes: the host name or port is wrong, "
                           "the host cannot be reached from Glovebox, the TLS mode does not match the server, or the "
                           "user, password or database is wrong. "
                           "The exact reason is in the Warpgate log: glovebox logs warpgate."]
    if not ok:
        return False, [f"Warpgate logged in to {where}, but `select 1` did not return 1."]
    return True, [f"Warpgate logged in to the database at {where} as {o['username']} with the stored password "
                  "and `select 1` returned 1."]


def test_kubernetes(t, seconds):
    """GET /api with the ticket as the bearer token, the way kubectl does in the sandbox.
    Unlike /version, /api needs a login on most clusters, so it proves the token too."""
    o = t["options"]
    url = o["cluster_url"]
    with probe_ticket(t, False) as ticket:
        try:
            with httpx.Client(base_url=f"https://{WG_HOST}:{WG_K8S_PORT}", verify=False, timeout=seconds,
                              headers={"Authorization": f"Bearer ticket-{ticket}"}) as c:
                r = c.get("/api")
                version = c.get("/version") if r.status_code == 200 else None
        except httpx.TimeoutException:
            return False, [f"No answer within {seconds} seconds from {url}. Check the address, and that "
                           "Glovebox can reach that network (is a VPN needed?)."]
        except httpx.HTTPError as e:
            return False, ["The test could not talk to Warpgate: " + type(e).__name__ + "."]
    from_cluster = '"kind":"Status"' in r.text.replace(" ", "")   # the API server's own error format
    if r.status_code == 401 and from_cluster:
        return False, [f"{url} answered, so it was reached, but it refused the service account token "
                       "(status 401). Check the token with Change secret. After a change, Warpgate can use "
                       "the old token for up to 5 minutes."]
    if r.status_code == 403 and from_cluster:
        return False, [f"{url} accepted the token, but the account may not read /api (status 403). "
                       "Most clusters allow that to every account; check the account's roles."]
    if r.status_code == 401:
        return False, ["Warpgate refused the test's own ticket. The service may have been changed while the "
                       "test ran; test again."]
    if r.status_code >= 500 or r.status_code == 403:
        return False, [f"Warpgate could not get an answer from {url} (status {r.status_code}). The name may not "
                       "resolve, the port may be closed, the certificate may not be trusted (choose Do not verify "
                       "with Edit for a cluster with its own CA), or the host may not be reachable from Glovebox. "
                       "The exact reason is in the Warpgate log: glovebox logs warpgate."]
    if r.status_code != 200:
        return False, [f"{url} answered /api with status {r.status_code}, not as a Kubernetes API server would."]
    try:
        v = version.json().get("gitVersion", "") if version is not None and version.status_code == 200 else ""
    except ValueError:
        v = ""
    return True, [f"{url} accepted the stored service account token through Warpgate and answered /api"
                  + (f"; it runs Kubernetes {str(v)[:40]}." if v else ".")]


TESTS = {"Ssh": test_ssh, "Postgres": test_postgres, "Http": test_http, "MySql": test_mysql,
         "Kubernetes": test_kubernetes}


def test_github(api, seconds):
    """Ask the API who the token belongs to; that proves the address and the token together."""
    o = api["options"]
    with probe_ticket(api, False) as ticket:
        try:
            r = httpx.get(f"https://{WG_HOST}:8888/user", headers={"X-Warpgate-Ticket": ticket},
                          verify=False, timeout=seconds, follow_redirects=False)
        except httpx.TimeoutException:
            return False, [f"No answer within {seconds} seconds from {o['url']}."]
        except httpx.HTTPError as e:
            return False, ["The test could not talk to Warpgate: " + type(e).__name__ + "."]
    if r.status_code == 502 and r.text.startswith("Bad Gateway"):
        return False, [f"Warpgate could not reach {o['url']}. The exact reason is in the Warpgate log: "
                       "glovebox logs warpgate."]
    if r.status_code in (401, 403):
        return False, [f"{o['url']} was reached, but it refused the token (status {r.status_code}). "
                       "Paste a valid token with Change secret."]
    if r.status_code != 200:
        return False, [f"{o['url']} answered with status {r.status_code}."]
    try:
        login = str(r.json().get("login", ""))[:60]
    except ValueError:
        login = ""
    return True, [f"{o['url']} accepted the token" + (f", which belongs to {login}." if login else ".")]


def run_test(t, seconds):
    try:
        api = github_api_target(t["name"])
        if api:
            return test_github(api, seconds)
        return TESTS[t["options"]["kind"]](t, seconds)
    except HTTPException as e:
        return False, [f"The test could not run: {str(e.detail)[:200]}"]


@app.post("/test/{name}")
def test_service(request: Request, name: str, csrf: str = Form(...)):
    check_csrf(request, csrf)
    t = target_by_name(name)
    if t["options"]["kind"] not in TESTS:
        raise HTTPException(400, "this type of service cannot be tested here")
    ok, lines = run_test(t, TEST_SECONDS)
    return page("result", name=name, ok=ok, lines=lines)


def after_add(name):
    """Right after Add: a short test that never blocks or undoes the save."""
    t = target_by_name(name)
    if t["options"]["kind"] in ("Postgres", "Http", "MySql", "Kubernetes"):
        try:
            ok, lines = run_test(t, ADD_TEST_SECONDS)
            text = f"{name} is saved. Test: {lines[0]}"
        except Exception:
            ok, text = False, f"{name} is saved. The test could not run; use Test on its row."
        NOTICES[name] = {"name": name, "ok": ok, "text": text}
    return "/?added=" + name


# ---------------------------------------------------------------- launcher API
@app.get("/api/services")
def api_services():
    return targets()


@app.post("/api/sessions")
async def api_create_session(request: Request):
    body = await request.json()
    ttl = max(5, min(int(body.get("ttl_minutes", 240)), 24 * 60))
    sid = "s-" + secrets.token_hex(4)
    expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by_name = {t["name"]: t for t in targets()}
    out = []
    for name in body.get("services", []):
        if name not in by_name:
            raise HTTPException(404, f"no service {name}")
        r = wgreq("POST", "/tickets", json={"username": AGENT_USER, "target_name": name,
                                           "expiry": expiry, "description": f"{sid} {body.get('label', '')}".strip()})
        t = by_name[name]
        out.append({"service": name, "kind": t["kind"], "db": t["db"], "description": t["description"],
                    "ticket_id": r["ticket"]["id"], "ticket": r["secret"]})
        if t["kind"] == "GitHub":   # a second ticket, for the API target
            r = wgreq("POST", "/tickets", json={"username": AGENT_USER, "target_name": name + GITHUB_API,
                                               "expiry": expiry, "description": f"{sid} {body.get('label', '')}".strip()})
            out[-1]["api_ticket"] = r["secret"]
    return JSONResponse({"session": sid, "expiry": expiry, "services": out})


@app.delete("/api/sessions/{sid}")
def api_end_session(sid: str):
    n = 0
    for tk in tickets():
        if tk["description"].split(" ")[0] == sid:
            wgreq("DELETE", f"/tickets/{tk['id']}", ok=(204, 404))
            n += 1
    return {"revoked": n}
