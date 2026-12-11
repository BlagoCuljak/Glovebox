"""agent-broker panel: one place to add/remove credentials and services.

Secrets go to OpenBao (kv/targets/<name>). Warpgate targets reference them with
secret://bao/kv/targets/<name>#<field>, so Warpgate fetches them per session and
the agent only ever holds short-lived Warpgate tickets.
"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

import httpx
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
    r = wg.request(method, path, **kw)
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
    return sorted(out, key=lambda x: x["name"])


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
<table><tr><th>Name</th><th>Type</th><th>Target</th><th>Approval</th><th></th></tr>
{% for t in targets %}<tr><td><b>{{t.name}}</b><div class="muted">{{t.description}}</div></td><td>{{t.kind}}</td><td><code>{{t.where}}</code></td>
<td>{{ "every connection" if t.approval else "no" }}</td>
<td><a href="/rotate/{{t.name}}">Change secret</a>{% if t.kind == "Ssh" %} · <a href="/hostkey/{{t.name}}">Host key</a>{% endif %}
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
<option value="ssh">SSH server</option><option value="postgres">PostgreSQL</option><option value="http">HTTP API</option>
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
{% if not pinned %}<form class="inline" method="post" action="/delete/{{name}}"><input type="hidden" name="csrf" value="{{csrf}}"><button class="danger">Cancel and delete</button></form>{% else %}<a href="/">Cancel</a>{% endif %}</div>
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

env = Environment(loader=DictLoader({"error": ERROR, "base": BASE, "index": INDEX, "add": ADD, "trust": TRUST,
                                     "rotate": ROTATE, "sessions": SESSIONS}),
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
def index():
    return page("index", targets=targets())


@app.get("/add")
def add_form():
    return page("add")


@app.post("/add")
def add(request: Request, csrf: str = Form(...), name: str = Form(...), kind: str = Form(...),
        secret: str = Form(...), description: str = Form(""), host: str = Form(""),
        port: str = Form(""), username: str = Form(""), ssh_auth: str = Form("password"),
        database: str = Form(""), tls: str = Form("Required"), url: str = Form(""),
        header: str = Form("Authorization"), header_prefix: str = Form(""),
        approval: str = Form(None), cluster_url: str = Form(""), k8s_tls: str = Form("verify")):
    check_csrf(request, csrf)
    if not NAME_RE.match(name):
        raise HTTPException(400, "name: lowercase letters, digits and dashes")
    if any(t["name"] == name for t in targets()):
        raise HTTPException(400, "a service with that name exists")
    host, username, url, header = host.strip(), username.strip(), url.strip(), header.strip()
    if kind in ("ssh", "postgres"):
        if not re.fullmatch(r"[A-Za-z0-9.:_-]+", host):
            raise HTTPException(400, "Enter the host as a name or IP address, without a scheme, port or path.")
        if port and not (port.isdigit() and 1 <= int(port) <= 65535):
            raise HTTPException(400, "The port must be a number from 1 to 65535.")
        if not username or re.search(r"\s", username):
            raise HTTPException(400, "Enter the username on the target, without spaces.")
    if kind == "ssh" and ssh_auth == "key" and "PRIVATE KEY-----" not in secret:
        raise HTTPException(400, "That secret is not a private key. Paste the whole key file, "
                                 "from -----BEGIN to -----END.")
    if kind == "http":
        if not re.match(r"https?://[^/\s]+", url):
            raise HTTPException(400, "The base URL must start with https:// or http://.")
        if not re.fullmatch(r"[A-Za-z0-9-]+", header):
            raise HTTPException(400, "The header name may contain only letters, digits and dashes.")
    if kind == "mysql":
        if not re.fullmatch(r"[A-Za-z0-9.:_-]+", host):
            raise HTTPException(400, "Enter the host as a name or IP address, without a scheme, port or path.")
        if port and not (port.isdigit() and 1 <= int(port) <= 65535):
            raise HTTPException(400, "The port must be a number from 1 to 65535.")
        if not username or re.search(r"\s", username):
            raise HTTPException(400, "Enter the username on the target, without spaces.")
    if kind == "kubernetes":
        cluster_url = cluster_url.strip()
        if not re.match(r"https://[^/\s]+", cluster_url) or re.search(r"\s", cluster_url):
            raise HTTPException(400, "The cluster URL must start with https://, as in the server: line of a kubeconfig.")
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

    if kind == "mysql":
        kv_put(name, {"secret": secret})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "MySql", "host": host, "port": int(port or 3306), "username": username,
            "auth": {"kind": "Password", "password": ref(name, "secret")},
            "tls": {"mode": tls, "verify": tls == "Required"},
            "default_database_name": database or None}})
        return RedirectResponse("/", 303)

    if kind == "kubernetes":
        # Warpgate 0.32 has no field for the cluster's CA certificate, so a cluster with its
        # own CA can only be reached without verifying its certificate.
        kv_put(name, {"secret": secret})
        wgreq("POST", "/targets", json={**common, "options": {
            "kind": "Kubernetes", "cluster_url": cluster_url,
            "tls": {"mode": "Required", "verify": k8s_tls != "noverify"},
            "auth": {"kind": "Token", "token": ref(name, "secret")},
            # Drop Impersonate-* headers from the agent, so it can't act as another user.
            "impersonation": "Off"}})
        return RedirectResponse("/", 303)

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
    else:
        raise HTTPException(400, "unknown type")
    return RedirectResponse("/", 303)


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
    kv_delete(t["name"])


def trust_page(t):
    o = t["options"]
    try:
        k = wgreq("POST", "/ssh/check-host-key", json={"target_id": t["id"]})
    except HTTPException as e:
        raise HTTPException(502, explain_unreachable(o, str(e.detail)))
    kt, kb = k["remote_key_type"], k["remote_key_base64"]
    pinned = [fingerprint(kh["key_base64"]) for kh in known_hosts(o["host"], o["port"]) if kh["key_type"] == kt]
    return page("trust", name=t["name"], host=o["host"], port=o["port"], key_type=kt, key_b64=kb,
                fp=fingerprint(kb), pinned=pinned[0] if pinned else None,
                short=kt.replace("ssh-", "").split("-")[0])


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
    return JSONResponse({"session": sid, "expiry": expiry, "services": out})


@app.delete("/api/sessions/{sid}")
def api_end_session(sid: str):
    n = 0
    for tk in tickets():
        if tk["description"].split(" ")[0] == sid:
            wgreq("DELETE", f"/tickets/{tk['id']}", ok=(204, 404))
            n += 1
    return {"revoked": n}
