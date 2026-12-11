#!/usr/bin/env python3
"""Browser test of the panel: what the forms tell you while you type, and the add / trust /
change secret / delete flow against the demo servers.

Needs a running glovebox with `glovebox demo` started, and Playwright:
    pip install playwright && playwright install chromium
Adds services named ui-* and removes them again. Exits non-zero if a check fails.
PANEL and PANEL_PASSWORD override the address and the password from .env.
"""
import os
import pathlib
import json
import re
import ssl
import sys
import urllib.request

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENV = dict(line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line)
PANEL = os.environ.get("PANEL") or "http://127.0.0.1:" + ENV.get("GLOVEBOX_PANEL_PORT", "8090")
PASSWORD = os.environ.get("PANEL_PASSWORD") or ENV["PANEL_PASSWORD"]
KEY = (ROOT / "demo/id_demo").read_text()
NAMES = ["ui-ssh", "ui-key", "ui-pg", "ui-api", "ui-gone", "ui-slow", "ui-http", "ui-deny", "ui-gh", "ui-my", "ui-k8s"]
WG_PORT = ENV.get("GLOVEBOX_WARPGATE_PORT", "8888")
failed = []


def wg_api(path):
    """Read Warpgate's admin API directly, to check what the panel stored there."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(f"https://127.0.0.1:{WG_PORT}/@warpgate/admin/api{path}",
                                 headers={"X-Warpgate-Token": ENV["WARPGATE_ADMIN_TOKEN"]})
    return json.load(urllib.request.urlopen(req, context=ctx))


def check(what, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'}  {what}" + (f"   [{detail}]" if detail and not ok else ""))
    if not ok:
        failed.append(what)


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(http_credentials={"username": "admin", "password": PASSWORD})
    pg = ctx.new_page()
    pg.set_default_timeout(15000)
    pg.on("dialog", lambda d: d.accept())
    js_errors = []
    pg.on("pageerror", lambda e: js_errors.append(str(e)))

    def csrf():
        pg.goto(PANEL + "/add")
        return pg.get_attribute("input[name=csrf]", "value")

    def cleanup():
        token = csrf()
        for n in NAMES:
            ctx.request.post(f"{PANEL}/delete/{n}", form={"csrf": token}, headers={"Origin": PANEL})

    def hint(field):
        return pg.locator(f"[name={field}] + .hint").inner_text().strip()

    def valid(field):
        return pg.eval_on_selector(f"[name={field}]", "e => e.validity.valid")

    def typed(field, value, expect, what):
        """Type a value; expect a hint containing `expect`, or no hint when expect is None."""
        pg.fill(f"[name={field}]", value)
        h = hint(field)
        if expect is None:
            check(what, h == "" and valid(field), h)
        else:
            check(what, expect in h and not valid(field), h or "no hint")

    def services():
        pg.goto(PANEL + "/")
        return pg.locator("td b").all_inner_texts()

    def add(name, kind, secret, **fields):
        pg.goto(PANEL + "/add")
        pg.select_option("[name=kind]", kind)
        pg.fill("[name=name]", name)
        for k, v in fields.items():
            if k in ("ssh_auth", "tls", "k8s_tls"):
                pg.select_option(f"[name={k}]", v)
            else:
                pg.fill(f"[name={k}]", v)
        pg.fill("[name=secret]", secret)
        pg.click("button.primary")
        pg.wait_for_load_state()

    cleanup()

    print("-- the Add form says what is wrong while you type")
    pg.goto(PANEL + "/add")
    check("nothing is flagged before you type", pg.locator(".hint").all_inner_texts().count("") ==
          pg.locator(".hint").count() and pg.locator(".hint").count() >= 6)
    typed("name", "Prod DB", "Not allowed: P, space, D, B", "name: capitals and spaces")
    typed("name", "prod_db", "Not allowed: _", "name: underscore")
    typed("name", "-prod", "Start with a letter or digit", "name: leading dash")
    typed("name", "prod-db", None, "name: prod-db is accepted")
    typed("host", "http://example.com", "without http://", "host: scheme")
    typed("host", "example.com:22", "Port field", "host: port in the host")
    typed("host", "my host", "Not allowed in a host name: space", "host: space")
    typed("host", "10.0.0.5", None, "host: IP address is accepted")
    typed("port", "70000", "1 to 65535", "port: out of range")
    typed("port", "ssh", "1 to 65535", "port: not a number")
    typed("port", "2222", None, "port: 2222 is accepted")
    typed("username", "de ploy", "cannot contain spaces", "username: space")
    typed("username", "deploy", None, "username: deploy is accepted")
    typed("secret", KEY, "Choose \"Private key\"", "secret: a key pasted as a password")
    pg.select_option("[name=ssh_auth]", "key")
    check("secret: accepted once Private key is chosen", hint("secret") == "" and valid("secret"), hint("secret"))
    typed("secret", "hunter2", "not a private key", "secret: a password pasted as a key")
    typed("secret", KEY.split("-----END")[0], "cut off", "secret: key without its END line")
    pg.select_option("[name=kind]", "http")
    check("HTTP API: hidden host and username no longer block", valid("host") and valid("username"))
    typed("url", "api.example.com", "Start with https://", "url: no scheme")
    typed("url", "https://api.example.com", None, "url: https URL is accepted")
    typed("header", "X Api:Key", "Not allowed in a header name", "header: space and colon")
    pg.select_option("[name=kind]", "github")
    check("GitHub: hidden host, username, URL and header no longer block",
          all(valid(f) for f in ("host", "username", "url", "header")))
    check("GitHub: address defaults to https://github.com", pg.input_value("[name=gh_url]") == "https://github.com")
    check("GitHub: the token field says the agent gets what the token allows",
          "can do everything this token allows" in pg.inner_text("#f-github")
          and "fine-grained token" in pg.inner_text("#f-github"), pg.inner_text("#f-github"))
    typed("gh_url", "github.com", "Enter only https://", "GitHub address: no scheme")
    typed("gh_url", "https://github.com/owner/repo", "Enter only https://", "GitHub address: a repository path")
    typed("gh_url", "https://github.com", None, "GitHub address: https://github.com is accepted")
    pg.select_option("[name=kind]", "ssh")
    check("SSH again: the GitHub fields are hidden", not pg.is_visible("[name=gh_url]"))
    pg.select_option("[name=kind]", "mysql")
    check("MySQL: port 3306 is suggested and the database field shows",
          pg.get_attribute("[name=port]", "placeholder") == "3306" and pg.is_visible("[name=database]"))
    typed("host", "mysql://db.example.com", "without mysql://", "MySQL host: scheme")
    typed("host", "db.example.com", None, "MySQL host: accepted")
    pg.select_option("[name=kind]", "kubernetes")
    check("Kubernetes: hidden host and username no longer block",
          not pg.is_visible("[name=host]") and valid("host") and valid("username"))
    typed("cluster_url", "k8s.example.com:6443", "Start with https://", "cluster URL: no scheme")
    typed("cluster_url", "http://k8s.example.com", "Start with https://", "cluster URL: http")
    typed("cluster_url", "https://k8s.example.com:6443", None, "cluster URL: accepted")
    typed("secret", "Bearer abc.def", 'without "Bearer "', "token: with Bearer in front")
    typed("secret", "apiVersion: v1\nkind: Config\n", "kubeconfig", "token: a whole kubeconfig")
    typed("secret", "abc def", "cannot contain spaces", "token: with a space")
    typed("secret", KEY, "private key", "token: a private key")
    typed("secret", "eyJhbGciOi.abc.def", None, "token: accepted")

    pg.goto(PANEL + "/add")
    pg.click("button.primary")
    check("Save on an empty form stays on the form and says Required",
          pg.url.endswith("/add") and hint("name") == "Required.", hint("name"))
    pg.fill("[name=name]", "Bad Name")
    pg.fill("[name=host]", "demo-ssh")
    pg.fill("[name=username]", "demo")
    pg.fill("[name=secret]", "x")
    pg.click("button.primary")
    check("Save with a bad name sends nothing", pg.url.endswith("/add") and pg.locator("form.card").count() == 1)

    print("-- a server that cannot be reached")
    add("ui-gone", "ssh", "demo-ssh-S3cret", host="demo-ssh", port="1", username="demo")
    body = pg.inner_text("body")
    check("wrong port: a page explains it, not raw JSON", "That didn't work" in body and "{\"detail\"" not in body, body[:200])
    check("wrong port: the message names the port", "port 1" in body or "demo-ssh:1" in body, body[:300])
    check("wrong port: nothing was saved", "Nothing was saved" in body and "ui-gone" not in services())
    add("ui-gone", "ssh", "demo-ssh-S3cret", host="no-such-host.invalid", username="demo")
    body = pg.inner_text("body")
    check("unknown host name: plain message", "does not resolve" in body, body[:300])
    pg.set_default_timeout(60000)
    add("ui-slow", "ssh", "x", host="192.0.2.1", username="root")   # TEST-NET-1, never answers
    body = pg.inner_text("body")
    pg.set_default_timeout(15000)
    check("no answer: plain message with what to check",
          "No answer from 192.0.2.1:22 within 30 seconds" in body and "ssh -p 22 root@192.0.2.1" in body, body[:300])
    check("no answer: nothing was saved, the name is free again", "ui-slow" not in services())

    print("-- add, trust, change secret, delete")
    add("ui-ssh", "ssh", "demo-ssh-S3cret", host="demo-ssh", port="2222", username="demo")
    check("SSH: asks to trust the host key", "Trust host key for ui-ssh" in pg.inner_text("body")
          and "SHA256:" in pg.inner_text("body"), pg.inner_text("body")[:200])
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("SSH: listed after trusting", "ui-ssh" in services())
    add("ui-ssh", "ssh", "x", host="demo-ssh", port="2222", username="demo")
    check("duplicate name: plain message", "already exists" in pg.inner_text("body"), pg.inner_text("body")[:200])

    add("ui-key", "ssh", KEY, host="demo-ssh-key", port="2222", username="deploy", ssh_auth="key")
    check("SSH key: asks to trust the host key", "Trust host key for ui-key" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    pg.click("button.primary")
    pg.wait_for_load_state()
    add("ui-pg", "postgres", "demo-pg-S3cret", host="demo-pg", port="5432", username="app",
        database="app", tls="Disabled")
    check("PostgreSQL add: the Services page shows a one-line test result",
          "ui-pg is saved. Test: Warpgate logged in to the database at demo-pg:5432" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    add("ui-api", "http", "token-123", url="https://example.com")
    add("ui-gh", "github", "fake-token-123", gh_url="http://demo-github")
    listed = services()
    check("key, PostgreSQL, HTTP and GitHub services are listed", {"ui-key", "ui-pg", "ui-api", "ui-gh"} <= set(listed), str(listed))
    kinds = {s["name"]: s["kind"] for s in ctx.request.get(PANEL + "/api/services").json()}
    check("GitHub: one service of type GitHub, its API half is not listed apart",
          kinds.get("ui-gh") == "GitHub" and not any(n.startswith("ui-gh.") for n in kinds), str(kinds))
    pg.goto(PANEL + "/rotate/ui-gh")
    pg.fill("[name=secret]", "fake-token-456")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("GitHub: change secret saved", pg.url.rstrip("/") == PANEL and "ui-gh" in pg.inner_text("body"), pg.url)
    add("ui-my", "mysql", "demo-mysql-S3cret", host="demo-mysql", port="3306", username="app",
        database="app", tls="Disabled")
    check("MySQL add: the Services page shows a one-line test result",
          "ui-my is saved. Test: Warpgate logged in to the database at demo-mysql:3306" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    add("ui-k8s", "kubernetes", "demo-k8s-S3cret", cluster_url="https://demo-k8s:6443", k8s_tls="noverify")
    check("Kubernetes add: the Services page shows a one-line test result",
          "ui-k8s is saved. Test: https://demo-k8s:6443 accepted the stored service account token" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    rows = pg.inner_text("table")
    check("MySQL and Kubernetes services are listed with their targets",
          "app@demo-mysql:3306" in rows and "https://demo-k8s:6443" in rows, rows[-300:])

    pg.goto(PANEL + "/rotate/ui-ssh")
    check("change secret: asks for a password", "New password" in pg.inner_text("body"))
    typed("secret", KEY, "This is a private key", "change secret: key where a password belongs")
    pg.goto(PANEL + "/rotate/ui-key")
    typed("secret", "hunter2", "not a private key", "change secret: password where a key belongs")
    pg.fill("[name=secret]", KEY)
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("change secret: saved", pg.url.rstrip("/") == PANEL and "ui-key" in pg.inner_text("body"), pg.url)
    pg.goto(PANEL + "/rotate/ui-k8s")
    check("change secret: asks for a service account token", "New service account token" in pg.inner_text("body"))
    typed("secret", "Bearer abc", 'without "Bearer "', "change secret: Bearer in front of a token")
    pg.fill("[name=secret]", "demo-k8s-S3cret")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("change secret: Kubernetes token saved", pg.url.rstrip("/") == PANEL, pg.url)

    print("-- edit a service")
    # An HTTP service that Warpgate can reach on the backend network: OpenBao root answers
    # 404, and the panel itself answers 401 to a token it does not know.
    add("ui-http", "http", "token-http", url="http://openbao:8200", header="X-Test-Token", header_prefix="")
    check("HTTP add: the page shows a one-line test result",
          "ui-http is saved. Test: http://openbao:8200 answered with status 404" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    add("ui-deny", "http", "token-deny", url="http://panel:8090")
    check("HTTP add, token refused: the line says so",
          "ui-deny is saved." in pg.inner_text("body") and "refused the token (status 401)" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    pg.goto(PANEL + "/")
    check("each row has Edit and Test",
          pg.locator("a[href='/edit/ui-pg']").count() == 1 and pg.locator("form[action='/test/ui-pg'] button").count() == 1)

    def field(name):
        return pg.input_value(f"[name={name}]")

    pg.goto(PANEL + "/edit/ui-pg")
    src = pg.content()
    check("edit PostgreSQL: fields are pre-filled",
          (field("host"), field("port"), field("username"), field("database"), field("tls"))
          == ("demo-pg", "5432", "app", "app", "Disabled"),
          str((field("host"), field("port"), field("username"), field("database"), field("tls"))))
    check("edit: the secret is not in the page source and there is no secret field",
          "demo-pg-S3cret" not in src and "[name=secret]" not in src and pg.locator("[name=secret]").count() == 0)
    check("edit: links to Change secret", pg.locator("a[href='/rotate/ui-pg']").count() == 1)
    check("edit: the name cannot be changed", pg.locator("[name=name]").count() == 0 and pg.locator("[name=kind]").count() == 0)
    typed("host", "http://example.com", "without http://", "edit: host with a scheme is flagged")
    typed("host", "my host", "Not allowed in a host name: space", "edit: host with a space is flagged")
    typed("port", "70000", "1 to 65535", "edit: port out of range is flagged")
    typed("username", "ap p", "cannot contain spaces", "edit: username with a space is flagged")
    pg.fill("[name=host]", "demo-pg")
    pg.fill("[name=port]", "5432")
    pg.fill("[name=username]", "app")
    pg.fill("[name=description]", "edited by the test")
    pg.check("[name=approval]")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("edit: saved values show on the Services page", "edited by the test" in pg.inner_text("body") and "every connection" in pg.inner_text("body"),
          pg.inner_text("body")[:300])
    pg.goto(PANEL + "/edit/ui-pg")
    check("edit: the saved values are shown again", field("description") == "edited by the test" and pg.is_checked("[name=approval]"))
    pg.uncheck("[name=approval]")
    pg.click("button.primary")
    pg.wait_for_load_state()
    t = next(x for x in wg_api("/targets") if x["name"] == "ui-pg")
    check("edit: fields the panel does not manage are kept", t["ticket_requests_disabled"] is True
          and t["options"]["protocol_version"] == "3.0" and t["options"]["auth"]["password"].startswith("secret://bao/"),
          str(t)[:300])

    token = csrf()

    def server_edit(name, **form):
        r = ctx.request.post(f"{PANEL}/edit/{name}", headers={"Origin": PANEL}, form={"csrf": token, **form})
        return r.status, r.text()

    status, text = server_edit("ui-pg", host="http://h", username="app")
    check("server rejects an edit with a bad host", status == 400 and "name or IP address" in text, f"{status}")
    status, text = server_edit("ui-pg", host="demo-pg", port="99999", username="app")
    check("server rejects an edit with a bad port", status == 400 and "1 to 65535" in text, f"{status}")
    r = ctx.request.post(f"{PANEL}/edit/ui-pg", form={"csrf": "wrong", "host": "demo-pg", "username": "app"}, headers={"Origin": PANEL})
    check("an edit without the CSRF token is refused", r.status == 403, str(r.status))

    print("-- MySQL and Kubernetes: edit")
    pg.goto(PANEL + "/edit/ui-my")
    src = pg.content()
    check("edit MySQL: fields are pre-filled",
          (field("host"), field("port"), field("username"), field("database"), field("tls"))
          == ("demo-mysql", "3306", "app", "app", "Disabled"),
          str((field("host"), field("port"), field("username"), field("database"), field("tls"))))
    check("edit MySQL: the password is not in the page source", "demo-mysql-S3cret" not in src)
    pg.fill("[name=description]", "edited mysql")
    pg.click("button.primary")
    pg.wait_for_load_state()
    t = next(x for x in wg_api("/targets") if x["name"] == "ui-my")
    check("edit MySQL: saved, password still a reference", t["description"] == "edited mysql"
          and t["options"]["auth"]["password"].startswith("secret://bao/") and t["options"]["port"] == 3306, str(t)[:300])
    pg.goto(PANEL + "/edit/ui-k8s")
    src = pg.content()
    check("edit Kubernetes: fields are pre-filled", (field("cluster_url"), field("k8s_tls")) == ("https://demo-k8s:6443", "noverify"),
          str((field("cluster_url"), field("k8s_tls"))))
    check("edit Kubernetes: no host, user or token field, the token is not in the page source",
          pg.locator("[name=host]").count() == 0 and pg.locator("[name=secret]").count() == 0 and "demo-k8s-S3cret" not in src)
    check("edit Kubernetes: says impersonation is always dropped", "impersonation headers" in pg.inner_text("body"))
    typed("cluster_url", "http://demo-k8s:6443", "Start with https://", "edit Kubernetes: http URL is flagged")
    pg.fill("[name=cluster_url]", "https://demo-k8s:6443")
    pg.fill("[name=description]", "edited k8s")
    pg.click("button.primary")
    pg.wait_for_load_state()
    t = next(x for x in wg_api("/targets") if x["name"] == "ui-k8s")
    check("edit Kubernetes: saved, token still a reference, impersonation still off", t["description"] == "edited k8s"
          and t["options"]["auth"]["token"].startswith("secret://bao/") and t["options"]["impersonation"] == "Off"
          and t["options"]["tls"]["verify"] is False, str(t)[:300])
    status, text = server_edit("ui-k8s", cluster_url="k8s.example.com")
    check("server rejects an edit with a cluster URL without https://", status == 400 and "must start with https://" in text, f"{status}")

    print("-- HTTP: change the header, OpenBao and Warpgate stay consistent")
    pg.goto(PANEL + "/edit/ui-api")
    src = pg.content()
    check("edit HTTP: fields are pre-filled", (field("url"), field("header"), field("header_prefix")) == ("https://example.com", "Authorization", "Bearer "))
    check("edit HTTP: the token is not in the page source", "token-123" not in src)
    pg.fill("[name=header]", "X-Api-Key")
    pg.fill("[name=header_prefix]", "")
    pg.click("button.primary")
    pg.wait_for_load_state()
    h = next(x for x in wg_api("/targets") if x["name"] == "ui-api")["options"]["headers"]
    check("header renamed: Warpgate sends the stored token under the new name", h == {"X-Api-Key": "token-123"}, str(h))
    pg.goto(PANEL + "/rotate/ui-api")
    pg.fill("[name=secret]", "token-456")
    pg.click("button.primary")
    pg.wait_for_load_state()
    h = next(x for x in wg_api("/targets") if x["name"] == "ui-api")["options"]["headers"]
    check("change secret afterwards uses the new header name", h == {"X-Api-Key": "token-456"}, str(h))
    pg.goto(PANEL + "/edit/ui-api")
    pg.fill("[name=header]", "Authorization")
    pg.fill("[name=header_prefix]", "Token ")
    pg.fill("[name=url]", "https://example.org")
    pg.click("button.primary")
    pg.wait_for_load_state()
    t = next(x for x in wg_api("/targets") if x["name"] == "ui-api")
    check("header, prefix and URL changed together", t["options"]["headers"] == {"Authorization": "Token token-456"}
          and t["options"]["url"] == "https://example.org", str(t["options"]["headers"]))

    print("-- SSH: a new host or port needs a new trusted host key")
    known = lambda h: [k for k in wg_api("/ssh/known-hosts") if k["host"] == h and k["port"] == 2222]
    check("before: demo-ssh and demo-ssh-key are pinned", known("demo-ssh") and known("demo-ssh-key"))
    pg.goto(PANEL + "/edit/ui-ssh")
    pg.fill("[name=description]", "same host")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("same host and port: no trust page", "Trust host key" not in pg.inner_text("body") and known("demo-ssh"))
    pg.goto(PANEL + "/edit/ui-ssh")
    pg.fill("[name=host]", "demo-ssh-key")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("new host: the Trust host key page opens", "Trust host key for ui-ssh" in pg.inner_text("body")
          and "SHA256:" in pg.inner_text("body"), pg.inner_text("body")[:200])
    check("the old host's key is no longer pinned", not known("demo-ssh"))
    check("another service still uses demo-ssh-key, so its key stays", bool(known("demo-ssh-key")))
    check("a key already trusted for another service is recognised", "matches the trusted key" in pg.inner_text("body"))
    pg.goto(PANEL + "/edit/ui-ssh")
    pg.fill("[name=host]", "demo-ssh")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("a new key to trust offers a way back, not Cancel and delete",
          pg.locator("a[href='/edit/ui-ssh']").count() == 1 and pg.locator("form[action='/delete/ui-ssh']").count() == 0)
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("back to the old host: trusted again", bool(known("demo-ssh")) and "ui-ssh" in services())
    pg.goto(PANEL + "/edit/ui-ssh")
    pg.fill("[name=host]", "no-such-host.invalid")
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = pg.inner_text("body")
    check("new host that does not resolve: saved, and says so", "changes are saved" in body and "does not resolve" in body, body[:300])
    check("the old pinned key is gone when no other service uses it", not known("demo-ssh"))

    print("-- test connection")

    def tested(name):
        pg.goto(PANEL + "/")
        pg.locator(f"form[action='/test/{name}'] button").click()
        pg.wait_for_load_state()
        return pg.inner_text("body")

    body = tested("ui-ssh")
    check("SSH, host does not resolve: plain message", "It does not work." in body and "does not resolve" in body, body[:300])
    pg.goto(PANEL + "/edit/ui-ssh")
    pg.fill("[name=host]", "demo-ssh")
    pg.click("button.primary")
    pg.wait_for_load_state()
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = tested("ui-ssh")
    check("SSH password: login through Warpgate works", "It works." in body and "logged in as demo" in body, body[:300])
    body = tested("ui-key")
    check("SSH key: login through Warpgate works", "It works." in body and "logged in as deploy" in body, body[:300])
    body = tested("ui-pg")
    check("PostgreSQL: Warpgate logs in and select 1 returns 1", "It works." in body and "select 1" in body and "returned 1" in body, body[:300])
    body = tested("ui-http")
    check("HTTP: the upstream status is reported", "It works." in body and "status 404" in body, body[:300])
    body = tested("ui-deny")
    check("HTTP 401: reached, but the token was refused", "It does not work." in body and "refused the token (status 401)" in body, body[:300])
    body = tested("ui-my")
    check("MySQL: Warpgate logs in and select 1 returns 1", "It works." in body and "demo-mysql:3306" in body and "returned 1" in body, body[:300])
    body = tested("ui-k8s")
    check("Kubernetes: the cluster accepts the token through Warpgate", "It works." in body and "answered /api" in body, body[:300])
    pg.goto(PANEL + "/edit/ui-pg")
    check("the Edit page has a Test button", pg.locator("form[action='/test/ui-pg'] button").count() == 1)

    pg.goto(PANEL + "/rotate/ui-ssh")
    pg.fill("[name=secret]", "wrong-password")
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = tested("ui-ssh")
    check("SSH, wrong password: plain message", "It does not work." in body and "could not log in to demo-ssh:2222 as demo" in body, body[:300])
    check("the result shows no secret or ticket", "wrong-password" not in body and "ticket-" not in body)
    pg.goto(PANEL + "/rotate/ui-ssh")
    pg.fill("[name=secret]", "demo-ssh-S3cret")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("SSH, right password again: works", "It works." in tested("ui-ssh"))

    pg.goto(PANEL + "/rotate/ui-pg")
    pg.fill("[name=secret]", "wrong-password")
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = tested("ui-pg")
    check("PostgreSQL, wrong password: plain message", "It does not work." in body and "could not log in to the database at demo-pg:5432" in body, body[:300])
    check("PostgreSQL failure shows no secret or ticket", "wrong-password" not in body and "ticket-" not in body)
    pg.goto(PANEL + "/rotate/ui-pg")
    pg.fill("[name=secret]", "demo-pg-S3cret")
    pg.click("button.primary")
    pg.wait_for_load_state()
    pg.goto(PANEL + "/edit/ui-pg")
    pg.fill("[name=host]", "no-such-host.invalid")
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = tested("ui-pg")
    check("PostgreSQL, unreachable host: plain message", "It does not work." in body and "no-such-host.invalid:5432" in body, body[:300])
    pg.goto(PANEL + "/edit/ui-pg")
    pg.fill("[name=host]", "demo-pg")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("PostgreSQL works again after the host is corrected", "It works." in tested("ui-pg"))
    pg.goto(PANEL + "/rotate/ui-my")
    pg.fill("[name=secret]", "wrong-password")
    pg.click("button.primary")
    pg.wait_for_load_state()
    body = tested("ui-my")
    check("MySQL, wrong password: plain message", "It does not work." in body and "could not log in to the database at demo-mysql:3306" in body, body[:300])
    check("MySQL failure shows no secret or ticket", "wrong-password" not in body and "ticket-" not in body)
    pg.goto(PANEL + "/rotate/ui-my")
    pg.fill("[name=secret]", "demo-mysql-S3cret")
    pg.click("button.primary")
    pg.wait_for_load_state()
    check("MySQL works again with the right password", "It works." in tested("ui-my"))
    left = [x["description"] for x in wg_api("/tickets") if x["description"] == "panel test"]
    check("tests leave no ticket behind", not left, str(left))

    print("-- the server checks too, for requests that skip the browser")
    token = csrf()

    def post(**form):
        r = ctx.request.post(PANEL + "/add", headers={"Origin": PANEL},
                             form={"csrf": token, "kind": "ssh", "secret": "x", "host": "h", "username": "u", **form})
        return r.status, r.headers.get("content-type", ""), r.text()

    for what, form, expect in [
        ("bad name", {"name": "Bad Name"}, "lowercase letters, digits and dashes"),
        ("host with a scheme", {"name": "ui-x", "host": "http://h"}, "name or IP address"),
        ("port out of range", {"name": "ui-x", "port": "99999"}, "1 to 65535"),
        ("password as key", {"name": "ui-x", "ssh_auth": "key"}, "not a private key"),
        ("URL without scheme", {"name": "ui-x", "kind": "http", "url": "example.com"}, "https://"),
        ("GitHub address with a path", {"name": "ui-x", "kind": "github", "gh_url": "https://github.com/a/b"},
         "https:// and a host name"),
        ("MySQL host with a scheme", {"name": "ui-x", "kind": "mysql", "host": "mysql://h"}, "name or IP address"),
        ("cluster URL without https", {"name": "ui-x", "kind": "kubernetes", "cluster_url": "k8s.example.com"},
         "must start with https://"),
        ("token with Bearer", {"name": "ui-x", "kind": "kubernetes", "cluster_url": "https://k8s.example.com",
                               "secret": "Bearer abc"}, "service account token"),
    ]:
        status, ctype, text = post(**form)
        check(f"server rejects: {what}", status == 400 and "text/html" in ctype and expect in text, f"{status} {text[-300:]}")
    check("rejected requests saved nothing", "ui-x" not in services())

    print("-- delete")
    for n in ["ui-ssh", "ui-key", "ui-pg", "ui-api", "ui-http", "ui-deny", "ui-gh", "ui-my", "ui-k8s"]:
        pg.goto(PANEL + "/")
        pg.locator(f"form[action='/delete/{n}'] button").click()
        pg.wait_for_load_state()
    left = [n for n in services() if n.startswith("ui-")]
    check("all ui-* services are gone", not left, str(left))
    # Adding the same name again fails if the API half of the GitHub service was left behind.
    add("ui-gh", "github", "fake-token-123", gh_url="http://demo-github")
    check("GitHub: delete removed both halves, the name can be used again", "ui-gh" in services(),
          pg.inner_text("body")[:300])
    pg.goto(PANEL + "/")
    pg.locator("form[action='/delete/ui-gh'] button").click()
    pg.wait_for_load_state()
    check("no JavaScript errors on any page", not js_errors, "; ".join(js_errors)[:300])

    cleanup()
    browser.close()

print("PASS" if not failed else f"FAILED: {len(failed)} check(s)")
sys.exit(1 if failed else 0)
