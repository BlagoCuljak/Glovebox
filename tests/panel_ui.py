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
import re
import sys

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENV = dict(line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line)
PANEL = os.environ.get("PANEL") or "http://127.0.0.1:" + ENV.get("GLOVEBOX_PANEL_PORT", "8090")
PASSWORD = os.environ.get("PANEL_PASSWORD") or ENV["PANEL_PASSWORD"]
KEY = (ROOT / "demo/id_demo").read_text()
NAMES = ["ui-ssh", "ui-key", "ui-pg", "ui-api", "ui-gone", "ui-slow", "ui-my", "ui-k8s"]
failed = []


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
    add("ui-api", "http", "token-123", url="https://example.com")
    listed = services()
    check("key, PostgreSQL and HTTP services are listed", {"ui-key", "ui-pg", "ui-api"} <= set(listed), str(listed))
    add("ui-my", "mysql", "demo-mysql-S3cret", host="demo-mysql", port="3306", username="app",
        database="app", tls="Disabled")
    add("ui-k8s", "kubernetes", "demo-k8s-S3cret", cluster_url="https://demo-k8s:6443", k8s_tls="noverify")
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
    for n in ["ui-ssh", "ui-key", "ui-pg", "ui-api", "ui-my", "ui-k8s"]:
        pg.goto(PANEL + "/")
        pg.locator(f"form[action='/delete/{n}'] button").click()
        pg.wait_for_load_state()
    left = [n for n in services() if n.startswith("ui-")]
    check("all ui-* services are gone", not left, str(left))
    check("no JavaScript errors on any page", not js_errors, "; ".join(js_errors)[:300])

    cleanup()
    browser.close()

print("PASS" if not failed else f"FAILED: {len(failed)} check(s)")
sys.exit(1 if failed else 0)
