"""A stand-in for GitHub, for `glovebox demo` and tests/e2e.sh. No real GitHub token is needed.

http://demo-github/OWNER/REPO.git  git over HTTP (git http-backend). Like github.com it wants
                                    Basic auth with the token as the password.
http://api.demo-github/...          a few REST and GraphQL answers. Like api.github.com it wants
                                    "Authorization: Bearer <token>" or "token <token>".

Anything else, a wrong token or a second Authorization header gets 401. It never echoes
request headers back. One repository, demo/repo, exists at start; pushes to it are kept.
"""
import base64
import http.server
import json
import os
import re
import subprocess
import tempfile

TOKEN = os.environ["FAKE_GITHUB_TOKEN"]
ROOT = "/srv/git"
USER = {"login": "demo-user", "id": 1, "type": "User", "name": "Demo User"}
GIT_PATH = re.compile(r"^/[^/]+/[^/]+?(\.git)?/(info/refs|git-upload-pack|git-receive-pack)$")


def make_repo(owner, name):
    bare = f"{ROOT}/{owner}/{name}.git"
    if os.path.isdir(bare):
        return
    git = ["git", "-c", "user.name=Demo", "-c", "user.email=demo@example.com"]
    subprocess.run(git + ["init", "-q", "--bare", "-b", "main", bare], check=True)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(git + ["init", "-q", "-b", "main", work], check=True)
        with open(f"{work}/README.md", "w") as f:
            f.write(f"# {owner}/{name}\n\nA repository on the fake GitHub.\n")
        subprocess.run(git + ["-C", work, "add", "README.md"], check=True)
        subprocess.run(git + ["-C", work, "commit", "-q", "-m", "First commit"], check=True)
        subprocess.run(git + ["-C", work, "push", "-q", bare, "main"], check=True)


def git_auth_ok(value):
    if not value.startswith("Basic "):
        return False
    try:
        _, _, password = base64.b64decode(value[6:]).decode().partition(":")
    except ValueError:
        return False
    return password == TOKEN


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def body(self):
        if "chunked" in self.headers.get("Transfer-Encoding", ""):
            out = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def send(self, status, data, ctype="application/json", extra=()):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        body = self.body()
        auth = self.headers.get_all("Authorization") or []
        api = self.headers.get("Host", "").startswith("api.")
        path, _, query = self.path.partition("?")
        if api:
            if len(auth) != 1 or auth[0] not in (f"Bearer {TOKEN}", f"token {TOKEN}"):
                return self.send(401, {"message": "Bad credentials"})
            return self.api(path, body)
        if not GIT_PATH.match(path):
            return self.send(404, b"Not Found\n", "text/plain")
        if len(auth) != 1 or not git_auth_ok(auth[0]):
            return self.send(401, b"Authentication required\n", "text/plain",
                             [("WWW-Authenticate", 'Basic realm="GitHub"')])
        self.git(path, query, body)

    def api(self, path, body):
        m = re.match(r"^/repos/([^/]+)/([^/]+)(/pulls|/issues)?$", path)
        if path == "/":   # gh auth status looks here
            return self.send(200, {"current_user_url": "/user"})
        if path == "/user":
            return self.send(200, USER)
        if m and os.path.isdir(f"{ROOT}/{m[1]}/{m[2]}.git"):
            if m[3]:
                return self.send(200, [])
            return self.send(200, {"full_name": f"{m[1]}/{m[2]}", "name": m[2], "private": True,
                                   "default_branch": "main", "owner": {"login": m[1]}})
        if path == "/graphql" and self.command == "POST":   # just enough for gh pr list / gh issue list
            query = json.loads(body or b"{}").get("query", "")
            empty = {"totalCount": 0, "nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}
            if "pullRequests(" in query:
                return self.send(200, {"data": {"repository": {"pullRequests": empty}}})
            if "issues(" in query:
                return self.send(200, {"data": {"repository": {"hasIssuesEnabled": True, "issues": empty}}})
            return self.send(200, {"data": {"viewer": {"login": USER["login"]}}})
        self.send(404, {"message": "Not Found"})

    def git(self, path, query, body):
        env = {"PATH": os.environ["PATH"], "GIT_PROJECT_ROOT": ROOT, "GIT_HTTP_EXPORT_ALL": "1",
               "REMOTE_USER": USER["login"], "REQUEST_METHOD": self.command,
               "PATH_INFO": path if path.split("/")[2].endswith(".git") else
               re.sub(r"^(/[^/]+/[^/]+)", r"\1.git", path),
               "QUERY_STRING": query, "CONTENT_TYPE": self.headers.get("Content-Type", ""),
               "CONTENT_LENGTH": str(len(body)),
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
               "GIT_PROTOCOL": self.headers.get("Git-Protocol", "")}
        out = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True).stdout
        head, _, data = out.partition(b"\r\n\r\n")
        status, headers = 200, []
        for line in head.decode().split("\r\n"):
            k, _, v = line.partition(":")
            if k.lower() == "status":
                status = int(v.split()[0])
            elif k:
                headers.append((k, v.strip()))
        ctype = dict((k.lower(), v) for k, v in headers).pop("content-type", "text/plain")
        self.send(status, data, ctype, [(k, v) for k, v in headers if k.lower() != "content-type"])

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    def log_message(self, fmt, *args):   # request lines only, no headers
        print(self.command, self.path.split("?")[0], args[1] if len(args) > 1 else "", flush=True)


make_repo("demo", "repo")
http.server.ThreadingHTTPServer(("", 80), Handler).serve_forever()
