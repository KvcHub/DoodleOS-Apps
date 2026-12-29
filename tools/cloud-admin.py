#!/usr/bin/env python3
"""The owner's side of the DoodleOS cloud: look at apps and themes before anybody else can see them, reports and crashes.

  cloud-admin.py queue                       what's waiting
  cloud-admin.py look APP VERSION            download an app, check its signature, show what it is
  cloud-admin.py yes APP VERSION | no APP VERSION "why"
  cloud-admin.py theme ID yes|no
  cloud-admin.py hide|show app|review|user|theme|wish ID      (a review's ID is APP/USER)
  cloud-admin.py week APP [2027-01-10]       the app of the week, for 7 days (without one the store picks a well-liked app itself)
  cloud-admin.py wish ID APP                 this app made the wish come true
  cloud-admin.py invite USER "Name"          a link that makes an official account, once, within 7 days. Whoever opens it picks the password
  cloud-admin.py official USER "Name" | official USER no      gives an account that's there the badge, or takes it away
  cloud-admin.py company USER yes | no "why"  a company for the Enterprise Program (look at its website first)
  cloud-admin.py crashes                     crash reports, the newest first
  cloud-admin.py ui                          all of the above in a window (only on this computer)
  cloud-admin.py auto                        approves by itself what's safe to (GitHub runs this every 5 minutes)

Which server: CLOUD=https://…  (normally http://127.0.0.1:8790). The key: the file CLOUD_KEY names, or .dev.vars here."""
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, os.environ.get("DOODLE_SDK_LIB") or str(HERE.parents[1] / "sdk/lib"))
# DoodleOS's own notary key(s), as every DoodleOS computer has them; without this a Mac would call every app unsigned
os.environ.setdefault("DOODLE_NOTARY_KEYS", str(HERE.parents[1] / "sdk/notary-keys"))
BASE = os.environ.get("CLOUD", "http://127.0.0.1:8790").rstrip("/")

def key():
    if os.environ.get("CLOUD_ROBOT_KEY"):                       # GitHub's copy: it can only look at waiting apps and say yes or no
        return os.environ["CLOUD_ROBOT_KEY"].strip()
    t = Path(os.environ.get("CLOUD_KEY") or HERE / ".dev.vars").read_text()
    m = re.search(r"ADMIN_KEY=(\S+)", t)
    return m.group(1) if m else t.strip()

def call(method, path, body=None, raw=False):
    r = urllib.request.Request(f"{BASE}/v1/admin{path}", None if body is None else json.dumps(body).encode(), {"Authorization": "Bearer " + key(), "Content-Type": "application/json", "User-Agent": "DoodleOS"}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=60) as f:
            b = f.read()
            return b if raw else json.loads(b)
    except urllib.error.HTTPError as e:
        sys.exit("The server said: " + json.loads(e.read() or b"{}").get("error", str(e)))
    except OSError as e:
        sys.exit(f"{BASE} can't be reached: {e}")

def famous(app, name):
    """Apps on Flathub with the same id or name. In the App Store they're side by side, so a copycat would fool people."""
    try:
        r = urllib.request.Request("https://flathub.org/api/v2/search", json.dumps({"query": name, "filters": []}).encode(), {"Content-Type": "application/json", "User-Agent": "DoodleOS"})
        with urllib.request.urlopen(r, timeout=15) as f:
            hits = json.load(f).get("hits", [])
    except (OSError, ValueError):
        return None
    plain = lambda t: re.sub(r"[^a-z0-9]", "", str(t).lower())
    return [f"{h.get('name')} ({h.get('app_id')})" for h in hits if h.get("app_id") == app or plain(h.get("name")) == plain(name)]

def categories(m):
    """The manifest's categories (the app menu's words) as the App Store's, so the app is under Games, Productivity and so on."""
    have = [str(c).lower() for c in m.get("categories") or ["Utility"]]
    return sorted({"audiovideo" if c in ("audio", "video") else c for c in have})

day = lambda t: time.strftime("%d %b %H:%M", time.localtime(t))

def place():
    """One folder for everything this run downloads; drop_copies() empties it."""
    d = Path(tempfile.gettempdir()) / f"cloud-admin-{os.getpid()}"
    d.mkdir(mode=0o700, exist_ok=True)
    if d.is_symlink() or d.stat().st_uid != os.getuid():
        raise SystemExit(f"{d} isn't ours.")
    return d

def fetch(app, version):
    """The waiting file, checked the way every computer will check it."""
    import doodlepkg
    b = call("GET", f"/app/{app}/{version}", raw=True)
    f = place() / f"{app}-{version}.doodle"
    f.write_bytes(b)
    p = doodlepkg.Package(f)
    if p.id != app or str(p.manifest["version"]) != version:
        raise doodlepkg.PackageError(f"The file says it's {p.id} {p.manifest['version']}, not {app} {version}.")
    return f, p, hashlib.sha256(b).hexdigest()

# ---------------------------------------------------------------- no junk: what's in the store needn't lie around here too
MINE = [Path(p) for p in os.environ["DOODLE_MINE"].split(":")] if os.environ.get("DOODLE_MINE") else [Path.home() / "Downloads", Path.home() / "Desktop", HERE.parents[2]]

def tidy(shas, sizes=()):
    """Removes .doodle files from Downloads, the Desktop and the project folder, but only exact copies of what the store has
    (the same sha256): a newer version, or one that was turned down, stays. Returns the names."""
    gone = []
    for d in MINE:
        for f in sorted({*d.glob("*.doodle"), *d.glob("*/*.doodle")}) if d.is_dir() else []:
            try:
                if f.is_symlink() or not f.is_file() or (sizes and f.stat().st_size not in sizes):
                    continue
                if hashlib.sha256(f.read_bytes()).hexdigest() in shas:
                    f.unlink()
                    gone.append(f.name)
            except OSError:                                      # not ours to remove, or iCloud has it: leave it
                pass
    return gone

def tidy_store():
    """The same for apps that were approved without this window (GitHub does that every few minutes)."""
    try:
        l = gh_release().get("assets", []) if use_github() else []
    except (SystemExit, OSError, ValueError):
        return []
    l = [a for a in l if str(a.get("digest") or "").startswith("sha256:")]
    return tidy({a["digest"][7:] for a in l}, {a["size"] for a in l}) if l else []

def drop_copies():
    """What this program downloaded to look at, now and in earlier runs."""
    import shutil
    for d in Path(tempfile.gettempdir()).glob("cloud-admin-*"):
        pid = d.name[12:]
        running = pid.isdigit() and int(pid) != os.getpid() and subprocess.run(["ps", "-p", pid], capture_output=True).returncode == 0
        if d.is_dir() and not d.is_symlink() and d.stat().st_uid == os.getuid() and not running:
            shutil.rmtree(d, ignore_errors=True)

def removed(names):
    return f" Removed from this computer: {', '.join(sorted(set(names)))}." if names else ""

# ---------------------------------------------------------------- approved apps live on GitHub
# The cloud's free file store holds 1 GB; a GitHub release holds as many apps as we'll ever have, for free. The address
# goes to the cloud, which sends downloads there. DoodleOS checks every file's sha256 and signatures itself, so where the
# file lives doesn't change what's trusted. The token stays on this computer.
GH_TOKEN = Path(os.environ.get("GITHUB_TOKEN_FILE") or Path.home() / ".config/doodleos-github/token")
GH_REPO_FILE = Path.home() / ".config/doodleos-cloud/apps-repo"
GH_TAG = "app-store"

def gh_token():
    return os.environ.get("GITHUB_TOKEN") or (GH_TOKEN.read_text().strip() if GH_TOKEN.exists() else "")

def gh_repo():
    if os.environ.get("APPS_REPO"):
        return os.environ["APPS_REPO"]
    try:
        return GH_REPO_FILE.read_text().strip()
    except OSError:
        return "KvcHub/DoodleOS"

def use_github():
    """Only for the real cloud (a test cloud on this computer keeps its files itself), and only with a token."""
    return os.environ.get("APPS_GITHUB", "1" if BASE.startswith("https://") else "0") == "1" and bool(gh_token())

def gh(method, url, body=None, kind="application/json"):
    h = {"Authorization": "Bearer " + gh_token(), "Accept": "application/vnd.github+json", "User-Agent": "DoodleOS", "X-GitHub-Api-Version": "2022-11-28"}
    data = None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
    if data is not None:
        h["Content-Type"] = kind
    r = urllib.request.Request(url if url.startswith("https://") else "https://api.github.com" + url, data, h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=300) as f:
            b = f.read()
            return json.loads(b) if b else {}
    except urllib.error.HTTPError as e:
        if e.code == 404 and method == "GET":
            return None
        raise SystemExit(f"GitHub said {e.code}: {(e.read() or b'')[:200].decode(errors='replace')}")

def gh_release():
    repo = gh_repo()
    info = gh("GET", f"/repos/{repo}")
    if not info: raise SystemExit(f"Can't find the GitHub repo {repo}, or the token can't use it.")
    if info.get("private"): raise SystemExit(f"{repo} is private, so DoodleOS can't download from it. Make it public on GitHub: Settings, then Change visibility.")
    r = gh("GET", f"/repos/{repo}/releases/tags/{GH_TAG}")
    return r or gh("POST", f"/repos/{repo}/releases", {"tag_name": GH_TAG, "target_commitish": "main", "name": "App Store files", "prerelease": True, "make_latest": "false",
        "body": "The apps in the DoodleOS App Store, as they were approved. DoodleOS downloads them from here and checks each one's signatures. To get an app, use the App Store on DoodleOS."})

def gh_put(f, app, version, sha):
    rel, name = gh_release(), f"{app}-{version}.doodle"
    for a in rel.get("assets", []):
        if a["name"] == name:
            gh("DELETE", f"/repos/{gh_repo()}/releases/assets/{a['id']}")
    up = rel["upload_url"].split("{")[0] + "?name=" + urllib.parse.quote(name)
    a = gh("POST", up, f.read_bytes(), "application/octet-stream")
    url = a["browser_download_url"]
    for _ in range(10):                                          # what people will download is exactly what was approved
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "DoodleOS"}), timeout=60) as r:
                if hashlib.sha256(r.read()).hexdigest() == sha:
                    return url
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit("The file on GitHub doesn't match. Nothing was approved; try again.")

def gh_tidy(app, version):
    """Older versions of the same app go, like they do in the cloud."""
    for a in gh_release().get("assets", []):
        if a["name"].startswith(app + "-") and a["name"] != f"{app}-{version}.doodle" and re.fullmatch(re.escape(app) + r"-[\d.]+\.doodle", a["name"]):
            gh("DELETE", f"/repos/{gh_repo()}/releases/assets/{a['id']}")

def by_hand(x):
    """What the developer said about an app that a person should look at before it's in the store. x: from the queue."""
    a, ages = (x.get("sheet") or {}).get("answers", {}), x.get("ages") or {}
    return [w for w, yes in (("gambling with real money", a.get("gambling")), ("made for children", (x.get("sheet") or {}).get("kids")), ("only for adults", ages.get("*", 0) >= 18)) if yes]

def whose(app, version, p):
    """Does it use DoodleOS's name (the developer's name, our app ids), and is the account really ours? The server decides."""
    return call("POST", f"/app/{app}/{version}", {"ok": True, "check": True, "developer": p.manifest["developer"], "name": p.manifest["name"]})

def approve(app, version, got=None):
    f, p, sha = got or fetch(app, version)
    w = whose(app, version, p)
    if w["claims"] and not w["official"]:
        raise SystemExit("It uses DoodleOS's name, but it isn't from an official account.")
    if not p.notary:
        raise SystemExit("It has no Doodle Signature: computers would refuse it.")
    m, s = p.manifest, p.summary()
    listing = {"name": m["name"], "summary": m.get("description", "")[:300], "about": m.get("about", "")[:4000], "developer": m["developer"], "website": m.get("website", "") if str(m.get("website", "")).startswith("https://") else "",
               "permissions": [x["text"] for x in s["permissions"]], "privacy": s["privacy"]["text"], "categories": categories(m)}
    url = gh_put(f, app, version, sha) if use_github() else None
    r = call("POST", f"/app/{app}/{version}", {"ok": True, "sha256": sha, "listing": listing, "icon": base64.b64encode(p.icon_bytes()).decode(), **({"url": url} if url else {})})
    if r.get("state") == "ready":                                # the old version is still what people download, so its file stays
        return "It's approved. It comes out when the developer says so."
    if url:
        gh_tidy(app, version)
    return "It's in the store" + (" (the file is on GitHub)." if url else ".")

def look(app, version):
    f, p, sha = fetch(app, version)
    s = p.summary()
    same, w = famous(p.id, s["name"]), whose(app, version, p)
    if (w["claims"] or w["named"]) and not w["official"]:
        same = [*(same or []), "DoodleOS itself, but it isn't from an official account"]
    try:
        icon = "data:image/svg+xml;base64," + base64.b64encode(p.icon_bytes()).decode() if str(p.manifest.get("icon", "")).endswith(".svg") else "data:image/png;base64," + base64.b64encode(p.icon_bytes()).decode()
    except Exception:
        icon = ""
    return {"name": s["name"], "version": s["version"], "developer": s["developer"], "description": s["description"], "notary": bool(p.notary), "issued": str((p.notary or {}).get("issued", "")),
            "revoked": bool(p.revoked), "permissions": [f"{x['text']}: {x['purpose']}" for x in s["permissions"]], "famous": same, "file": str(f), "size": f.stat().st_size, "sha256": sha, "icon": icon}

# ---------------------------------------------------------------- try it: the waiting app runs inside the approval window
# It isn't trusted yet, and this program holds the admin key. So the app gets the SDK's preview: an address of its own
# (another website to the approval window, which never lets anybody read it), only the connections its doodle.json asks
# for, and an empty place for its data that goes away afterwards. Nothing of it runs in this program.
class Trying:
    def __init__(self, embed):
        self.embed, self.srv, self.dir = embed, None, None

    def start(self, app, version):
        import threading
        import doodlepkg
        sys.path.insert(0, os.environ.get("DOODLE_SDK_PREVIEW") or str(HERE.parents[1] / "sdk/preview"))
        import server as preview
        self.stop()
        _f, p, _sha = fetch(app, version)
        self.dir = Path(tempfile.mkdtemp(prefix="try-", dir=place()))
        root = self.dir / "app"
        for name, (_size, want) in p.files.items():               # the names were checked by Package; here each file's contents
            b = p.zip.read(name)
            if hashlib.sha256(b).hexdigest() != want:
                raise SystemExit(f"{name} isn't what the developer signed.")
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(b)
        doodlepkg.APP_DATA = self.dir / "data"
        a = preview.App(root)
        a.embed = self.embed
        self.srv, url = preview.serve(a)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return {"url": url, "name": p.manifest["name"], "problems": a.errors}

    def stop(self):
        import shutil
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
        self.srv = self.dir = None
        return {"said": ""}

# ---------------------------------------------------------------- by itself: GitHub runs `auto` every 5 minutes
def auto():
    """Every waiting app with a good Doodle Signature goes in the store; the notary already checked it for harm. Turned down
    straight away, with the reason: files whose signatures don't check out, or with no Doodle Signature. Left for a person:
    an app named like a famous one (a copycat would fool people), and anything that failed for a moment (next run)."""
    import doodlepkg
    said = []
    for x in call("GET", "/queue")["apps"]:
        app, v = x["app"], x["version"]
        no = lambda why: (call("POST", f"/app/{app}/{v}", {"ok": False, "note": why}), said.append(f"no   {app} {v}: {why}"))
        try:
            got = fetch(app, v)
        except doodlepkg.PackageError as e:
            no(f"This file doesn't check out: {e} Pack it again (doodle-sdk pack), notarize it, and send it again."); continue
        except SystemExit as e:
            said.append(f"later {app} {v}: {e}"); continue
        p = got[1]
        if not p.notary:
            no("It needs a Doodle Signature first (free): doodle-sdk notarize your-app.doodle, then send the new file."); continue
        if p.revoked:
            no(f"This app was stopped for harm: {p.revoked}"); continue
        try:
            w = whose(app, v, p)
        except SystemExit as e:
            said.append(f"later {app} {v}: {e}"); continue
        if w["claims"] and not w["official"]:
            no("Its developer name or id is DoodleOS's own. Put your own name in doodle.json (developer, and an id like com.yourname.app), pack it again and send it."); continue
        if w["named"] and not w["official"]:
            said.append(f"held {app} {v}: DoodleOS is in its name (look in cloud-admin.py ui)"); continue
        if x.get("refused"):
            no(x["refused"]); continue
        if by_hand(x):
            said.append(f"held {app} {v}: {', '.join(by_hand(x))} (look in cloud-admin.py ui)"); continue
        same = [] if w["official"] else famous(p.id, p.manifest.get("name", p.id))
        if same is None:
            said.append(f"later {app} {v}: Flathub didn't answer"); continue
        if same:
            said.append(f"held {app} {v}: same name as {', '.join(same)} (look in cloud-admin.py ui)"); continue
        try:
            said.append(f"yes  {app} {v}: {approve(app, v, got)}")
        except SystemExit as e:
            said.append(f"later {app} {v}: {e}")
    print("\n".join(said) or "Nothing is waiting.")

# ---------------------------------------------------------------- the window: a page on this computer only
def ui():
    import secrets, signal, threading, webbrowser
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    token, page = secrets.token_urlsafe(24), (HERE / "admin-ui.html").read_text(encoding="utf-8")
    files = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def send(self, code, body, kind="application/json"):
            b = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Cache-Control", "no-store"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
                         ("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: " + BASE + "; connect-src 'self'; frame-src http://127.0.0.1:*; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)
        def ok(self):
            # Only this computer, only this window: other websites can't send the secret header, and can't read the page.
            host = self.headers.get("Host", "")
            if host != f"127.0.0.1:{srv.server_port}":
                return False
            return secrets.compare_digest(self.headers.get("X-Token", ""), token)
        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            if u.path == "/":
                q = urllib.parse.parse_qs(u.query)
                if self.headers.get("Host", "") != f"127.0.0.1:{srv.server_port}" or not secrets.compare_digest((q.get("t") or [""])[0], token):
                    return self.send(403, b"Open the address cloud-admin.py printed.", "text/plain")
                return self.send(200, page.replace("%%SERVER%%", json.dumps(BASE)[1:-1].replace("<", "")).encode(), "text/html; charset=utf-8")
            if not self.ok():
                return self.send(403, {"error": "no"})
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            self.run(lambda: call("GET", "/queue") if u.path == "/api/queue" else look(q["app"], q["version"]) if u.path == "/api/look" else {"crashes": call("GET", "/crashes")["crashes"][:30]} if u.path == "/api/crashes" else None)
        def do_POST(self):
            if not self.ok():
                return self.send(403, {"error": "no"})
            n = int(self.headers.get("Content-Length") or 0)
            d = json.loads(self.rfile.read(min(n, 100_000)) or b"{}")
            p = self.path
            def act():
                if p == "/api/yes":
                    got = fetch(d["app"], d["version"])
                    said = approve(d["app"], d["version"], got)
                    trying.stop()
                    names = tidy({got[2]})
                    drop_copies()
                    return {"said": said + removed(names)}
                if p == "/api/no":
                    note = str(d.get("note", "")).strip()
                    if not note:
                        raise SystemExit("Write the reason. The developer sees it.")
                    call("POST", f"/app/{d['app']}/{d['version']}", {"ok": False, "note": note[:500]})
                    trying.stop()
                    drop_copies()
                    return {"said": "Turned down. The developer sees why."}
                if p == "/api/theme":
                    call("POST", "/do", {"what": "theme", "id": d["id"], "to": "ok" if d.get("yes") else "no"})
                    return {"said": "Done."}
                if p == "/api/company":
                    note = str(d.get("note", "")).strip()
                    if not d.get("yes") and not note:
                        raise SystemExit("Write the reason. The company sees it.")
                    call("POST", "/do", {"what": "firm", "id": d["user"], "to": "ok" if d.get("yes") else "no", "note": note[:300]})
                    return {"said": "Verified. The company sees it in its Settings." if d.get("yes") else "Turned down. The company sees why."}
                if p == "/api/try":
                    return trying.start(str(d["app"]), str(d["version"]))
                if p == "/api/stop":
                    return trying.stop()
                if p == "/api/hide":
                    call("POST", "/do", {"what": d["what"], "id": d["id"], "to": "no" if d.get("hide") else "ok"})
                    return {"said": "Done."}
                if p == "/api/reveal":
                    subprocess.run(["open", "-R", look(d["app"], d["version"])["file"]], check=False)
                    return {"said": "It’s selected in Finder. Copy it to a DoodleOS computer and open it there to try it."}
            self.run(act)
        def run(self, fn):
            try:
                r = fn()
                self.send(200 if r is not None else 404, r if r is not None else {"error": "Not found"})
            except SystemExit as e:
                self.send(400, {"error": str(e.code if e.code is not None else "That didn't work.")})
            except Exception as e:                               # a broken file, a network hiccup: say it, keep running
                self.send(400, {"error": f"{type(e).__name__}: {e}"})

    srv = ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "0"))), H)
    trying = Trying(f"http://127.0.0.1:{srv.server_port}")
    drop_copies()
    print("Tidied up." + removed(names) if (names := tidy_store()) else "Ready.")
    url = f"http://127.0.0.1:{srv.server_port}/?t={token}"
    print(f"The approval window for {BASE}:\n  {url}\nIt only works on this computer, while this runs. Stop it with Ctrl+C.")
    if not os.environ.get("NO_OPEN"):
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    def bye(*_a):                                                # its Terminal window was closed: tidy up then too
        raise KeyboardInterrupt
    for s in ("SIGHUP", "SIGTERM", "SIGINT"):
        if hasattr(signal, s):
            signal.signal(getattr(signal, s), bye)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        trying.stop()
        drop_copies()

def main(a):
    if not a:
        sys.exit(__doc__)
    c = a[0]
    if c == "queue":
        q = call("GET", "/queue")
        for x in q["apps"]:
            print(f"app    {x['app']} {x['version']}  by {x['user']}  {x['size'] // 1000} KB  {day(x['at'])}" + (f"  age {x['ages']['*']}+" if x.get("ages") else "") + (f"  ({', '.join(by_hand(x))})" if by_hand(x) else ""))
        for x in q["themes"]:
            print(f"theme  {x['id']}  “{x['name']}” by {x['user']}  {x['accent']}  {'picture ' if x['wallpaper'] else ''}{'icons' if x['icons'] else ''}  {day(x['at'])}")
        for x in q["reports"]:
            print(f"report {x['what']} {x['id']}{' “' + x['name'] + '”' if x.get('name') else ''}  {x['n']}×  {x['why'] or ''}")
        for x in q.get("firms", []):
            print(f"company {x['user']}  {x['name']}, {x['country']}  {x['site']} {'(website proven)' if x['web'] else '(website NOT proven)'}  {x['size']} computers  {day(x['at'])}\n        {x['about']}")
        if not any(q.values()):
            print("Nothing is waiting.")
    elif c == "look" and len(a) == 3:
        f, p, _ = fetch(a[1], a[2])
        s = p.summary()
        print(f"{s['name']} {s['version']} by {s['developer']}\n{s['description']}\nDoodle Signature: {'yes, ' + str(p.notary.get('issued')) if p.notary else 'NO'}\nRevoked: {p.revoked or 'no'}\nCan use:")
        for x in s["permissions"]:
            print(f"  - {x['text']}: {x['purpose']}")
        same = famous(p.id, s["name"])
        print("Couldn't ask Flathub if a known app has this name. Look yourself." if same is None else f"CAREFUL: a known app has this name or id: {', '.join(same)}. Is it really the same developer?" if same else "No app on Flathub has this name.")
        print(f"The file: {f}\nTry it on DoodleOS before you say yes.")
    elif c == "yes" and len(a) == 3:
        print(approve(a[1], a[2]))
    elif c == "no" and len(a) == 4:
        call("POST", f"/app/{a[1]}/{a[2]}", {"ok": False, "note": a[3]})
        print("Turned down. The developer sees why.")
    elif c == "theme" and len(a) == 3:
        call("POST", "/do", {"what": "theme", "id": a[1], "to": "ok" if a[2] == "yes" else "no"})
        print("Done.")
    elif c in ("hide", "show") and len(a) == 3:
        call("POST", "/do", {"what": a[1], "id": a[2], "to": "ok" if c == "show" else "no"})
        print("Done.")
    elif c == "week" and len(a) in (2, 3):
        d = a[2] if len(a) == 3 else time.strftime("%Y-%m-%d", time.gmtime())
        call("POST", "/do", {"what": "week", "id": a[1], "day": d})
        print(f"App of the week from {d}, for 7 days.")
    elif c == "wish" and len(a) == 3:
        call("POST", "/do", {"what": "wish", "id": a[1], "to": a[2]})
        print("Done.")
    elif c == "invite" and len(a) == 3:
        import secrets
        code = secrets.token_urlsafe(24)
        call("POST", "/do", {"what": "invite", "id": a[1], "name": a[2], "code": hashlib.sha256(code.encode()).hexdigest()})
        print(f"{BASE}/#invite={code}")
    elif c == "company" and len(a) in (3, 4) and a[2] in ("yes", "no"):
        call("POST", "/do", {"what": "firm", "id": a[1], "to": "ok" if a[2] == "yes" else "no", "note": a[3] if len(a) == 4 else ""})
        print("Verified. It sees that in its Settings." if a[2] == "yes" else "Turned down. The company sees why.")
    elif c == "official" and len(a) == 3:
        call("POST", "/do", {"what": "official", "id": a[1], "to": "no" if a[2] == "no" else "ok", "name": a[2]})
        print("The badge is off." if a[2] == "no" else f"{a[1]} is {a[2]} now.")
    elif c == "ui":
        ui()
    elif c == "auto":
        auto()
    elif c == "crashes":
        for x in call("GET", "/crashes")["crashes"]:
            print(f"{x['times']:4}×  {day(x['last'])}  {x['version']}  {x['title']}\n" + "\n".join("        " + l for l in x["body"].splitlines()[:40]))
    else:
        sys.exit(__doc__)

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as e:
        if type(e).__name__ != "PackageError":
            raise
        sys.exit(str(e))
