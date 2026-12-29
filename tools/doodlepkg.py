"""DoodleOS apps (.doodle packages): the manifest rules, signing, checking, installing and removing.
Shared by doodle-sdk (developers), doodle-run (the app runtime) and doodled (Settings, permission prompts).
Python standard library, plus python3-cryptography for the Ed25519 signatures.

An installed app is a folder with doodle.json at its top:
    ~/.local/share/doodle/apps/<id>/          installed by this person (from a .doodle file)
    /usr/share/doodle/apps/<id>/              installed with the system (a Debian package)
Its private data (storage, web data) lives in ~/.local/share/doodle/app-data/<id>/.

A .doodle file is a zip archive of the app folder plus two files the SDK adds:
    META-INF/CONTENTS     "sha256 size path" for every file, sorted by path
    META-INF/SIGNATURE    {"format": 1, "key": <Ed25519 public key>, "sig": <signature of CONTENTS>}
Installing checks the signature, then every file's size and hash while unpacking; any extra, missing or
changed file stops the install. The first install of an app remembers its developer key; an update
signed with a different key is refused (so nobody else can ship an "update" to someone's app).

Doodle Signature (notarization, optional and free): the developer sends the signed package to the DoodleOS notary
(doodle-sdk notarize), which checks it with Doodle Antivirus's engines and the SDK's own checks, then adds
    META-INF/NOTARY       {"format": 1, "app", "version", "developer", "contents": sha256(CONTENTS), "issued", "key", "checks"}
    META-INF/NOTARY.sig   the notary's Ed25519 signature of NOTARY (base64)
The ticket travels inside the file, so checking it needs no network and reports nothing to anyone. Notary keys live
in /usr/share/doodle/notary-keys.d; a signed list of revoked apps arrives with system updates.

App Check: an app with neither a Doodle Signature nor a verified developer, and any program from another system,
opens only after the person allows it in Settings › Privacy & Security ("Open Anyway"). The choice is tied to the
exact app (its id and developer key) or file (path, inode, size, change time), so a changed file is asked about again."""
import base64
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unicodedata
import urllib.parse
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

try:
    import fcntl
except ImportError:       # Windows (the SDK runs there too)
    fcntl = None

HOME = Path(os.environ.get("DOODLE_HOME") or Path.home())
DATA = HOME / ".local/share/doodle"
CONF = HOME / ".config/doodle"
USER_APPS = DATA / "apps"
SYSTEM_APPS = Path(os.environ.get("DOODLE_SYSTEM_APPS", "/usr/share/doodle/apps"))
APP_DATA = DATA / "app-data"
REGISTRY = DATA / "apps.json"                     # id → developer key, version, when, verified
GRANTS = CONF / "app-permissions.json"            # "doodle:<id>" → what the person allowed
DESKTOP_DIR = HOME / ".local/share/applications"
MIME_DIR = HOME / ".local/share/mime"
TRUSTED_DIRS = [Path("/usr/share/doodle/trusted-developers.d"), Path("/etc/doodleos/trusted-developers.d")]
DEV_KEY_DIR = CONF / "developer"
NOTARY_KEY_DIRS = [Path(p) for p in os.environ.get("DOODLE_NOTARY_KEYS", "").split(os.pathsep) if p] or \
    [Path("/usr/share/doodle/notary-keys.d"), Path("/etc/doodleos/notary-keys.d")]
REVOKED_FILES = [Path(p) for p in os.environ.get("DOODLE_NOTARY_REVOKED", "").split(os.pathsep) if p] or \
    [Path("/usr/share/doodle/notary-revoked.json"), Path("/var/lib/doodle/notary-revoked.json")]
TICKET, TICKET_SIG = "META-INF/NOTARY", "META-INF/NOTARY.sig"
APP_CHECK = CONF / "app-check.json"               # what the person allowed in Settings › Privacy & Security

FORMAT = 1
ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){2,}")
VERSION_RE = re.compile(r"\d{1,6}(\.\d{1,6}){0,3}")
HOST_RE = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(:\d{1,5})?")
MAX_FILES, MAX_TOTAL, MAX_FILE = 20000, 1 << 30, 512 << 20     # count, all files, one file (bytes)
SKIP_NAMES = {".git", ".svn", ".hg", ".DS_Store", "node_modules", "__pycache__", "META-INF", "Thumbs.db", "desktop.ini"}

# What an app can ask for. The words are what people see, at install and in Settings.
PERMISSIONS = {
    "network": "Connect to the internet",
    "ai": "Use the AI on this computer",
    "files": "Open and save files you choose",
    "camera": "Use the camera",
    "microphone": "Use the microphone",
    "notifications": "Send notifications",
    "clipboard": "Read what you copy",
}
ASKED = ("camera", "microphone", "notifications", "clipboard")   # asked the first time they're used ("ai" too, by the AI service)
PRIVACY_KINDS = {
    "contact": "Contact info", "location": "Location", "contacts": "Contacts", "content": "Your content",
    "browsing": "Browsing history", "identifiers": "Identifiers", "usage": "Usage data",
    "diagnostics": "Diagnostics", "purchases": "Purchases", "health": "Health",
}

# ---- keyboard shortcuts an app can have ("shortcuts" in doodle.json); they work while the app is closed
MAX_SHORTCUTS = 8
MODIFIERS = {"super": "W", "win": "W", "cmd": "W", "meta": "W", "ctrl": "C", "control": "C", "alt": "A", "option": "A", "shift": "S"}
KEY_NAMES = {"space": "space", "enter": "Return", "return": "Return", "tab": "Tab", "esc": "Escape", "escape": "Escape", "delete": "Delete",
             "backspace": "BackSpace", "up": "Up", "down": "Down", "left": "Left", "right": "Right", "plus": "plus", "minus": "minus",
             "-": "minus", "comma": "comma", ",": "comma", "print": "Print", "printscreen": "Print"}
# DoodleOS's own (services/doodled/session.py; a test keeps the two the same). No app gets these, ever.
RESERVED_SHORTCUTS = {
    "W-space": "Search", "C-space": "Search", "W-a": "All apps", "F4": "All apps", "W-v": "Clipboard history", "W-c": "Control Center",
    "W-l": "Lock screen", "W-e": "Files", "W-t": "Terminal", "W-Return": "Terminal", "W-b": "Web browser", "W-comma": "Settings",
    "W-p": "Print", "W-S-s": "Screenshot or recording", "Print": "Screenshot of the screen", "W-S-a": "Ask AI about the screen",
    "W-d": "Show desktop", "A-Tab": "Switch windows", "A-S-Tab": "Switch windows", "A-F4": "Close window", "W-q": "Close window",
    "W-m": "Minimize window", "W-Up": "Maximize window", "W-Left": "Window to left half", "W-Right": "Window to right half",
    "W-Down": "Window back to its size", "W-f": "Full screen", "W-plus": "Zoom in", "W-minus": "Zoom out",
    "W-S-r": "Screen recording", "W-w": "Writing helper", "W-S-space": "Voice control", "W-A-s": "Screen reader", "W-z": "Window layouts", "W-Tab": "Workspaces", "W-S-p": "Small window on top",
    "W-k": "Commands", "W-n": "Notifications", "W-period": "Emoji and symbols", "W-S-t": "Translate", "W-S-o": "Copy text from a picture", "W-S-c": "Live captions",
    **{f"W-A-{d}": "Window to a quarter" for d in ("Left", "Up", "Down", "Right")},
    **{f"W-C-{d}": "Next workspace" for d in ("Left", "Right")}, **{f"W-C-S-{d}": "Move window to another workspace" for d in ("Left", "Right")},
    **{f"W-{n}": "Workspaces" for n in range(1, 10)},
    **{f"C-A-F{n}": "Text consoles" for n in range(1, 13)}, "C-A-Delete": "Restart", "C-A-BackSpace": "Log out",
}

class PackageError(Exception):
    """Something about an app or package that a person or developer should read."""

# ---------------------------------------------------------------- manifest
def load_manifest(root):
    p = Path(root) / "doodle.json"
    try:
        m = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise PackageError(f"There's no doodle.json in {root}.")
    except (ValueError, UnicodeDecodeError) as e:
        raise PackageError(f"doodle.json isn't valid JSON: {e}")
    if not isinstance(m, dict):
        raise PackageError("doodle.json must hold an object ({ … }).")
    return m

def _purpose(v):
    return v.get("purpose") if isinstance(v, dict) else v

def parse_shortcut(keys):
    """"Super+Shift+N" → "W-S-n", the way DoodleOS's window manager writes it. ValueError says what's wrong."""
    if not isinstance(keys, str) or not keys.strip() or len(keys) > 40:
        raise ValueError('must be text like "Super+Shift+N"')
    parts = [p.strip() for p in keys.split("+")]
    if not all(parts):
        raise ValueError('needs a key between every "+", like "Super+Shift+N"')
    mods = []
    for p in parts[:-1]:
        mod = MODIFIERS.get(p.lower())
        if not mod:
            raise ValueError(f'has "{p}", which isn\'t Super, Ctrl, Alt or Shift (one key comes last, after them)')
        if mod in mods:
            raise ValueError(f'has "{p}" twice')
        mods.append(mod)
    k = parts[-1]
    if k.lower() in MODIFIERS:
        raise ValueError('needs a key at the end: a letter, a digit or F1 to F12')
    if re.fullmatch(r"[A-Za-z0-9]", k):
        key = k.lower()
    elif re.fullmatch(r"[Ff]([1-9]|1[0-2])", k):
        key = k.upper()
    elif k.lower() in KEY_NAMES:
        key = KEY_NAMES[k.lower()]
    else:
        raise ValueError(f'ends in "{k}"; use a letter, a digit or F1 to F12')
    return "".join(x + "-" for x in "WCAS" if x in mods) + key

def pretty_shortcut(canon):
    *mods, key = canon.split("-")
    return " + ".join([{"W": "Super", "C": "Ctrl", "A": "Alt", "S": "Shift"}[x] for x in mods] + [key.upper() if len(key) == 1 else key])

def check_shortcuts(m):
    """What's wrong with an app's "shortcuts". `check`, `pack`, the notary and the installer all ask this."""
    lst = m.get("shortcuts", [])
    if not isinstance(lst, list):
        return ['"shortcuts" must be a list: [{"id": "new-note", "keys": "Super+Shift+N", "title": "New note"}].']
    errors, ids, used = [], set(), {}
    if len(lst) > MAX_SHORTCUTS:
        errors.append(f"The app has {len(lst)} shortcuts; the most is {MAX_SHORTCUTS}.")
    for n, s in enumerate(lst[:100], 1):
        if not isinstance(s, dict):
            errors.append(f'Shortcut {n} must be an object: {{"id": "new-note", "keys": "Super+Shift+N", "title": "New note"}}.')
            continue
        name = f'Shortcut {json.dumps(s.get("id"), ensure_ascii=False)[:40]}' if s.get("id") else f"Shortcut {n}"
        for k in s:
            if k not in ("id", "keys", "title"):
                errors.append(f'{name} has "{str(k)[:40]}"; a shortcut has only "id", "keys" and "title".')
        i = s.get("id")
        if not isinstance(i, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", i):
            errors.append(f'{name}: "id" must be lowercase letters, digits and dashes, like "new-note".')
        elif i in ids:
            errors.append(f'{name}: there are two shortcuts with this "id".')
        else:
            ids.add(i)
        t = s.get("title")
        if not isinstance(t, str) or not t.strip() or len(t) > 40 or not t.isprintable():
            errors.append(f'{name}: "title" must be text of 1 to 40 characters that says what it does, like "New note".')
        try:
            c = parse_shortcut(s.get("keys"))
        except ValueError as e:
            errors.append(f'{name}: "keys" {e}.')
            continue
        shown, mods, key = pretty_shortcut(c), c.split("-")[:-1], c.split("-")[-1]
        if c in RESERVED_SHORTCUTS:
            errors.append(f"{name}: {shown} belongs to DoodleOS ({RESERVED_SHORTCUTS[c]}). Apps can't use it; pick another.")
        elif not ("W" in mods or ("C" in mods and "A" in mods)):
            errors.append(f"{name}: {shown} would get in the way of typing and of other apps. Start with Super, or with Ctrl+Alt.")
        elif not re.fullmatch(r"[a-z0-9]|F\d{1,2}", key):
            errors.append(f"{name}: {shown} isn't available to apps. Use a letter, a digit or F1 to F12 as the key.")
        elif c in used:
            errors.append(f"{name}: {shown} is already used by {used[c]} in this app.")
        else:
            used[c] = name[0].lower() + name[1:]
    return errors

def describe_shortcuts(m):
    return [] if check_shortcuts(m) else [{"id": s["id"], "keys": pretty_shortcut(parse_shortcut(s["keys"])), "title": s["title"]}
                                          for s in m.get("shortcuts", [])]

def check_manifest(m, root=None):
    """(errors, warnings) for a manifest; root also checks the files it names."""
    errors, warnings = [], []
    E, W = errors.append, warnings.append
    i = m.get("id")
    if not isinstance(i, str) or not ID_RE.fullmatch(i) or len(i) > 100:
        E('"id" must be a reverse domain name with at least three parts, like "com.example.Notes" '
          "(letters, digits and _; each part starts with a letter).")
    for k, n in (("name", 40), ("developer", 60)):
        v = m.get(k)
        if not isinstance(v, str) or not v.strip() or len(v) > n:
            E(f'"{k}" must be text of 1 to {n} characters.')
    if not isinstance(m.get("version"), str) or not VERSION_RE.fullmatch(m.get("version", "")):
        E('"version" must look like "1.0" or "2.3.1".')
    if "description" in m and (not isinstance(m["description"], str) or len(m["description"]) > 300):
        E('"description" must be text of at most 300 characters.')
    entry = m.get("entry", "index.html")
    if not isinstance(entry, str) or not safe_relpath(entry) or not entry.endswith((".html", ".htm")):
        E('"entry" must be an .html file inside the app folder.')
    icon = m.get("icon")
    if not isinstance(icon, str) or not safe_relpath(icon) or not icon.lower().endswith((".svg", ".png")):
        E('"icon" must be an .svg or .png file inside the app folder (256×256 or larger for .png).')

    perms = m.get("permissions", {})
    if not isinstance(perms, dict):
        E('"permissions" must be an object.')
        perms = {}
    for k, v in perms.items():
        if k not in PERMISSIONS:
            E(f'Unknown permission "{k}". Known: {", ".join(PERMISSIONS)}.')
            continue
        why = _purpose(v)
        if not isinstance(why, str) or not 8 <= len(why.strip()) <= 200:
            E(f'Permission "{k}" needs a purpose: a sentence (8–200 characters) that tells people why, '
              f'shown when the app asks. For example "network": {{"hosts": ["api.example.com"], "purpose": "Sync your notes"}}.')
        if k == "network":
            hosts = v.get("hosts") if isinstance(v, dict) else None
            if not isinstance(hosts, list) or not hosts:
                E('"network" must list the "hosts" the app connects to, like ["api.example.com", "*.example.org"], or ["*"] for any website.')
            else:
                for h in hosts:
                    if h != "*" and not (isinstance(h, str) and HOST_RE.fullmatch(h)):
                        E(f'"{h}" isn\'t a host name. Use names like "api.example.com" or "*.example.org" (no https://, no paths).')
                if "*" in hosts:
                    W('"hosts": ["*"] lets the app reach any website. People see "Connect to any website" when they install it.')

    pv = m.get("privacy")
    if not isinstance(pv, dict) or not isinstance(pv.get("collects"), list):
        E('"privacy" must say what the app collects: {"collects": [], "tracking": false}. An empty list means nothing. '
          f'Kinds: {", ".join(PRIVACY_KINDS)}.')
    else:
        for c in pv["collects"]:
            if c not in PRIVACY_KINDS:
                E(f'Unknown kind of data "{c}" in privacy.collects. Kinds: {", ".join(PRIVACY_KINDS)}.')
        if not isinstance(pv.get("tracking", False), bool):
            E('privacy.tracking must be true or false.')
        if pv["collects"] and "network" not in perms:
            W("The app has no internet access, so it can't send anything anywhere; privacy.collects can be empty.")

    win = m.get("window", {})
    if not isinstance(win, dict):
        E('"window" must be an object.')
        win = {}
    for k, lo, hi in (("width", 240, 4000), ("height", 200, 3000), ("min_width", 200, 4000), ("min_height", 160, 3000)):
        if k in win and not (isinstance(win[k], int) and lo <= win[k] <= hi):
            E(f'window.{k} must be a whole number from {lo} to {hi}.')
    if win.get("titlebar", "normal") not in ("normal", "minimal"):
        E('window.titlebar must be "normal" or "minimal".')
    for k in ("resizable",):
        if k in win and not isinstance(win[k], bool):
            E(f"window.{k} must be true or false.")

    ft = m.get("file_types", [])
    if not isinstance(ft, list):
        E('"file_types" must be a list.')
        ft = []
    for t in ft:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not isinstance(t.get("extensions"), list) or \
                not all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9]{1,16}", x) for x in t["extensions"]):
            E('Each file type needs a "name" and "extensions" like ["md", "txt"] (no dots).')
        elif "mime" in t and not (isinstance(t["mime"], str) and re.fullmatch(r"[a-z]+/[\w.+-]+", t["mime"])):
            E(f'"{t["mime"]}" isn\'t a MIME type.')
    if ft and "files" not in perms:
        W('The app opens file types but doesn\'t ask for "files"; it can read the files people open with it, '
          "but it can't save them under a new name.")

    errors += check_shortcuts(m)

    for k in m:
        if k not in ("id", "name", "version", "developer", "description", "entry", "icon", "permissions", "privacy",
                     "window", "file_types", "shortcuts", "categories", "keywords", "min_doodleos", "$schema"):
            W(f'doodle.json has "{k}", which DoodleOS doesn\'t use.')

    if root is not None and not errors:
        root = Path(root)
        for k, rel in (("entry", entry), ("icon", icon)):
            if not (root / rel).is_file():
                E(f'"{k}" names {rel}, which isn\'t in the app folder.')
    return errors, warnings

def safe_relpath(p):
    """True for a plain relative path inside the app: no "..", no absolute paths, no odd characters."""
    if not isinstance(p, str) or not p or len(p) > 400 or "\\" in p or p.startswith("/"):
        return False
    if any(ord(c) < 32 or c in '<>:"|?*' for c in p):
        return False
    parts = PurePosixPath(p).parts
    return all(x not in ("", ".", "..") for x in parts)

# ---------------------------------------------------------------- source checks (doodle-sdk check / pack)
SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
SRC_RE = re.compile(r"""\bsrc\s*=\s*["']?([^"' >]+)""", re.I)
REMOTE_CODE_RE = re.compile(r"""^\s*(?:import|export)\b[^;'"\n]*["'](?:https?:)?//|\bimport\s*\(\s*["'`](?:https?:)?//|\bimportScripts\s*\(\s*["'`](?:https?:)?//""", re.M)
JS_URL_RE = re.compile(r"""<[a-z][^>]*\b(?:href|src|action|formaction)\s*=\s*["']?\s*javascript:""", re.I)
HANDLER_RE = re.compile(r"""<[a-z][^>]*\son[a-z]+\s*=""", re.I)

def app_files(root):
    """Every file that goes into the package, as (relative path, Path). Skips version control, OS litter and
    dependencies folders. Symbolic links are refused: a package holds plain files only."""
    root = Path(root)
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_NAMES and not d.startswith("."))
        for f in sorted(fns):
            if f in SKIP_NAMES or f.startswith(".") or f.endswith((".doodle", ".doodle.part")):   # never a package in a package
                continue
            p = Path(dp) / f
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                raise PackageError(f"{rel} is a symbolic link. Packages hold plain files only; copy the file in instead.")
            if not p.is_file():
                continue
            rel = unicodedata.normalize("NFC", rel)
            if not safe_relpath(rel):
                raise PackageError(f"{rel}: file names can't contain < > : \" | ? * or control characters.")
            out.append((rel, p))
    if len(out) > MAX_FILES:
        raise PackageError(f"The app has {len(out)} files; the most a package can hold is {MAX_FILES}.")
    return out

ASKS_RE = re.compile(r"""<(?:script|link|img|source|audio|video)\b[^>]*?\s(?:src|href)\s*=\s*["']([^"'<>{}$]+)["']""", re.I)
IMPORT_RE = re.compile(r"""^\s*(?:import|export)\b[^"'`;]*?["'](\.{0,2}/[^"']+)["']""", re.M)

def missing_files(rel, text, names, html):
    """Warnings for files a page or a script asks for that the app doesn't have (a renamed file, a typing slip)."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S) if html else text
    out = []
    for ask in dict.fromkeys((ASKS_RE if html else IMPORT_RE).findall(text)):
        path = urllib.parse.unquote(re.split(r"[?#]", ask, maxsplit=1)[0])
        if not path or path.startswith(("//", "/_doodle/")) or re.match(r"[a-z][a-z0-9+.-]*:", path, re.I):
            continue
        full = posixpath.normpath(path[1:] if path.startswith("/") else posixpath.join(posixpath.dirname(rel), path))
        if unicodedata.normalize("NFC", full) not in names:
            out.append(f"{rel}: asks for {ask}, but the app has no such file.")
    return out

def check_sources(root):
    """(errors, warnings) for the app's files: the rules the sandbox enforces, found before people meet them."""
    errors, warnings = [], []
    total = 0
    files = app_files(root)
    names = {rel for rel, _p in files}
    for rel, p in files:
        size = p.stat().st_size
        total += size
        if size > MAX_FILE:
            errors.append(f"{rel} is {size >> 20} MB; one file can be at most {MAX_FILE >> 20} MB.")
        if rel.lower().endswith((".html", ".htm")):
            text = p.read_text(encoding="utf-8", errors="replace")
            for attrs, body in SCRIPT_RE.findall(text):
                src = SRC_RE.search(attrs)
                if src:
                    if re.match(r"(https?:)?//", src.group(1), re.I):
                        errors.append(f"{rel}: <script src=\"{src.group(1)}\"> loads code from the internet. "
                                      "Apps can only run their own code: put the file in the app folder.")
                elif body.strip() and "json" not in attrs.lower():
                    errors.append(f"{rel}: a <script> with code inside the page. It won't run (apps can only run "
                                  "code from their own .js files); move it into a .js file.")
            if HANDLER_RE.search(text):
                warnings.append(f"{rel}: onclick=… style attributes won't run; use addEventListener in your .js file.")
            warnings += missing_files(rel, text, names, True)
            if JS_URL_RE.search(text):
                errors.append(f"{rel}: a javascript: link. It's blocked in apps; use addEventListener in your .js file.")
        elif rel.lower().endswith((".js", ".mjs")):
            text = p.read_text(encoding="utf-8", errors="replace")
            warnings += missing_files(rel, text, names, False)
            if re.search(r"\beval\s*\(|\bnew\s+Function\s*\(", text):
                warnings.append(f"{rel}: eval() and new Function() are blocked in apps.")
            if REMOTE_CODE_RE.search(text):
                errors.append(f"{rel}: imports code from the internet. Apps can only run their own code: put the file in the app folder.")
    if total > MAX_TOTAL:
        errors.append(f"The app is {total >> 20} MB; a package can be at most {MAX_TOTAL >> 20} MB.")
    return errors, warnings

# What an app's code looks like when it uses a permission. Only for advice: the sandbox decides, not this.
USES = {
    "ai": r"\bdoodle\.ai\b",
    "files": r"\bdoodle\.files\.(?:open|save|write)\b|type\s*=\s*[\"']?file\b",
    "camera": r"\bgetUserMedia\b[\s\S]{0,200}?\bvideo\b",
    "microphone": r"\bgetUserMedia\b[\s\S]{0,200}?\baudio\b",
    "notifications": r"\bdoodle\.notify\b|\bnew\s+Notification\b",
    "clipboard": r"\bclipboard\.(?:readText|read)\b",
    "network": r"\b(?:fetch\s*\(|XMLHttpRequest\b|WebSocket\b|EventSource\b|sendBeacon\b)",
}

def check_uses(root, m):
    """Warnings when doodle.json and the code don't agree about permissions: one that's missing (the call will fail),
    or one that's asked for and never used (people trust an app more when it asks for less)."""
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for rel, p in app_files(root)
                     if rel.lower().endswith((".js", ".mjs", ".html", ".htm")))
    if re.search(r"\}\s*=\s*(?:window\.)?doodle\b|\bdoodle\s*\[|=\s*(?:window\.)?doodle\s*[;,\n)]", text):
        return []                                      # doodle goes by another name in this code: can't tell
    perms, out = m.get("permissions") or {}, []
    for k, pattern in USES.items():
        used = bool(re.search(pattern, text))
        if k == "network":
            far = re.search(r"""["'`](?:https?|wss?)://""", text)
            if k not in perms and used and far:
                out.append('The code seems to connect to the internet, but doodle.json doesn\'t ask for "network", so that will fail.')
            elif k in perms and not used and not far:
                out.append('doodle.json asks for "network", but the code doesn\'t seem to connect to anything. Leave it out if you don\'t need it.')
        elif used and k not in perms and not (k == "clipboard" or k in ("camera", "microphone")):
            out.append(f'The code uses {"doodle.notify" if k == "notifications" else "doodle." + k}, but doodle.json doesn\'t ask for "{k}", so that will fail. Add it to "permissions".')
        elif used and k not in perms:
            out.append(f'The code seems to use the {k}, but doodle.json doesn\'t ask for "{k}", so that will fail. Add it to "permissions".')
        elif k in perms and not used and not (k == "files" and m.get("file_types")) and not (k == "clipboard" and "clipboard.writeText" in text):
            out.append(f'doodle.json asks for "{k}", but the code doesn\'t seem to use it. Leave it out if you don\'t need it: people trust apps that ask for less.')
    return out

def check_app(root):
    m = load_manifest(root)
    e1, w1 = check_manifest(m, root)
    e2, w2 = check_sources(root)
    if not e1 + e2:
        w2 += check_uses(root, m)
    if m.get("shortcuts") and not e1 + e2:
        code = (p.read_text(encoding="utf-8", errors="replace") for rel, p in app_files(root) if rel.lower().endswith((".js", ".mjs")))
        if not any(re.search(r"""["'`]shortcut["'`]""", t) for t in code):
            w2.append("The app has shortcuts, but none of its .js files listens for them: doodle.on('shortcut', s => { … s.id … }).")
    return m, e1 + e2, w1 + w2

# ---------------------------------------------------------------- keys and signatures
def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        raise PackageError("Signing needs the Python package “cryptography” (on DoodleOS and Debian: sudo apt install "
                           "python3-cryptography; elsewhere: install the SDK again from https://doodleos-dev.kvchub.com/#start).")
    return serialization, Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature

def fingerprint(pub_raw):
    """A short, readable name for a developer key: 16 hex digits in groups of four."""
    h = hashlib.sha256(pub_raw).hexdigest()[:16].upper()
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))

def keygen(directory=DEV_KEY_DIR, force=False):
    serialization, Priv, _Pub, _Bad = _crypto()
    directory = Path(directory)
    key, pub = directory / "signing-key.pem", directory / "signing-key.pub"
    if key.exists() and not force:
        raise PackageError(f"You already have a signing key ({key}). Keep using it: updates to your apps must be "
                           "signed with the same key. (--force makes a new one.)")
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    k = Priv.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub.write_bytes(base64.b64encode(raw) + b"\n")
    return key, fingerprint(raw)

def load_key(path=None):
    serialization, _Priv, _Pub, _Bad = _crypto()
    path = Path(path or DEV_KEY_DIR / "signing-key.pem")
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError:
        raise PackageError(f"No signing key at {path}. Make one with: doodle-sdk keygen")
    except (ValueError, TypeError) as e:
        raise PackageError(f"{path} isn't an unencrypted Ed25519 key: {e}")

def contents_text(entries):
    """entries: [(path, size, sha256)] → the exact bytes that get signed."""
    return "".join(f"{h} {n} {p}\n" for p, n, h in sorted(entries)).encode()

def parse_contents(b):
    out = {}
    for line in b.decode("utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) (\d+) (.+)", line)
        if not m or not safe_relpath(m.group(3)) or m.group(3) in out:
            raise PackageError("The package's list of files is damaged.")
        out[m.group(3)] = (int(m.group(2)), m.group(1))
    return out

def _sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

ZIP_DATE = (2020, 1, 1, 0, 0, 0)                  # fixed, so the same source makes the same package

def pack(root, out=None, key_path=None):
    """Check, sign and zip an app folder. Returns (output path, manifest, fingerprint)."""
    serialization, _Priv, _Pub, _Bad = _crypto()
    root = Path(root).resolve()
    m, errors, _w = check_app(root)
    if errors:
        raise PackageError("Fix these first:\n  • " + "\n  • ".join(errors))
    key = load_key(key_path)
    files = app_files(root)
    entries = [(rel, p.stat().st_size, _sha256_file(p)) for rel, p in files]
    contents = contents_text(entries)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sig = {"format": FORMAT, "key": base64.b64encode(raw).decode(), "sig": base64.b64encode(key.sign(contents)).decode()}
    if not out:   # next to the folder when run from inside it, so the next package doesn't pick it up
        here = Path.cwd().resolve()
        out = (root.parent if here == root or root in here.parents else here) / f"{m['id']}-{m['version']}.doodle"
    out = Path(out)
    tmp = out.with_name(out.name + ".part")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in (("META-INF/CONTENTS", contents), ("META-INF/SIGNATURE", json.dumps(sig, indent=1).encode())):
            zi = zipfile.ZipInfo(name, ZIP_DATE)
            zi.external_attr = 0o100644 << 16
            zi.create_system = 3          # the same on every system
            z.writestr(zi, data, zipfile.ZIP_DEFLATED)
        for rel, p in files:
            zi = zipfile.ZipInfo(rel, ZIP_DATE)
            zi.external_attr = 0o100644 << 16
            zi.create_system = 3          # the same on every system
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as src, z.open(zi, "w") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
    os.replace(tmp, out)
    return out, m, fingerprint(raw)

# ---------------------------------------------------------------- reading a package
class Package:
    """A .doodle file whose signature has been checked. The files themselves are checked while installing."""

    def __init__(self, path):
        _ser, _Priv, Pub, Bad = _crypto()
        self.path = Path(path)
        try:
            self.zip = zipfile.ZipFile(self.path)
        except (zipfile.BadZipFile, OSError) as e:
            raise PackageError(f"This isn't a DoodleOS app package ({e}).")
        infos = self.zip.infolist()
        if len(infos) > MAX_FILES + 2:
            raise PackageError("The package has too many files.")
        names, total = {}, 0
        for zi in infos:
            n = zi.filename
            if zi.is_dir():
                continue
            kind = (zi.external_attr >> 16) & 0o170000
            if kind not in (0, stat.S_IFREG):
                raise PackageError(f"The package holds something that isn't a plain file ({n}).")
            if not safe_relpath(n) or unicodedata.normalize("NFC", n) != n or n in names:
                raise PackageError(f"The package has a file with a name that isn't allowed ({n!r}).")
            if zi.file_size > MAX_FILE or (zi.file_size > (8 << 20) and zi.compress_size * 400 < zi.file_size):
                raise PackageError(f"{n} is too large or suspiciously compressed.")
            total += zi.file_size
            names[n] = zi
        if total > MAX_TOTAL:
            raise PackageError("The package is too large.")
        try:
            contents = self.zip.read("META-INF/CONTENTS")
            sig = json.loads(self.zip.read("META-INF/SIGNATURE"))
            raw = base64.b64decode(sig["key"], validate=True)
            signature = base64.b64decode(sig["sig"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise PackageError("The package isn't signed. Ask the developer for a signed copy (doodle-sdk pack signs it).")
        if sig.get("format") != FORMAT or len(raw) != 32:
            raise PackageError("This package was made for a newer DoodleOS. Update DoodleOS, then try again.")
        try:
            Pub.from_public_bytes(raw).verify(signature, contents)
        except Bad:
            raise PackageError("The package's signature doesn't match its contents. It was changed after it was "
                               "signed, so it may not be what the developer made. Don't install it.")
        self.files = parse_contents(contents)
        inside = {n for n in names if not n.startswith("META-INF/")}
        if inside != set(self.files):
            raise PackageError("The package holds files that weren't signed, or is missing some. Don't install it.")
        for n, (size, _h) in self.files.items():
            if names[n].file_size != size:
                raise PackageError(f"{n} isn't the size that was signed. Don't install it.")
        self.key = raw
        self.contents_sha = hashlib.sha256(contents).hexdigest()
        self.fingerprint = fingerprint(raw)
        try:
            self.manifest = json.loads(self.zip.read("doodle.json"))
        except (KeyError, ValueError):
            raise PackageError("The package has no readable doodle.json.")
        errors, _w = check_manifest(self.manifest)
        if errors:
            raise PackageError("The app's description (doodle.json) has problems:\n  • " + "\n  • ".join(errors))
        for k in ("entry", "icon"):
            if self.manifest.get(k, "index.html") not in self.files:
                raise PackageError(f"The package is missing its {k} file.")
        self.id = self.manifest["id"]
        self.verified = verified_name(raw)
        self.notary = self._notary(names)
        self.revoked = revoked_reason(self.id, raw, self.contents_sha)

    def _notary(self, names):
        """The Doodle Signature: {"issued", "key", "checks"} if a valid ticket for exactly this package is inside."""
        if TICKET not in names or TICKET_SIG not in names:
            return None
        _ser, _Priv, Pub, Bad = _crypto()
        try:
            raw_ticket = self.zip.read(TICKET)
            sig = base64.b64decode(self.zip.read(TICKET_SIG).strip(), validate=True)
            t = json.loads(raw_ticket)
            key = notary_keys().get(t.get("key"))
            if not key:
                return None
            Pub.from_public_bytes(key).verify(sig, raw_ticket)
        except (KeyError, ValueError, TypeError, Bad):
            return None
        same = (t.get("format") == 1 and t.get("app") == self.id and t.get("version") == self.manifest.get("version")
                and t.get("developer") == base64.b64encode(self.key).decode() and t.get("contents") == self.contents_sha)
        return {"issued": t.get("issued"), "key": t.get("key"), "checks": t.get("checks", {})} if same else None

    def close(self):
        """Lets go of the file (Windows won't replace a file that's open)."""
        self.zip.close()

    def icon_bytes(self):
        return self.zip.read(self.manifest["icon"])

    def summary(self):
        """What the install window and `doodle-sdk info` show."""
        m = self.manifest
        prev = registry().get(self.id)
        installed = find_app(self.id)
        return {
            "id": self.id, "name": m["name"], "version": m["version"], "developer": m["developer"],
            "description": m.get("description", ""), "fingerprint": self.fingerprint, "verified": self.verified,
            "permissions": describe_permissions(m), "privacy": describe_privacy(m),
            "shortcuts": describe_shortcuts(m),
            "size": sum(s for s, _h in self.files.values()),
            "installed_version": installed[1]["version"] if installed else None,
            "key_changed": bool(prev and prev.get("key") != base64.b64encode(self.key).decode()),
            "notarized": bool(self.notary), "revoked": self.revoked,
            "needs_approval": not (self.notary or self.verified),
        }

def verified_name(raw):
    """The developer's name if their key is on the system's list of verified developers, else None.
    Lists are files of "<base64 public key> <name>" lines in TRUSTED_DIRS."""
    b = base64.b64encode(raw).decode()
    for d in TRUSTED_DIRS:
        try:
            for f in sorted(d.iterdir()):
                for line in f.read_text(encoding="utf-8").splitlines():
                    k, _, name = line.strip().partition(" ")
                    if k == b:
                        return name.strip() or "Verified developer"
        except OSError:
            continue
    return None

def describe_permissions(m):
    out = []
    for k, v in (m.get("permissions") or {}).items():
        if k not in PERMISSIONS:
            continue
        text = PERMISSIONS[k]
        if k == "network":
            hosts = v.get("hosts", [])
            text = "Connect to any website" if "*" in hosts else "Connect to " + ", ".join(h.removeprefix("*.") for h in hosts[:4]) + \
                (f" and {len(hosts) - 4} more" if len(hosts) > 4 else "")
        out.append({"name": k, "text": text, "purpose": _purpose(v).strip(), "asked": k in ASKED or k == "ai"})
    if "network" not in (m.get("permissions") or {}):
        out.append({"name": "offline", "text": "No internet access", "asked": False,
                    "purpose": "DoodleOS keeps this app offline, so it can't send anything anywhere."})
    return out

def describe_privacy(m):
    pv = m.get("privacy") or {}
    kinds = [PRIVACY_KINDS[c] for c in pv.get("collects", []) if c in PRIVACY_KINDS]
    online = "network" in (m.get("permissions") or {})
    return {"collects": kinds if online else [], "tracking": bool(pv.get("tracking")) and online,
            "text": ("Collects: " + ", ".join(kinds) if kinds and online else "Doesn't collect data") +
                    (" · Tracks you across apps and websites" if pv.get("tracking") and online else "")}

# ---------------------------------------------------------------- Doodle Signature (notarization)
def notary_keys():
    """{key id: raw Ed25519 public key}: files <id>.pub holding the key in base64."""
    out = {}
    for d in NOTARY_KEY_DIRS:
        try:
            for f in sorted(d.glob("*.pub")):
                try:
                    raw = base64.b64decode(f.read_text(encoding="utf-8").strip(), validate=True)
                except (OSError, ValueError):
                    continue
                if len(raw) == 32 and re.fullmatch(r"[a-z0-9-]{1,40}", f.stem):
                    out[f.stem] = raw
        except OSError:
            continue
    return out

def _canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def make_ticket(pkg, checks, key, key_id):
    """The notary's side: a ticket for exactly this package. Returns (ticket bytes, base64 signature)."""
    t = {"format": 1, "app": pkg.id, "version": pkg.manifest["version"], "developer": base64.b64encode(pkg.key).decode(),
         "contents": pkg.contents_sha, "issued": int(time.time()), "key": key_id, "checks": checks}
    b = _canonical(t)
    return b, base64.b64encode(key.sign(b))

def staple(path, ticket, sig, out=None):
    """Puts a notary ticket into a .doodle file (replacing any older one). The developer's signature is untouched."""
    path = Path(path)
    out = Path(out or path)
    tmp = out.with_name(out.name + ".part")
    with zipfile.ZipFile(path) as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for zi in src.infolist():
            if zi.filename in (TICKET, TICKET_SIG):
                continue
            z.writestr(zi, src.read(zi), zi.compress_type)
        for name, data in ((TICKET, ticket), (TICKET_SIG, sig)):
            zi = zipfile.ZipInfo(name, ZIP_DATE)
            zi.external_attr = 0o100644 << 16
            zi.create_system = 3          # the same on every system
            z.writestr(zi, data, zipfile.ZIP_DEFLATED)
    os.replace(tmp, out)
    return out

def sign_revocations(entries, key, key_id):
    """The notary's side: the signed list of apps DoodleOS learned are harmful."""
    body = {"format": 1, "issued": int(time.time()), "revoked": entries}
    return {"list": body, "key": key_id, "sig": base64.b64encode(key.sign(_canonical(body))).decode()}

def revocations():
    """Every entry from the signed lists DoodleOS has (each list's signature checked; a bad list is ignored)."""
    _ser, _Priv, Pub, Bad = _crypto()
    keys, out = notary_keys(), []
    for f in REVOKED_FILES:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            Pub.from_public_bytes(keys[d["key"]]).verify(base64.b64decode(d["sig"]), _canonical(d["list"]))
            out += [e for e in d["list"].get("revoked", []) if isinstance(e, dict)]
        except (OSError, ValueError, KeyError, TypeError, Bad):
            continue
    return out

def revoked_reason(app_id, key_raw, contents_sha):
    """Why DoodleOS refuses this app (or this developer, or this exact build), or None."""
    dev = base64.b64encode(key_raw).decode() if isinstance(key_raw, bytes) else key_raw
    for e in revocations():
        if (e.get("contents") and e["contents"] == contents_sha) or (e.get("developer") and e["developer"] == dev) or \
           (e.get("app") and e["app"] == app_id and not e.get("contents") and not e.get("developer")):
            return str(e.get("reason") or "reported as harmful")
    return None

# ---------------------------------------------------------------- Doodle Antivirus
def antivirus(req, timeout=150):
    """One request to Doodle Antivirus (doodle-avd, $XDG_RUNTIME_DIR/doodle/av.sock). None if it isn't running."""
    import socket
    if not hasattr(socket, "AF_UNIX") or not hasattr(os, "getuid"):
        return None
    sock = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}") / "doodle" / "av.sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock))
        s.sendall((json.dumps(req) + "\n").encode())
        line = s.makefile("rb").readline(1 << 22)
        return json.loads(line) if line else None
    except (OSError, ValueError):
        return None
    finally:
        s.close()

# ---------------------------------------------------------------- App Check (Settings › Privacy & Security)
def _app_check():
    d = _read_json(APP_CHECK)
    d.setdefault("allowed", {})
    d.setdefault("blocked", {})
    return d

def app_key(app_id, key_b64):
    """App Check's key for an installed app: its id and its developer's key (an imposter gets asked about again)."""
    return "app:" + app_id + ":" + hashlib.sha256(key_b64.encode()).hexdigest()[:16]

def app_check_allowed(key):
    return key in _app_check()["allowed"]

def app_check_block(key, info):
    """Remembers that something was stopped, for Settings to offer "Open Anyway". Returns the entry."""
    with _locked(APP_CHECK):
        d = _app_check()
        entry = {**d["blocked"].get(key, {}), **{k: v for k, v in info.items() if isinstance(v, (str, int, bool))}, "at": int(time.time())}
        d["blocked"][key] = entry
        # the list stays short: the newest 30
        d["blocked"] = dict(sorted(d["blocked"].items(), key=lambda kv: -kv[1].get("at", 0))[:30])
        _write_json(APP_CHECK, d)
    return entry

def app_check_allow(key):
    """"Open Anyway": from now on this exact app or file opens. Returns the entry, or None if it wasn't blocked."""
    with _locked(APP_CHECK):
        d = _app_check()
        entry = d["blocked"].pop(key, None)
        if entry is None:
            return None
        entry["allowed_at"] = int(time.time())
        d["allowed"][key] = entry
        _write_json(APP_CHECK, d)
    return entry

def app_check_forget(key):
    with _locked(APP_CHECK):
        d = _app_check()
        d["allowed"].pop(key, None)
        d["blocked"].pop(key, None)
        _write_json(APP_CHECK, d)

def app_check_listing():
    d = _app_check()
    def items(which):
        return sorted(({"key": k, **v} for k, v in d[which].items()), key=lambda e: -e.get("at", 0))
    return {"blocked": items("blocked"), "allowed": items("allowed")}

def may_open(app_id):
    """Whether an installed app may open now: (True, None) or (False, {"why": "unverified"|"revoked", …}).
    Apps that came with the system, carry a Doodle Signature or come from a verified developer open straight away."""
    found = find_app(app_id)
    if not found:
        return False, {"why": "missing"}
    folder, m = found
    if folder.parent == SYSTEM_APPS:
        return True, None
    reg = registry().get(app_id) or {}
    why = revoked_reason(app_id, reg.get("key", ""), reg.get("contents", "")) if reg else None
    if why:
        return False, {"why": "revoked", "reason": why, "name": m.get("name", app_id)}
    if reg.get("notarized") or reg.get("verified"):
        return True, None
    key = app_key(app_id, reg.get("key", ""))
    if app_check_allowed(key):
        return True, None
    app_check_block(key, {"name": m.get("name", app_id), "kind": "doodle", "app": app_id, "developer": m.get("developer", "")})
    return False, {"why": "unverified", "key": key, "name": m.get("name", app_id)}

# ---------------------------------------------------------------- installed apps
@contextmanager
def _locked(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_name("." + path.name + ".lock"), "w") as lk:
        if fcntl:
            fcntl.flock(lk, fcntl.LOCK_EX)
        yield

def _read_json(p):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}

def _write_json(p, d):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(d, indent=1), encoding="utf-8")
    os.replace(tmp, p)

def registry():
    return _read_json(REGISTRY)

def find_app(app_id):
    """(folder, manifest) for an installed app, or None. A person's own install wins over the system's."""
    if not isinstance(app_id, str) or not ID_RE.fullmatch(app_id):
        return None
    for base in (USER_APPS, SYSTEM_APPS):
        d = base / app_id
        if (d / "doodle.json").is_file():
            try:
                m = load_manifest(d)
            except PackageError:
                continue
            if m.get("id") == app_id:
                return d, m
    return None

def installed():
    seen, out = set(), []
    reg = registry()
    for base, where in ((USER_APPS, "user"), (SYSTEM_APPS, "system")):
        try:
            dirs = sorted(base.iterdir())
        except OSError:
            continue
        for d in dirs:
            if d.name in seen or d.name.startswith(".") or not (d / "doodle.json").is_file():
                continue
            try:
                m = load_manifest(d)
            except PackageError:
                continue
            if m.get("id") != d.name:
                continue
            seen.add(d.name)
            r = reg.get(d.name, {})
            out.append({"id": d.name, "name": m.get("name", d.name), "version": m.get("version", ""),
                        "developer": m.get("developer", ""), "where": where, "dir": str(d),
                        "icon": str(d / m["icon"]) if isinstance(m.get("icon"), str) and safe_relpath(m["icon"]) else "",
                        "verified": r.get("verified") if where == "user" else "DoodleOS",
                        "fingerprint": r.get("fingerprint", ""), "manifest": m})
    return sorted(out, key=lambda a: a["name"].lower())

def install(pkg, allow_key_change=False):
    """Unpack a checked Package into the person's apps, checking every file. Returns the app folder."""
    reg_key = base64.b64encode(pkg.key).decode()
    if pkg.revoked:      # before anything is unpacked: a revoked update must never replace the copy already there
        raise PackageError(f"DoodleOS knows “{pkg.manifest['name']}” is harmful ({pkg.revoked}), so it wasn't installed.")
    with _locked(REGISTRY):
        prev = registry().get(pkg.id)
        if prev and prev.get("key") != reg_key and not allow_key_change:
            raise PackageError(f"This update of “{pkg.manifest['name']}” is signed by a different developer than the "
                               "copy you have. It may not be genuine, so it wasn't installed.")
        USER_APPS.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=f".{pkg.id}.", dir=USER_APPS))
        try:
            for name, (size, digest) in sorted(pkg.files.items()):
                dest = tmp / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                h, n = hashlib.sha256(), 0
                with pkg.zip.open(name) as src, open(dest, "wb") as dst:
                    for b in iter(lambda: src.read(1 << 20), b""):
                        n += len(b)
                        if n > size:
                            break
                        h.update(b)
                        dst.write(b)
                if n != size or h.hexdigest() != digest:
                    raise PackageError(f"{name} doesn't match what the developer signed. The app wasn't installed.")
                os.chmod(dest, 0o644)
            for dp, dns, _f in os.walk(tmp):
                for d in dns:
                    os.chmod(Path(dp) / d, 0o755)
            os.chmod(tmp, 0o755)
            final = USER_APPS / pkg.id
            old = None
            if final.exists():
                old = USER_APPS / f".{pkg.id}.old.{os.getpid()}"
                os.replace(final, old)
            os.replace(tmp, final)
            if old:
                shutil.rmtree(old, ignore_errors=True)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        reg = registry()
        reg[pkg.id] = {"key": reg_key, "fingerprint": pkg.fingerprint, "verified": pkg.verified,
                       "notarized": bool(pkg.notary), "notary_issued": (pkg.notary or {}).get("issued"),
                       "contents": pkg.contents_sha,
                       "version": pkg.manifest["version"], "name": pkg.manifest["name"],
                       "installed": int(time.time()), "first_installed": (prev or {}).get("first_installed", int(time.time()))}
        _write_json(REGISTRY, reg)
    register_desktop(final, pkg.manifest)
    return final

def register_desktop(folder, m):
    """The Launchpad/Spotlight entry, and the file types the app opens."""
    app_id = m["id"]
    DESKTOP_DIR.mkdir(parents=True, exist_ok=True)
    mimes = []
    xml = []
    for t in m.get("file_types", []):
        mime = t.get("mime") or f"application/x-{app_id.lower().replace('.', '-')}-{t['extensions'][0].lower()}"
        mimes.append(mime)
        globs = "".join(f'<glob pattern="*.{e}"/>' for e in t["extensions"])
        xml.append(f'<mime-type type="{mime}"><comment>{_xml(t["name"])}</comment>{globs}</mime-type>')
    clean = lambda s: re.sub(r"[\n\r;]", " ", str(s))
    lines = ["[Desktop Entry]", "Type=Application", f"Name={clean(m['name'])}",
             f"Comment={clean(m.get('description', ''))[:200]}", f"Exec=doodle-run {app_id} %U", f"Icon={folder / m['icon']}",
             f"StartupWMClass={app_id}", "Categories=" + ";".join(clean(c) for c in m.get("categories", ["Utility"])) + ";",
             f"X-Doodle-App={app_id}", "X-Doodle-Developer=" + clean(m.get("developer", ""))]
    if m.get("keywords"):
        lines.append("Keywords=" + ";".join(clean(k) for k in m["keywords"]) + ";")
    if mimes:
        lines.append("MimeType=" + ";".join(mimes) + ";")
    (DESKTOP_DIR / f"{app_id}.desktop").write_text("\n".join(lines) + "\n")
    if xml:
        pk = MIME_DIR / "packages"
        pk.mkdir(parents=True, exist_ok=True)
        (pk / f"doodle-{app_id}.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<mime-info xmlns='
                                                 '"http://www.freedesktop.org/standards/shared-mime-info">' + "".join(xml) + "</mime-info>\n")
        subprocess.run(["update-mime-database", str(MIME_DIR)], capture_output=True)
    subprocess.run(["update-desktop-database", "-q", str(DESKTOP_DIR)], capture_output=True)

def _xml(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def remove(app_id, keep_data=False):
    if not ID_RE.fullmatch(app_id or ""):
        raise PackageError("That isn't an app id.")
    d = USER_APPS / app_id
    if not d.exists():
        if (SYSTEM_APPS / app_id).exists():
            raise PackageError("That app came with the system; remove it with the system's package manager.")
        raise PackageError(f"{app_id} isn't installed.")
    shutil.rmtree(d)
    (DESKTOP_DIR / f"{app_id}.desktop").unlink(missing_ok=True)
    x = MIME_DIR / "packages" / f"doodle-{app_id}.xml"
    if x.exists():
        x.unlink()
        subprocess.run(["update-mime-database", str(MIME_DIR)], capture_output=True)
    subprocess.run(["update-desktop-database", "-q", str(DESKTOP_DIR)], capture_output=True)
    if not keep_data:
        shutil.rmtree(APP_DATA / app_id, ignore_errors=True)
        shutil.rmtree(HOME / ".cache/doodle/app-cache" / app_id, ignore_errors=True)
        forget_grants(f"doodle:{app_id}")
    with _locked(REGISTRY):
        reg = registry()
        if not keep_data:
            app_check_forget(app_key(app_id, (reg.get(app_id) or {}).get("key", "")))
            reg.pop(app_id, None)                # a later install may come from anyone again
        _write_json(REGISTRY, reg)

# ---------------------------------------------------------------- what the person allowed
def grants():
    return _read_json(GRANTS)

def grant(app, perm):
    """True (allowed), False (refused) or None (not asked yet)."""
    v = grants().get(app, {}).get(perm)
    return None if v is None else bool(v)

def set_grant(app, perm, allow, name=None):
    with _locked(GRANTS):
        g = grants()
        e = g.setdefault(app, {})
        if allow is None:
            e.pop(perm, None)
        else:
            e[perm] = bool(allow)
        if name:
            e["_name"] = name
        e["_at"] = int(time.time())
        _write_json(GRANTS, g)

def forget_grants(app):
    with _locked(GRANTS):
        g = grants()
        if g.pop(app, None) is not None:
            _write_json(GRANTS, g)
    ai = CONF / "ai-apps.json"                    # the AI service's own answers (see doodled perms.py)
    d = _read_json(ai)
    if d.pop(app, None) is not None:
        _write_json(ai, d)

# ---------------------------------------------------------------- the sandbox's web rules
def csp(m, app_id):
    """The Content-Security-Policy every page of the app gets. Only the app's own code runs; it can reach the
    hosts it declared, over HTTPS only, and nothing else."""
    hosts = ((m.get("permissions") or {}).get("network") or {}).get("hosts", [])
    if "*" in hosts:
        net = "https: wss:"
    else:
        net = " ".join(f"https://{h} wss://{h}" for h in hosts)
    me = f"'self' doodle-app://{app_id}"
    return "; ".join([
        f"default-src {me}",
        f"script-src {me} 'wasm-unsafe-eval'",
        f"style-src {me} 'unsafe-inline'",
        f"img-src {me} data: blob: {net}".rstrip(),
        f"media-src {me} data: blob: {net}".rstrip(),
        f"font-src {me} data: {net}".rstrip(),
        f"connect-src {me} {net}".rstrip(),
        f"worker-src {me} blob:",
        f"frame-src {me}", f"child-src {me} blob:",
        "object-src 'none'", f"base-uri {me}", f"form-action {me}", "frame-ancestors 'none'",
    ])

def data_dir(app_id, dev=False):
    d = APP_DATA / (f"dev.{app_id}" if dev else app_id)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d
