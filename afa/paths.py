"""Path normalisation and the event record."""
from __future__ import annotations
import posixpath, re, unicodedata
from urllib.parse import unquote

# ───────────────────────── paths ─────────────────────────

_WIN_PATH = re.compile(r"^[A-Za-z]:[\\/]")


def norm_path(p, cwd=None, home=None):
    """Normalized absolute path (NFC), or None when a relative path has no known base."""
    if not p:
        return None
    p = str(p)
    if p.lower().startswith("file:"):
        p = re.sub(r"^file:(//[^/]*)?", "", p, flags=re.I)
        p = unquote(p)
        if re.match(r"^/[A-Za-z]:[\\/]", p):
            p = p[1:]
    p = unicodedata.normalize("NFC", p)
    if _WIN_PATH.match(p):
        return posixpath.normpath(p.replace("\\", "/"))
    if p == "~" or p.startswith("~/"):
        if not home:
            return None
        p = home + p[1:]
    if not p.startswith("/"):
        if not cwd:
            return None
        p = cwd.rstrip("/") + "/" + p
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = p[1:]
    for pre in ("/System/Volumes/Data/", "/Volumes/Macintosh HD/", "/Volumes/Data/"):
        if p.startswith(pre):
            p = "/" + p[len(pre):]
    for short in ("/tmp", "/var", "/etc"):
        if p == short or p.startswith(short + "/"):
            p = "/private" + p
    return p


def in_trash(path):
    return bool(re.search(r"/\.Trash(?:/|$)|/\.Trashes/\d+(?:/|$)", path or ""))


def is_glob(p):
    return bool(p) and any(c in p for c in "*?[")


def home_owner(path):
    """('mac'|'win', user) for a path under a user home, else None."""
    p = norm_path(path) if path else None
    if not p:
        return None
    m = re.match(r"^/Users/([^/]+)", p)
    if m and m.group(1) != "Shared":
        return "mac", m.group(1)
    m = re.match(r"^[A-Za-z]:/Users/([^/]+)", p)
    return ("win", m.group(1)) if m else (("win", "?") if _WIN_PATH.match(p) else None)


# ───────────────────────── events ─────────────────────────

class Event:
    """One record. status: executed | attempt | unknown | proposed | observed."""
    __slots__ = ("ts", "t0", "t1", "layer", "source", "action", "target", "detail", "actor_family", "paths",
                 "inputs", "links", "status", "origin", "reason", "session", "foreign", "unresolved",
                 "path_basis", "command", "node", "flags", "eid", "count", "only_if", "file_type", "clock", "gui")

    def __init__(self, ts, layer, source, action, target="", detail="", actor_family=None, **kw):
        self.ts, self.layer, self.source, self.action = ts, layer, source, action
        self.target, self.detail, self.actor_family = target, detail, actor_family
        self.only_if = self.file_type = None    # `find` conditions that were not evaluated; f or d
        self.gui = None                         # agent operated the screen: bundle id of the app, "" if not recorded
        self.clock = None                       # disagreement between two times of the same record
        self.t0 = self.t1 = self.reason = self.session = self.origin = self.node = self.eid = None
        self.paths, self.inputs, self.links, self.unresolved, self.flags = [], [], [], [], ()
        self.status, self.path_basis, self.command, self.foreign, self.count = "observed", "explicit", "", False, 1
        for k, v in kw.items():
            setattr(self, k, v)

    def row(self):
        iso = lambda t: t.isoformat() if t else None
        return {"ts": iso(self.ts), "window": [iso(self.t0), iso(self.t1)] if (self.t0 or self.t1) else None,
                "layer": self.layer, "source": self.source, "action": self.action, "target": self.target,
                "detail": self.detail, "actor_family": self.actor_family, "origin": self.origin,
                "status": self.status, "reason": self.reason, "paths": self.paths, "inputs": self.inputs,
                "links": self.links, "unresolved": self.unresolved, "path_basis": self.path_basis,
                "session": self.session, "clock_mismatch": self.clock, "foreign_host": self.foreign, "flags": list(self.flags)}
