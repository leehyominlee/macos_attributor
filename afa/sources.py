"""Finding the artifacts on a live Mac, a mounted image or a collected copy."""
from __future__ import annotations
import glob, json, os, re

from .context import Sources

# ───────────────────────── source discovery ─────────────────────────

def discover_live(home, root):
    s = Sources()
    L = os.path.join(home, "Library")
    ex = lambda p: [p] if os.path.exists(p) else []
    s.knowledgec = ex(os.path.join(L, "Application Support/Knowledge/knowledgeC.db"))
    s.history = ex(os.path.join(home, ".zsh_history")) + ex(os.path.join(home, ".bash_history")) + \
        glob.glob(os.path.join(glob.escape(home), ".zsh_sessions/*.history"))
    for base in (os.path.join(root, ".fseventsd"), os.path.join(root, "System/Volumes/Data/.fseventsd")):
        if os.path.isdir(base) and not any(os.path.samefile(base, x[0]) for x in s.fsevents):
            s.fsevents.append((base, "/"))
    for v in glob.glob(os.path.join(glob.escape(root), "Volumes/*/.fseventsd")):
        s.fsevents.append((v, "/Volumes/" + os.path.basename(os.path.dirname(v))))
    s.sfl = glob.glob(os.path.join(glob.escape(L), "Application Support/com.apple.sharedfilelist/**/*.sfl*"), recursive=True)
    s.office = [p for p in glob.glob(os.path.join(glob.escape(L), "Containers/com.microsoft.*/Data/Library/Preferences/*.securebookmarks.plist"))
                if "/._" not in p]
    logical = logical_home(home, root)
    t = os.path.join(home, ".Trash")
    if os.path.isdir(t):
        s.trash_dirs = [(t, logical + "/.Trash")]
        s.trash_ds = [(p, logical + "/.Trash") for p in ex(os.path.join(t, ".DS_Store"))]
    s.tcc = ex(os.path.join(L, "Application Support/com.apple.TCC/TCC.db")) + ex(os.path.join(root, "Library/Application Support/com.apple.TCC/TCC.db"))
    cx, cc, ag, ch = (os.path.join(home, ".codex"), os.path.join(home, ".claude"), os.path.join(home, ".gemini/antigravity"),
                      os.path.join(L, "Application Support/Claude"))
    s.codex_db = ex(os.path.join(cx, "thread_history_1.sqlite"))
    s.codex_rollout = _walk(cx, r"^rollout.*\.jsonl$", ("sessions", "archived_sessions"))
    s.claude_jsonl = _walk(cc, r"\.jsonl$", ("projects",))
    s.antigravity = _walk(ag, r"transcript.*\.jsonl$", ("brain",))
    s.claude_chat = ex(ch)
    s.account_dirs = {"codex": cx, "claude-code": cc, "antigravity": ag, "claude-chat": ch}
    for fam, d in (("codex", os.path.join(cx, "sessions")), ("claude-code", os.path.join(cc, "projects")),
                   ("antigravity", os.path.join(ag, "brain")), ("claude-chat", os.path.join(ch, "IndexedDB"))):
        s.store_dirs[fam] = (d, "missing" if not os.path.isdir(d) else "readable" if os.access(d, os.R_OK) else "unreadable")
    return s


def _walk(base, rx, subs):
    return sorted(os.path.join(r, f) for sub in subs for r, _d, fs in os.walk(os.path.join(base, sub)) for f in fs if re.search(rx, f))


def discover_evidence(dirs, s=None):
    """Loose collections: recognize artifacts by name and by the first records, whatever the folder layout."""
    s = s or Sources()
    for top in dirs:
        if os.path.isfile(top):
            _classify(top, s); continue
        name = os.path.basename(os.path.abspath(top))
        if name.endswith("fseventsd"):          # the log folder itself was given
            s.fsevents.append((top, _mount_of(name))); continue
        if name == "IndexedDB":
            s.claude_chat.append(os.path.dirname(os.path.abspath(top))); continue
        for r, ds, fs in os.walk(top):
            for d in list(ds):
                if d.endswith("fseventsd"):
                    s.fsevents.append((os.path.join(r, d), _mount_of(d))); ds.remove(d)
                elif d == "IndexedDB":
                    s.claude_chat.append(r); ds.remove(d)
            for f in sorted(fs):
                _classify(os.path.join(r, f), s)
    have = {p for p, _m in s.fsevents}
    s.fsevents = [(p, m) for p, m in s.fsevents if not (p.endswith(".zip") and p[:-4] in have)]
    return s


def _mount_of(name):
    lab = re.sub(r"[_.]*fseventsd(\.zip)?$", "", name)
    return "/" if lab.upper() in ("", "DATA", "MACINTOSH HD") else "/Volumes/" + lab


def _classify(p, s):
    n = os.path.basename(p)
    if n.startswith("._"):
        return
    if n in ("zsh_history", ".zsh_history", ".bash_history", "bash_history") or n.endswith(".history"):
        s.history.append(p)
    elif n.endswith(".securebookmarks.plist"):
        s.office.append(p)
    elif re.search(r"\.sfl\d?$", n):
        s.sfl.append(p)
    elif n in ("knowledgeC.db", "Knowledge.zip", "knowledgeC.zip"):
        s.knowledgec.append(p)
    elif n.endswith("fseventsd.zip"):
        s.fsevents.append((p, _mount_of(n)))
    elif n == "TCC.db":
        s.tcc.append(p)
    elif n in (".DS_Store", "DS_Store") and os.path.basename(os.path.dirname(p)) in (".Trash", "Trash", "_Trash"):
        s.trash_ds.append((p, None))
    elif re.match(r"thread_history.*\.sqlite$", n):
        s.codex_db.append(p)
    elif re.search(r"indexeddb.*\.json$", n, re.I):
        s.claude_chat_json.append(p)
    elif n.endswith(".jsonl"):
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                head = [json.loads(x) for x in [f.readline() for _ in range(5)] if x.strip()]
        except (OSError, json.JSONDecodeError):
            return
        if any(isinstance(d, dict) and d.get("type") == "session_meta" for d in head):
            s.codex_rollout.append(p)
        elif any(isinstance(d, dict) and "step_index" in d for d in head):
            s.antigravity.append(p)
        elif any(isinstance(d, dict) and "sessionId" in d for d in head):
            s.claude_jsonl.append(p)


def logical_home(home, root):
    h, r = os.path.abspath(home).replace("\\", "/"), os.path.abspath(root).replace("\\", "/").rstrip("/")
    if r and h.startswith(r + "/"):
        h = h[len(r):]
    m = re.search(r"/Users/[^/]+$", h)
    return m.group(0) if m else h
