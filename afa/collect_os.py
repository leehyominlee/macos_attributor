"""Collectors for operating system records."""
from __future__ import annotations
import os, plistlib, re, sqlite3, zipfile
from datetime import datetime, timezone

from .config import kst_str, mac_time, to_utc
from .paths import Event, norm_path
from .commands import ShellState, command_events
from .formats import fse_flags, parse_bookmark, parse_ds_store, parse_fsevents, safe_gunzip, unmetafy, zip_mtime
from .context import AI_APPS, SESSION_FILE, SESSION_STORE

# ───────────────────────── OS collectors ─────────────────────────

def _rb(path, rep, name):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        rep.blocked(name, "unreadable (%s)" % type(e).__name__)
        return None


def open_db_copy(path, tmp):
    """Copy a SQLite file (or a ZIP holding it) with its WAL to a temporary folder and open the copy."""
    import shutil, tempfile
    d = tempfile.mkdtemp(dir=tmp)
    if path.lower().endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                base = i.filename.rsplit("/", 1)[-1]
                if re.search(r"\.db(?:-wal|-shm)?$", base):
                    with open(os.path.join(d, base), "wb") as f:
                        f.write(z.read(i))
        main = next(f for f in os.listdir(d) if f.endswith(".db"))
    else:
        main = os.path.basename(path)
        for suf in ("", "-wal", "-shm"):
            if os.path.exists(path + suf):
                shutil.copyfile(path + suf, os.path.join(d, main + suf))
    return sqlite3.connect(os.path.join(d, main))


def c_knowledgec(paths, rep, ctx, tmp):
    best, src, failed = [], None, None
    for p in paths:
        try:
            con = open_db_copy(p, tmp)
            try:
                rows = con.execute("SELECT ZSTREAMNAME,ZVALUESTRING,ZSTARTDATE,ZENDDATE FROM ZOBJECT "
                                   "WHERE ZSTREAMNAME IN ('/app/usage','/app/inFocus') AND ZVALUESTRING IS NOT NULL").fetchall()
            finally:
                con.close()
        except (sqlite3.Error, OSError, StopIteration, zipfile.BadZipFile) as e:
            failed = str(e)[:60]
            continue
        if len(rows) > len(best):
            best, src = rows, p
    if not best:
        (rep.blocked("knowledgeC", failed) if failed else rep.missing("knowledgeC"))
        return []
    ev = []
    for stream, app, a, b in best:
        t0, t1 = mac_time(a), mac_time(b if b is not None else a)
        ctx.focus.append((t0, t1, app))
        ev.append(Event(t0, "os", "os.knowledgeC", "app_focus", app, stream, t0=t0, t1=t1))
        fam = AI_APPS.get(app.lower())
        if fam:
            ctx.presence.setdefault(fam, "knowledgeC records use of %s" % app)
    ctx.focus.sort(key=lambda x: x[0])
    ctx.available.add("knowledgeC")
    rep.ok("knowledgeC", "%d (%s)" % (len(ev), os.path.basename(src)))
    return ev


def history_entries(raw):
    """[(ts|None, command)] with continuation lines joined."""
    out, buf = [], []
    for line in unmetafy(raw).decode("utf-8", "replace").split("\n"):
        cont = line.endswith("\\") and (len(line) - len(line.rstrip("\\"))) % 2 == 1
        buf.append(line[:-1] if cont else line)
        if cont:
            continue
        text = "\n".join(buf); buf = []
        m = re.match(r"^:\s*(\d+):\d+;(.*)$", text, re.S)
        ts, cmd = (to_utc(int(m.group(1))), m.group(2)) if m else (None, text)
        if cmd.strip():
            out.append((ts, cmd.strip()))
    return out


def c_history(paths, rep, ctx):
    """zsh history. Per-session .history copies only add entries missing from the main file."""
    files = []
    for p in paths:
        raw = _rb(p, rep, "Shell history")
        if raw is not None:
            files.append((p, history_entries(raw)))
    if not files:
        rep.missing("Shell history"); return []
    files.sort(key=lambda x: (x[0].endswith(".history"), -len(x[1])))
    main, counts = list(files[0][1]), {}
    for e in main:
        counts[e] = counts.get(e, 0) + 1
    for _p, es in files[1:]:
        c = {}
        for e in es:
            c[e] = c.get(e, 0) + 1
            if c[e] > counts.get(e, 0):
                counts[e] = c[e]; main.append(e)
    state, ev = ShellState(ctx.home, ctx.home, ctx.dirs), []
    state.basis = "cwd inferred"
    for ts, cmd in main:
        ev += command_events(ts, "os.shell_history", cmd, state, layer="os", status="unknown", origin="human")
    ctx.available.add("shell_history")
    rep.ok("Shell history", "%d commands (%s timestamps)" % (len(main), "with" if any(t for t, _ in main) else "no"))
    return ev


_NOISE = re.compile(r"/(?:Library/(?!Application Support/com\.apple\.sharedfilelist|Mobile Documents)|\.cache/|\.npm/|node_modules/|"
                    r"\.codex/|\.claude/|\.gemini/|\.antigravity|\.git/|\.vscode/|[^/]+\.app/|\.zsh_sessions/|\.Spotlight|\.fseventsd|DCCollection_)")


# Where a sandboxed app writes a document before it exchanges it with the file being saved. Group 1: the app.
SANDBOX_SAVE = re.compile(r"^/Users/[^/]+/Library/Containers/([^/]+)/Data/tmp/TemporaryItems/NSIRD_[^/]+/[^/]+$")


def _read_file(p):
    with open(p, "rb") as f:
        return f.read()


def _fse_members(src):
    """[(name, mtime UTC, reader)] for a .fseventsd folder or a ZIP of it."""
    out = []
    if os.path.isdir(src):
        for n in os.listdir(src):
            if re.fullmatch(r"[0-9a-fA-F]{16}", n):
                p = os.path.join(src, n)
                out.append((n, to_utc(os.stat(p).st_mtime), lambda p=p: _read_file(p)))
    else:
        z = zipfile.ZipFile(src)
        for i in z.infolist():
            n = i.filename.rsplit("/", 1)[-1]
            if re.fullmatch(r"[0-9a-fA-F]{16}", n):
                out.append((n, zip_mtime(i), lambda i=i: z.read(i)))
    out.sort(key=lambda m: (m[1], m[0]))
    return out


def times_look_copied(members):
    """Many log files written within a few seconds: modification times are copy times, not log times."""
    t = [m[1] for m in members]
    return len(t) >= 10 and (max(t) - min(t)).total_seconds() < 60


def c_fsevents(sources, rep, ctx, want=None, exclude=None):
    """sources: [(folder or ZIP, mount point)]. Each log file covers (previous log time, its own time]."""
    ev, total, unreadable = [], 0, 0
    got = False
    for src, mount in sources:
        try:
            mem = _fse_members(src)
            alt = src.rstrip("/\\") + ".zip"
            note = ""
            if os.path.isdir(src) and mem and times_look_copied(mem) and os.path.exists(alt):
                mem, note = _fse_members(alt), "times taken from the ZIP copy"
        except (OSError, zipfile.BadZipFile) as e:
            rep.blocked("FSEvents %s" % mount, type(e).__name__); continue
        if not mem:
            continue
        trusted = not times_look_copied(mem)
        if not trusted:
            ctx.windows_trusted = False
            note = "log times look like copy times; time windows not used"
        prev, n = None, 0
        for name, mt, rd in mem:
            try:
                data = safe_gunzip(rd())
            except OSError:
                data = b""
            if not data:
                unreadable += 1
            for path, eid, fl, node in parse_fsevents(data):
                n += 1
                full = norm_path(mount.rstrip("/") + "/" + path)
                for fam, rx in SESSION_STORE:
                    if rx.search(full) and not ctx.is_foreign(full) and "DCCollection_" not in full:
                        ctx.presence.setdefault(fam, "FSEvents records its session store")
                session = any(rx.search(full) for _f, rx in SESSION_FILE) and "DCCollection_" not in full
                noise = _NOISE.search(full) or (exclude and exclude.search(full))
                if (full.startswith("/Users/") and not noise) or full.count("/") <= 6:
                    d = full if fl & 0x01000000 else full.rsplit("/", 1)[0]
                    while d and d not in ctx.dirs:
                        ctx.dirs.add(d); d = d.rsplit("/", 1)[0]
                keep = session or (not noise and (full.startswith(("/Users/", "/Volumes/", "/private/tmp/"))))
                if want is not None and not session:
                    keep = bool(keep and want.search(full))
                save = not keep and fl & 0x8 and SANDBOX_SAVE.match(full)
                if not keep and not save:
                    continue
                e = Event(None, "os", "os.fsevents", "fs_event", full, "log " + name, paths=[full],
                          t0=prev if trusted else None, t1=mt if trusted else None,
                          flags=fse_flags(fl), node=node, eid=eid)
                if save:                        # only links the names of one file; not a finding
                    ctx.saves.setdefault((node, name), []).append(e)
                else:
                    ev.append(e)
            prev = mt
        got = True
        total += n
        rep.ok("FSEvents %s" % mount, "%d records in %d logs%s" % (n, len(mem), "; " + note if note else ""))
    if unreadable:
        rep.blocked("FSEvents", "%d empty or unreadable log(s)" % unreadable)
    if not got:
        rep.missing("FSEvents"); return ev
    ctx.available.add("fsevents")
    if want is not None:
        ctx.fse_kept_all = False
    _mn = datetime.min.replace(tzinfo=timezone.utc)
    ev.sort(key=lambda e: (e.t1 or _mn, e.eid or 0))
    for e in ev:
        ctx.fse.setdefault(e.target, []).append(e)
        if e.node is not None and "renamed" in e.flags:
            ctx.nodes.setdefault((e.node, e.target.startswith("/Volumes/")), []).append(e)
    return ev


def c_office(paths, rep, ctx):
    ev, seen = [], False
    for p in paths:
        raw = _rb(p, rep, "Office bookmarks")
        if raw is None:
            continue
        try:
            d = plistlib.loads(raw)
        except Exception:
            rep.blocked("Office bookmarks", "invalid plist %s" % os.path.basename(p)); continue
        seen = True
        m = re.search(r"com\.microsoft\.(\w+)", os.path.basename(p))
        for k, v in d.items():
            full = norm_path(k) if str(k).lower().startswith(("file:", "/")) else None
            if not full and isinstance(v, dict):
                full = parse_bookmark(v.get("kBookmarkDataKey") or b"")
            if not full:
                continue
            ts = to_utc(v.get("kLastUsedDateKey")) if isinstance(v, dict) else None
            ev.append(Event(ts, "os", "os.office_bookmark", "mru_touch", full, m.group(1) if m else "Office", paths=[full]))
    if seen:
        ctx.available.add("office_bookmark"); rep.ok("Office bookmarks", len(ev))
    else:
        rep.missing("Office bookmarks")
    return ev


def c_sfl(paths, rep, ctx):
    ev = []
    for p in paths:
        raw = _rb(p, rep, "SharedFileList")
        try:
            objs = plistlib.loads(raw or b"").get("$objects", [])
        except Exception:
            continue
        for o in objs:
            full = parse_bookmark(o) if isinstance(o, bytes) and o[:4] == b"book" else None
            if full:
                ev.append(Event(None, "os", "os.sharedfilelist", "mru_touch", full, os.path.basename(p), paths=[full]))
    if paths:
        ctx.available.add("sharedfilelist"); rep.ok("SharedFileList", len(ev))
    else:
        rep.missing("SharedFileList")
    return ev


def c_trash(ds_files, dirs, rep, ctx):
    """Original locations from .DS_Store (ptbL/ptbN). File mtime is reported as mtime, never as trash time."""
    ev = []
    for p, trash in ds_files:
        raw = _rb(p, rep, "Trash .DS_Store")
        if raw is None:
            continue
        try:
            recs = parse_ds_store(raw)
        except Exception as e:
            rep.blocked("Trash .DS_Store", "parse error: %s" % str(e)[:50]); continue
        ctx.available.add("trash_origin")
        vol = re.match(r"^(/Volumes/[^/]+)", trash)
        for name, r in recs:
            if "ptbL" not in r:
                continue
            orig = norm_path((vol.group(1) if vol else "") + "/" + r["ptbL"].strip("/") + "/" + (r.get("ptbN") or name))
            dst = norm_path(trash + "/" + name)
            ev.append(Event(None, "os", "os.trash_origin", "trash", orig, "put-back record; no trash time available",
                            paths=[orig], links=[(orig, dst)]))
    names = 0
    for d, trash in dirs:
        try:
            listing = os.listdir(d)
        except OSError:
            rep.blocked("Trash", "unreadable (Full Disk Access required)"); continue
        ctx.available.add("trash_listing")
        for n in listing:
            if n == ".DS_Store":
                continue
            names += 1
            try:
                mt = kst_str(to_utc(os.lstat(os.path.join(d, n)).st_mtime))
            except OSError:
                mt = "?"
            full = norm_path(trash + "/" + n)
            ev.append(Event(None, "os", "os.trash_listing", "in_trash", full, "file mtime %s KST (not the trash time)" % mt, paths=[full]))
    if ds_files or dirs:
        rep.ok("Trash", "%d original location(s), %d item(s)" % (sum(e.source == "os.trash_origin" for e in ev), names))
    else:
        rep.missing("Trash (.DS_Store)")
    return ev


def c_tcc(paths, rep, ctx, tmp):
    ev, okc = [], False
    for p in paths:
        try:
            con = open_db_copy(p, tmp)
            try:
                cols = {r[1] for r in con.execute("PRAGMA table_info(access)")}
                val = "auth_value" if "auth_value" in cols else "allowed"
                mod = "last_modified" if "last_modified" in cols else "NULL"
                rows = con.execute("SELECT service,client,%s,%s FROM access" % (val, mod)).fetchall()
            finally:
                con.close()
        except (sqlite3.Error, OSError) as e:
            rep.blocked("TCC", str(e)[:50]); continue
        okc = True
        for svc, client, v, m in rows:
            granted = v in ((2, 3) if val == "auth_value" else (1,))
            ctx.tcc.append((svc, client, granted))
            ev.append(Event(to_utc(m), "os", "os.tcc", "tcc_grant" if granted else "tcc_denied", client, svc))
    if okc:
        ctx.available.add("tcc"); rep.ok("TCC", len(ev))
    elif not paths:
        rep.missing("TCC")
    return ev
