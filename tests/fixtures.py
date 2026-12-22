"""Synthetic artifacts written in the formats observed in the collection."""
import gzip, json, os, plistlib, sqlite3, struct, sys, zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if os.environ.get("AFA_SOURCE") == "modules":  # test the modules in afa/ instead of the generated file
    import importlib, types
    import build
    afa = types.SimpleNamespace()
    for _m in build.ORDER:
        vars(afa).update({k: v for k, v in vars(importlib.import_module("afa." + _m)).items() if not k.startswith("__")})
else:
    import afa_live_v3 as afa  # noqa: E402

HOME = "/Users/tester"
T0 = datetime(2026, 10, 20, 3, 0, 0, tzinfo=timezone.utc)
FLAG = {v: k for k, v in afa.FSE_FLAGS.items()}


def at(minutes):
    return T0 + timedelta(minutes=minutes)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def flags(*names):
    return sum(FLAG[n] for n in names)


def fse_page(records, magic=b"3SLD"):
    """records: (path, flags, node). Event IDs follow list order."""
    body = b""
    for i, (path, fl, node) in enumerate(records):
        body += path.lstrip("/").encode() + b"\0" + struct.pack("<QI", 1000 + i, fl)
        if magic != b"1SLD":
            body += struct.pack("<Q", node)
        if magic == b"3SLD":
            body += struct.pack("<I", 0)
    return magic + struct.pack("<II", 0, 12 + len(body)) + body


def write_fsevents(folder, logs):
    """logs: [(log time, records)]. An empty first log gives the first real window a start."""
    os.makedirs(folder, exist_ok=True)
    logs = [(at(-60), [("private/var/x", flags("modified", "is_file"), 1)])] + logs
    for i, (t, recs) in enumerate(logs):
        p = os.path.join(folder, "%016x" % (0xFC00000000000000 + i))
        with open(p, "wb") as f:
            f.write(gzip.compress(fse_page([(a, b | (0 if b & FLAG["is_dir"] else FLAG["is_file"]), c) for a, b, c in recs])))
        os.utime(p, (t.timestamp(), t.timestamp()))


def write_knowledge(path, uses):
    """uses: [(start, end, bundle id)]"""
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE ZOBJECT (ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZSTARTDATE REAL, ZENDDATE REAL)")
    mac = lambda t: (t - datetime(2001, 1, 1, tzinfo=timezone.utc)).total_seconds()
    con.executemany("INSERT INTO ZOBJECT VALUES ('/app/usage',?,?,?)", [(b, mac(s), mac(e)) for s, e, b in uses])
    con.commit(); con.close()


def write_office(path, files):
    with open(path, "wb") as f:
        plistlib.dump({"file://" + p: {"kBookmarkDataKey": b"book", "kLastUsedDateKey": t.replace(tzinfo=None)} for p, t in files},
                      f, fmt=plistlib.FMT_BINARY)


def write_tcc(path, rows):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER)")
    con.executemany("INSERT INTO access VALUES (?,?,?,?)", rows)
    con.commit(); con.close()


def ds_store_bytes(entries):
    """entries: [(name in Trash, original folder, original name)]. One leaf node."""
    def u(s):
        b = s.encode("utf-16-be")
        return struct.pack(">I", len(b) // 2) + b
    recs = []
    for name, loc, orig in entries:
        recs.append((name, b"Iloc", b"blob" + struct.pack(">I", 16) + b"\0" * 16))
        recs.append((name, b"ptbL", b"ustr" + u(loc)))
        recs.append((name, b"ptbN", b"ustr" + u(orig)))
    leaf = struct.pack(">II", 0, len(recs)) + b"".join(u(n) + c + d for n, c, d in recs)
    assert len(leaf) <= 4096
    # block 0: allocator root at 2048 (2 KiB), block 1: tree header at 32, block 2: leaf at 4096 (4 KiB)
    addrs = [2048 | 11, 32 | 5, 4096 | 12]
    root = struct.pack(">II", 3, 0) + struct.pack(">3I", *addrs) + b"\0" * 4 * 253
    root += struct.pack(">I", 1) + b"\x04DSDB" + struct.pack(">I", 1) + struct.pack(">I", 0) * 32
    tree = struct.pack(">5I", 2, 0, len(recs), 1, 4096)
    img = bytearray(4 + 8192)
    img[0:4] = b"\0\0\0\1"
    img[4:4 + 20] = b"Bud1" + struct.pack(">III", 2048, 2048, 2048) + b"\0" * 4
    img[4 + 32:4 + 32 + len(tree)] = tree
    img[4 + 2048:4 + 2048 + len(root)] = root
    img[4 + 4096:4 + 4096 + len(leaf)] = leaf
    return bytes(img)


def write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


class Claude:
    """Builds a Claude Code session."""

    def __init__(self, cwd=HOME + "/Downloads", sid="s-claude"):
        self.rows, self.cwd, self.sid, self.n = [], cwd, sid, 0

    def _row(self, typ, t, content, **kw):
        self.n += 1
        r = {"type": typ, "uuid": "u%d" % self.n, "sessionId": self.sid, "timestamp": iso(t), "cwd": self.cwd, "version": "2.1.330",
             "entrypoint": "cli", "message": {"role": typ, "content": content}}
        r.update(kw)
        self.rows.append(r)
        return r

    def prompt(self, t, text):
        self._row("user", t, text, origin={"kind": "human"}); return self

    def tool(self, t, name="Bash", ok=True, output="", result=True, **inp):
        i = "t%d" % self.n
        self._row("assistant", t, [{"type": "tool_use", "id": i, "name": name, "input": inp}])
        if result:
            self._row("user", t + timedelta(seconds=2), [{"type": "tool_result", "tool_use_id": i, "is_error": not ok, "content": output}])
        return self

    def say(self, t, text, **msg):
        self._row("assistant", t, [{"type": "text", "text": text}])["message"].update(msg); return self

    def user_bash(self, t, cmd, origin=True):
        self._row("user", t, "<bash-input>%s</bash-input>" % cmd, **({"origin": {"kind": "human"}} if origin else {})); return self

    def save(self, base):
        write_jsonl(os.path.join(base, "projects", "p", self.sid + ".jsonl"), self.rows)


class Case:
    """A loose evidence folder. Every setter returns self so that scenarios read top to bottom."""

    def __init__(self, tmp):
        self.dir = os.path.join(tmp, "ev"); self.out = os.path.join(tmp, "out")
        os.makedirs(self.dir)

    def path(self, *a):
        return os.path.join(self.dir, *a)

    def fse(self, *logs, name="DATA_.fseventsd"):
        write_fsevents(self.path(name), list(logs)); return self

    def shell(self, *cmds):
        with open(self.path("zsh_history"), "wb") as f:
            f.write("".join(c.replace("\n", "\\\n") + "\n" for c in cmds).encode())
        return self

    def knowledge(self, *uses):
        write_knowledge(self.path("knowledgeC.db"), uses); return self

    def office(self, *files):
        write_office(self.path("com.microsoft.Word.securebookmarks.plist"), files); return self

    def trash(self, *entries):
        os.makedirs(self.path(".Trash"), exist_ok=True)
        with open(self.path(".Trash", ".DS_Store"), "wb") as f:
            f.write(ds_store_bytes(entries))
        return self

    def tcc(self, *rows):
        write_tcc(self.path("TCC.db"), rows); return self

    def claude(self, session):
        session.save(self.dir); return self

    def run(self, home=HOME):
        rep = afa.Report()
        self.events, self.ctx = afa.collect(afa.discover_evidence([self.dir]), home, rep)
        self.rep, self.findings = rep, afa.attribute(self.events, self.ctx)
        return self

    def find(self, name, action=None):
        path = name if name.startswith("/") else HOME + "/Downloads/" + name
        r = [f for f in self.findings if f["path"] == path and (action is None or f["action"] == action)]
        assert len(r) == 1, "expected one finding for %s/%s, got %s of %s" % (
            path, action, [(f["action"], f["verdict"]) for f in r], [(f["path"], f["action"]) for f in self.findings])
        return r[0]
