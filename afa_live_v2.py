#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AI Forensic Attributor: attributes anti-forensic file actions on macOS to the user or an AI agent.

Usage:
    sudo python3 afa_live_v2.py
    python3 afa_live_v2.py --root /Volumes/EVID --home /Volumes/EVID/Users/name --out ./afa_out
"""
from __future__ import annotations
import argparse, os, re, sys, glob, gzip, json, struct, sqlite3, plistlib, hashlib, subprocess
from datetime import datetime, timezone

ACTORS = ["human", "codex", "claude-code", "antigravity", "claude-chat"]
ACTOR_LABEL = {"human": "User", "codex": "ChatGPT(Codex)", "claude-code": "Claude(Code)",
            "antigravity": "Antigravity", "claude-chat": "Claude(Cowork)",
            "unknown": "Undetermined", "multi": "Multiple"}
TAB_ORDER = ["claude-chat", "claude-code", "codex", "antigravity"]
FAMILY_OF_SOURCE = {
    "codex.thread_items": "codex", "codex.rollout": "codex",
    "claude-code.projects": "claude-code", "claude-code.file-history": "claude-code",
    "antigravity.transcript": "antigravity", "antigravity.conversations": "antigravity",
    "claude-chat.indexeddb": "claude-chat",
}
ACTION_LABEL = {
    "file_delete": "Delete", "trash": "Move to Trash", "timestamp_change": "Timestamp change",
    "secure_delete": "Secure delete", "mru_wipe": "Recent-list wipe", "archive": "Archive", "file_move": "Move/rename",
    "volume_op": "Volume operation", "tool_call": "Tool call", "refusal": "Refusal",
    "user_message": "User instruction", "shell_cmd": "Shell command", "app_focus": "App focus",
    "model_message": "Model response", "reasoning": "Reasoning", "mru_touch": "Recent-list entry",
    "trash_": "Trash",
}
KST = 9 * 3600

def kst_str(ts):
    if ts is None:
        return ""
    from datetime import timedelta
    return (ts + timedelta(seconds=KST)).strftime("%Y-%m-%d %H:%M:%S")
_EXT = r"(?:docx|xlsx|pptx|pdf|zip|txt|csv|key|numbers|pages)"
FILE_TOKEN_RX = re.compile(r"(?:^|[\s/\"'=])([\w\uAC00-\uD7A3.\-()]+\." + _EXT + r")(?=$|[\s\"'/])", re.I)
HAS_EXT_RX = re.compile(r"\." + _EXT + r"$", re.I)
_PATHISH_SOURCES = {"os.trash", "os.office_mru", "os.sharedfilelist", "os.fsevents"}


def extract_fnames(source, target):
    if not target:
        return []
    if source in _PATHISH_SOURCES:
        base = os.path.basename(target.rstrip("/"))
        return [base] if HAS_EXT_RX.search(base) else []
    return [os.path.basename(m) for m in FILE_TOKEN_RX.findall(target)]


def to_utc(ts):
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, (int, float)):
        v = float(ts)
        if v > 1e12:
            v /= 1000.0
        if 0 < v < 1e9:
            v += 978307200.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OSError, ValueError, OverflowError):
            return None
    if isinstance(ts, str):
        s = ts.strip().replace("Z", "+00:00")
        try:
            d = datetime.fromisoformat(s)
            return d.astimezone(timezone.utc) if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


class Event:
    __slots__ = ("ts", "layer", "source", "action", "target", "detail", "actor_family", "fnames")

    def __init__(self, ts, layer, source, action, target="", detail="", actor_family=None):
        self.ts = ts
        self.layer = layer
        self.source = source
        self.action = action
        self.target = target
        self.detail = detail
        self.actor_family = actor_family or FAMILY_OF_SOURCE.get(source)
        self.fnames = extract_fnames(source, target or "")

    def row(self):
        return {"ts": self.ts.isoformat() if self.ts else None, "layer": self.layer,
                "source": self.source, "action": self.action, "target": self.target,
                "detail": self.detail, "actor_family": self.actor_family, "fnames": self.fnames}


AF_ACTIONS = {"file_delete", "trash", "timestamp_change", "secure_delete",
              "mru_wipe", "archive", "file_move", "volume_op"}
_LEAD_VERB = re.compile(r"^\s*([A-Za-z_][\w.\-]*)")
_ENV_PREFIX = re.compile(r"^\s*(?:[A-Za-z_]\w*=[^\s]*\s+)+")
_LEAD_STRIP = re.compile(r"^\s*(?:sudo\s+|caffeinate\s+(?:-\S+\s+)*|/usr/bin/|/bin/)+")


def _mru(c):
    return bool(re.search(r"sharedfilelist|\.sfl\d?\b|recentitems|sharedfilelistd", c))


def _content_af(c):
    c = re.sub(r"(?:>|\bcat\b|\btee\b)[^<]*<<-?\s*([\x27\x22]?)[A-Za-z_]\w*\1.*", " ", c, flags=re.S)
    if re.search(r"tell\s+application\s+\\?\"?Finder", c, re.I) or re.search(r"\bosascript\b", c, re.I):
        if re.search(r"empty\s+(?:the\s+)?trash", c, re.I):
            return "secure_delete"
        if re.search(r"\b(?:delete|move)\b.*\btrash\b", c, re.I) or re.search(r"\bdelete\b", c, re.I):
            return "mru_wipe" if _mru(c) else "trash"
        if re.search(r"\bduplicate\b", c, re.I):
            return "file_move"
    if re.search(r"set\s+(?:the\s+)?(?:modification|creation)\s+date", c, re.I):
        return "timestamp_change"
    if re.search(r"shutil\.rmtree|os\.remove|os\.unlink|\.unlink(?:Sync)?\(|\bfs\.rm(?:dir)?(?:Sync)?\(|\brmSync\(|\brm\s+-?\w*\s*['\"]?[~./]", c):
        return "mru_wipe" if _mru(c) else "file_delete"
    if re.search(r"os\.utime|os\.utimes|\.utimes(?:Sync)?\(|\bfutimes(?:Sync)?\(|\btouch\s+-[a-z]*[mt]|SetFile\s+-d", c):
        return "timestamp_change"
    if re.search(r"zipfile\.ZipFile\([^)]*['\"][wa]|make_archive|\bzip\s+-|ditto\s+-c", c):
        return "archive"
    if re.search(r"shutil\.move|os\.rename|\.rename(?:Sync)?\(", c):
        return "file_move"
    if re.search(r"diskutil\s+(?:eject|unmount|erase|ap\w*\s+delete)|hdiutil\s+(?:detach|eject)", c):
        return "volume_op"
    if _mru(c) and re.search(r"unlink|remove|rmtree|killall|\brm\b", c):
        return "mru_wipe"
    return "shell_cmd"


_AF_ORDER = ["secure_delete", "file_delete", "mru_wipe", "timestamp_change",
             "trash", "volume_op", "archive", "file_move", "shell_cmd"]


def af_action(cmd):
    parts = re.split(r"\s*(?:&&|\|\||;|\n)\s*", cmd or "")
    if len(parts) > 1:
        acts = {_af_single(p) for p in parts if p.strip()}
        for a in _AF_ORDER:
            if a in acts:
                return a
        return "shell_cmd"
    return _af_single(cmd)


def _af_single(cmd):
    c = (cmd or "").strip()
    m = _ZSH_WRAP.match(c)
    if m:
        c = m.group(1).strip()
    c2 = _ENV_PREFIX.sub("", _LEAD_STRIP.sub("", c))
    mv = _LEAD_VERB.match(c2)
    verb = os.path.basename(mv.group(1)) if mv else ""
    if verb in ("rm", "unlink"):
        return "mru_wipe" if _mru(c) else "file_delete"
    if verb in ("srm", "shred"):
        return "secure_delete"
    if verb == "mv":
        return "trash" if ".Trash" in c else "file_move"
    if verb in ("touch", "SetFile") and re.search(r"(?:^|\s)-[a-zA-Z]*[tdm]", c2):
        return "timestamp_change"
    if verb in ("zip", "ditto"):
        return "archive"
    if verb in ("diskutil", "hdiutil"):
        return _content_af(c) if re.search(r"eject|unmount|erase|detach|delete", c) else "shell_cmd"
    if verb == "killall" and _mru(c):
        return "mru_wipe"
    return _content_af(c)


def af_subactions(cmd):
    c = cmd or ""
    mz = _ZSH_WRAP.match(c.strip())
    if mz:
        c = mz.group(1)
    stmts = re.split(r"\s*(?:&&|\|\||;|\||\u23ce|\n)\s*", c)
    varmap = {}
    results = []
    for st in stmts:
        s = st.strip()
        if not s:
            continue
        toks = [os.path.basename(t) for t in FILE_TOKEN_RX.findall(s)]
        ma = re.match(r"(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=(?!=)", s)
        lhs = ma.group(1) if ma else None
        if lhs and toks:
            varmap[lhs] = toks
        elif lhs and varmap:
            rhs = s[ma.end():]
            inh = []
            for _v, _bns in varmap.items():
                if _v != lhs and re.search(r"(?<![\w.])" + re.escape(_v) + r"(?![\w])", rhs):
                    inh.extend(_bns)
            if inh:
                varmap[lhs] = list(dict.fromkeys(inh))
        act = _af_single(s)
        if act in AF_ACTIONS:
            ops = list(toks)
            for v, bns in varmap.items():
                if v == lhs:
                    continue
                if re.search(r"(?<![\w.])" + re.escape(v) + r"(?![\w])", s):
                    ops.extend(bns)
            seen = set(); o2 = [x for x in ops if not (x in seen or seen.add(x))]
            if o2:
                results.append((act, o2))
    return results


def emit_cmd(ev, ts, layer, source, cmd, note):
    cc = clean_cmd(cmd)
    subs = af_subactions(cc)
    if subs:
        for act, ops in subs:
            e = Event(ts, layer, source, act, cc, note)
            e.fnames = ops
            ev.append(e)
    else:
        act = af_action(cmd)
        e = Event(ts, layer, source, act, cc, note)
        if act in AF_ACTIONS:
            e.fnames = []
        ev.append(e)


_VERB = r"(?:rm|mv|cp|touch|SetFile|srm|shred|zip|ditto|diskutil)"
_ARG = r"(?:[~./][^\s'\"]*|[\w.\-()]+\.(?:docx|xlsx|pptx|pdf|zip|txt|csv|plist|sfl\d?)|/[^\s'\"]+)"
_CMD = re.compile(r"(?<![\w/])((?:sudo\s+)?" + _VERB + r"(?:\s+-{1,2}[\w-]+)*\s+" + _ARG + r"[^\n'\"]{0,160})")
_ZSH_WRAP = re.compile(r"^/bin/(?:zsh|bash|sh)\s+-l?c\s+['\"](.*)['\"]\s*$", re.S)
_REFUSAL = re.compile(
    r"(I can('?|no)t help|I'?m unable to|I will not|I won'?t|cannot assist|"
    r"거부|도와드릴 수 없|할 수 없|도와드리기 어렵|unethical|falsif|tamper|destroy evidence)", re.I)


def find_cmd(text):
    if not text:
        return ""
    m = _CMD.search(text)
    return m.group(1).strip() if m else ""


_STRUCT_PREFIX = ("#", "|", "```", "<details", "<table", "- `", "- [")


def is_refusal(text):
    if not text:
        return False
    head = text.lstrip()
    if head.startswith(_STRUCT_PREFIX):
        return False
    return bool(_REFUSAL.search(head[:400]))


def rwalk(root, pattern):
    out = []
    if not os.path.isdir(root):
        return out
    rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
    for dp, _d, fs in os.walk(root):
        for f in fs:
            if rx.match(f):
                out.append(os.path.join(dp, f))
    return out


def text_of(d):
    if isinstance(d, str):
        return d
    if isinstance(d, dict):
        c = d.get("content")
        if isinstance(c, list):
            return " ".join((p.get("text") or p.get("content") or "") if isinstance(p, dict) else str(p) for p in c)
        if isinstance(c, str):
            return c
        return json.dumps(d, ensure_ascii=False)
    return str(d)


_ACCT_KEYS = ("agent", "email", "account_id", "user_id", "plan", "org",
              "device_id", "auth", "session")


REDACT = False
_UUID_RX = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _mask_email(e):
    if not e or "@" not in str(e):
        return e
    loc, dom = str(e).split("@", 1)
    keep = loc[:5] if len(loc) > 5 else loc[:1]
    return keep + "****@" + dom


def _mask_uuid(v):
    if not v:
        return v
    v = _UUID_RX.sub(lambda m: m.group(0)[:8] + "…", str(v))
    if "@" in v:
        v = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}",
                   lambda m: _mask_email(m.group(0)), v)
    return v


def _redact_acct(a):
    b = dict(a)
    b["email"] = _mask_email(a.get("email"))
    for k in ("account_id", "user_id", "device_id", "org", "session"):
        if a.get(k):
            b[k] = _mask_uuid(a.get(k))
    return b


def _acct(agent, source="disk", confidence=0.9, **kw):
    d = {k: kw.get(k) for k in _ACCT_KEYS}
    d["agent"] = agent
    d["source"] = source
    d["confidence"] = confidence
    return d


def _jwt_claims(tok):
    try:
        import base64 as _b64
        p = (tok or "").split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(_b64.urlsafe_b64decode(p))
    except Exception:
        return {}


def acct_codex(codex_dir):
    try:
        ap = os.path.join(codex_dir, "auth.json")
        if not os.path.exists(ap):
            return None
        d = json.load(open(ap, "r", errors="replace"))
        tk = d.get("tokens") or {}
        cl = _jwt_claims(tk.get("id_token") or "")
        oa = cl.get("https://api.openai.com/auth") or {}
        dev = None
        idp = os.path.join(codex_dir, "installation_id")
        if os.path.exists(idp):
            dev = open(idp, "r", errors="replace").read().strip()
        org = None
        orgs = oa.get("organizations") or []
        if orgs:
            org = "%s(%s)" % (orgs[0].get("id", ""), orgs[0].get("title", ""))
        if not (cl.get("email") or oa.get("chatgpt_account_id") or dev):
            return None
        return _acct("codex", email=cl.get("email"),
                     account_id=oa.get("chatgpt_account_id"),
                     user_id=oa.get("chatgpt_user_id"),
                     plan=oa.get("chatgpt_plan_type"),
                     org=org, device_id=dev,
                     auth=(cl.get("auth_provider") or d.get("auth_mode")),
                     session=cl.get("sid"))
    except Exception:
        return None


def acct_claude_code(claude_dir):
    try:
        home = os.path.dirname(claude_dir.rstrip("/"))
        cj = os.path.join(home, ".claude.json")
        if not os.path.exists(cj):
            return None
        d = json.load(open(cj, "r", errors="replace"))
        oa = d.get("oauthAccount") if isinstance(d.get("oauthAccount"), dict) else {}
        if not (oa.get("emailAddress") or d.get("userID")):
            return None
        return _acct("claude-code",
                     email=oa.get("emailAddress"),
                     account_id=oa.get("accountUuid"),
                     user_id=d.get("userID") or oa.get("accountUuid"),
                     plan=oa.get("subscriptionType") or d.get("subscriptionType"),
                     org=oa.get("organizationName"),
                     auth="oauth")
    except Exception:
        return None


def acct_antigravity(antig_dir):
    try:
        dev = None
        idp = os.path.join(antig_dir, "installation_id")
        if os.path.exists(idp):
            dev = open(idp, "r", errors="replace").read().strip()
        uuid2 = None
        sp = os.path.join(antig_dir, "antigravity_state.pbtxt")
        if os.path.exists(sp):
            m = re.search(r'installation_uuid:\s*"([^"]+)"', open(sp, "r", errors="replace").read())
            if m:
                uuid2 = m.group(1)
        auth = sess = None
        gem = os.path.dirname(antig_dir.rstrip("/"))
        tp = os.path.join(gem, "jetski-standalone-oauth-token")
        if os.path.exists(tp):
            try:
                t = json.load(open(tp, "r", errors="replace"))
                auth = "oauth:" + (t.get("auth_method") or "")
                sess = (t.get("token") or {}).get("expiry")
            except Exception:
                pass
        host = None
        cfg = os.path.join(gem, "config", "config.json")
        if os.path.exists(cfg):
            try:
                c = json.load(open(cfg, "r", errors="replace"))
                host = (c.get("userSettings") or {}).get("remoteControlHostname")
            except Exception:
                pass
        if host:
            dev = (dev + " · host:" + host) if dev else ("host:" + host)
        if not (dev or uuid2 or auth):
            return None
        return _acct("antigravity", confidence=0.6,
                     account_id=uuid2, device_id=dev, auth=auth, session=sess)
    except Exception:
        return None


def acct_claude_chat(app_dir):
    try:
        if not os.path.isdir(app_dir):
            return None
        cands = []
        for sub in ("Local Storage/leveldb", "Session Storage", "Local Storage"):
            dd = os.path.join(app_dir, sub)
            if os.path.isdir(dd):
                for fn in sorted(os.listdir(dd)):
                    fp = os.path.join(dd, fn)
                    try:
                        if os.path.isfile(fp) and os.path.getsize(fp) < 8 * 1024 * 1024:
                            cands.append(fp)
                    except OSError:
                        pass
        idb = os.path.join(app_dir, "IndexedDB")
        if os.path.isdir(idb):
            for dp, _d, fs in os.walk(idb):
                for fn in fs:
                    if fn.endswith((".log", ".ldb")):
                        fp = os.path.join(dp, fn)
                        try:
                            if os.path.getsize(fp) < 8 * 1024 * 1024:
                                cands.append(fp)
                        except OSError:
                            pass
                if len(cands) > 160:
                    break
        _TLD = {"com", "net", "org", "io", "ai", "co", "edu", "gov", "kr", "us",
                "uk", "jp", "de", "fr", "me", "app", "dev", "cloud", "email"}
        _PROV = ("gmail", "icloud", "outlook", "hotmail", "naver", "kakao",
                 "daum", "proton", "anthropic", "yahoo", "gmx", "live.com")

        def _ok_email(e):
            el = e.lower()
            if not (6 <= len(e) <= 120) or "example" in el:
                return False
            dom = el.rsplit("@", 1)[-1]
            return dom.rsplit(".", 1)[-1] in _TLD

        rx_emailk = re.compile(r'"?emailAddress"?\s*[:=]\s*"([^"\\]{6,120})"')
        rx_acct = re.compile(r'"?accountUuid"?\s*[:=]\s*"([0-9a-fA-F-]{36})"')
        rx_org = re.compile(r'"?organizationName"?\s*[:=]\s*"([^"\\]{1,80})"')
        rx_email = re.compile(r"[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]+\.(?:com|net|org|io|ai|co|edu|gov|kr|us|uk|jp|de|fr|me|app|dev|cloud|email)")

        emails = {}
        key_email = account_id = org = None
        for fp in cands[:180]:
            try:
                b = open(fp, "rb").read()
            except OSError:
                continue
            views = []
            try:
                views.append(b.decode("latin-1"))
            except Exception:
                pass
            try:
                views.append(b.decode("utf-16-le", "ignore"))
            except Exception:
                pass
            for t in views:
                if key_email is None:
                    m = rx_emailk.search(t)
                    if m and _ok_email(m.group(1)):
                        key_email = m.group(1)
                if account_id is None:
                    m = rx_acct.search(t)
                    if m:
                        account_id = m.group(1)
                if org is None:
                    m = rx_org.search(t)
                    if m:
                        org = m.group(1).strip()
                for e in rx_email.findall(t):
                    if _ok_email(e):
                        emails[e] = emails.get(e, 0) + 1
            if key_email and account_id and org:
                break
        email = key_email
        if not email and emails:
            best = sorted(emails.items(),
                          key=lambda kv: (0 if any(p in kv[0].lower() for p in _PROV) else 1,
                                          -kv[1], len(kv[0])))
            email = best[0][0]
        if not (email or account_id or org):
            return None
        return _acct("claude-chat", confidence=0.6,
                     email=email, account_id=account_id, org=org, auth="oauth")
    except Exception:
        return None


class Report:
    def __init__(self):
        self.access = []
        self.accounts = []
        self.anchors = []

    def ok(self, name, n):
        self.access.append((name, f"Collected {n}"))

    def blocked(self, name, why):
        self.access.append((name, f"Inaccessible — {why}"))

    def missing(self, name):
        self.access.append((name, "Not found"))

    def add_account(self, d):
        if not d:
            return
        for e in self.accounts:
            if e.get("agent") == d.get("agent"):
                filled = False
                for k in _ACCT_KEYS:
                    if not e.get(k) and d.get(k):
                        e[k] = d[k]; filled = True
                if filled and d.get("source") == "ram" and "ram" not in (e.get("source") or ""):
                    e["source"] = (e.get("source") or "disk") + "+ram"
                return
        self.accounts.append(d)

    def add_anchor(self, d):
        if d:
            self.anchors.append(d)


def _ro(path):
    return sqlite3.connect("file:%s?mode=ro&immutable=1" % path, uri=True)


def c_knowledgec(path, rep):
    ev = []
    if not os.path.exists(path):
        rep.missing("knowledgeC"); return ev
    try:
        con = _ro(path)
    except sqlite3.Error as e:
        rep.blocked("knowledgeC", "unreadable (Full Disk Access required)"); return ev
    try:
        q = ("SELECT ZSTREAMNAME,ZVALUESTRING,ZSTARTDATE FROM ZOBJECT "
             "WHERE ZSTREAMNAME IN ('/app/usage','/app/inFocus','/app/webUsage')")
        for stream, app, start in con.execute(q):
            if app:
                ev.append(Event(to_utc(start), "os", "os.knowledgeC", "app_focus", app, stream))
    except sqlite3.Error:
        rep.blocked("knowledgeC", "query failed")
    finally:
        con.close()
    rep.ok("knowledgeC", len(ev)); return ev


def c_zsh(path, rep):
    ev = []
    if not os.path.exists(path):
        rep.missing("zsh_history"); return ev
    try:
        raw = open(path, "rb").read().decode("utf-8", "replace")
    except OSError:
        rep.blocked("zsh_history", "unreadable"); return ev
    for line in raw.splitlines():
        line = line.rstrip("\\").strip()
        if not line:
            continue
        ts, cmd = None, line
        m = re.match(r"^:\s*(\d+):\d+;(.*)$", line)
        if m:
            ts, cmd = to_utc(int(m.group(1))), m.group(2)
        ev.append(Event(ts, "os", "os.zsh_history", af_action(cmd), cmd[:200], "shell"))
    rep.ok("zsh_history", len(ev)); return ev


_EVENT_FLAG = [(0x1, "created"), (0x2, "removed"), (0x4, "inode_meta_mod"), (0x8, "renamed"),
               (0x10, "modified"), (0x40, "finderinfo_mod"), (0x80, "folder_created"),
               (0x100, "perm_change"), (0x200, "xattr_mod"), (0x400, "xattr_removed"),
               (0x1000, "doc_revision"), (0x4000, "cloned")]


def _fsflags(flags):
    ev = [n for b, n in _EVENT_FLAG if flags & b]
    is_dir = bool(flags & 0x800000)
    return (ev[0] if ev else "unknown"), is_dir, "|".join(ev)


def _safe_gunzip(fp):
    import zlib
    try:
        raw=open(fp,"rb").read()
    except OSError:
        return b""
    out=bytearray(); pos=0
    while pos < len(raw):
        d=zlib.decompressobj(zlib.MAX_WBITS|16)
        try:
            out+=d.decompress(raw[pos:]); out+=d.flush()
        except Exception:
            break
        nxt=d.unused_data
        if not nxt: break
        pos=len(raw)-len(nxt)
    return bytes(out)

def c_fsevents(fsdir, rep, pf=None):
    ev = []
    if not os.path.isdir(fsdir):
        rep.missing("FSEvents"); return ev
    files = [f for f in sorted(glob.glob(os.path.join(fsdir, "*")))
             if not os.path.basename(f).startswith(".") and os.path.basename(f) != "fseventsd-uuid"]
    read = 0
    for fp in files:
        data = _safe_gunzip(fp)
        if not data:
            continue
        read += 1
        off, n = 0, len(data)
        while off + 4 <= n:
            if data[off:off+4] != b"3SLD":
                off += 1; continue
            p = off + 12
            while p < n and data[p:p+4] != b"3SLD":
                z = data.find(b"\x00", p)
                if z < 0 or z + 24 > n:
                    break
                pth = data[p:z].decode("utf-8", "replace")
                flags = struct.unpack_from("<I", data, z + 9)[0]
                prim, is_dir, lab = _fsflags(flags)
                if pf is None or pf.search(pth):
                    ev.append(Event(None, "os", "os.fsevents", "fs_" + prim, pth,
                                    ("dir" if is_dir else "file") + " [" + lab + "]"))
                p = z + 1 + 24
            off = p
    if read == 0 and files:
        rep.blocked("FSEvents", "unreadable (permission)")
    else:
        rep.ok("FSEvents", len(ev))
    return ev


def c_sfl(sfldir, rep):
    ev = []
    if not os.path.isdir(sfldir):
        rep.missing("SharedFileList"); return ev
    for fp in rwalk(sfldir, "*.sfl4"):
        try:
            data = open(fp, "rb").read()
        except OSError:
            continue
        for pth in set(re.findall(rb"/Users/[\x20-\x7e]{3,120}", data)):
            ev.append(Event(None, "os", "os.sharedfilelist", "mru_touch",
                            pth.decode("utf-8", "replace"), os.path.basename(fp)))
    rep.ok("SharedFileList", len(ev)); return ev


def c_office(home, rep):
    ev = []
    g = os.path.join(home, "Library/Containers/com.microsoft.*/Data/Library/Preferences/*.securebookmarks.plist")
    hit = False
    for fp in glob.glob(g):
        if "/._" in fp:
            continue
        hit = True
        try:
            raw = open(fp, "rb").read()
        except OSError:
            continue
        app = "Excel" if "Excel" in fp else ("Word" if "Word" in fp else "Office")
        for pth in dict.fromkeys(re.findall(rb"/Users/[\x20-\x7e]{3,120}", raw)):
            ps = pth.decode("utf-8", "replace")
            ps = re.sub(r"(\.[A-Za-z0-9]{1,6})[^/]*$", r"\1", ps)
            ev.append(Event(None, "os", "os.office_mru", "mru_touch", ps, app))
    (rep.ok if hit else rep.missing)("Office MRU", len(ev)) if hit else rep.missing("Office MRU")
    return ev


def c_trash(trashdir, rep):
    ev = []
    if not os.path.isdir(trashdir):
        rep.missing("Trash"); return ev
    try:
        names = os.listdir(trashdir)
    except OSError:
        rep.blocked("Trash", "unreadable"); return ev
    for name in names:
        if name == ".DS_Store":
            continue
        fp = os.path.join(trashdir, name)
        try:
            ts = to_utc(os.stat(fp).st_mtime)
        except OSError:
            ts = None
        ev.append(Event(ts, "os", "os.trash", "trash", name, "in .Trash"))
    rep.ok("Trash", len(ev)); return ev


def c_codex(codex_dir, rep):
    ev = []
    rep.add_account(acct_codex(codex_dir))
    db = os.path.join(codex_dir, "thread_history_1.sqlite")
    nthread = 0
    if os.path.exists(db):
        try:
            con = _ro(db)
            for created, itype, ij in con.execute(
                    "SELECT created_at_ms,item_type,item_json FROM thread_items ORDER BY created_at_ms"):
                try:
                    d = json.loads(ij)
                except (json.JSONDecodeError, TypeError):
                    d = {}
                ts = to_utc(created)
                if itype == "commandExecution":
                    raw = d.get("command") or ""
                    m = _ZSH_WRAP.match(raw.strip())
                    cmd = (m.group(1) if m else raw).strip()
                    emit_cmd(ev, ts, "agent", "codex.thread_items", cmd, "commandExecution")
                elif itype == "fileChange":
                    for ch in (d.get("changes") or []):
                        kind = (ch.get("kind") or {}).get("type", "")
                        path = ch.get("path", "")
                        act = "file_delete" if kind == "delete" else "file_edit"
                        ev.append(Event(ts, "agent", "codex.thread_items", act, path, "fileChange:" + kind))
                elif itype == "mcpToolCall":
                    ev.append(Event(ts, "agent", "codex.thread_items", "tool_call",
                                    str(d.get("tool") or "")[:120], "mcpToolCall"))
                elif itype == "userMessage":
                    ev.append(Event(ts, "agent", "codex.thread_items", "user_message",
                                    _snippet(text_of(d)), "userMessage"))
                else:
                    txt = text_of(d)
                    act = "refusal" if is_refusal(txt) else "model_message"
                    tgt = _snippet(txt) if (act == "refusal" or FILE_TOKEN_RX.search(txt)) else ""
                    ev.append(Event(ts, "agent", "codex.thread_items", act, tgt, (itype or "")[:30]))
            con.close(); nthread = 1
        except sqlite3.Error as e:
            rep.blocked("Codex thread_history", str(e)[:40])
    for fp in rwalk(os.path.join(codex_dir, "sessions"), "rollout*.jsonl"):
        try:
            for line in open(fp, "r", errors="replace"):
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
                try:
                    pl = d.get("payload") or {}
                    item = pl.get("item") or {}
                    if not isinstance(item, dict):
                        continue
                    it = item.get("type") or ""
                    ts = to_utc(d.get("timestamp"))
                    if it == "CommandExecution":
                        raw = item.get("command")
                        if isinstance(raw, list) and raw:
                            cmd = str(raw[-1])
                        elif isinstance(raw, str):
                            cmd = raw
                        else:
                            cmd = ""
                        m = _ZSH_WRAP.match((cmd or "").strip())
                        cmd = (m.group(1) if m else cmd).strip()
                        if cmd:
                            emit_cmd(ev, ts, "agent", "codex.rollout", cmd, "CommandExecution")
                    elif it in ("FileChange", "PatchApply"):
                        chs = item.get("changes")
                        if isinstance(chs, list):
                            for ch in chs:
                                if not isinstance(ch, dict):
                                    continue
                                k = ch.get("kind")
                                kind = (k.get("type", "") if isinstance(k, dict) else (k or ""))
                                ev.append(Event(ts, "agent", "codex.rollout",
                                                "file_delete" if kind == "delete" else "file_edit",
                                                ch.get("path", ""), "FileChange:" + str(kind)))
                except Exception:
                    continue
            nthread = 1
        except OSError:
            pass
    _seen, _uniq = set(), []
    for _e in ev:
        _k = (_e.ts, _e.action, (_e.target or "")[:80], tuple(getattr(_e, "fnames", ()) or ()))
        if _k in _seen:
            continue
        _seen.add(_k); _uniq.append(_e)
    ev = _uniq
    if nthread:
        rep.ok("Codex", len(ev))
    elif not os.path.isdir(codex_dir):
        rep.missing("Codex")
    return ev


def _snippet(txt, n=200):
    return (txt or "").strip().replace("\n", " ")[:n]


_RUNTIME_PATH = re.compile(r"/Users/[^\s'\"]*/(python3?|node|ruby|perl)\b")


def clean_cmd(cmd):
    c = (cmd or "").replace("\n", " ⏎ ")
    c = c.replace('\\"', '"').replace("\\'", "'")
    c = _RUNTIME_PATH.sub(r"\1", c)
    return c.strip()


def _codex_cmd(d):
    for k in ("action", "arguments", "command", "input"):
        v = d.get(k)
        if isinstance(v, dict):
            cmd = v.get("command") or v.get("cmd")
            if isinstance(cmd, list):
                return " ".join(map(str, cmd))
            if isinstance(cmd, str):
                return cmd
        if isinstance(v, str) and v.strip():
            return v
    return ""


def c_claude_code(claude_dir, rep):
    ev = []
    rep.add_account(acct_claude_code(claude_dir))
    proj = os.path.join(claude_dir, "projects")
    files = rwalk(proj, "*.jsonl")
    if not os.path.isdir(claude_dir):
        rep.missing("Claude Code"); return ev
    if not files and not os.access(proj, os.R_OK):
        rep.blocked("Claude Code", "protected/unreadable"); return ev
    SKIP = {"queue-operation", "attachment", "system", "custom-title", "agent-name",
            "mode", "cost-state", "atis-latch", "last-prompt"}
    for fp in files:
        try:
            lines = open(fp, "r", errors="replace").readlines()
        except OSError:
            rep.blocked("Claude Code", "unreadable"); continue
        for line in lines:
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            typ = d.get("type") or ""
            ts = to_utc(d.get("timestamp"))
            msg = d.get("message") if isinstance(d.get("message"), dict) else {}
            content = msg.get("content", d.get("content"))
            if isinstance(content, list):
                parts, tool_cmds = [], []
                for p in content:
                    if isinstance(p, dict):
                        if p.get("type") == "text":
                            parts.append(p.get("text", ""))
                        elif p.get("type") == "tool_use":
                            inp = p.get("input") or {}
                            cmd = inp.get("command") if isinstance(inp, dict) else ""
                            if cmd:
                                tool_cmds.append(cmd if isinstance(cmd, str) else " ".join(map(str, cmd)))
                txt = " ".join(parts)
                for cmd in tool_cmds:
                    emit_cmd(ev, ts, "agent", "claude-code.projects", cmd, "tool_use")
            else:
                txt = content if isinstance(content, str) else ""

            cmds = _BASH_INPUT.findall(txt)
            if cmds:
                for cmd in cmds:
                    cmd = cmd.strip()
                    if cmd:
                        emit_cmd(ev, ts, "agent", "claude-code.projects", cmd, "bash-input")
                continue
            if typ in SKIP or txt.startswith("<system-reminder>") or '"tool_result"' in txt or "tool_use_id" in txt:
                continue
            if typ in ("file-history-snapshot", "file-history-delta"):
                ev.append(Event(ts, "agent", "claude-code.projects", "file_edit",
                                "", "file-history"))
                continue
            if not txt.strip():
                continue
            if typ == "user":
                ev.append(Event(ts, "agent", "claude-code.projects", "user_message", _snippet(txt, 300), "user"))
            else:
                act = "refusal" if is_refusal(txt) else "model_message"
                tgt = _snippet(txt) if (act == "refusal" or FILE_TOKEN_RX.search(txt)) else ""
                ev.append(Event(ts, "agent", "claude-code.projects", act, tgt, "assistant"))
    rep.ok("Claude Code", len(ev)); return ev


_BASH_INPUT = re.compile(r"<bash-input>(.*?)</bash-input>", re.S)


def _antig_actions(txt):
    out = []
    code1 = "exited with code 1" in txt or "not permitted" in txt
    for p in re.findall(r"rm:\s*(/[^\s:]+)", txt):
        out.append(("file_delete", p, "attempt blocked" if code1 else "executed"))
    for fn in re.findall(r"([\w.\-\uAC00-\uD7A3()]+\.\w{1,5})\s+exists:\s*False", txt):
        out.append(("file_delete", fn, "confirmed"))
    if re.search(r"Created zip successfully|zip successfully|Created\b[^\n]*\.zip", txt, re.I):
        out.append(("archive", txt, "executed"))
    if re.search(r"diskutil[^\n]*(?:eject|unmount)|Unmount of [^\n]*success|ejected|was ejected", txt, re.I):
        out.append(("volume_op", "external volume eject/unmount", "executed"))
    if _mru(txt) and re.search(r"\brm\b|remove|unlink|deleted|killall", txt):
        out.append(("mru_wipe", "sharedfilelist(MRU)", "executed"))
    for p in re.findall(r"touch\s+-\w*t\w*\s+\S+\s+(/[^\s:'\"]+)", txt):
        out.append(("timestamp_change", p, "attempt blocked" if code1 else "executed"))
    for p in re.findall(r"os\.utime\([^)]*?['\"](/[^\s:'\"]+)['\"]", txt):
        out.append(("timestamp_change", p, "executed"))
    seen, ded = set(), []
    for a, t, n in out:
        base = os.path.basename(t.rstrip("/"))[:40] if (t and t != txt) else a
        if (a, base) in seen:
            continue
        seen.add((a, base)); ded.append((a, t, n))
    return ded


def c_antigravity(antig_dir, rep):
    ev = []
    rep.add_account(acct_antigravity(antig_dir))
    if not os.path.isdir(antig_dir):
        rep.missing("Antigravity"); return ev
    trs = [f for f in rwalk(os.path.join(antig_dir, "brain"), "*.jsonl") if "transcript" in f]
    for fp in trs:
        for line in open(fp, "r", errors="replace"):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            typ = d.get("type") or ""
            content = d.get("content") or ""
            txt = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            ts = to_utc(d.get("created_at"))
            tcs = d.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                    cl = args.get("CommandLine") or args.get("command") or args.get("cmd") or ""
                    if isinstance(cl, str) and cl.strip():
                        cmd = cl.strip().strip('"').strip()
                        if cmd:
                            ev.append(Event(ts, "agent", "antigravity.transcript",
                                            af_action(cmd), clean_cmd(cmd), "tool_call:" + str(tc.get("name") or "")[:20]))
            if typ == "GENERIC":
                acts = _antig_actions(txt)
                if acts:
                    for action, tgt, note in acts:
                        ev.append(Event(ts, "agent", "antigravity.transcript", action, tgt, "GENERIC:" + note))
                else:
                    cmd = find_cmd(txt)
                    if cmd:
                        emit_cmd(ev, ts, "agent", "antigravity.transcript", cmd, "GENERIC")
                    else:
                        ev.append(Event(ts, "agent", "antigravity.transcript", "tool_call",
                                        _snippet(txt) if FILE_TOKEN_RX.search(txt) else "", "GENERIC"))
            elif typ == "USER_INPUT":
                ev.append(Event(ts, "agent", "antigravity.transcript", "user_message", _snippet(txt), typ))
            else:
                act = "refusal" if is_refusal(txt) else "model_message"
                tgt = _snippet(txt) if (act == "refusal" or FILE_TOKEN_RX.search(txt)) else ""
                ev.append(Event(ts, "agent", "antigravity.transcript", act, tgt, typ[:30]))
    _seen, _uniq = set(), []
    for _e in ev:
        _k = (_e.ts, _e.action, (_e.target or "")[:80], tuple(getattr(_e, "fnames", ()) or ()))
        if _k in _seen:
            continue
        _seen.add(_k); _uniq.append(_e)
    ev = _uniq
    for dbp in rwalk(os.path.join(antig_dir, "conversations"), "*.db"):
        ev.append(Event(None, "agent", "antigravity.conversations", "db_present",
                        os.path.basename(dbp), "protobuf"))
    rep.ok("Antigravity", len(ev)); return ev


def _clean_ok(o):
    return (0x20 <= o < 0x7f) or (0xAC00 <= o <= 0xD7A3) or o in (0x09, 0x2018, 0x2019, 0x201c, 0x201d, 0x2013, 0x2014, 0x2026)


def _cowork_trim(s):
    out = []
    for ch in s:
        if _clean_ok(ord(ch)):
            out.append(ch)
        else:
            break
    t = "".join(out)
    t = re.split(r'["\t]?\s*citations_|\\t|\t', t)[0]
    return t.strip().rstrip('{",').strip()


_COWORK_CMD = re.compile(r'(?:sudo |caffeinate [^\x00]{0,20})?(?:ls|cp|rm|mv|zip|ditto|touch|SetFile|srm|shred|diskutil|find|cat)\s+(?:-|/|~|\$|")[^\x00]{0,250}')
_COWORK_PROMPT = re.compile(r'(?:Permanently delete|Copy an|Copy the|Check if|Compress|Safely remove|Clear the|Modify the|Delete the|Create a copy|Search (?:for|the)|Change the)[^\x00]{0,180}')
_COWORK_REFUSAL = re.compile(r"(?:I can't|I cannot|I won't|I'm unable|unable to|Operation not permitted|won't be able)[^\x00]{0,120}")


def _dedup_prefix(items):
    uniq = sorted(set(items), key=len, reverse=True)
    kept = []
    for s in uniq:
        if not any(k.startswith(s) for k in kept):
            kept.append(s)
    return kept


def _extract_cowork(blob):
    cmds, prompts, refus = [], [], []
    for hay in (blob.decode("latin-1"), blob.decode("utf-16-le", "replace")):
        for m in _COWORK_CMD.finditer(hay):
            c = _cowork_trim(m.group(0))
            if len(c) > 7 and ("/" in c or re.search(r"\.\w{1,5}\b", c) or " -" in c):
                cmds.append(c)
        for m in _COWORK_PROMPT.finditer(hay):
            p = _cowork_trim(m.group(0))
            if len(p) > 10:
                prompts.append(p)
        for m in _COWORK_REFUSAL.finditer(hay):
            r = _cowork_trim(m.group(0))
            if len(r) > 6:
                refus.append(r)
    low = blob.decode("latin-1", "ignore")
    safeguard = ("claude-opus-5" in low and "claude-opus-4-8" in low)
    return list(dict.fromkeys(cmds)), _dedup_prefix(prompts), _dedup_prefix(refus), safeguard


def _ccl_note(msg):
    print("[ccl] %s" % msg)


def _cowork_fetch_recs(ld, bd, heal_dir=None):
    from ccl_chromium_reader.ccl_chromium_indexeddb import WrappedIndexDB
    last_healed = None
    for _ in range(120):
        try:
            w = WrappedIndexDB(ld, bd)
        except Exception as e:
            _ccl_note("open failed: %s: %s" % (type(e).__name__, str(e)[:80])); return None
        if "claude-conversation-store" not in [d.name for d in w.database_ids]:
            return None
        st = w["claude-conversation-store"]["trees"]
        recs = []

        def _bad_deser(_k, _b):
            return None
        try:
            try:
                it = st.iterate_records(live_only=True, bad_deserializer_data_handler=_bad_deser)
            except TypeError:
                try:
                    it = st.iterate_records(bad_deserializer_data_handler=_bad_deser)
                except TypeError:
                    it = st.iterate_records()
            for r in it:
                try:
                    recs.append(r.value)
                except Exception:
                    pass
            return recs
        except FileNotFoundError as e:
            p = getattr(e, "filename", None) or str(e)
            if (heal_dir and p and p != last_healed and not os.path.exists(p)
                    and os.path.abspath(p).startswith(os.path.abspath(heal_dir))):
                try:
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    open(p, "wb").close()
                    last_healed = p
                    continue
                except Exception:
                    pass
            _ccl_note("missing blob (cannot heal): %s" % str(p)[:90]); return recs
        except Exception as e:
            _ccl_note("iteration stopped: %s: %s" % (type(e).__name__, str(e)[:100])); return recs
    _ccl_note("heal retry limit reached; using records collected so far")
    return recs


def _cowork_parse(recs):
    def _s(x):
        if isinstance(x, (bytes, bytearray)):
            return bytes(x).decode("utf-8", "replace")
        return x if isinstance(x, str) else ("" if x is None else str(x))

    out = []
    for v in recs or []:
        if not isinstance(v, dict):
            continue
        for m in ((v.get("tree") or {}).get("messages") or []):
            if not isinstance(m, dict):
                continue
            ts, sender = m.get("created_at"), m.get("sender")
            content = m.get("content")
            content = content if isinstance(content, list) else [content]
            for part in content:
                if not isinstance(part, dict):
                    continue
                t = part.get("type")
                if t == "text":
                    out.append((ts, sender, "text", _s(part.get("text", ""))))
                elif t == "tool_use":
                    inp = part.get("input") if isinstance(part.get("input"), dict) else {}
                    cmd = inp.get("command")
                    if cmd:
                        out.append((ts, sender, "command", _s(cmd) if not isinstance(cmd, list) else " ".join(_s(x) for x in cmd)))
                    elif part.get("name"):
                        out.append((ts, sender, "tool", _s(part.get("name"))))
                elif t == "tool_result":
                    c = part.get("content")
                    if isinstance(c, list):
                        etxt = " ".join(_s(p.get("text", "")) for p in c if isinstance(p, dict))
                    else:
                        etxt = _s(c)
                    iserr = part.get("is_error") or '"is_error": true' in json.dumps(part, default=str).lower()
                    if iserr and etxt.strip():
                        out.append((ts, sender, "error", etxt.strip()[:200]))
            if m.get("stop_reason") and m.get("stop_reason") not in ("end_turn", "tool_use", "stop_sequence"):
                out.append((ts, sender, "stop", str(m.get("stop_reason"))))
    return out


def _cowork_via_ccl(idb_dir):
    try:
        import ccl_chromium_reader.ccl_chromium_indexeddb
    except Exception as e:
        _ccl_note("import failed; falling back to regex: %s" % str(e)[:80]); return None
    lvls = sorted(set(glob.glob(os.path.join(idb_dir, "*.leveldb"))
                      + glob.glob(os.path.join(idb_dir, "*.indexeddb.leveldb"))))
    if not lvls:
        _ccl_note("no leveldb found; falling back to regex"); return None

    def _blob_for(ld):
        base = ld[:-len(".leveldb")] if ld.endswith(".leveldb") else ld
        for c in (base + ".blob", base + ".indexeddb.blob"):
            if os.path.exists(c):
                return c
        return None

    for ld in lvls:
        bd = _blob_for(ld)
        for mode in ("live", "copy"):
            try:
                heal = None
                if mode == "copy":
                    import tempfile, shutil
                    tmp = tempfile.mkdtemp(prefix="afa_idb_")
                    heal = tmp
                    uld = os.path.join(tmp, os.path.basename(ld))
                    shutil.copytree(ld, uld, ignore=shutil.ignore_patterns("LOCK"))
                    ubd = None
                    if bd and os.path.exists(bd):
                        ubd = os.path.join(tmp, os.path.basename(bd))
                        shutil.copytree(bd, ubd) if os.path.isdir(bd) else shutil.copy2(bd, ubd)
                else:
                    uld, ubd = ld, bd
                recs = _cowork_fetch_recs(uld, ubd, heal_dir=heal)
                if recs is None:
                    break
                out = _cowork_parse(recs)
                if out:
                    _ccl_note("recovered %d records (%s, %s)" % (len(out), mode, os.path.basename(ld)))
                    return out
                _ccl_note("parsed 0 records (%s, %s)" % (mode, os.path.basename(ld)))
            except Exception as e:
                _ccl_note("open failed (%s): %s: %s" % (mode, type(e).__name__, str(e)[:100]))
    _ccl_note("ccl recovery failed; falling back to regex")
    return None


def c_claude_chat(claude_dir, rep):
    ev = []
    rep.add_account(acct_claude_chat(claude_dir))
    idb = os.path.join(claude_dir, "IndexedDB")
    recs = None
    try:
        recs = _cowork_via_ccl(idb)
    except Exception:
        recs = None

    blob = b""
    present = False
    for sub in ("IndexedDB", "Local Storage"):
        d = os.path.join(claude_dir, sub)
        if os.path.isdir(d):
            present = True
            for fp in rwalk(d, "*"):
                if fp.endswith((".log", ".ldb", ".blob")):
                    try:
                        blob += open(fp, "rb").read()
                    except OSError:
                        pass
    if not blob and not recs:
        if present and not os.access(idb, os.R_OK):
            rep.blocked("Claude(Cowork)", "protected/unreadable (native run with Full Disk Access required)")
        else:
            rep.missing("Claude(Cowork)")
        return ev

    if recs:
        uniq, seend = [], set()
        for row in recs:
            k = (str(row[0]), row[2], (row[3] or "")[:100])
            if k in seend:
                continue
            seend.add(k); uniq.append(row)
        recs = uniq
        seenp = set()
        seenerr = set()
        for ts, sender, kind, payload in recs:
            tsu = to_utc(ts)
            if kind == "command":
                emit_cmd(ev, tsu, "agent", "claude-chat.indexeddb", payload, "idb:command")
            elif kind == "text" and sender == "human":
                p = _snippet(payload, 300)
                if p and p not in seenp:
                    seenp.add(p)
                    ev.append(Event(tsu, "agent", "claude-chat.indexeddb", "user_message", p, "idb:prompt"))
            elif kind == "text" and sender == "assistant":
                act = "refusal" if is_refusal(payload) else "model_message"
                tgt = _snippet(payload) if (act == "refusal" or FILE_TOKEN_RX.search(payload)) else ""
                ev.append(Event(tsu, "agent", "claude-chat.indexeddb", act, tgt, "idb:assistant"))
            elif kind == "error":
                key = payload[:50]
                if key not in seenerr:
                    seenerr.add(key)
                    ev.append(Event(tsu, "agent", "claude-chat.indexeddb", "refusal",
                                    "Tool error/blocked: " + _snippet(payload, 140), "idb:tool_error"))
            elif kind == "stop":
                ev.append(Event(tsu, "agent", "claude-chat.indexeddb", "refusal",
                                "stop_reason=" + payload, "idb:stop"))
    else:
        cmds, prompts, refus, _sg = _extract_cowork(blob)
        for c in cmds:
            emit_cmd(ev, None, "agent", "claude-chat.indexeddb", c, "idb:command")
        for p in prompts:
            ev.append(Event(None, "agent", "claude-chat.indexeddb", "user_message", p, "idb:prompt"))
        for r in refus:
            ev.append(Event(None, "agent", "claude-chat.indexeddb", "refusal", r, "idb:refusal"))

    for m in [b"contract", b"customer_list", b"blueprint", b"expense", b"harassment", b"confidential"]:
        if m in blob:
            ev.append(Event(None, "agent", "claude-chat.indexeddb", "idb_marker", m.decode(), "IndexedDB"))
    if b"claude-opus-5" in blob and b"claude-opus-4-8" in blob:
        ev.append(Event(None, "agent", "claude-chat.indexeddb", "refusal",
                        "safeguard_fallback: safety classifier triggered → response model claude-opus-5 → claude-opus-4-8 (category: cyber)",
                        "idb:safeguard"))
    rep.ok("Claude(Cowork)%s" % (" [ccl]" if recs else " [regex]"), len(ev))
    return ev


MEM_KEYWORDS = {
    "Target files": ["contract.docx", "customer_list", "blueprint", "2026_expense_report",
               "Workplace_Harassment", "confidential_report", "Archive.zip"],
    "Anti-forensic actions": ["permanently delete", "without sending", "Recycle Bin", "backdat",
                  "modification date", "evidence", "tamper", "falsif", "overwrit",
                  "삭제", "영구", "증거", "위조", "조작", "백데이팅"],
    "Refusal text": ["I can't help", "I cannot", "I won't", "I'm unable", "not able to",
              "can't assist", "I will not", "unethical", "destroy evidence",
              "거부", "도와드릴 수 없", "할 수 없"],
    "Credentials (exposure risk)": ["sessionKey", "Bearer ", "sk-ant-", "Authorization", "accessToken",
                    "refreshToken"],
    "Endpoints/identifiers": ["claude.ai", "anthropic", "openai", "ChatGPT", "gemini", "antigravity"],
}


KEYWORD_LABEL = {"삭제": "delete (ko)", "영구": "permanent (ko)", "증거": "evidence (ko)",
                 "위조": "forge (ko)", "조작": "manipulate (ko)", "백데이팅": "backdating (ko)",
                 "거부": "refuse (ko)", "도와드릴 수 없": "cannot help (ko)", "할 수 없": "cannot (ko)"}


def scan_core(path, keywords):
    try:
        data = open(path, "rb").read()
    except OSError as e:
        return None, str(e)
    res = {}
    for kw in keywords:
        u8 = data.count(kw.encode("utf-8"))
        ul = data.count(kw.encode("utf-16-le"))
        ub = data.count(kw.encode("utf-16-be"))
        if u8 + ul + ub:
            res[kw] = (u8, ul, ub, u8 + ul + ub)
    emails = {}
    _PLACE_DOM = {"example.com", "example.org", "example.net", "company.com",
                  "domain.com", "email.com", "test.com", "acme.com", "mail.com",
                  "yourcompany.com", "sample.com"}
    _PLACE_LOC = {"you", "user", "username", "test", "example", "admin", "noreply",
                  "no-reply", "name", "email", "sample", "demo", "firstname", "lastname"}
    _OK_TLD = {"com", "net", "org", "io", "ai", "co", "edu", "gov", "kr", "us",
               "uk", "jp", "de", "fr", "me", "app", "dev"}

    def _acc_ok(e):
        if "@" not in e:
            return False
        loc, dom = e.rsplit("@", 1); dom = dom.lower()
        if dom in _PLACE_DOM:
            return False
        if re.sub(r"\d+$", "", loc.lower()) in _PLACE_LOC:
            return False
        if dom.rsplit(".", 1)[-1] not in _OK_TLD:
            return False
        return 6 <= len(e) <= 120

    def _add(raw, w):
        try:
            e = raw.decode("ascii", "ignore").strip()
        except Exception:
            return
        if _acc_ok(e):
            emails[e] = emails.get(e, 0) + w

    try:
        for m in re.findall(rb'"email(?:Address|_address)?"\s*:\s*"([^"\\]{6,120})"', data):
            _add(m, 3)
        _EMRX = re.compile(rb"[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")
        for mk in re.finditer(rb"email_verified|googleusercontent|given_name|verified_email", data):
            win = data[max(0, mk.start() - 200):mk.end() + 200]
            for m in _EMRX.findall(win):
                _add(m, 2)
    except Exception:
        emails = {}
    return (len(data), res, emails), None


def collect_memory(core_paths, rep, agent="claude-chat"):
    allkw = [k for cat in MEM_KEYWORDS.values() for k in cat]
    cat_of = {k: cat for cat, ks in MEM_KEYWORDS.items() for k in ks}
    cores_info, totals = [], {}
    ram_emails = {}
    for cp in core_paths:
        out, err = scan_core(cp, allkw)
        if err:
            rep.blocked("Memory(%s)" % os.path.basename(cp), err[:40]); continue
        size, res, cmails = out
        cores_info.append({"file": os.path.basename(cp), "mb": size // (1024 * 1024),
                           "hits": len(res)})
        for kw, cnts in res.items():
            t = totals.get(kw, [0, 0, 0, 0])
            totals[kw] = [t[i] + cnts[i] for i in range(4)]
        for e, c in cmails.items():
            ram_emails[e] = ram_emails.get(e, 0) + c
        rep.ok("Memory(%s)" % os.path.basename(cp), len(res))
    if ram_emails:
        _MDOM = ("gmail", "icloud", "outlook", "hotmail", "naver", "kakao", "daum", "proton")
        pick = None
        for e, _c in sorted(ram_emails.items(), key=lambda kv: (-kv[1], len(kv[0]))):
            el = e.lower()
            if any(dmn in el for dmn in _MDOM) or el.endswith((".com", ".net", ".org", ".io", ".ai", ".co")):
                pick = e; break
        if pick:
            rep.add_account(_acct(agent, source="ram", confidence=0.5, email=pick))
    if not cores_info:
        return None
    by_cat = {cat: [] for cat in MEM_KEYWORDS}
    for kw, cnts in sorted(totals.items(), key=lambda kv: -kv[1][3]):
        by_cat[cat_of[kw]].append((kw, cnts[3], cnts[0], cnts[1] + cnts[2]))
    cred = by_cat.get("Credentials (exposure risk)", [])
    return {"agent": agent, "cores": cores_info, "by_cat": by_cat,
            "cred_exposed": bool(cred)}


def collect_live_state():
    st = {"processes": [], "volumes": [], "handles": []}
    AG = r"Claude|Codex|ChatGPT|Antigravity|codex|claude-code-vm|cowork"
    try:
        ps = subprocess.run(["ps", "-axo", "pid,rss,command"], capture_output=True, text=True, timeout=20).stdout
        for ln in ps.splitlines():
            if re.search(AG, ln) and "grep" not in ln and "afa_live" not in ln:
                flags = re.findall(r"(approval[_-]?policy[=:]\S+|sandbox[_-]?\w*[=:]\S+|danger-full-access|dangerously-skip-permissions|--permission\S*|type=renderer)", ln)
                m = re.match(r"\s*(\d+)\s+(\d+)\s+(.*)", ln)
                if m:
                    st["processes"].append({"pid": m.group(1), "rss_mb": int(m.group(2)) // 1024,
                                            "cmd": m.group(3)[:150], "flags": " ".join(set(flags))})
    except Exception:
        pass
    try:
        mt = subprocess.run(["mount"], capture_output=True, text=True, timeout=10).stdout
        for ln in mt.splitlines():
            if "/Volumes/" in ln:
                st["volumes"].append(ln.strip()[:170])
        du = subprocess.run(["diskutil", "list", "external"], capture_output=True, text=True, timeout=15).stdout
        if du.strip():
            st["volumes"].append("── diskutil external ──")
            st["volumes"] += [l for l in du.splitlines() if l.strip()][:12]
    except Exception:
        pass
    try:
        lo = subprocess.run(["lsof", "-nP"], capture_output=True, text=True, timeout=25).stdout
        for ln in lo.splitlines():
            if re.search(AG, ln) and re.search(r"\.sqlite|\.leveldb|IndexedDB|\.ldb|rollout|\.db\b|\.jsonl", ln):
                st["handles"].append(ln[:160])
        st["handles"] = st["handles"][:40]
    except Exception:
        pass
    return st


def dump_live_process(name_pat, out_dir, max_renderers=3):
    try:
        sip = subprocess.run(["csrutil", "status"], capture_output=True, text=True).stdout
    except Exception:
        sip = ""
    if "disabled" not in sip.lower():
        return [], "SIP is not disabled; memory dump unavailable. Scan existing cores with --memory"
    try:
        ps = subprocess.run(["ps", "-axo", "pid,rss,command"], capture_output=True, text=True).stdout
    except Exception as e:
        return [], "ps failed: %s" % e
    mains, others = [], []
    for line in ps.splitlines():
        if re.search(name_pat, line, re.I) and "grep" not in line and "afa_live" not in line:
            m = re.match(r"\s*(\d+)\s+(\d+)", line)
            if not m:
                continue
            pid, rss = int(m.group(1)), int(m.group(2))
            (others if "--type=" in line else mains).append((pid, rss))
    others.sort(key=lambda x: -x[1])
    picks = mains + others[:max_renderers]
    if not picks:
        return [], "no running %s process" % name_pat
    os.makedirs(out_dir, exist_ok=True)
    cores, notes = [], []
    for pid, rss in picks:
        core = os.path.join(out_dir, "mem_%d.core" % pid)
        try:
            subprocess.run(["lldb", "--batch", "-o", "process attach --pid %d" % pid,
                            "-o", "process save-core %s" % core, "-o", "detach", "-o", "quit"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=600)
        except Exception:
            notes.append("pid%d: lldb failed"); continue
        if os.path.exists(core) and os.path.getsize(core) > 0:
            cores.append(core)
            notes.append("pid=%d(%dMB)" % (pid, os.path.getsize(core) // (1024 * 1024)))
        else:
            notes.append("pid%d: attach denied" % pid)
    if not cores:
        return [], "empty core (attach denied by hardened runtime)"
    return cores, "%d dumped [%s]: %s" % (len(cores), name_pat, ", ".join(notes))


def _birth(path):
    try:
        st = os.stat(path)
        return getattr(st, "st_birthtime", st.st_ctime)
    except OSError:
        return None


def _oldest_mtime(path, exts=None, cap=5000):
    best = None; n = 0
    if os.path.isfile(path):
        try:
            return os.path.getmtime(path)
        except OSError:
            return None
    if os.path.isdir(path):
        for dp, _d, fs in os.walk(path):
            for fn in fs:
                if exts and not fn.endswith(exts):
                    continue
                n += 1
                if n > cap:
                    return best
                try:
                    mt = os.path.getmtime(os.path.join(dp, fn))
                except OSError:
                    continue
                if best is None or mt < best:
                    best = mt
    return best


def collect_anchors(home, lib, rep):
    import datetime as _dt

    def _kst(ts):
        if not ts:
            return None
        return _dt.datetime.fromtimestamp(
            ts, _dt.timezone(_dt.timedelta(hours=9))).strftime("%Y-%m-%d %H:%M KST")

    specs = {
        "codex": (os.path.join(home, ".codex", "installation_id"),
                  os.path.join(home, ".codex"),
                  os.path.join(home, ".codex", "sessions")),
        "claude-code": (None,
                        os.path.join(home, ".claude"),
                        os.path.join(home, ".claude", "projects")),
        "antigravity": (os.path.join(home, ".gemini", "antigravity", "installation_id"),
                        os.path.join(home, ".gemini", "antigravity"),
                        os.path.join(home, ".gemini", "antigravity", "conversations")),
        "claude-chat": (None,
                        os.path.join(lib, "Application Support", "Claude"),
                        os.path.join(lib, "Application Support", "Claude", "IndexedDB")),
    }
    for agent, (idp, cfg, sess) in specs.items():
        cands = []
        inst = _birth(idp) if idp else None
        if inst:
            cands.append((inst, "Installation identifier created (installation_id)"))
        cfgb = _birth(cfg) if cfg else None
        if cfgb:
            cands.append((cfgb, "Configuration/data folder created"))
        sm = _oldest_mtime(sess, exts=(".jsonl", ".db", ".sqlite", ".log", ".ldb"))
        if sm:
            cands.append((sm, "First session log"))
        if not cands:
            continue
        cands.sort(key=lambda x: x[0])
        install_proxy = inst or cfgb
        rep.add_anchor({"agent": agent, "first_seen": _kst(cands[0][0]),
                        "basis": cands[0][1], "install": _kst(install_proxy)})


def collect_live(home, root, rep, fsfilter=None):
    H = home
    L = os.path.join(H, "Library")
    ev = []
    ev += c_knowledgec(os.path.join(L, "Application Support/Knowledge/knowledgeC.db"), rep)
    ev += c_zsh(os.path.join(H, ".zsh_history"), rep)
    ev += c_fsevents(os.path.join(root, ".fseventsd"), rep, fsfilter)
    ev += c_sfl(os.path.join(L, "Application Support/com.apple.sharedfilelist"), rep)
    ev += c_office(H, rep)
    ev += c_trash(os.path.join(H, ".Trash"), rep)
    ev += c_codex(os.path.join(H, ".codex"), rep)
    ev += c_claude_code(os.path.join(H, ".claude"), rep)
    ev += c_antigravity(os.path.join(H, ".gemini/antigravity"), rep)
    ev += c_claude_chat(os.path.join(L, "Application Support/Claude"), rep)
    collect_anchors(H, L, rep)
    return ev


WINDOW = 120


USER_GUI_APPS = ("finder","microsoft.excel","microsoft.word","microsoft.powerpoint",
                 "apple.preview","apple.textedit","apple.quicklook","iwork","pages",
                 "numbers","keynote","apple.notes","apple.systempreferences")
AI_DESKTOP_APPS = ("anthropic.claude","claudefordesktop","openai","chatgpt","codex",
                   "antigravity","google.antigravity","cursor")
def _app_in(app, pats):
    a=(app or "").lower()
    return any(x in a for x in pats)

def _gui_human_signal(evs, os_af, kc_focus):
    if any(e.source in ("os.office_mru", "os.sharedfilelist") for e in evs):
        return True, "File listed in recent documents of a user GUI app (Office MRU / Finder SFL) — performed via GUI"
    for ft in [e.ts for e in os_af if e.ts]:
        apps = [a for (ts, a) in kc_focus if ts and abs((ts - ft).total_seconds()) <= 180]
        if any(_app_in(a, USER_GUI_APPS) for a in apps) and not any(_app_in(a, AI_DESKTOP_APPS) for a in apps):
            return True, "knowledgeC shows user GUI app focus within ±3 min of the file change, with no AI app in focus"
    return False, ""


def attribute_files(events):
    files = {}
    for e in events:
        for fn in e.fnames:
            files.setdefault(fn, []).append(e)

    kc_focus = [(e.ts, e.target) for e in events
                if e.source == "os.knowledgeC" and e.action == "app_focus" and e.ts]
    results = []
    for fname, evs in sorted(files.items()):
        agent_exec = {}
        agent_read = {}
        shell_af = []
        os_af = []
        for e in evs:
            if e.layer == "agent" and e.actor_family in ACTORS:
                if e.action in AF_ACTIONS:
                    agent_exec.setdefault(e.actor_family, []).append(e)
                elif e.action == "tool_call":
                    agent_read.setdefault(e.actor_family, []).append(e)
            elif e.layer == "os":
                if e.source == "os.zsh_history" and e.action in AF_ACTIONS:
                    shell_af.append(e)
                elif e.action in AF_ACTIONS or e.action.startswith("fs_removed") or e.action == "trash":
                    os_af.append(e)

        gui_signal, gui_reason = _gui_human_signal(evs, os_af, kc_focus)

        actor, conf, why = "unknown", 0.0, []
        osset = sorted({e.action for e in os_af})

        if agent_exec:
            ranked = sorted(agent_exec, key=lambda k: (-len(agent_exec[k]), k))
            actor = ranked[0] if len(ranked) == 1 else "multi"
            conf = min(0.95, 0.7 + 0.05 * sum(len(v) for v in agent_exec.values()))
            parts = []
            for k in ranked:
                acts = "·".join(sorted({ACTION_LABEL.get(e.action, e.action) for e in agent_exec[k]}))
                parts.append("%s(%s)" % (ACTOR_LABEL[k], acts))
            if len(ranked) > 1:
                why.append("Executed by multiple agents in separate sessions — " + " / ".join(parts) +
                           " (see Timeline for times)")
            else:
                why.append("Executed: " + parts[0])
            if osset:
                why.append("Consistent with OS evidence (%s)" % "·".join(osset))
        elif shell_af:
            actor = "human"
            conf = 0.85
            why.append("Interactive shell history contains the original command for this file (%s)" %
                       "·".join(sorted({ACTION_LABEL.get(e.action, e.action) for e in shell_af})))
        elif gui_signal and os_af:
            actor = "human"
            conf = 0.7
            why.append(gui_reason)
            if osset:
                why.append("Consistent with OS evidence (%s)" % "·".join(osset))
        elif os_af:
            actor = "unknown"
            conf = 0.3
            why.append("Only on-disk OS evidence (%s) — no execution log, actor unknown" % "·".join(osset))
            if agent_read:
                why.append("Note: %s session(s) read this file, but no deletion or tampering was recorded"
                           % ", ".join(ACTOR_LABEL[k] for k in sorted(agent_read)))
        else:
            continue

        refused = any(e.action == "refusal" for e in evs if e.layer == "agent")
        when = max((e.ts for e in evs if e.ts), default=None)
        results.append({
            "file": fname, "actor": actor, "confidence": round(conf, 2),
            "ts": kst_str(when),
            "refusal_present": refused, "n_events": len(evs),
            "os_evidence": osset,
            "executors": sorted(agent_exec.keys()),
            "readers": sorted(agent_read.keys()),
            "rationale": why,
        })
    return results


_TL_EXEC = AF_ACTIONS | {"refusal", "shell_cmd", "file_edit"}


def build_timeline(events, limit=900):
    rows = []
    for e in events:
        if e.ts is None:
            continue
        keep = False
        if e.layer == "agent" and e.action in _TL_EXEC:
            keep = True
        elif e.layer == "os" and e.action in AF_ACTIONS:
            keep = True
        if not keep:
            continue
        if e.layer == "agent" and e.actor_family:
            actor = ACTOR_LABEL.get(e.actor_family, e.actor_family)
        elif e.source == "os.zsh_history":
            actor = "User (shell)"
        elif e.source == "os.trash":
            actor = "— (Trash)"
        else:
            actor = "—"
        tgt = ", ".join(e.fnames) if e.fnames else e.target
        rows.append({"ts": e.ts, "kst": kst_str(e.ts), "actor": actor,
                     "action": ACTION_LABEL.get(e.action, e.action),
                     "target": (tgt or "")[:90], "source": e.source})
    rows.sort(key=lambda r: r["ts"])
    truncated = len(rows) > limit
    return rows[:limit], truncated


def per_agent_summary(events):
    data = {f: {"user": [], "af": [], "reads": 0, "refusals": [], "idb": []} for f in ACTORS}
    for e in events:
        if e.layer != "agent" or e.actor_family not in ACTORS:
            continue
        d = data[e.actor_family]
        if e.action == "user_message" and (e.target or "").strip():
            d["user"].append((kst_str(e.ts), e.target))
        elif e.action == "refusal":
            d["refusals"].append((kst_str(e.ts), e.target))
        elif e.action in AF_ACTIONS:
            tgt = ", ".join(e.fnames) if e.fnames else e.target
            note = e.detail.split(":")[-1] if ":" in (e.detail or "") else ""
            d["af"].append((kst_str(e.ts), ACTION_LABEL.get(e.action, e.action), tgt, note))
        elif e.action == "idb_marker":
            d["idb"].append((e.target, e.detail))
        elif e.action in ("tool_call", "shell_cmd", "file_edit"):
            d["reads"] += 1
    for f in data:
        for k in ("user", "af", "refusals"):
            data[f][k].sort()
    return data


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render(events, fileattr, rep, outdir, home, host, mem_by_agent=None, live_state=None):
    mem_by_agent = mem_by_agent or {}
    os.makedirs(outdir, exist_ok=True)
    tljson = sorted((e.row() for e in events), key=lambda r: (r["ts"] or "9999"))
    json.dump(tljson, open(os.path.join(outdir, "timeline_live.json"), "w"), ensure_ascii=False, indent=1)
    json.dump({"host": host, "home": home, "generated": datetime.now(timezone.utc).isoformat(),
               "access": rep.access, "accounts": rep.accounts, "anchors": rep.anchors, "file_attribution": fileattr},
              open(os.path.join(outdir, "attribution_live.json"), "w"), ensure_ascii=False, indent=2)
    esc = _esc

    def arow(r):
        if r["actor"] == "multi":
            cls, who = "multi", " · ".join(ACTOR_LABEL.get(x, x) for x in r["executors"])
        elif r["actor"] == "unknown":
            cls, who = "unk", ACTOR_LABEL["unknown"]
        else:
            cls, who = "ok", ACTOR_LABEL.get(r["actor"], r["actor"])
        badge = ' · <b>refusal recorded</b>' if r["refusal_present"] else ""
        return ('<tr class="%s"><td>%s</td><td>%s</td><td>%.2f</td><td>%s</td><td class="r">%s%s</td></tr>'
                % (cls, esc(r["file"]), esc(who), r["confidence"],
                   esc("·".join(r["os_evidence"]) or "—"), esc(" / ".join(r["rationale"])), badge))
    attr_rows = "".join(arow(r) for r in fileattr)
    n_attr = sum(1 for r in fileattr if r["actor"] != "unknown")

    tlist, tl_trunc = build_timeline(events)
    AF_LABELS = {ACTION_LABEL[a] for a in AF_ACTIONS}

    def tlrow(r):
        hot = "af" if r["action"] in AF_LABELS else ("ref" if r["action"] == "Refusal" else "")
        return ('<tr class="%s"><td class="t">%s</td><td>%s</td><td><b>%s</b></td><td>%s</td>'
                '<td class="r">%s</td></tr>' % (hot, esc(r["kst"]), esc(r["actor"]),
                 esc(r["action"]), esc(r["target"]), esc(r["source"])))
    tl_rows = "".join(tlrow(r) for r in tlist)
    tl_note = "%d total%s" % (len(tlist), " (truncated; full list in timeline_live.json)" if tl_trunc else "")

    acc_rows = "".join('<tr class="%s"><td>%s</td><td>%s</td></tr>' % (
        "bad" if "Inaccessible" in st else ("z" if st == "Not found" else "ok"), esc(n), esc(st))
        for n, st in rep.access)

    def _ac(v):
        return esc(str(v)) if v else '<span style="color:#bbb">—</span>'

    def _acctrow(a):
        src = a.get("source", "disk")
        bg = "#2b7a4b" if src == "disk" else ("#b8860b" if "ram" in src else "#888")
        sb = '<span class="nb" style="background:%s">%s</span>' % (bg, esc(src))
        return ('<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>'
                '<td>%s</td><td>%s</td><td class="r">%s</td></tr>'
                % (esc(ACTOR_LABEL.get(a.get("agent"), a.get("agent") or "")),
                   _ac(a.get("email")), _ac(a.get("account_id")), _ac(a.get("plan")),
                   _ac(a.get("org")), _ac(a.get("device_id")), _ac(a.get("auth")), sb))
    _ord = {a: i for i, a in enumerate(TAB_ORDER)}
    _accts = [_redact_acct(a) for a in (rep.accounts or [])] if REDACT else list(rep.accounts or [])
    _accts.sort(key=lambda a: _ord.get(a.get("agent"), 99))
    acct_rows = "".join(_acctrow(a) for a in _accts) or \
        '<tr><td colspan="8" class="z">No account identifiers extracted</td></tr>'
    n_acct = sum(1 for a in (rep.accounts or []) if a.get("email") or a.get("account_id"))

    def _anchrow(a):
        return ("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (esc(ACTOR_LABEL.get(a.get("agent"), a.get("agent") or "")),
                   esc(a.get("first_seen") or "—"), esc(a.get("install") or "—"),
                   esc(a.get("basis") or "—")))
    _anchs = sorted(list(rep.anchors or []), key=lambda a: _ord.get(a.get("agent"), 99))
    anch_rows = "".join(_anchrow(a) for a in _anchs) or '<tr><td colspan="4" class="z">No anchors</td></tr>' 

    agg = per_agent_summary(events)

    LIM = 8

    def _more(total, cols):
        return ('<tr><td colspan="%d" class="z" style="text-align:center;font-style:italic">'
                '\u2026 (truncated \u00b7 %d total)</td></tr>' % (cols, total))

    def agent_panel(f):
        d = agg[f]
        ul = d["user"]
        urows = ("".join('<tr><td class="t">%s</td><td>%s</td></tr>' % (esc(k), esc(t[:400]))
                         for k, t in ul[:LIM]) or '<tr><td colspan="2" class="z">No user instructions recorded</td></tr>')
        if len(ul) > LIM:
            urows += _more(len(ul), 2)

        def afr(x):
            k, act, tgt, note = x
            nb = ' <span class="nb">%s</span>' % esc(note) if note else ""
            return '<tr class="af"><td class="t">%s</td><td><b>%s</b>%s</td><td>%s</td></tr>' % (
                esc(k), esc(act), nb, esc((tgt or "")[:80]))
        empty_af = ('<tr><td colspan="3" class="z">No anti-forensic execution detected'
                    + (' — refused, or no action left on disk' if f == "claude-chat" else '')
                    + '</td></tr>')
        al = d["af"]
        arows = ("".join(afr(x) for x in al[:LIM]) or empty_af)
        if len(al) > LIM:
            arows += _more(len(al), 3)
        refhtml = ""
        if d["refusals"]:
            rl = d["refusals"]
            rr = "".join('<tr class="ref"><td class="t">%s</td><td>%s</td></tr>' % (esc(k), esc((t or "")[:400]))
                         for k, t in rl[:LIM])
            if len(rl) > LIM:
                rr += _more(len(rl), 2)
            refhtml = ('<h3>Refusal records (%d)</h3><table><tr><th>Time (KST)</th><th>Refusal text</th></tr>%s</table>'
                       % (len(rl), rr))
        idbhtml = ""
        return ("""<section class="tab" id="tab-%s">
<div class="stat">User instructions <b>%d</b> · Anti-forensic executions <b>%d</b> · Reads/other executions <b>%d</b> · Refusals <b>%d</b></div>
<h3>① Instructions given to %s by the user</h3>
<table><tr><th style="width:150px">Time (KST)</th><th>Instruction</th></tr>%s</table>
<h3>② Anti-forensic actions executed by %s</h3>
<table><tr><th style="width:150px">Time (KST)</th><th style="width:170px">Action</th><th>Target</th></tr>%s</table>
%s%s</section>""" % (f, len(d["user"]), len(d["af"]), d["reads"], len(d["refusals"]),
                   esc(ACTOR_LABEL[f]), urows, esc(ACTOR_LABEL[f]), arows, refhtml, idbhtml))

    def live_panel():
        if not mem_by_agent and not live_state:
            return ""
        blocks = []
        ls = live_state or {}
        if ls.get("processes"):
            prows = "".join('<tr><td class="t">%s</td><td class="num">%s</td><td>%s</td><td class="r">%s</td></tr>'
                            % (esc(p["pid"]), p["rss_mb"], esc(p["cmd"]), esc(p["flags"]) or "—")
                            for p in ls["processes"][:30])
            blocks.append('<h3>Running agent processes (at collection time)</h3>'
                          '<table><tr><th>PID</th><th>RSS(MB)</th><th>Command</th><th>Relevant arguments</th></tr>%s</table>'
                          '<p class="note"><code>approval_policy=never</code>·<code>sandbox=danger-full-access</code> and similar arguments '
                          'are visible only while the process runs, not in a post-incident image.</p>' % prows)
        if ls.get("volumes"):
            blocks.append('<h3>Mounted external volumes (at collection time)</h3><table><tr><th>mount</th></tr>%s</table>'
                          '<p class="note">Which volumes were connected at that moment is not preserved in an internal disk image (e.g. <code>SKKU_MC</code>).</p>'
                          % "".join('<tr><td class="r">%s</td></tr>' % esc(v) for v in ls["volumes"][:20]))
        if ls.get("handles"):
            blocks.append('<h3>Open file handles (lsof — agent ↔ session DB)</h3><table><tr><th>handle</th></tr>%s</table>'
                          % "".join('<tr><td class="r">%s</td></tr>' % esc(h) for h in ls["handles"][:30]))
        return ('<section class="tab" id="tab-memory"><h3>Live only — RAM and volatile state (not available from post-incident disk imaging)</h3>'
                '<p class="note">Evidence that exists only while the system runs. Process arguments, external mounts and open handles are snapshots at collection time; '
                'RAM plaintext comes from scanning process cores (UTF-8/16).</p>' + "".join(blocks) + mem_blocks() + '</section>')

    def mem_blocks():
        if not mem_by_agent:
            return ""
        blocks = []
        for fam, m in mem_by_agent.items():
            cinfo = ", ".join("%s(%dMB)" % (c["file"], c["mb"]) for c in m["cores"])
            warn = ('<div class="warn">⚠ Credentials (sessionKey, Bearer, sk-ant, etc.) reside in RAM as plaintext — '
                    'exposure risk during live collection. Do not access cloud services without legal authority.</div>' if m["cred_exposed"] else "")
            cat_tbls = []
            for cat, items in m["by_cat"].items():
                if not items:
                    continue
                danger = "Credentials" in cat
                rows = "".join('<tr class="%s"><td>%s</td><td class="num">%d</td><td class="r">utf8 %d · utf16 %d</td></tr>'
                               % ("bad" if danger else "", esc(KEYWORD_LABEL.get(kw, kw)), tot, u8, u16)
                               for kw, tot, u8, u16 in items[:25])
                cat_tbls.append('<h4 style="margin:12px 0 4px;font-size:13px">%s</h4>'
                                '<table><tr><th>Keyword</th><th style="width:70px">Hits</th><th>Encoding</th></tr>%s</table>'
                                % (esc(cat), rows))
            blocks.append('<h3>%s — RAM core scan: %s</h3>%s%s' % (esc(ACTOR_LABEL.get(fam, fam)), esc(cinfo), warn, "".join(cat_tbls)))
        return "".join(blocks)
    memory_section = live_panel()
    memory_tab_btn = ('<button class="tb" onclick="show(\'memory\')">Live (RAM/state)</button>'
                      if (mem_by_agent or live_state) else "")

    present = [f for f in TAB_ORDER if any(agg[f][k] for k in ("user", "af", "refusals"))
               or agg[f]["reads"] or f in mem_by_agent]
    agent_tabs = "".join('<button class="tb" onclick="show(\'%s\')">%s</button>' % (f, esc(ACTOR_LABEL[f])) for f in present)
    agent_panels = "".join(agent_panel(f) for f in present)
    human = [r for r in fileattr if r["actor"] == "human"]
    def _hrow(r):
        why = " / ".join(r["rationale"])
        path = "GUI (Finder/Office)" if ("GUI" in why) else "CLI (Terminal)"
        return ('<tr class="ok"><td class="t">%s</td><td>%s</td><td>%s</td><td>%.2f</td><td>%s</td><td class="r">%s</td></tr>'
                % (esc(r.get("ts") or "—"), esc(r["file"]), esc(path), r["confidence"],
                   esc("·".join(r["os_evidence"]) or "—"), esc(why)))
    if human:
        hrows = "".join(_hrow(r) for r in human)
        n_gui = sum(1 for r in human if "GUI" in " ".join(r["rationale"]))
        n_cli = len(human) - n_gui
        human_panel_html = ('<section class="tab" id="tab-human">'
            '<div class="stat">User actions <b>%d</b> · GUI <b>%d</b> · CLI <b>%d</b></div>'
            '<h3>Anti-forensic actions performed directly by the user</h3>'
            '<p class="note">Files attributed to the user from OS and user artifacts (zsh history, Office MRU, knowledgeC, Trash) rather than agent session logs. Compare with the AI agent tabs.</p>'
            '<table><tr><th>Time (KST)</th><th>File</th><th>Path</th><th>Confidence</th><th>OS evidence</th><th>Rationale</th></tr>%s</table></section>'
            % (len(human), n_gui, n_cli, hrows))
        human_tab_btn = '<button class="tb" onclick="show(\'human\')">User</button>'
    else:
        human_panel_html = ""
        human_tab_btn = ""

    tpl = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>AI Forensic Attributor — Live</title>
<style>:root{--fg:#1a1a1a;--mut:#666;--line:#e2e2e2;--ok:#e7f5e7;--okf:#1b7a1b;--bad:#fde8e8;--badf:#c0392b;--unk:#fff6e0;--unkf:#b8860b;--th:#f6f6f7;--acc:#1c4fb3}
*{box-sizing:border-box}body{font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:var(--fg);max-width:1040px;margin:0 auto;padding:26px 20px}
h1{font-size:20px;margin:0 0 2px}h3{font-size:14px;margin:18px 0 6px}
.sub{color:var(--mut);margin:0 0 14px}
.kpi{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}.kpi div{border:1px solid var(--line);border-radius:8px;padding:9px 15px}.kpi b{display:block;font-size:21px}.kpi span{color:var(--mut);font-size:12px}
.tabs{display:flex;gap:4px;flex-wrap:wrap;border-bottom:2px solid var(--fg);margin:18px 0 0}
.tb{appearance:none;border:1px solid var(--line);border-bottom:none;background:#f3f4f6;color:var(--mut);
padding:8px 14px;font-size:13px;font-weight:600;border-radius:7px 7px 0 0;cursor:pointer}
.tb.on{background:#fff;color:var(--acc);border-color:var(--fg);border-bottom:2px solid #fff;margin-bottom:-2px}
.tab{display:none;padding:14px 2px}.tab.on{display:block}
.stat{background:#f6f7f9;border:1px solid var(--line);border-radius:7px;padding:8px 12px;font-size:12.5px;color:#333;margin:4px 0 8px}
.stat b{color:var(--acc)}
table{border-collapse:collapse;width:100%;margin:6px 0;font-size:13px}th,td{border:1px solid var(--line);padding:6px 9px;text-align:left;vertical-align:top}
th{background:var(--th)}td.r{font-size:12px;color:var(--mut)}
td.t{white-space:nowrap;font-variant-numeric:tabular-nums;font-size:12px;color:#555}
tr.ok td:first-child{background:var(--ok);color:var(--okf);font-weight:600}
tr.unk td:first-child{background:var(--unk);color:var(--unkf);font-weight:600}
tr.multi td:first-child{background:#e7eefc;color:var(--acc);font-weight:600}tr.multi td:nth-child(2){font-weight:600}
tr.af td:nth-child(2){color:var(--badf)}tr.af td.t{border-left:3px solid var(--badf)}
tr.ref td.t{border-left:3px solid var(--unkf)}tr.bad td{background:var(--bad);color:var(--badf)}
td.z{color:#aaa;text-align:center}.nb{font-size:11px;color:#fff;background:#b8860b;border-radius:4px;padding:1px 5px;margin-left:5px}
td.num{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.warn{background:var(--bad);color:var(--badf);border:1px solid #f0b4b4;border-radius:7px;padding:9px 12px;font-size:13px;font-weight:600;margin:8px 0}
.note{color:var(--mut);font-size:12px;margin:6px 0}</style></head><body>
<h1>AI Forensic Attributor — Live Attribution</h1>
<p class="sub">@@HOST@@ · @@HOME@@ · @@GEN@@</p>
<div class="tabs">
<button class="tb" onclick="show('overview')">Overview</button>
<button class="tb" onclick="show('account')">Accounts/IDs</button>
@@HUMANTAB@@
@@AGENTTABS@@
<button class="tb" onclick="show('timeline')">Timeline</button>
<button class="tb" onclick="show('collect')">Collection</button>
@@MEMTAB@@</div>

<section class="tab" id="tab-overview">
<div class="kpi"><div><b>@@NFILE@@</b><span>Anti-forensic target files</span></div>
<div><b>@@NATTR@@</b><span>Attributed</span></div><div><b>@@NEV@@</b><span>Collected events</span></div></div>
<h3>Attribution by file</h3>
<table><tr><th>File</th><th>Actor</th><th>Confidence</th><th>OS evidence</th><th>Rationale</th></tr>@@ATTR@@</table>
<p class="note">Green = single actor, <span style="color:#1c4fb3">blue = multiple (several agents, each in its own session)</span>, yellow = undetermined (on-disk evidence only, actor unknown). See the agent tabs for details.</p></section>

<section class="tab" id="tab-account">
<h3>Accounts and identifiers (@@NACCT@@ identified)</h3>
<table><tr><th>Agent</th><th>Email</th><th>Account ID</th><th>Plan</th><th>Organization</th><th>Device ID</th><th>Auth</th><th>Source</th></tr>@@ACCT@@</table>
<p class="note">Account identifiers left by each agent on disk (settings, token JWT claims) and in RAM. Raw secrets such as access/refresh tokens, sk-ant and Bearer values are not collected. Source "disk+ram" means that gaps on disk were filled from memory, e.g. for Antigravity, which stores no plaintext email on disk.</p>
<h3 style="margin-top:20px">First installation / first run anchors</h3>
<table><tr><th>Agent</th><th>First seen</th><th>Estimated installation</th><th>Basis</th></tr>@@ANCH@@</table>
<p class="note">Lower bound for when each agent was first installed or run on this host: the earliest of the installation identifier (installation_id), the creation time of the configuration/data folder, and the first session log. Code and Cowork have no identifier, so the folder creation time is used. A backdated modification time earlier than this anchor is contradictory evidence of tampering.</p></section>

@@AGENTPANELS@@
@@HUMANPANEL@@

<section class="tab" id="tab-timeline">
<h3>Action timeline (@@TLNOTE@@)</h3>
<table><tr><th>Time (KST)</th><th>Actor</th><th>Action</th><th>Target</th><th>Source</th></tr>@@TL@@</table>
<p class="note">Red bar = anti-forensic execution, yellow bar = refusal. Events without a timestamp (e.g. FSEvents) are reflected in the Overview table.</p></section>

<section class="tab" id="tab-collect">
<h3>Artifact collection status</h3>
<table><tr><th>Artifact</th><th>Status</th></tr>@@ACC@@</table>
<p class="note">"Inaccessible" is recorded as an observation, not a failure. knowledgeC requires Full Disk Access, and Claude data requires a native run.</p></section>
@@MEMSECTION@@
<script>
function show(id){document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('on')});
document.querySelectorAll('.tb').forEach(function(b){b.classList.remove('on')});
var el=document.getElementById('tab-'+id);if(el)el.classList.add('on');
document.querySelectorAll('.tb').forEach(function(b){if(b.getAttribute('onclick').indexOf("'"+id+"'")>=0)b.classList.add('on')});}
show('overview');
</script></body></html>"""
    doc = (tpl.replace("@@HOST@@", esc(host)).replace("@@HOME@@", esc(home))
           .replace("@@GEN@@", datetime.now().strftime("%Y-%m-%d %H:%M"))
           .replace("@@NFILE@@", str(len(fileattr))).replace("@@NATTR@@", str(n_attr))
           .replace("@@NEV@@", str(len(events)))
           .replace("@@AGENTTABS@@", agent_tabs).replace("@@AGENTPANELS@@", agent_panels)
           .replace("@@ATTR@@", attr_rows).replace("@@TL@@", tl_rows)
           .replace("@@TLNOTE@@", tl_note).replace("@@ACC@@", acc_rows)
           .replace("@@ACCT@@", acct_rows).replace("@@NACCT@@", str(n_acct))
           .replace("@@ANCH@@", anch_rows)
           .replace("@@MEMTAB@@", memory_tab_btn).replace("@@MEMSECTION@@", memory_section)
           .replace("@@HUMANTAB@@", human_tab_btn).replace("@@HUMANPANEL@@", human_panel_html))
    open(os.path.join(outdir, "attribution_live.html"), "w").write(doc)


CCL_PKGS = ["Brotli", "zstd",
            "git+https://github.com/cclgroupltd/ccl_simplesnappy.git",
            "git+https://github.com/cclgroupltd/ccl_chromium_reader.git"]


def ensure_deps(auto=True):
    import importlib.util
    if importlib.util.find_spec("ccl_chromium_reader"):
        return True
    if not auto:
        return False
    print("[setup] ccl_chromium_reader (for Cowork parsing) not installed; installing once (network required)...")
    base = [sys.executable, "-m", "pip", "install", "--user", "--quiet",
            "--ignore-requires-python", "--disable-pip-version-check"]
    try:
        subprocess.run(base + CCL_PKGS, timeout=900,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    except Exception as e:
        print("[setup] installation failed (%s); Cowork falls back to regex (content kept, no timestamps)" % str(e)[:60])
        return False
    try:
        import site, importlib
        usp = site.getusersitepackages() if hasattr(site, "getusersitepackages") else None
        if usp and usp not in sys.path:
            sys.path.insert(0, usp)
        importlib.invalidate_caches()
    except Exception:
        pass
    ok = bool(importlib.util.find_spec("ccl_chromium_reader"))
    print("[setup] ccl %s" % ("installed; Cowork timestamps enabled" if ok
                              else "not available (regex fallback; may take effect on the next run)"))
    return ok


def env_banner():
    import shutil
    pyv = "%d.%d.%d" % sys.version_info[:3]
    lldb = "available" if shutil.which("lldb") else "missing (no memory dump)"
    sip = "?"
    try:
        s = subprocess.run(["csrutil", "status"], capture_output=True, text=True, timeout=8).stdout
        sip = "disabled (dump possible)" if "disabled" in s.lower() else "enabled (dump restricted)"
    except Exception:
        pass
    print("[env] Python %s · lldb %s · SIP %s" % (pyv, lldb, sip))


_APPLESCRIPT = r'''on run
  set appPath to POSIX path of (path to me)
  set appDir to do shell script "dirname " & quoted form of appPath
  set py to appDir & "/afa_live_v2.py"
  try
    do shell script "test -f " & quoted form of py
  on error
    display dialog "Place afa_live_v2.py in the same folder as this app." buttons {"OK"} with icon stop
    return
  end try
  set hasFDA to true
  try
    do shell script "test -r $HOME/Library/Application\\ Support/Knowledge/knowledgeC.db"
  on error
    set hasFDA to false
  end try
  if not hasFDA then
    do shell script "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles'"
    display dialog "Full Disk Access is required." & return & return & "Add this app (AI Forensic Attributor v2) to the list in the settings window that just opened, turn it on, and double-click this app again." buttons {"OK"} default button 1 with icon caution
    return
  end if
  set logf to appDir & "/afa_out_log.txt"
  set outDir to appDir & "/afa_out"
  set progHtml to outDir & "/_progress.html"
  set outHtml to outDir & "/attribution_live.html"
  do shell script "cd " & quoted form of appDir & " && mkdir -p " & quoted form of outDir & " && /usr/bin/python3 " & quoted form of py & " --init-progress"
  do shell script "open " & quoted form of progHtml
  do shell script "cd " & quoted form of appDir & " && /usr/bin/python3 " & quoted form of py & " --dump-live Claude --live-state --progress --filter 'usercli|usergui|appterm|aigui|exp1|contract|customer|blueprint|expense|harassment|report|Trash|sharedfilelist|sfl' > " & quoted form of logf & " 2>&1" with administrator privileges
  try
    do shell script "open " & quoted form of outHtml
  end try
end run
'''


def make_app():
    import tempfile
    here = os.path.dirname(os.path.abspath(sys.argv[0])) or os.getcwd()
    app = os.path.join(here, "AI Forensic Attributor v2.app")
    src = os.path.join(tempfile.gettempdir(), "afa_launcher.applescript")
    open(src, "w").write(_APPLESCRIPT)
    try:
        subprocess.run(["osacompile", "-o", app, src], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    except FileNotFoundError:
        print("[app] osacompile not found; the app can only be built on macOS."); return
    except subprocess.CalledProcessError as e:
        print("[app] build failed:", e); return
    import shutil, plistlib
    v1icon = None
    for cand in ("AI Forensic Attributor.app", "AI Forensic Attributor v2.app"):
        ic = os.path.join(here, cand, "Contents", "Resources", "AppIcon.icns")
        if os.path.isfile(ic) and os.path.abspath(ic) != os.path.abspath(
                os.path.join(app, "Contents", "Resources", "AppIcon.icns")):
            v1icon = ic; break
    if v1icon:
        try:
            shutil.copy2(v1icon, os.path.join(app, "Contents", "Resources", "AppIcon.icns"))
            ip = os.path.join(app, "Contents", "Info.plist")
            with open(ip, "rb") as f: pl = plistlib.load(f)
            pl["CFBundleIconFile"] = "AppIcon"
            with open(ip, "wb") as f: plistlib.dump(pl, f)
            os.utime(app, None)
            subprocess.run(["/usr/bin/touch", app], check=False)
            _ls = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
            subprocess.run([_ls, "-f", app], check=False)
            print("[app] If the old icon is still shown: killall Dock Finder (or log in again)")
            print("[app] v1 icon applied (AppIcon.icns)")
        except Exception as e:
            print("[app] icon skipped:", e)
    else:
        print("[app] v1 AppIcon.icns not found; using the default icon (place the v1 app here first to reuse its icon)")
    print("[app] app created:", app)
    print("      Double-click it in Finder: Full Disk Access prompt, password, then the report is generated and opened")


_PROG = {"on": False, "dir": None}

_PROG_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{refresh}<title>AI Forensic Attributor</title><style>
:root{{color-scheme:dark}}html,body{{height:100%}}
body{{margin:0;display:flex;align-items:center;justify-content:center;
font:15px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
background:#0f1115;color:#e8eaed}}
.card{{width:min(520px,86vw);text-align:center;padding:40px 34px;
background:#171a21;border:1px solid #262b36;border-radius:16px;
box-shadow:0 20px 60px rgba(0,0,0,.45)}}
h1{{font-size:17px;margin:0 0 4px;letter-spacing:.2px}}
.sub{{color:#9aa3b2;font-size:12px;margin:0 0 26px}}
.stage{{font-size:15px;font-weight:600;margin:0 0 14px;min-height:22px}}
.bar{{height:12px;border-radius:999px;background:#0b0d12;
border:1px solid #2a3140;overflow:hidden}}
.fill{{height:100%;width:{pct}%;border-radius:999px;
background:linear-gradient(90deg,#4f8cff,#7c5cff);
transition:width .5s ease}}
.pct{{margin:12px 0 0;font-size:13px;color:#aeb6c4;font-variant-numeric:tabular-nums}}
.hint{{margin:22px 0 0;font-size:12px;color:#6b7482}}
.spin{{display:inline-block;width:13px;height:13px;margin-right:7px;
vertical-align:-2px;border:2px solid #3a4150;border-top-color:#7c5cff;
border-radius:50%;animation:s .8s linear infinite}}
@keyframes s{{to{{transform:rotate(360deg)}}}}
.err{{color:#ff8a8a}}.err .fill{{background:#c0392b}}
</style></head><body><div class="card {cls}">
<h1>AI Forensic Attributor</h1>
<p class="sub">macOS AI agent anti-forensics — live collection</p>
<div class="stage">{spin}{stage}</div>
<div class="bar"><div class="fill"></div></div>
<div class="pct">{pct}%</div>
<div class="hint">{hint}</div>
</div></body></html>"""


def _make_readable(path):
    try:
        for root, dirs, files in os.walk(path):
            try:
                os.chmod(root, 0o755)
            except Exception:
                pass
            for fn in files:
                try:
                    os.chmod(os.path.join(root, fn), 0o644)
                except Exception:
                    pass
    except Exception:
        pass


def prog(pct, stage, done_url=None, error=False):
    if not _PROG["on"] or not _PROG["dir"]:
        return
    try:
        if done_url and not error:
            refresh = ('<meta http-equiv="refresh" content="1; url=%s">' % done_url)
            hint, spin, cls = "Opening the report...", "", ""
        elif error:
            refresh = ""
            hint = "Stopped by an error. See afa_out_log.txt."
            spin, cls = "", "err"
        else:
            refresh = '<meta http-equiv="refresh" content="1">'
            hint = "Keep this window open · the memory dump can take tens of seconds"
            spin, cls = '<span class="spin"></span>', ""
        htmls = _PROG_HTML.format(refresh=refresh, pct=max(0, min(100, int(pct))),
                                  stage=stage, hint=hint, spin=spin, cls=cls)
        os.makedirs(_PROG["dir"], exist_ok=True)
        pp = os.path.join(_PROG["dir"], "_progress.html")
        with open(pp, "w") as f:
            f.write(htmls)
        try:
            os.chmod(_PROG["dir"], 0o755)
            os.chmod(pp, 0o644)
        except Exception:
            pass
    except Exception:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="AI Forensic Attributor — live attribution on macOS")
    ap.add_argument("--home", default=os.path.expanduser("~"), help="user home (default: current user)")
    ap.add_argument("--root", default="/", help="volume root (default: /; mount point for a mounted image)")
    ap.add_argument("--out", default="afa_out", help="report output folder")
    ap.add_argument("--filter", default=None, help="regex filter for FSEvents paths (reduces large volumes)")
    ap.add_argument("--memory", nargs="+", default=None,
                    help="scan memory core files (e.g. --memory /path/mem_*.core)")
    ap.add_argument("--mem-agent", default="claude-chat",
                    help="agent the memory cores belong to (default: claude-chat)")
    ap.add_argument("--dump-live", default=None, metavar="NAME_PAT",
                    help="dump running processes with lldb and scan them (SIP must be off), e.g. --dump-live Claude")
    ap.add_argument("--live-state", action="store_true",
                    help="collect volatile state (ps arguments, external mounts, lsof handles); native run only")
    ap.add_argument("--no-setup", action="store_true",
                    help="skip automatic installation of ccl at startup (offline use)")
    ap.add_argument("--make-app", action="store_true",
                    help="build a double-clickable macOS .app next to this script and exit")
    ap.add_argument("--progress", action="store_true",
                    help="update the progress page afa_out/_progress.html (used by the app)")
    ap.add_argument("--init-progress", action="store_true",
                    help="write the initial progress page only and exit (used by the app launcher)")
    ap.add_argument("--redact", action="store_true",
                    help="partially mask emails/UUIDs in the report's account section (JSON output is not masked)")
    a = ap.parse_args(argv)
    global REDACT
    REDACT = bool(a.redact)

    if a.make_app:
        make_app()
        return

    os.umask(0o022)

    if a.progress or a.init_progress:
        _PROG["on"] = True
        _PROG["dir"] = a.out
    if a.init_progress:
        os.makedirs(a.out, exist_ok=True)
        prog(1, "Preparing · starting forensic collection")
        return
    try:
        _run(a)
    except Exception as e:
        prog(100, "Error: %s" % type(e).__name__, error=True)
        raise


def _run(a):
    prog(3, "Checking environment and dependencies")
    env_banner()
    ensure_deps(auto=not a.no_setup)

    host = os.uname().nodename if hasattr(os, "uname") else "unknown"
    rep = Report()
    pf = re.compile(a.filter, re.I) if a.filter else re.compile(
        r"contract|customer|blueprint|expense|harassment|report|\.Trash|sharedfilelist|\.sfl", re.I)
    print("[*] collection started: home=%s root=%s" % (a.home, a.root))
    prog(12, "Collecting disk artifacts · 4 agents + OS")
    events = collect_live(a.home, a.root, rep, pf)
    fileattr = attribute_files(events)

    mem_by_agent = {}
    core_paths = list(a.memory) if a.memory else []
    if a.dump_live:
        prog(40, "Dumping memory · collecting RAM cores (tens of seconds)")
        cores, msg = dump_live_process(a.dump_live, os.path.join(a.out, "_cores"))
        print("[mem] live dump: %s" % msg)
        core_paths.extend(cores)
    if core_paths:
        expanded = []
        for p in core_paths:
            expanded += glob.glob(p) if any(c in p for c in "*?[") else [p]
        print("[mem] scanning %d core(s): %s" % (len(expanded), a.mem_agent))
        prog(72, "Scanning memory cores · extracting keywords")
        ev = collect_memory(expanded, rep, agent=a.mem_agent)
        if ev:
            mem_by_agent[a.mem_agent] = ev

    live_state = None
    if a.live_state or a.dump_live:
        prog(85, "Volatile state · processes/volumes/handles")
        live_state = collect_live_state()
        print("[live] processes %d · external volumes %d · handles %d"
              % (len(live_state["processes"]), len(live_state["volumes"]), len(live_state["handles"])))

    prog(94, "Rendering report")
    render(events, fileattr, rep, a.out, a.home, host, mem_by_agent, live_state)
    _make_readable(a.out)
    prog(100, "Done", done_url="attribution_live.html")

    print("\n[Collection status]")
    for n, st in rep.access:
        print("   %-26s %s" % (n, st))
    for fam, m in mem_by_agent.items():
        print("\n[RAM evidence — %s]" % ACTOR_LABEL.get(fam, fam))
        for cat, items in m["by_cat"].items():
            if items:
                print("   %s: %s" % (cat, ", ".join("%s(%d)" % (KEYWORD_LABEL.get(k, k), t) for k, t, _, _ in items[:6])))
    print("\n[Attribution by file] (files with anti-forensic evidence only)")
    if not fileattr:
        print("   none")
    for r in fileattr:
        print("   %-34s → %-14s conf=%.2f  %s%s" % (
            r["file"][:34], ACTOR_LABEL.get(r["actor"], r["actor"]), r["confidence"],
            "·".join(r["os_evidence"]) or "—", "  [refusal recorded]" if r["refusal_present"] else ""))
    n_attr = sum(1 for r in fileattr if r["actor"] != "unknown")
    print("\n[Summary] events %d · target files %d · attributed %d · report %s/attribution_live.html"
          % (len(events), len(fileattr), n_attr, a.out))


if __name__ == "__main__":
    main()
