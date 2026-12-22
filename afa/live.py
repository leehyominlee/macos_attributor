"""Memory, live state and install-time anchors."""
from __future__ import annotations
import os, re, subprocess

from .accounts import _acct

# ───────────────────────── memory and volatile state (from v2) ─────────────────────────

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
