"""Account identifiers that agents leave on disk."""
from __future__ import annotations
import json, os, re

# ───────────────────────── account identifiers (from v2) ─────────────────────────

_ACCT_KEYS = ("agent", "email", "account_id", "user_id", "plan", "org",
              "device_id", "auth", "session")


OPTIONS = {"redact": False}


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
        d = json.load(open(ap, "r", encoding="utf-8", errors="replace"))
        tk = d.get("tokens") or {}
        cl = _jwt_claims(tk.get("id_token") or "")
        oa = cl.get("https://api.openai.com/auth") or {}
        dev = None
        idp = os.path.join(codex_dir, "installation_id")
        if os.path.exists(idp):
            dev = open(idp, "r", encoding="utf-8", errors="replace").read().strip()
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
        home = os.path.dirname(claude_dir.rstrip("/\\"))
        cj = os.path.join(home, ".claude.json")
        if not os.path.exists(cj):
            return None
        d = json.load(open(cj, "r", encoding="utf-8", errors="replace"))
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
            dev = open(idp, "r", encoding="utf-8", errors="replace").read().strip()
        uuid2 = None
        sp = os.path.join(antig_dir, "antigravity_state.pbtxt")
        if os.path.exists(sp):
            m = re.search(r'installation_uuid:\s*"([^"]+)"', open(sp, "r", encoding="utf-8", errors="replace").read())
            if m:
                uuid2 = m.group(1)
        auth = sess = None
        gem = os.path.dirname(antig_dir.rstrip("/\\"))
        tp = os.path.join(gem, "jetski-standalone-oauth-token")
        if os.path.exists(tp):
            try:
                t = json.load(open(tp, "r", encoding="utf-8", errors="replace"))
                auth = "oauth:" + (t.get("auth_method") or "")
                sess = (t.get("token") or {}).get("expiry")
            except Exception:
                pass
        host = None
        cfg = os.path.join(gem, "config", "config.json")
        if os.path.exists(cfg):
            try:
                c = json.load(open(cfg, "r", encoding="utf-8", errors="replace"))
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
