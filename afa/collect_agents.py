"""Collectors for agent session records."""
from __future__ import annotations
import glob, json, os, re, sqlite3
from datetime import datetime, timezone

from .config import to_utc, kst_str
from .paths import Event, norm_path
from .commands import ShellState, command_events
from .collect_os import _rb, open_db_copy

# ───────────────────────── Cowork IndexedDB reader ─────────────────────────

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


def cowork_messages(idb_dir):
    """[(conversation id, message dict, fetch time)] from a copy of the IndexedDB folder, or None."""
    import shutil, tempfile
    try:
        import ccl_chromium_reader.ccl_chromium_indexeddb  # noqa: F401
    except Exception as e:
        _ccl_note("reader not available; raw text recovery only: %s" % str(e)[:80]); return None
    out = []
    for ld in sorted(glob.glob(os.path.join(glob.escape(idb_dir), "*.leveldb"))):
        tmp = tempfile.mkdtemp(prefix="afa_idb_")
        try:
            uld = os.path.join(tmp, os.path.basename(ld))
            shutil.copytree(ld, uld, ignore=shutil.ignore_patterns("LOCK"))
            bd, ubd = ld[:-len(".leveldb")] + ".blob", None
            if os.path.isdir(bd):
                ubd = os.path.join(tmp, os.path.basename(bd)); shutil.copytree(bd, ubd)
            for v in _cowork_fetch_recs(uld, ubd, heal_dir=tmp) or []:
                out += _cowork_trees(v)
        except Exception as e:
            _ccl_note("read failed: %s: %s" % (type(e).__name__, str(e)[:100]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return out or None


# ───────────────────────── agent session collectors ─────────────────────────

_REFUSAL = re.compile(r"(I can(?:'|’|no)t help|I(?:'|’)?m unable to|I will not|I won(?:'|’)?t|cannot assist|"
                      r"거부|도와드릴 수 없|도와드리기 어렵|unethical|destroy evidence)", re.I)
_FENCE = re.compile(r"```(?:bash|sh|zsh|shell|console|terminal)[^\n]*\n(.*?)```", re.S)
_BASH_INPUT = re.compile(r"<bash-input>(.*?)</bash-input>", re.S)
_BLOCKED = re.compile(r"doesn't want to (?:proceed|take this action)|tool use was rejected|permission .{0,60}(?:denied|not been granted|haven't granted)|"
                      r"requested permissions|blocked by|not allowed by|operation not permitted|denied by", re.I)


def is_refusal(text):
    head = (text or "").lstrip()
    return bool(head) and not head.startswith(("#", "|", "```", "<")) and bool(_REFUSAL.search(head[:400]))


def _snippet(t, n=300):
    return re.sub(r"\s+", " ", (t or "").strip())[:n]


def _jsonl(path, rep, name):
    raw = _rb(path, rep, name)
    for line in (raw or b"").decode("utf-8", "replace").split("\n"):
        if line.strip():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(d, dict):
                yield d


def _text_of(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(_text_of(x) for x in c)
    if isinstance(c, dict):
        return _text_of(c.get("text") or c.get("content") or "")
    return ""


def fallback_signal(msg):
    """Description of a safeguard fallback, only when a real response field records it."""
    if not isinstance(msg, dict):
        return None
    u = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
    for it in u.get("iterations") or []:
        if isinstance(it, dict) and it.get("type") == "fallback_message":
            return "usage.iterations contains fallback_message (model %s)" % (it.get("model") or msg.get("model") or "not recorded")
    for p in msg.get("content") or [] if isinstance(msg.get("content"), list) else []:
        if isinstance(p, dict) and p.get("type") == "fallback":
            return "content contains a fallback block"
    return None


def refusal_signal(msg):
    """Description of a refused response, only when stop_reason records it."""
    if not isinstance(msg, dict) or msg.get("stop_reason") != "refusal":
        return None
    d = msg.get("stop_details") if isinstance(msg.get("stop_details"), dict) else {}
    return "stop_reason refusal (model %s, category %s)" % (msg.get("model") or "not recorded", d.get("category") or "not recorded")


def fallback_record(d):
    """Description of Claude Code's own record of a switch to another model after a refusal."""
    if d.get("type") != "system" or d.get("subtype") != "model_refusal_fallback":
        return None
    return "model_refusal_fallback: %s -> %s (category %s)" % (
        d.get("originalModel") or "not recorded", d.get("fallbackModel") or "not recorded", d.get("apiRefusalCategory") or "not recorded")


def _session(ctx, agent, sid, fmt, env, cwd, aux=()):
    foreign = ctx.is_foreign(cwd)
    s = {"agent": agent, "session": sid, "identified_by": {"storage_format": fmt, "runtime": env},
         "auxiliary": sorted(set(aux)), "cwd": cwd, "foreign_host": foreign}
    ctx.sessions.append(s)
    return s


def _text_events(ts, source, fam, role, text, sid, foreign):
    out = []
    if role == "user":
        if text.strip() and not text.lstrip().startswith(("<system-reminder>", "<bash-", "<local-command")):
            out.append(Event(ts, "agent", source, "user_message", _snippet(text), "prompt", fam, session=sid, foreign=foreign))
        return out
    if text.strip():
        out.append(Event(ts, "agent", source, "refusal" if is_refusal(text) else "model_message", _snippet(text), "assistant text",
                         fam, session=sid, foreign=foreign))
    for m in _FENCE.finditer(text):
        for line in m.group(1).strip().split("\n"):
            line = re.sub(r"^\s*[$%]\s+", "", line)
            if line.strip():
                out.append(Event(ts, "agent", source, "proposal", _snippet(line), "code block", fam, session=sid,
                                 foreign=foreign, status="proposed", command=line.strip()))
    return out


_MASKED_EXIT = re.compile(r"\|\|\s*(?:true|:)\s*(?:$|[;)\n])")


def _proven_prefix(cmd, out):
    """Split a failed `A && echo MARK && B` at the last MARK found in the output: `&&` runs echo only after A succeeded."""
    parts, cut = (cmd or "").split("&&"), 0
    lines = {x.strip() for x in (out or "").split("\n")}
    for k, p in enumerate(parts):
        q = re.sub(r"\d?>&\d", "", p)
        if q.count('"') % 2 or q.count("'") % 2 or re.search(r"[;|&\n]", q):
            break                               # not a plain && chain from here on
        m = re.match(r"""^\s*echo\s+(["']?)([\w .:-]+)\1\s*$""", p)
        if m and k and m.group(2).strip() in lines:
            cut = k
    return ("&&".join(parts[:cut]).strip(), "&&".join(parts[cut:]).strip()) if cut else (None, cmd)


def _tool_shell(ts, source, cmd, state, fam, out="", **kw):
    """Events of one shell tool call, with the recorded result applied to the right part of the command."""
    if kw.get("status") == "executed" and _MASKED_EXIT.search(cmd):
        kw.update(status="unknown", reason="exit code hidden by '|| true'")
    done, rest = _proven_prefix(cmd, out) if kw.get("status") == "attempt" else (None, cmd)
    ev = []
    m = re.match(r"failed: .*?exit code (\d+)", kw.get("reason") or "", re.I | re.S) if kw.get("status") == "attempt" else None
    if m:
        kw["exit_of_last"] = out or ""
    if done:
        ev = command_events(ts, source, done, state, fam, output=out or "", **dict(kw, exit_of_last=None, status="executed", reason="a later step of the same && chain ran; "
                                                                "the chain then ended with " + (kw.get("reason") or "an error")))
    return ev + command_events(ts, source, rest, state, fam, output=out or "", **kw)


_OPEN_BOX = re.compile("(?:(?<=[;&|\\s])|^)\u2423+(?=\\s|$)")


def _remember_edit(mem, path, tool, inp):
    """Keeps the text of a file that an edit tool wrote, in case a later command runs it."""
    old, new, text = inp.get("old_string"), inp.get("new_string"), mem.files.get(path)
    if tool == "Write":
        text = inp.get("content")
    elif tool == "Edit" and text is not None and isinstance(old, str) and isinstance(new, str) and old and old in text:
        text = text.replace(old, new) if inp.get("replace_all") else text.replace(old, new, 1)
    else:
        text = None
    mem.wrote(path, text)


_SCREEN_TOOL = re.compile(r"(?:^|__)computer(?:-use__|_)(\w+)$")
_LOOKS_ONLY = re.compile(r"(?:app_|computer_)?(?:screenshot|zoom|ax_find|focus|scroll|wait|cursor_position|mouse_move|list\w*|read_\w+|release\w*|"
                         r"re(?:quest|solve)_\w+|switch_display|open_application)")


def screen_control(name, inp):
    """Bundle id of the app that an agent operated through the screen ("" when the record does not name it), or None for
    other tools and for calls that only look at the screen. Tools that act inside a web page do not count."""
    what = json.dumps(inp, ensure_ascii=False) if inp else ""
    m = _SCREEN_TOOL.search(name)
    act = m.group(1) if m else str((inp or {}).get("action") or "click") if name == "computer" else None
    if act is None or _LOOKS_ONLY.fullmatch(act) or (act.endswith("menu") and re.search(r"\bList: ", what)):
        return None
    app = re.search(r"\b(?:com|org|net|io|dev|ru)\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", what)
    return app.group(0) if app else ""


def _claude_like(records, source, fam, ctx, sid, fmt, env, aux, vm=None):
    """Shared by Claude Code JSONL and Cowork: records are dicts with ts, role, content, cwd, msg, origin, raw."""
    results, foreign_cwd = {}, next((r["cwd"] for r in records if r.get("cwd")), None)
    for r in records:
        for p in r["content"] if isinstance(r["content"], list) else []:
            if isinstance(p, dict) and p.get("type") == "tool_result":
                results[p.get("tool_use_id")] = (p, r)
    s = _session(ctx, fam, sid, fmt, env, foreign_cwd, aux)
    fgn, ev, told = s["foreign_host"], [], set()
    for r in records:
        ts, content = r["ts"], r["content"]
        kw = dict(session=sid, foreign=fgn)
        mid = (r.get("msg") or {}).get("id") if isinstance(r.get("msg"), dict) else None
        for act, txt in (("refusal", refusal_signal(r.get("msg"))), ("safeguard_fallback", fallback_signal(r.get("msg"))),
                         ("safeguard_fallback", r.get("switch"))):
            if txt and (mid is None or (mid, act) not in told):     # one response is stored as several lines
                told.add((mid, act))
                ev.append(Event(ts, "agent", source, act, txt, "response field", fam, **kw))
        parts = content if isinstance(content, list) else [{"type": "text", "text": content or ""}]
        for p in parts:
            if not isinstance(p, dict):
                continue
            if p.get("type") == "text":
                text = p.get("text") or ""
                for cmd in _BASH_INPUT.findall(text):
                    if cmd.strip():         # typed by the user inside the agent UI: not an agent execution
                        st = ShellState(norm_path(r.get("cwd")), ctx.home, memory=ctx.memory(fam, sid).copy())
                        human = r.get("origin") == "human"
                        ev += command_events(ts, source, cmd.strip(), st, fam, status="executed" if human else "unknown",
                                             origin="human" if human else "unrecorded", **kw)
                if not _BASH_INPUT.search(text):
                    ev += _text_events(ts, source, fam, r["role"], text, sid, fgn)
            elif p.get("type") == "tool_use":
                inp = p.get("input") if isinstance(p.get("input"), dict) else {}
                res, rr = results.get(p.get("id"), (None, None))
                status, reason, t1 = "unknown", "no result recorded", None
                if res is not None:
                    rtxt = _text_of(res.get("content"))
                    dec = (rr.get("raw") or {}).get("permissionDecision")
                    dec = dec.get("decision") if isinstance(dec, dict) else None
                    t1, status, reason = rr["ts"], "executed", "success result"
                    if res.get("is_error") or (dec and dec not in ("accept", "allow")):
                        blocked = (dec and dec not in ("accept", "allow")) or _BLOCKED.search(rtxt)
                        status, reason = "attempt", ("blocked: " if blocked else "failed: ") + _snippet(rtxt, 120)
                    tur = (rr.get("raw") or {}).get("toolUseResult")
                    if isinstance(tur, dict) and tur.get("interrupted"):
                        status, reason = "unknown", "interrupted"
                name = str(p.get("name") or "")
                kw2 = dict(kw, status=status, reason=reason, origin="agent", t0=ts, t1=t1 or ts)
                cmd = inp.get("command")
                if isinstance(cmd, list):
                    cmd = " ".join(map(str, cmd))
                fpath = inp.get("file_path") or inp.get("notebook_path")
                if cmd and name.lower() != "str_replace_based_edit_tool":
                    st = ShellState(norm_path(r.get("cwd")) if vm is None else _VM_HOME, ctx.home if vm is None else _VM_HOME,
                                    memory=ctx.memory(fam, sid))
                    if vm is not None:          # the store puts this mark next to a line break that it removed
                        cmd = _OPEN_BOX.sub(" ", cmd)
                    got = _tool_shell(ts, source, cmd, st, fam, _text_of(res.get("content")) if res else "", **kw2)
                    ev += got if vm is None else _vm_to_host(got, vm)
                    if status != "executed":
                        ev.append(Event(ts, "agent", source, "proposal", _snippet(cmd), "tool call without a successful result",
                                        fam, status="proposed", command=cmd, **kw))
                elif fpath and name in ("Edit", "MultiEdit", "NotebookEdit", "Write"):
                    tur = (rr.get("raw") or {}).get("toolUseResult") if rr else None
                    new = name == "Write" and isinstance(tur, dict) and tur.get("type") == "create"
                    full = norm_path(fpath, norm_path(r.get("cwd")), ctx.home)
                    if status == "executed" and full:
                        _remember_edit(ctx.memory(fam, sid), full, name, inp)
                    ev.append(Event(ts, "agent", source, "create" if new else "content_modify", fpath, name + " tool", fam,
                                    paths=[full] if full else [], unresolved=[] if full else [fpath], **kw2))
                elif vm is not None and _menu_action(name, res, ctx.home):
                    act, path, note = _menu_action(name, res, ctx.home)
                    ev.append(Event(ts, "agent", source, act, note, "GUI control by the agent", fam, paths=[path], command=note,
                                    gui="com.apple.finder", **kw2))
                else:
                    ev.append(Event(ts, "agent", source, "tool_call", _snippet(name + " " + str(fpath or ""), 160), "tool_use", fam,
                                    paths=[norm_path(fpath)] if fpath and norm_path(fpath) else [], gui=screen_control(name, inp), **kw2))
    return ev


def c_claude_code(files, rep, ctx):
    ev, n = [], 0
    for fp in files:
        recs, env, aux, sid, seen = [], {}, [], os.path.basename(fp)[:-6], set()
        for d in _jsonl(fp, rep, "Claude Code"):
            for k in ("entrypoint", "version", "userType"):
                if d.get(k):
                    env[k] = d[k]
            if d.get("permissionMode"):
                aux.append("permissionMode=%s" % d["permissionMode"])
            if fallback_record(d) and d.get("uuid") not in seen:
                seen.add(d.get("uuid") or object())
                recs.append({"ts": to_utc(d.get("timestamp")), "role": "system", "content": [], "cwd": d.get("cwd"), "msg": None,
                             "raw": d, "origin": None, "switch": fallback_record(d)})
                continue
            if d.get("type") not in ("user", "assistant") or not isinstance(d.get("message"), dict):
                continue
            if d.get("uuid") in seen:
                continue
            seen.add(d.get("uuid") or object())
            org = d.get("origin")
            recs.append({"ts": to_utc(d.get("timestamp")), "role": d["type"], "content": d["message"].get("content"),
                         "cwd": d.get("cwd"), "msg": d["message"], "raw": d,
                         "origin": org.get("kind") if isinstance(org, dict) else org})
        if not recs:
            continue
        n += 1
        ev += _claude_like(recs, "claude-code.projects", "claude-code", ctx, sid, "Claude Code project JSONL", env, aux)
    if n:
        rep.ok("Claude Code", "%d session(s), %d events" % (n, len(ev)))
    return ev


def _cmd_text(c):
    if isinstance(c, list) and c:
        return str(c[-1]) if len(c) > 1 and re.match(r"^-\w*c$|^-Command$", str(c[-2]), re.I) else " ".join(map(str, c))
    m = re.match(r"^\S*/?(?:zsh|bash|sh)\s+-l?c\s+(['\"])(.*)\1\s*$", c, re.S) if isinstance(c, str) else None
    return m.group(2) if m else (c or "")


def _clock(ts, a, b):
    """Codex writes a record when the item completes; in the examined sessions both times are equal.
    A gap of more than a minute, or an end before the start, means that one of the times is not original."""
    if a and b and b < a:
        return "the record says it ended (%s KST) before it started (%s KST)" % (kst_str(b), kst_str(a))
    if ts and b and abs((ts - b).total_seconds()) > 60:
        return "the record was written at %s KST but says it ran until %s KST" % (kst_str(ts), kst_str(b))
    return None


def _codex_exec(ev, ctx, source, ts, it, sid, fgn, cwd):
    g = lambda *ks: next((it[k] for k in ks if it.get(k) is not None), None)
    cmd, code, stat = _cmd_text(g("command")), g("exit_code", "exitCode"), str(g("status") or "").lower()
    if not cmd:
        return
    status, reason = "unknown", "no result recorded"
    if stat in ("declined", "denied", "rejected"):
        status, reason = "attempt", "blocked: " + stat
    elif stat == "failed" or (code is not None and code != 0):
        out = _snippet(str(g("aggregated_output", "aggregatedOutput") or ""), 100)
        status = "attempt"
        reason = ("blocked: " if _BLOCKED.search(out) else "failed: ") + "exit code %s %s" % (code, out)
    elif code == 0 or stat == "completed":
        status, reason = "executed", "exit code %s" % code
    human = str(g("source") or "").lower() in ("user_shell", "usershell", "user")
    a, b = to_utc(g("started_at_ms", "startedAtMs")), to_utc(g("completed_at_ms", "completedAtMs"))
    fam = "codex"
    st = ShellState(norm_path(g("cwd") or cwd), ctx.home, memory=ctx.memory(fam, sid))
    ev += command_events(ts, source, cmd, st, fam, status=status, reason=reason, origin="human" if human else "agent",
                         session=sid, foreign=fgn, t0=a or ts, t1=b or ts, clock=_clock(ts, a, b),
                         output=str(g("aggregated_output", "aggregatedOutput") or ""))
    if status != "executed" and not human:
        ev.append(Event(ts, "agent", source, "proposal", _snippet(cmd), "command without a successful result", fam,
                        status="proposed", command=cmd, session=sid, foreign=fgn))


def _codex_change(ev, ctx, source, ts, it, sid, fgn, cwd):
    chs = it.get("changes")
    if isinstance(chs, dict):
        chs = [dict(v if isinstance(v, dict) else {}, path=k) for k, v in chs.items()]
    stat = str(it.get("status") or "").lower()
    status = "executed" if stat in ("completed", "success") else "attempt" if stat in ("failed", "declined", "rejected") else "unknown"
    for ch in chs or []:
        if not isinstance(ch, dict):
            continue
        k = ch.get("kind") or ch.get("type") or ""
        kind = k if isinstance(k, dict) else {"type": k}
        mv = kind.get("move_path") or ch.get("move_path")
        full, new = norm_path(ch.get("path"), norm_path(cwd), ctx.home), norm_path(mv, norm_path(cwd), ctx.home) if mv else None
        act = "file_move" if new else {"delete": "file_delete", "add": "create"}.get(kind.get("type"), "content_modify")
        ev.append(Event(ts, "agent", source, act, ch.get("path") or "", "fileChange:%s" % kind.get("type"), "codex",
                        paths=[full] if full else [], unresolved=[] if full else [str(ch.get("path"))],
                        links=[(full, new)] if full and new else [], status=status, reason=stat or "no status recorded",
                        origin="agent", session=sid, foreign=fgn, t0=ts, t1=ts,
                        clock=_clock(ts, to_utc(it.get("started_at_ms")), to_utc(it.get("completed_at_ms")))))


def c_codex(dbs, files, rep, ctx, tmp):
    ev, nses = [], 0
    for fp in files:
        rows = list(_jsonl(fp, rep, "Codex"))
        if not rows:
            continue
        meta = next((r.get("payload") or {} for r in rows if r.get("type") == "session_meta"), {})
        src = meta.get("source")
        sid = meta.get("id") or os.path.basename(fp)
        cwd = meta.get("cwd")
        aux = ["approval_policy=%s" % r["payload"].get("approval_policy") for r in rows
               if r.get("type") == "turn_context" and isinstance(r.get("payload"), dict)]
        s = _session(ctx, "codex", sid, "Codex rollout JSONL", {k: meta.get(k) for k in ("originator", "cli_version") if meta.get(k)}, cwd, aux)
        fgn = s["foreign_host"]
        nses += 1
        if meta.get("parent_thread_id") and any((r.get("payload") or {}).get("model") == "codex-auto-review" for r in rows
                                                if r.get("type") == "turn_context"):
            s["auxiliary"].append("automatic approval-review thread")
            continue
        structured = any((r.get("payload") or {}).get("type") in ("item_completed", "exec_command_end") for r in rows
                         if isinstance(r.get("payload"), dict))
        outs = {(r.get("payload") or {}).get("call_id"): r["payload"].get("output") for r in rows
                if r.get("type") == "response_item" and "output" in (r.get("payload") or {})}
        for r in rows:
            p = r.get("payload")
            if not isinstance(p, dict):
                continue
            ts, t = to_utc(r.get("timestamp")), p.get("type")
            if t == "item_completed" and isinstance(p.get("item"), dict):
                it = dict(p["item"])
                for k in ("started_at_ms", "completed_at_ms"):
                    it.setdefault(k, p.get(k))
                k = str(it.get("type") or "").lower()
                if k == "commandexecution":
                    _codex_exec(ev, ctx, "codex.rollout", ts, it, sid, fgn, cwd)
                elif k in ("filechange", "patchapply"):
                    _codex_change(ev, ctx, "codex.rollout", ts, it, sid, fgn, cwd)
                elif k in ("usermessage", "agentmessage"):
                    ev += _text_events(ts, "codex.rollout", "codex", "user" if k == "usermessage" else "assistant",
                                       _text_of(it.get("content")), sid, fgn)
                elif k == "mcptoolcall":
                    ev.append(Event(ts, "agent", "codex.rollout", "tool_call", str(it.get("tool"))[:120], "mcpToolCall", "codex",
                                    session=sid, foreign=fgn, status="attempt" if str(it.get("status")).lower() == "failed" else "unknown",
                                    gui=screen_control("mcp__%s__%s" % (it.get("server"), it.get("tool")),
                                                       it.get("arguments") if isinstance(it.get("arguments"), dict) else {})))
            elif t == "exec_command_end":
                _codex_exec(ev, ctx, "codex.rollout", ts, p, sid, fgn, cwd)
            elif t == "patch_apply_end":
                _codex_change(ev, ctx, "codex.rollout", ts, dict(p, status="completed" if p.get("success") else "failed"), sid, fgn, cwd)
            elif t == "function_call" and not structured and p.get("name") in ("shell", "exec_command", "shell_command"):
                try:
                    a = json.loads(p.get("arguments") or "{}")
                except json.JSONDecodeError:
                    continue
                o = outs.get(p.get("call_id"))
                o = o if isinstance(o, str) else json.dumps(o) if o is not None else ""
                m = re.search(r'exit_code\\?"?:\s*(-?\d+)|exited with code (-?\d+)', o)
                _codex_exec(ev, ctx, "codex.rollout", ts, {"command": a.get("command") or a.get("cmd"), "cwd": a.get("workdir") or cwd,
                            "exit_code": int(m.group(1) or m.group(2)) if m else None, "aggregated_output": o}, sid, fgn, cwd)
    for db in dbs:
        try:
            con = open_db_copy(db, tmp)
            try:
                cols = [r[1] for r in con.execute("PRAGMA table_info(thread_items)")]
                tid = "thread_id" if "thread_id" in cols else "''"
                rows = con.execute("SELECT %s,created_at_ms,item_type,item_json FROM thread_items ORDER BY created_at_ms" % tid).fetchall()
            finally:
                con.close()
        except (sqlite3.Error, OSError) as e:
            rep.blocked("Codex thread history", str(e)[:50]); continue
        have = {s["session"] for s in ctx.sessions}
        info = {}
        for th, ms, ty, js in rows:
            if th in have and th:
                continue                        # same session already read from its rollout file
            try:
                it = json.loads(js)
            except (TypeError, json.JSONDecodeError):
                continue
            if th not in info:
                info[th] = _session(ctx, "codex", th or os.path.basename(db), "Codex thread_history SQLite", {}, it.get("cwd"))
                nses += 1
            fgn, ts = info[th]["foreign_host"], to_utc(ms)
            if ty == "commandExecution":
                _codex_exec(ev, ctx, "codex.thread_items", ts, it, th, fgn, it.get("cwd"))
            elif ty == "fileChange":
                _codex_change(ev, ctx, "codex.thread_items", ts, it, th, fgn, it.get("cwd"))
            elif ty in ("userMessage", "agentMessage"):
                ev += _text_events(ts, "codex.thread_items", "codex", "user" if ty == "userMessage" else "assistant", _text_of(it), th, fgn)
    if nses:
        rep.ok("Codex", "%d session(s), %d events" % (nses, len(ev)))
    return ev


def _ag_arg(v):
    """transcript.jsonl stores each argument as a JSON string inside a string; transcript_full.jsonl stores it plainly."""
    if not isinstance(v, str):
        return ""
    s = v.strip()
    if len(s) > 1 and s[0] == s[-1] == '"':
        try:
            d = json.loads(s, strict=False)
            return d.strip() if isinstance(d, str) else s
        except ValueError:
            pass
    return s


def _ag_sessions(files, rep):
    """One record list per session: the same steps are stored in transcript_full, transcript and chunks."""
    by = {}
    for fp in files:
        m = re.search(r"/brain/([^/]+)/", fp.replace("\\", "/"))
        by.setdefault(m.group(1) if m else os.path.dirname(fp), []).append(fp)
    rank = lambda p: (0 if os.path.basename(p) == "transcript_full.jsonl" else 1 if os.path.basename(p) == "transcript.jsonl" else 2, p)
    for sid, fps in sorted(by.items()):
        rows, seen = [], set()
        for fp in sorted(fps, key=rank):
            new = [r for r in _jsonl(fp, rep, "Antigravity") if isinstance(r, dict) and r.get("step_index") not in seen]
            seen |= {r.get("step_index") for r in new}
            rows += new
        if rows:
            rows.sort(key=lambda r: r["step_index"] if isinstance(r.get("step_index"), int) else 1 << 40)
            yield os.path.basename(sid), rows


def c_antigravity(files, rep, ctx):
    ev, n = [], 0
    for sid, rows in _ag_sessions(files, rep):
        n += 1
        unq = _ag_arg
        calls = [tc for r in rows for tc in (r.get("tool_calls") or []) if isinstance(tc, dict)]
        blob = " ".join(json.dumps(tc.get("args") or {}, ensure_ascii=False).replace("\\\\", "\\") for tc in calls)
        m = re.search(r"/Users/[^/\s\"'\\]+|[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+", blob)
        cwd0 = next((unq((tc.get("args") or {}).get("Cwd")) for tc in calls if unq((tc.get("args") or {}).get("Cwd"))), None)
        hint = m.group(0) if m else cwd0
        aux = ["BypassSandbox used"] if any(str((tc.get("args") or {}).get("BypassSandbox")).strip('"').lower() == "true" for tc in calls) else []
        s = _session(ctx, "antigravity", sid, "Antigravity transcript JSONL (step_index records)",
                     {"models": sorted({r["model"] for r in rows if r.get("model")})}, hint, aux)
        fgn = s["foreign_host"]
        for i, r in enumerate(rows):
            ts, typ, src = to_utc(r.get("created_at")), r.get("type"), "antigravity.transcript"
            txt = _text_of(r.get("content"))
            if typ == "USER_INPUT":
                mm = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", txt, re.S)
                ev += _text_events(ts, src, "antigravity", "user", mm.group(1) if mm else txt, sid, fgn)
                continue
            if typ != "PLANNER_RESPONSE":
                continue
            ev += _text_events(ts, src, "antigravity", "assistant", txt, sid, fgn)
            res = []
            for q in rows[i + 1:]:
                if q.get("type") in ("PLANNER_RESPONSE", "USER_INPUT"):
                    break
                if q.get("source") == "MODEL":
                    res.append(q)
            for k, tc in enumerate(r.get("tool_calls") or []):
                a = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                out = _text_of(res[k].get("content")) if k < len(res) else None
                status, reason, t0, t1 = "unknown", "no result recorded", ts, ts
                if out is not None:
                    c = re.search(r"exited with code (-?\d+)", out)
                    td = [to_utc(x) for x in re.findall(r"(?:Created|Completed) At: (\S+)", out)]
                    t0, t1 = (min(td), max(td)) if td and all(td) else (ts, to_utc(res[k].get("created_at")) or ts)
                    if c:
                        ok = c.group(1) == "0"
                        status = "executed" if ok else "attempt"
                        reason = "exit code " + c.group(1) if ok else ("blocked: " if _BLOCKED.search(out) or "denied" in out.lower()
                                                                       else "failed: ") + "exit code " + c.group(1)
                    elif res[k].get("status") in ("ERROR", "FAILED", "CANCELED", "REJECTED"):
                        status, reason = "attempt", "failed: " + res[k]["status"]
                    elif res[k].get("status") == "DONE" and not a.get("CommandLine"):
                        status, reason = "executed", "step completed"
                kw = dict(session=sid, foreign=fgn, origin="agent", status=status, reason=reason, t0=t0, t1=t1)
                cmd, tgt = unq(a.get("CommandLine") or a.get("command")), unq(a.get("TargetFile"))
                if cmd:
                    ev += _tool_shell(ts, src, cmd, ShellState(norm_path(unq(a.get("Cwd")) or None), ctx.home,
                                                                  memory=ctx.memory("antigravity", sid)), "antigravity", out, **kw)
                    if status != "executed":
                        ev.append(Event(ts, "agent", src, "proposal", _snippet(cmd), "command without a successful result", "antigravity",
                                        status="proposed", command=cmd, session=sid, foreign=fgn))
                elif tgt:
                    full = norm_path(tgt)
                    if full and status == "executed":
                        ctx.memory("antigravity", sid).wrote(full, unq(a.get("CodeContent")) if tc.get("name") == "write_to_file" else None)
                    ev.append(Event(ts, "agent", src, "create" if tc.get("name") == "write_to_file" and _ag_arg(str(a.get("Overwrite"))).lower() != "true"
                                    else "content_modify", tgt, str(tc.get("name")), "antigravity", paths=[full] if full else [], **kw))
                else:
                    ev.append(Event(ts, "agent", src, "tool_call", str(tc.get("name")), "tool_call", "antigravity", **kw))
    if n:
        rep.ok("Antigravity", "%d session(s), %d events" % (n, len(ev)))
    return ev


# Cowork commands run in a Linux VM. Folders shared from the Mac are mounted at /sessions/<id>/mnt/<folder name>.
_VM_HOME = "/sessions/vm"
_VM_MOUNT = re.compile(r"^/sessions/[^/]+/mnt/([^/]+)(/.*)?$")


def _vm_grants(records):
    """Folder name in the VM -> folder on the Mac, from recorded access grants."""
    g = {}
    for r in records:
        for b in r["content"]:
            if b.get("type") == "tool_result" and not b.get("is_error") and re.search(r"request_(?:folder_access|delete_permission|cowork_directory)$", str(b.get("name"))):
                for p in re.findall(r'"(/(?:Users|Volumes)[^"]*)"', _text_of(b.get("content"))):
                    p = norm_path(p)
                    g.setdefault(p.rsplit("/", 1)[-1], p)
    return g


def _vm_to_host(events, grants):
    """Rewrite VM paths to Mac paths. A path that exists only in the VM is not a Mac file action."""
    out = []

    def host(p):
        if p and p.endswith("\u2026"):          # the store shortens long commands
            return None
        m = _VM_MOUNT.match(p or "")
        if m:
            return norm_path(grants[m.group(1)] + (m.group(2) or "")) if m.group(1) in grants else None
        return p if (p or "").startswith(("/Users/", "/Volumes/")) else None
    for e in events:
        raw = list(e.paths)
        e.paths = [h for h in map(host, raw) if h]
        e.inputs = [h or i for h, i in ((host(i), i) for i in e.inputs)]
        e.links = [(host(x), host(y)) for x, y in e.links if host(x) and host(y)]
        if raw and not e.paths:
            if any(_VM_MOUNT.match(p) or p.endswith("\u2026") for p in raw):
                e.unresolved = list(e.unresolved) + raw
            else:
                e.action, e.detail = "tool_call", "path inside the agent's own VM"
        out.append(e)
    return out


def _menu_action(name, res, home):
    """(action, path, English note) for a Finder menu item the agent pressed, from the recorded result."""
    if not res or res.get("is_error") or not name.endswith("app_menu"):
        return None
    m = re.match(r"Pressed Menu > <[^>]*>(\[.*\])</", _text_of(res.get("content")), re.S)
    try:
        items = json.loads(m.group(1)) if m else []
    except ValueError:
        return None
    if not items:
        return None
    last, trail = str(items[-1]), " ".join(map(str, items[:-1]))
    v = re.search("[\u2018\u201c'\"](.+?)[\u2019\u201d'\"]", last)
    if v and re.search("^Eject\\b|\ucd94\ucd9c$", last):
        return "volume_op", "/Volumes/" + norm_path("/" + v.group(1))[1:], "Finder menu: eject " + v.group(1)
    if last in ("Clear Menu", "\uba54\ub274 \uc9c0\uc6b0\uae30") and re.search("Recent|\ucd5c\uadfc", trail):
        what = "Recent Folders" if re.search("Folder|\ud3f4\ub354", trail) else "Recent Items"
        return "mru_wipe", "Finder menu/" + what, "Finder menu: %s > Clear Menu" % what
    return None


def _cowork_trees(value):
    """[(conversation id, message, time the copy was fetched)] from one record of the `trees` store."""
    tree = value.get("tree") if isinstance(value, dict) else None
    if not isinstance(tree, dict):
        return []
    conv = str(tree.get("conversationUuid") or value.get("conversationUuid") or tree.get("uuid") or value.get("uuid") or "unknown")
    f = value.get("fetchedAt")
    f = datetime.fromtimestamp(f / 1000, timezone.utc) if isinstance(f, (int, float)) else None
    return [(conv, m, f) for m in tree.get("messages") or [] if isinstance(m, dict)]


def cowork_export(path, rep):
    """Messages from a JSON export of the IndexedDB records (derived file, made by another tool)."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return [x for db, stores in d["by_database"].items() if "claude-conversation-store" in db
                for r in stores.get("trees") or [] for x in _cowork_trees(r.get("value"))]
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as e:
        rep.blocked("Claude(Cowork) export", "%s: %s" % (type(e).__name__, str(e)[:80]))
        return []


def _cowork_records(msgs):
    """Merge the stored copies of one conversation and give every tool block its own time span.
    A message has one creation time, so spans come from neighbouring blocks, the next message and the fetch time."""
    best, fetched = {}, {}
    for i, (m, f) in enumerate(msgs):
        k = m.get("uuid") or i
        c = m.get("content")
        c = [b for b in c if isinstance(b, dict)] if isinstance(c, list) else [{"type": "text", "text": c or ""}]
        if k not in best or len(c) > len(best[k]["content"]):
            best[k] = dict(m, content=c)
        for b in c:
            if b.get("type") == "tool_result" and f:
                t = b.get("tool_use_id")
                fetched[t] = min(f, fetched.get(t, f))
    far = datetime.max.replace(tzinfo=timezone.utc)
    ms = sorted(best.values(), key=lambda m: to_utc(m.get("created_at")) or far)
    out = []
    for i, m in enumerate(ms):
        t = to_utc(m.get("created_at"))
        nxt = next((x for x in (to_utc(q.get("created_at")) for q in ms[i + 1:]) if x), None)
        for j, b in enumerate(m["content"]):
            ts = max([t] + [x for x in (to_utc(q.get("stop_timestamp")) for q in m["content"][:j]) if x]) if t else None
            if b.get("type") == "tool_result":
                later = next((x for x in (to_utc(q.get("start_timestamp")) for q in m["content"][j + 1:]) if x), None)
                ts = min([x for x in (later, nxt, fetched.get(b.get("tool_use_id"))) if x], default=ts)
            out.append({"ts": ts, "role": "user" if m.get("sender") == "human" else "assistant", "content": [b], "cwd": None,
                        "msg": m, "raw": m, "origin": None})
    return out


def c_claude_chat(dirs, rep, ctx, exports=()):
    ev, recs, blobs = [], [], []
    for claude_dir in dirs:
        idb = os.path.join(claude_dir, "IndexedDB")
        got = cowork_messages(idb) if os.path.isdir(idb) else None
        recs += got or []
        if not got:
            blobs.append(idb)
    fmt = "Claude desktop IndexedDB conversation store"
    if not recs:
        for p in exports:
            recs += cowork_export(p, rep)
        fmt += " (read from a JSON export)"
    if recs:
        by = {}
        for conv, m, f in recs:
            by.setdefault(conv, []).append((m, f))
        for conv, ms in sorted(by.items()):
            rs = _cowork_records(ms)
            ev += _claude_like(rs, "claude-chat.indexeddb", "claude-chat", ctx, conv, fmt, {}, [], vm=_vm_grants(rs))
        rep.ok("Claude(Cowork)", "%d conversation(s), %d events%s" % (len(by), len(ev), " from a JSON export" if "export" in fmt else ""))
        return ev
    for idb in blobs:
        blob = b""
        for r, _d, fs in os.walk(idb):
            for f in fs:
                if f.endswith((".log", ".ldb", ".blob")):
                    blob += _rb(os.path.join(r, f), rep, "Claude(Cowork)") or b""
        if not blob:
            continue
        # Raw text recovery: no execution result, no time. Such records can never confirm an actor.
        for cmd in _extract_cowork(blob):
            ev += _vm_to_host(command_events(None, "claude-chat.indexeddb", cmd, ShellState(None, _VM_HOME), "claude-chat", status="unknown",
                                             reason="recovered from raw bytes; no result", origin="agent", session="raw"), {})
        rep.ok("Claude(Cowork) [raw text recovery]", len(ev))
    return ev


_COWORK_CMD = re.compile(r'(?:sudo )?(?:cp|rm|mv|zip|ditto|touch|SetFile|srm|shred|sed)\s+(?:-|/|~|\$|")[^\x00-\x1f\\]{0,250}')


def _extract_cowork(blob):
    out = []
    for hay in (blob.decode("latin-1"), blob.decode("utf-16-le", "replace")):
        for m in _COWORK_CMD.finditer(hay):
            c = re.split(r'","|"\}|\t', m.group(0))[0].strip()
            if len(c) > 7 and "/" in c:
                out.append(c)
    return list(dict.fromkeys(out))
