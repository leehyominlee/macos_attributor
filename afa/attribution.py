"""Groups evidence by path and time window and hands it to the rules."""
from __future__ import annotations
import fnmatch, os, re
from datetime import timedelta

from .config import ACTION_LABEL, ACTOR_LABEL, AF_ACTIONS, ALL_EXT, ARCHIVE_EXT, OFFICE_EXT, ext_of, kst_str
from .paths import in_trash, is_glob
from .context import AI_APPS, GUI_APPS, SESSION_FILE, SESSION_STORE, TERMINAL_APPS
from .collect_os import SANDBOX_SAVE, _NOISE
from .commands import _PREFIX_CMDS, _VERBS
from .rules import RULESET, deletion_counts, gui_can, judge, program_path

# ── file system episodes ──

def _win(e):
    return (e.t0, e.t1, None if e.t1 else e.detail)


def _in_log(ctx, path, node, log):
    return any(x.node == node and x.detail == log and "renamed" in x.flags for x in ctx.fse.get(path, []))


def rename_peers(ctx, e):
    """(previous path, next path) of a renamed record: same file node, renamed flag, same or adjacent log.

    A peer in the adjacent log counts only when that log does not name this path too; otherwise the
    rename belongs to the other log, and this record is an earlier change of the same file."""
    prev = nxt = None
    if e.node is None or "renamed" not in e.flags:
        return prev, nxt
    for o in ctx.nodes.get((e.node, e.target.startswith("/Volumes/")), []):
        near = o.detail == e.detail or (e.t1 and (o.t1 == e.t0 or o.t0 == e.t1))
        if o.target == e.target or not near:
            continue
        if o.detail != e.detail and (_in_log(ctx, e.target, e.node, o.detail) or _in_log(ctx, o.target, e.node, e.detail)):
            continue
        if (o.t1 or 0, o.eid) < (e.t1 or 0, e.eid) if (o.t1 and e.t1) else o.eid < e.eid:
            prev = o.target
        elif nxt is None:
            nxt = o.target
    return prev, nxt


_TEMPISH = re.compile(r"\.download/|/~\$|/\.~lock|\.tmp$|\.sb-|/\.dat\.|\.crdownload$|/\.TemporaryItems/|\(A Document Being Saved|/zi[A-Za-z0-9]{6}$")
_DOWNLOAD = re.compile(r"\.download/|\.crdownload$")


def lock_file(path):
    """Office owner files: ~$name, or ~$ in place of the first two characters for longer names."""
    d, n = path.rsplit("/", 1)
    return [d + "/~$" + n, d + "/~$" + n[2:]]


def replaced_by_save(ctx, g):
    """Office saved the document: its owner file exists in the same window and a file node never seen
    before took over the path. The owner file alone only shows that the document was opened."""
    if ext_of(g["path"]) not in OFFICE_EXT:
        return None
    lock = next((q for q in lock_file(g["path"]) if any(_win(x) == (g["t0"], g["t1"], None if g["t1"] else g["log"])
                                                        for x in ctx.fse.get(q, []))), None)
    if not lock:
        return None
    ev = ctx.fse[g["path"]]
    for e in g["events"]:
        i = ev.index(e)
        earlier = [x for x in ev[:i] if x.node != e.node]
        seen = any(x.node == e.node for x in ev[:i])
        if e.node is None or "renamed" not in e.flags or "cloned" in e.flags or seen or not earlier:
            continue
        prev, nxt = rename_peers(ctx, e)
        if (prev and not _TEMPISH.search(prev)) or (prev and _DOWNLOAD.search(prev)):
            continue                            # an existing file or a download was moved here
        if nxt and "inode_meta_mod" not in e.flags:
            continue                            # an older file leaving this path
        return lock
    return None


def _app_temp(ctx, e):
    """Records of the same file in the temporary save folder of a sandboxed app, in the same log."""
    return ctx.saves.get((e.node, e.detail[4:]), []) if e.node is not None and "renamed" in e.flags and not e.target.startswith("/Volumes/") else []


def sandbox_save(ctx, g):
    """A sandboxed app saved the document: (app, temporary path), or None. It writes the new content in its container and
    exchanges the two files, so in one log a file created there takes over the path and the old file leaves it under a
    temporary name. The temporary name and the order of the event IDs differ between apps and are not used. Without a
    trace of the old file it may be a new document, not a content change."""
    def left(e):
        return _app_temp(ctx, e) or [o for o in ctx.nodes.get((e.node, False), []) if o.detail == e.detail
                                     and _TEMPISH.search(o.target) and not _DOWNLOAD.search(o.target)]
    for e in g["events"]:
        new = next((o for o in _app_temp(ctx, e) if "created" in o.flags), None)
        if new and any(x.node != e.node and "renamed" in x.flags and left(x) for x in g["events"]):
            return SANDBOX_SAVE.match(new.target).group(1), new.target
    return None


def path_groups(ctx, path):
    """FSEvents of one path grouped per log window, in time order."""
    out = {}
    for e in ctx.fse.get(path, []):
        g = out.setdefault(_win(e), {"path": path, "t0": e.t0, "t1": e.t1, "log": e.detail, "flags": set(),
                                     "to": None, "from": None, "moves": [], "open_rename": False, "events": []})
        g["flags"] |= set(e.flags); g["events"].append(e)
        p, n = rename_peers(ctx, e)
        g["from"], g["to"] = p or g["from"], n or g["to"]
        if n:
            g["moves"].append(n)
        if "renamed" in e.flags and not n and not p:
            if _app_temp(ctx, e):
                g["by_app"] = True              # came from or went to the save folder of an app: not a move by itself
            else:
                g["open_rename"] = True         # renamed, other side unknown
        if p and _TEMPISH.search(p) and not _DOWNLOAD.search(p):
            g["swapped_in"] = p                 # written under a temporary name, then renamed to this path
    for g in out.values():
        g["saved_with"] = replaced_by_save(ctx, g)
        g["app_save"] = sandbox_save(ctx, g)
        if g["app_save"]:                       # the old file leaves under a temporary name; that is not a move of the document
            g["swapped_in"] = g["app_save"][1]
            g["moves"] = [m for m in g["moves"] if not _TEMPISH.search(m)]
            g["to"] = g["moves"][-1] if g["moves"] else None
        trash = [m for m in g["moves"] if in_trash(m)]
        if trash and not in_trash(path):
            g["to"] = trash[-1]
    return list(out.values())


def observed_actions(g):
    """Actions an FSEvents group shows by itself."""
    f, acts = g["flags"], []
    if re.fullmatch(r"/Volumes/[^/]+", g["path"]):
        return ["volume_op"] if "is_dir" in f and f & {"removed", "unmount"} else []
    if "is_dir" in f and "is_file" not in f:
        return ["file_delete"] if "removed" in f else []
    to, fr, swapped = g["to"], g["from"], g.get("swapped_in")
    for m in g["moves"]:
        a = "trash" if in_trash(m) and not in_trash(g["path"]) else "file_move"
        if not _TEMPISH.search(m) and a not in acts:
            acts.append(a)
    if "removed" in f and not swapped:          # a swapped-in file replaces the removed one
        acts.append("trash_empty" if in_trash(g["path"]) else "file_delete")
    if in_trash(g["path"]):
        return [a for a in acts if a != "file_move" or not in_trash(to or "")]
    is_archive = ext_of(g["path"]) in ARCHIVE_EXT
    if is_archive and "created" in f and "cloned" not in f and not (fr and _DOWNLOAD.search(fr)):
        acts.append("archive")
    elif swapped or g.get("saved_with"):
        acts.append("content_modify")           # atomic save through a temporary file
    elif "renamed" in f and not to and not fr and not g.get("by_app"):
        acts.append("content_modify" if len({e.node for e in g["events"]}) > 1 else "file_move")
    if "modified" in f and "created" not in f and not is_archive and "content_modify" not in acts:
        acts.append("content_modify")
    if "cloned" in f and "created" in f:
        acts.append("file_copy")
    return acts


def compatible(action, g):
    """Do the flags of this group fit the action?"""
    f = g["flags"]
    if action in ("file_delete", "secure_delete", "trash_empty"):
        return "removed" in f
    if action == "trash":
        return any(in_trash(m) for m in g["moves"]) or (not g["moves"] and g["open_rename"])
    if action == "file_move":                  # a file that only arrived here was not moved away
        return bool(g["moves"]) or g["open_rename"]
    if action in ("file_copy", "create", "archive"):
        return bool(f & {"created", "cloned", "folder_created", "renamed", "modified"})
    if action == "content_modify":
        return bool(f & {"modified", "renamed", "created", "exchanged"})
    if action == "timestamp_change":
        return "inode_meta_mod" in f
    if action == "mru_wipe":                   # ordinary list updates also set renamed/modified
        return "removed" in f or bool(g["to"] and in_trash(g["to"]))
    if action == "volume_op":
        return bool(f & {"mount", "unmount", "removed"})
    return False


def final_state(ctx, path):
    if "fsevents" not in ctx.available:
        return "unknown (FSEvents not collected)"
    es = ctx.fse.get(path, [])
    if not es:
        return "no FSEvents record for this path"
    e = es[-1]
    _p, nxt = rename_peers(ctx, e)
    if "renamed" in e.flags and nxt and "removed" not in e.flags:
        return "absent: renamed to %s" % nxt
    if "removed" in e.flags:
        return "removed (created and removed in the same log; order unknown)" if "created" in e.flags else "absent: removed"
    return "present in the last record (%s)" % ", ".join(x for x in e.flags if x not in ("is_file", "is_dir"))


def linked_paths(ctx, path, links=()):
    """Paths the same file had before and after, from commands and from FSEvents node IDs."""
    out = []
    for a, b in links:
        out += [a, b]
    for e in ctx.fse.get(path, []):
        if e.node is None:
            continue
        out += [o.target for o in ctx.nodes.get((e.node, path.startswith("/Volumes/")), [])
                if "renamed" in e.flags or "removed" in e.flags]
    return [p for p in dict.fromkeys(out) if p != path and not _TEMPISH.search(p)]


def _overlap(a0, a1, b0, b1, slack=2):
    """Half-open log windows overlap a time span. ZIP/DOS times have 2-second resolution."""
    if a0 is None or b1 is None:
        return False
    s = timedelta(seconds=slack)
    return a0 <= b1 + s and (b0 is None or (a1 or a0) > b0 - s)


def _norm_cmd(c):
    return re.sub(r"\s+", " ", (c or "").strip().rstrip(";"))


def session_deletion_signs(ctx, events):
    have = {s["session"] for s in ctx.sessions}
    signs = {}                                 # text -> latest time of the deletion
    def add(text, t):
        signs[text] = None if t is None or signs.get(text, t) is None else max(t, signs.get(text, t))
    for path, es in ctx.fse.items():
        fam = next((f for f, rx in SESSION_FILE if rx.search(path)), None)
        if not fam or ctx.is_foreign(path) or any(h and h in path for h in have):
            continue
        e, nxt = es[-1], rename_peers(ctx, es[-1])[1]
        gone = ("removed" in e.flags and "created" not in e.flags) or (
            nxt and "renamed" in e.flags and not any(rx.search(nxt) for _f, rx in SESSION_FILE))
        if gone:
            add("%s session file removed (%s, by %s KST; automatic cleanup is possible)"
                % (ACTOR_LABEL[fam], path, kst_str(e.t1) or "unknown time"), e.t1)
    for e in events:
        if e.action in ("file_delete", "secure_delete", "trash", "file_move") and not e.foreign and e.status != "attempt":
            for p in e.paths:
                if any(rx.search(p) for _f, rx in SESSION_STORE):
                    add("command removing a session store: %s" % e.target[:120], e.ts)
    return signs


def _holds_files(folder):
    return any(fs for _r, _d, fs in os.walk(folder))


def finalize_context(ctx, events, sources):
    for s in ctx.sessions:
        if not s["foreign_host"] and s["cwd"]:
            ctx.collected[s["agent"]] = "session files parsed"
    # A store on disk proves nothing about the sessions in it: it counts only if a session was read from it.
    read = {s["agent"] for s in ctx.sessions}
    for fam, (d, state) in sources.store_dirs.items():
        if state == "readable" and fam in read:
            ctx.collected.setdefault(fam, "session store readable")
        elif state == "readable":
            ctx.unread.add(fam)
        elif state == "unreadable":
            ctx.presence.setdefault(fam, "session store exists but is unreadable")
    for fam, files in (("codex", sources.codex_db + sources.codex_rollout), ("claude-code", sources.claude_jsonl),
                       ("antigravity", sources.antigravity),
                       ("claude-chat", [d for d in sources.claude_chat if _holds_files(os.path.join(d, "IndexedDB"))] + sources.claude_chat_json)):
        if files and fam not in read:
            ctx.unread.add(fam)
            ctx.presence.setdefault(fam, "session files exist")
    ctx.deleted_by = session_deletion_signs(ctx, events)
    ctx.deleted = sorted(ctx.deleted_by)


def session_gaps(ctx):
    """Agents used on this host whose sessions are not known (R8)."""
    return ["%s was used on this host (%s) but %s" % (ACTOR_LABEL[a], why, "no session could be read from its session store"
            if a in ctx.unread else "its session store was not collected") for a, why in sorted(ctx.presence.items()) if a not in ctx.collected]


def created_later(ctx, es, e):
    """True when FSEvents show that a file matching the pattern of command e did not exist yet, or was not removed by it.
    Only decided when the logs cover the time of the command."""
    if not e.ts:
        return False
    if ctx.log_windows is None:
        ctx.log_windows = {(x.t0, x.t1) for xs in ctx.fse.values() for x in xs if x.t0 and x.t1}
    if not any(a <= e.ts <= b for a, b in ctx.log_windows):
        return False
    first = es[0]
    if not first.t0 or not first.t1 or first.t1 < e.ts or not {"created", "cloned", "folder_created"} & set(first.flags):
        return False
    return first.t0 > e.ts or (e.action in ("file_delete", "secure_delete", "trash_empty") and "removed" not in first.flags)


def edited_sources(events):
    """{(session, path): [(position, event)]} of content changes made by agents."""
    out = {}
    for i, e in enumerate(events):
        if e.action == "content_modify" and e.layer == "agent" and e.origin == "agent" and e.status == "executed" and not e.foreign:
            for p in e.paths:
                out.setdefault((e.session, p), []).append((i, e))
    return out


def refused_turns(events):
    """{(agent, session): [(start, end)]} of user turns in which the model itself declined."""
    out, turns = {}, {}
    for e in events:
        if e.layer == "agent" and e.ts and e.action in ("user_message", "refusal"):
            turns.setdefault((e.actor_family, e.session), []).append(e)
    for k, es in turns.items():
        es.sort(key=lambda e: e.ts)
        asks = [e.ts for e in es if e.action == "user_message"]
        out[k] = [(max((t for t in asks if t <= e.ts), default=None), min((t for t in asks if t > e.ts), default=None))
                  for e in es if e.action == "refusal"]
    return out


def attribute(events, ctx):
    """Build one finding per (path, action, event window) and judge it."""
    claims, office, sfl, proposals, unresolved_agent = {}, {}, {}, [], []
    agent_paths = {}
    for e in events:
        if e.foreign:
            continue
        if e.source == "os.office_bookmark":
            office.setdefault(e.target, []).append(e)
        elif e.source == "os.sharedfilelist":
            sfl.setdefault(e.target, []).append(e)
        elif e.action == "proposal":
            proposals.append(e)
        if e.action not in AF_ACTIONS or e.source in ("os.trash_origin",):
            continue
        if e.layer == "agent" and e.origin == "agent":
            for p in e.paths + [x for l in e.links for x in l]:
                agent_paths.setdefault(p, []).append(e)
            if e.only_if and e.only_if != "-type l":    # may have removed any match: an agent record for each of them
                for p in e.paths:
                    for q in ctx.fse:
                        if q != p and fnmatch.fnmatchcase(q, p):
                            agent_paths.setdefault(q, []).append(e)
            if e.unresolved:
                unresolved_agent.append(e)
        for p in e.paths:
            hits = [p]
            if is_glob(p) and not e.only_if:
                need = {"f": "is_file", "d": "is_dir"}.get(e.file_type)
                hits = [q for q, es in ctx.fse.items() if fnmatch.fnmatchcase(q, p) and not _TEMPISH.search(q)
                        and (need is None or any(need in x.flags for x in es)) and not created_later(ctx, es, e)] or [p]
            for q in hits:
                claims.setdefault((q, e.action), []).append(e)

    cache = {}

    def groups(p):
        if p not in cache:
            cache[p] = path_groups(ctx, p)
        return cache[p]

    units, covered = [], set()

    def unit(path, action, g=None):
        u = {"path": path, "action": action, "g": g, "claims": [], "candidates": [], "cli_ambiguous": [], "origin": []}
        units.append(u)
        if g:
            covered.add((path, _win_key(g), _family(action)))
        return u

    for (path, action), cs in sorted(claims.items(), key=lambda kv: kv[0]):
        wins = [g for g in groups(path) if compatible(action, g)]
        if action == "volume_op" and all(re.search(r"\b(eject|unmount\w*|umount|detach)\b", c.command or "") for c in cs):
            wins = [g for g in wins if g["flags"] & {"removed", "unmount"}]
        by, loose = {}, None
        timed = [c for c in cs if c.ts]
        untimed = [c for c in cs if not c.ts]
        for c in timed:
            g = next((g for g in wins if _overlap(c.t0 or c.ts, c.t1 or c.ts, g["t0"], g["t1"])), None)
            if g is None:
                loose = loose or unit(path, action)
                loose["claims"].append(c)
            else:
                k = _win_key(g)
                by[k] = by.get(k) or unit(path, action, g)
                by[k]["claims"].append(c)
        shells = [c for c in untimed if c.layer == "os"]
        raws = [c for c in untimed if c.layer != "os"]
        if shells:
            busy = {k for k, u in by.items() if any(c.origin == "agent" and c.status == "executed" for c in u["claims"])}
            free = [g for g in wins if _win_key(g) not in busy]
            if len(free) == 1:
                k = _win_key(free[0])
                u = by[k] = by.get(k) or unit(path, action, free[0])
            elif len(free) > 1:
                u = unit(path, action)
                u["candidates"] = free
            else:
                rivals = [x for x in list(by.values()) + ([loose] if loose else [])]
                u = rivals[-1] if rivals else unit(path, action)
            u["claims"] += shells
        for c in raws:
            u = loose or (list(by.values()) or [None])[-1]
            if u is None:
                u = loose = unit(path, action)
            u["claims"].append(c)

    ambiguous = [(u["path"], u["action"], {_win_key(g) for g in u["candidates"]}, u) for u in units if u["candidates"]]
    for path in sorted(ctx.fse):
        volume = re.fullmatch(r"/Volumes/[^/]+", path)
        if (ext_of(path) not in ALL_EXT and not volume) or _TEMPISH.search(path) or not path.startswith(("/Users/", "/Volumes/")) or _NOISE.search(path):
            continue
        for g in groups(path):
            for a in observed_actions(g):
                k = _win_key(g)
                if (path, k, _family(a)) in covered:
                    continue
                if any(cu["g"] and _win_key(cu["g"]) == k and path.startswith(cu["path"] + "/") and _family(cu["action"]) == _family(a)
                       for cu in units if cu["claims"]):
                    continue                    # part of a folder-level operation already reported
                u = unit(path, a, g)
                u["cli_ambiguous"] = [c for p, act, ks, au in ambiguous if p == path and _family(act) == _family(a) and k in ks
                                      for c in au["claims"]]
    for e in events:
        if e.source != "os.trash_origin":
            continue
        path, dst = e.links[0]
        same = [u for u in units if u["path"] == path and u["action"] == "trash"]
        exact = [u for u in same if u["g"] and u["g"]["to"] == dst] or [u for u in same if any((path, dst) in c.links for c in u["claims"])]
        u = exact[-1] if exact else same[0] if len(same) == 1 else unit(path, "trash")
        u["origin"].append(e)

    una = {"fsevents", "shell_history", "office_bookmark", "knowledgeC", "trash_origin", "tcc"} - ctx.available
    missing_stores = session_gaps(ctx)
    units = [y for u in units for x in split_by_agent(u) for y in split_by_run(x)]
    ctx.edits, ctx.refused = edited_sources(events), refused_turns(events)
    ctx.position = {id(e): i for i, e in enumerate(events)}
    findings, shared = [], {}
    for u in units:
        if u["g"]:
            for c in u["claims"]:
                k = (ACTOR_LABEL.get(c.actor_family, "User (shell)") if c.origin != "human" else "User", ACTION_LABEL[u["action"]], c.status)
                shared.setdefault((u["path"], _win_key(u["g"])), {}).setdefault(k, set()).add(kst_str(c.ts))
    ctx.idle_sessions = uncollected_session_activity(ctx)
    ctx.agent_runs = agent_runs(events, ctx)
    ctx.agent_times = [(e.ts, e.actor_family) for e in events if e.layer == "agent" and e.ts and not e.foreign and e.actor_family in AGENTS]
    ctx.screen = [(e.t0 or e.ts, e.t1 or e.ts, e.gui, "%s%s `%s`" % (ACTOR_LABEL.get(e.actor_family, e.actor_family), " " + kst_str(e.ts) if e.ts else "", e.target[:80]))
                  for e in events if e.gui is not None and e.layer == "agent" and e.origin == "agent" and not e.foreign and e.status != "attempt"]
    for u in units:
        u["shared"] = shared.get((u["path"], _win_key(u["g"])), {}) if u["g"] else {}
        findings.append(_judge_unit(u, ctx, office, sfl, proposals, unresolved_agent, agent_paths, una, missing_stores))
    findings.sort(key=lambda r: (r["path"], r["window"][1] or r["time"] or "", r["action"], r["time"] or ""))
    return findings


def split_by_agent(u):
    """Separate findings for agents that each recorded the same action on one path in one window: they acted
    independently, not together. Units that also hold user records stay whole, so that R5 and R7b see all of them."""
    fams = sorted({c.actor_family or "" for c in u["claims"]})
    if len(fams) < 2 or any(c.layer != "agent" or c.origin != "agent" for c in u["claims"]):
        return [u]
    return [dict(u, claims=[c for c in u["claims"] if (c.actor_family or "") == f]) for f in fams]


def split_by_run(u):
    """Without a matching log window, runs in different sessions or more than an hour apart are separate findings.
    Units that hold user records or a Trash origin stay whole, for the same reason as in split_by_agent."""
    if u["g"] or u["origin"] or len(u["claims"]) < 2 or any(c.layer != "agent" or c.origin != "agent" or not c.ts for c in u["claims"]):
        return [u]
    runs = []
    for c in sorted(u["claims"], key=lambda c: (c.ts, c.session or "")):
        last = next((r for r in reversed(runs) if r[-1].session == c.session), None)
        if last and (c.ts - last[-1].ts).total_seconds() <= 3600:
            last.append(c)
        else:
            runs.append([c])
    return [dict(u, claims=r) for r in runs]


def uncollected_session_activity(ctx):
    """{FSEvents window: agents} for session files that changed but are not part of the collection."""
    have, out = [s["session"] for s in ctx.sessions if s["session"]], {}
    for path, es in ctx.fse.items():
        fam = next((f for f, rx in SESSION_FILE if rx.search(path)), None)
        if fam and not ctx.is_foreign(path) and not any(h in path for h in have):
            for e in es:
                if set(e.flags) & {"created", "modified"}:
                    out.setdefault((e.t0, e.t1), set()).add(ACTOR_LABEL[fam])
    return out


def window_company(u, ctx):
    """What else happened to the same path, or could have, inside the FSEvents window of a claimed action."""
    g, out = u["g"], []
    if not g or not u["claims"] or not g["t1"]:
        return out
    trash = [m for m in g["moves"] if in_trash(m)]
    if trash and u["action"] != "trash":
        out.append("the path was moved to the Trash (%s)" % ", ".join(m.rsplit("/", 1)[-1] for m in dict.fromkeys(trash)))
    if any(_DOWNLOAD.search(rename_peers(ctx, e)[0] or "") for e in g["events"]):
        out.append("a browser download was saved to the path")
    mine = {ACTOR_LABEL.get(c.actor_family, "User (shell)") if c.origin != "human" else "User" for c in u["claims"]}
    for (who, act, st), times in sorted(u.get("shared", {}).items()):
        if who not in mine:
            out.append("%s also recorded: %s (%s%s)" % (who, act, st, "".join(", " + t for t in sorted(x for x in times if x))))
    idle = sorted(ctx.idle_sessions.get((g["t0"], g["t1"]), set()))
    if idle:
        out.append("session files not in the collection were written: " + ", ".join(idle))
    return out


def _win_key(g):
    return (g["t0"], g["t1"], g["log"])


def _family(a):
    if a in ("file_delete", "secure_delete", "trash_empty", "mru_wipe"):
        return "delete"
    return "create" if a in ("create", "archive", "file_copy") else a


def _focus_summary(ctx, t0, t1):
    """Seconds of foreground use per class inside a window."""
    tot, gui = {}, {}
    if t0 is None or t1 is None:
        return tot, gui
    for a, b, app in ctx.focus:
        if a > t1 or b < t0:
            continue
        s = max((min(b, t1) - max(a, t0)).total_seconds(), 0)
        al = app.lower()
        cls = "GUI" if al in GUI_APPS else "Terminal" if al in TERMINAL_APPS else "AI app" if al in AI_APPS else None
        if cls:
            tot[cls] = tot.get(cls, 0) + s
            if cls == "GUI":
                gui[app] = gui.get(app, 0) + s
    return tot, gui


# Commands whose effect on files is fully given by their text. Anything else, such as a script, can leave by-products.
_CLEAR_VERBS = _VERBS | {"find", "ls", "cat", "head", "tail", "wc", "stat", "file", "grep", "rg", "echo", "printf", "pwd", "which", "test", "[",
                         "mdls", "mdfind", "shasum", "md5", "du", "df", "diff", "cmp", "sort", "uniq", "cut", "tr", "date", "true", "sleep",
                         "mkdir", "rmdir", "chmod", "xattr", "diskutil", "ps", "id", "whoami", "export", "set", "fi", "done", "if", "for"}


def leaves_by_products(command):
    for part in re.split(r"&&|\|\||[;|\n]", command):
        words = [w for w in part.split() if not re.match(r"^\w+=", w)]
        while words and words[0] in _PREFIX_CMDS:
            words = words[1:]
        if words and words[0].rsplit("/", 1)[-1].strip("\"'()") not in _CLEAR_VERBS:
            return True
    return False


def agent_runs(events, ctx):
    """[(start, end, working folder, description)] of agent commands that can leave by-products. What a script changes is
    often not in the record, so a change below the working folder in the same window can be its by-product. The home folder itself is too
    wide to be used as a working folder."""
    cwd = {(s["agent"], s["session"]): s["cwd"] for s in ctx.sessions if s["cwd"] and not s["foreign_host"]}
    out = []
    for e in events:
        w = cwd.get((e.actor_family, e.session))
        if w and ctx.home and w.startswith(ctx.home + "/") and e.layer == "agent" and e.origin == "agent" and e.command \
                and e.status in ("executed", "unknown") and e.ts and not e.foreign and leaves_by_products(e.command):
            out.append((e.t0 or e.ts, e.t1 or e.ts, w.rstrip("/") + "/",
                        "%s %s `%s`" % (ACTOR_LABEL.get(e.actor_family, e.actor_family), kst_str(e.ts), e.command[:80])))
    return out


_TCC_FOLDER = {"Downloads": "kTCCServiceSystemPolicyDownloadsFolder", "Desktop": "kTCCServiceSystemPolicyDesktopFolder",
               "Documents": "kTCCServiceSystemPolicyDocumentsFolder"}


AGENTS = ("codex", "claude-code", "antigravity", "claude-chat")


def _judge_unit(u, ctx, office, sfl, proposals, unresolved_agent, agent_paths, una, missing_stores):
    path, action, g, cs = u["path"], u["action"], u["g"], u["claims"]
    links = [l for c in cs for l in c.links if path in l] + [tuple(e.links[0]) for e in u["origin"]]
    if g:
        links += [(path, m) for m in g["moves"]]
    if g and g["from"] and not _TEMPISH.search(g["from"]):
        links.append((g["from"], path))
    links = list(dict.fromkeys(tuple(l) for l in links))
    others = linked_paths(ctx, path, links)
    ag = [c for c in cs if c.layer == "agent" and c.origin == "agent"]
    ex, at, un = ([c for c in ag if c.status == s] for s in ("executed", "attempt", "unknown"))
    human_all = [c for c in cs if c.layer == "agent" and c.origin == "human"]
    human = [c for c in human_all if c.status != "attempt"]
    unrec = [c for c in cs if c.origin == "unrecorded"]
    seen = any(path in x for x in (ctx.fse, office, sfl)) or bool(u["origin"])
    shell_all = [c for c in cs if c.layer == "os"]
    shell = [c for c in shell_all if seen or c.path_basis != "cwd inferred"]
    desc = lambda c: "%s%s `%s`" % (ACTOR_LABEL.get(c.actor_family, "zsh"), " " + kst_str(c.ts) if c.ts else "", c.target[:110])
    window = "%s ~ %s KST%s" % (kst_str(g["t0"]) or "?", kst_str(g["t1"]),
                               " (%d min)" % round((g["t1"] - g["t0"]).total_seconds() / 60) if g["t0"] else "") if g and g["t1"] else "no usable time window"
    flags = sorted(g["flags"] - {"is_file", "is_dir"}) if g else []
    fse_d = ["%s, %s [%s]" % (window, g["log"], ", ".join(flags))] if g else []
    match = [p for c in human + shell for p in proposals if _norm_cmd(p.command) == _norm_cmd(c.command)
             and (c.ts is None or p.ts is None or p.ts <= c.ts) and (c.layer == "os" or p.session == c.session)]
    related = [path] + [x for l in links for x in l if x != path]
    bm = [b for p in dict.fromkeys(related) for b in office.get(p, [])]
    tot, gui = _focus_summary(ctx, g["t0"], g["t1"]) if g else ({}, {})
    writer = g["app_save"][0] if g and g["app_save"] and action == "content_modify" else None
    can = {a: s for a, s in gui.items() if gui_can(a, action, ext_of(path), writer)}
    managed = program_path(path)
    # The original location in the Trash is written by Finder, so a script in the folder does not explain it.
    ran = [d for a, b, w, d in ctx.agent_runs if path.startswith(w) and _overlap(a, b, g["t0"], g["t1"])] if g and g["t1"] and not u["origin"] else []
    # An agent that operated an app that can perform the action. Without a time on either side it may have been this change.
    screen = [d for a, b, app, d in ctx.screen if (not app or gui_can(app, action, ext_of(path), writer))
              and (a is None or not g or not g["t1"] or _overlap(a, b, g["t0"], g["t1"]))]
    base = path.rsplit("/", 1)[-1]
    rec = [desc(c) for p in dict.fromkeys(related) for c in agent_paths.get(p, [])]
    rec += ["unresolved agent command mentions this name: `%s`" % e.target[:100] for e in unresolved_agent if base in (e.command or "")]
    deleted = [d for d in ctx.deleted if deletion_counts(ctx.deleted_by.get(d), g["t0"] if g else None)]
    ev = {
        "agent_exec": [desc(c) for c in ex], "agent_unknown": [desc(c) for c in un], "agent_attempt": [desc(c) for c in at],
        "agent_fse": fse_d if ex and g and g["t1"] else [], "shell_fse": fse_d if shell and g and g["t1"] else [], "fse": fse_d, "shell_cmd": [desc(c) for c in shell],
        "office": ["%s, last used %s KST" % (b.detail, kst_str(b.ts) or "unknown") for b in bm],
        "gui_focus": ["%s %ds within %s" % (a, s, window) for a, s in sorted(can.items(), key=lambda x: -x[1])],
        "trash_origin": ["%s from %s" % (e.links[0][1], e.links[0][0]) for e in u["origin"]],
        "human_exec": [desc(c) for c in human], "human_fse": fse_d if human and g and g["t1"] else [], "proposal": [desc(p) for p in match[:3]],
        "agent_record": rec, "session_deleted": deleted, "sessions_uncollected": missing_stores,
        "program_path": [managed] if managed else [], "agent_running": ran, "agent_screen": screen,
        "cli_ambiguous": [desc(c) for c in u["cli_ambiguous"]], "agents": [c.actor_family for c in ag],
        "proposer": match[0].actor_family if match else None, "unavailable": una,
    }
    ev["why_missing"] = {}
    if gui and not can:
        ev["why_missing"]["gui_focus"] = "only apps that cannot perform this action were in focus: " + ", ".join(sorted(gui))
    if writer and not can:
        ev["why_missing"]["gui_focus"] = "the file was saved by %s, which was not in focus" % writer
    if action == "volume_op":
        ev["why_missing"]["gui_focus"] = "app focus does not count for a mount point; the system also creates and removes them"
    if u["candidates"]:
        ev["why_missing"]["shell_fse"] = "%d windows fit; the history has no time to choose one" % len(u["candidates"])
    r = judge(ev)
    aux, notes = [], []
    if tot:
        aux.append("knowledgeC activity in the window: " + ", ".join("%s %ds" % (k, v) for k, v in sorted(tot.items())))
    if path in sfl:
        aux.append("listed in macOS recent documents")
    svc = next((s for k, s in _TCC_FOLDER.items() if "/%s/" % k in path), None)
    grant = sorted({c for s, c, ok in ctx.tcc if ok and s in (svc, "kTCCServiceSystemPolicyAllFiles")})
    if grant:
        aux.append("TCC access granted to: " + ", ".join(grant[:6]))
    if len(shell) > 1:
        notes.append("command appears %d times in the history; its success is not recorded there" % len(shell))
    if u["candidates"]:
        notes.append("history has no timestamps; %d FSEvents windows fit: %s" % (len(u["candidates"]), "; ".join(
            "~%s KST%s" % (kst_str(c["t1"]) or "?", " (Terminal in focus)" if _focus_summary(ctx, c["t0"], c["t1"])[0].get("Terminal") else "")
            for c in u["candidates"])))
    if r["verdict"] == "USER_CLI_CONFIRMED" and not any(c.ts for c in shell):
        notes.append("the history has no timestamps; the command is matched by path and action to the only window that fits in the collected logs")
    if shell and not g and not u["candidates"]:
        notes.append("no FSEvents record fits the command; whether it took effect is not established")
    if len(shell) < len(shell_all):
        notes.append("shell command `%s` found, but its full path rests on an inferred working directory and no other artifact names it; "
                     "not used for R3" % shell_all[0].target[:110])
    if any(c.path_basis == "cwd inferred" for c in shell):
        notes.append("relative path resolved from an inferred working directory")
    if u["cli_ambiguous"]:
        notes.append("an untimed shell command may explain this event: " + ev["cli_ambiguous"][0])
    if r["verdict"] == "USER_GUI_PRESUMED" and len(deleted) < len(ctx.deleted):
        notes.append("%d session deletion(s) ended before this window and were not applied (R8)" % (len(ctx.deleted) - len(deleted)))
    state = final_state(ctx, path)
    if g and g.get("saved_with") and action == "content_modify":
        notes.append("Office owner file in the same window: %s; the saved value is not recorded" % g["saved_with"])
    if writer:
        notes.append("saved by the sandboxed app %s, which exchanged the file with %s; the saved value is not recorded" % g["app_save"])
    if not cs and action == "volume_op":
        notes.append("the volume disappeared; ejecting, unplugging, sleep and shutdown leave the same record")
    if not cs and action == "archive":
        notes.append("an archive file was created; the tool and its contents are not recorded")
    mixed = window_company(u, ctx)
    if mixed:
        notes.append("WARNING mixed window: %s. FSEvents give no separate times, so they do not show which actor made this change" % "; ".join(mixed))
    # R4 names no actor directly, and some agents can operate the screen, so the reader is told which agents were active.
    active = sorted({ACTOR_LABEL[a] for t, a in ctx.agent_times if _overlap(t, t, g["t0"], g["t1"])}) if g and g["t1"] and r["verdict"] == "USER_GUI_PRESUMED" else []
    if active:
        notes.append("WARNING agent active in this window: %s. The GUI records do not show who operated the GUI" % ", ".join(active))
    clocks = list(dict.fromkeys(c.clock for c in cs if c.clock))
    if clocks:
        notes.append("WARNING time mismatch: %s. The time used for this finding may have been altered" % "; ".join(clocks))
    edited = []
    if action == "file_copy":
        for c in ex:
            for s in c.inputs:
                edited += [e for i, e in ctx.edits.get((c.session, s), []) if i < ctx.position.get(id(c), -1) and (not e.ts or not c.ts or e.ts <= c.ts)]
    if edited:
        notes.append("the copied file was edited earlier in the same session (%s), so this copy also carried changed content to this path"
                     % desc(edited[-1]))
    if action == "upload":
        notes.append("sending a file only reads it, which FSEvents do not record; arrival at the other host is not established")
    cond = next((c.only_if for c in cs if c.only_if), None)
    if cond:
        notes.append("`find` removes only files that meet its conditions (%s); the matching files are not recorded" % cond)
    if at:
        notes.append(("another attempt in this window: " if ex else "recorded result: ") + at[0].reason)
    if at and not ex:
        notes.append("FSEvents show a matching change in the same window despite the failure; its executor is not established" if g
                     else "no matching change in the attempt window; final state: " + state)
    if len(human) < len(human_all):
        notes.append("a command run by the user failed: " + next(c.reason for c in human_all if c.status == "attempt"))
    if unrec:
        notes.append("user-run command block without an origin field; not counted as origin:human")
    if ex and not g and "fsevents" in ctx.available:
        rng = [x.t1 for es in ctx.fse.values() for x in es[-1:] if x.t1]
        last = max(rng) if rng else None
        if last and ex[-1].ts and ex[-1].ts > last:
            notes.append("the execution is later than the last FSEvents log (%s KST)" % kst_str(last))
    iso = lambda t: t.isoformat() if t else None
    ts = max((c.ts for c in cs if c.ts), default=None)
    r.update({"path": path, "linked_paths": others, "renames": [list(l) for l in links], "action": action,
              "action_label": ACTION_LABEL[action] + (" (edited content)" if edited else ""), "time": iso(ts), "time_kst": kst_str(ts),
              "window": [iso(g["t0"]), iso(g["t1"])] if g else [None, None], "window_kst": window if g else "",
              "inputs": sorted({i for c in cs for i in c.inputs}), "commands": list(dict.fromkeys(c.target for c in cs)),
              "final_state": state, "auxiliary": aux, "notes": notes, "mixed_window": mixed, "agent_activity": active, "ruleset": RULESET,
              "content_changed_by_copy": bool(edited), "time_mismatch": clocks,
              "execution_blocked": any(c.reason and c.reason.startswith("blocked") for c in at),
              "refusal_present": any(c.ts and (a is None or a <= c.ts) and (b is None or c.ts < b)
                                     for c in ag for a, b in ctx.refused.get((c.actor_family, c.session), ()))})
    return r
