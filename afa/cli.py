"""Command line entry point."""
from __future__ import annotations
import argparse, glob, os, re, sys, unicodedata
from urllib.parse import unquote

from .config import ACTOR_LABEL
from .accounts import OPTIONS, acct_antigravity, acct_claude_chat, acct_claude_code, acct_codex
from .formats import parse_fsevents, safe_gunzip
from .context import Context, Report, SESSION_AGENTS
from .collect_os import _fse_members, c_fsevents, c_history, c_knowledgec, c_office, c_sfl, c_tcc, c_trash
from .collect_agents import c_antigravity, c_claude_chat, c_claude_code, c_codex
from .sources import discover_evidence, discover_live, logical_home
from .rules import RULESET
from .attribution import attribute, finalize_context, session_gaps
from .live import collect_anchors, collect_live_state, collect_memory, dump_live_process
from .report import render
from .launcher import _PROG, _make_readable, ensure_deps, env_banner, make_app, prog

def infer_home(src):
    """Most frequent /Users/<name> in the OS artifacts of a loose collection."""
    n = {}
    for p in src.office + src.sfl:
        with open(p, "rb") as f:
            for u in re.findall(rb"file:///Users/([^/\x00-\x1f]+)/", f.read()):
                n[u] = n.get(u, 0) + 1
    if not n:
        for fs, _m in src.fsevents[:1]:
            for name, _t, rd in _fse_members(fs)[-20:]:
                for path, *_r in parse_fsevents(safe_gunzip(rd())):
                    m = re.match(r"Users/([^/]+)/", path)
                    if m and m.group(1) != "Shared":
                        n[m.group(1).encode()] = n.get(m.group(1).encode(), 0) + 1
    if not n:
        return None
    return "/Users/" + unicodedata.normalize("NFC", unquote(max(n, key=n.get).decode("utf-8", "replace")))


def collect(src, home, rep, want=None, exclude=None):
    """Read every source and return (events, context)."""
    import shutil, tempfile
    ctx = Context(home)
    tmp = tempfile.mkdtemp(prefix="afa_v3_")
    try:
        ev = c_knowledgec(src.knowledgec, rep, ctx, tmp)
        ev += c_fsevents(src.fsevents, rep, ctx, want, exclude)
        ev += c_office(src.office, rep, ctx)
        ev += c_sfl(src.sfl, rep, ctx)
        for e in ev:
            for p in e.paths:
                if e.source != "os.fsevents":
                    ctx.dirs.add(p.rsplit("/", 1)[0])
        if home:
            ctx.dirs.add(home)
        ev += c_history(src.history, rep, ctx)
        ev += c_trash([(p, t or (home or "") + "/.Trash") for p, t in src.trash_ds], src.trash_dirs, rep, ctx)
        ev += c_tcc(src.tcc, rep, ctx, tmp)
        for agent, fn in (("codex", acct_codex), ("claude-code", acct_claude_code), ("antigravity", acct_antigravity), ("claude-chat", acct_claude_chat)):
            if agent in src.account_dirs:
                rep.add_account(fn(src.account_dirs[agent]))
        ev += c_codex(src.codex_db, src.codex_rollout, rep, ctx, tmp)
        ev += c_claude_code(src.claude_jsonl, rep, ctx)
        ev += c_antigravity(src.antigravity, rep, ctx)
        ev += c_claude_chat(src.claude_chat, rep, ctx, src.claude_chat_json)
        for a in SESSION_AGENTS:
            if not any(s["agent"] == a for s in ctx.sessions):
                rep.missing(ACTOR_LABEL[a] + " sessions")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    finalize_context(ctx, ev, src)
    return ev, ctx


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="AI Forensic Attributor v3 — file action attribution on macOS")
    ap.add_argument("--home", default=None, help="user home (default: current user, unless --evidence is given)")
    ap.add_argument("--root", default="/", help="volume root (default: /; mount point for a mounted image)")
    ap.add_argument("--evidence", nargs="+", default=None, metavar="PATH",
                    help="loose collection folders or files; artifacts are recognized by name and format")
    ap.add_argument("--user-home", default=None, metavar="/Users/NAME", help="home path on the examined Mac (default: inferred)")
    ap.add_argument("--out", default="afa_out", help="report output folder")
    ap.add_argument("--filter", default=None, help="regex: keep only matching FSEvents paths (session files are always kept)")
    ap.add_argument("--exclude", default=None, help="regex: ignore matching FSEvents paths")
    ap.add_argument("--memory", nargs="+", default=None, help="scan memory core files (e.g. --memory /path/mem_*.core)")
    ap.add_argument("--mem-agent", default="claude-chat", help="agent the memory cores belong to (default: claude-chat)")
    ap.add_argument("--dump-live", default=None, metavar="NAME_PAT",
                    help="dump running processes with lldb and scan them (SIP must be off), e.g. --dump-live Claude")
    ap.add_argument("--live-state", action="store_true", help="collect volatile state (ps arguments, external mounts, lsof handles)")
    ap.add_argument("--no-setup", action="store_true", help="skip automatic installation of ccl at startup (offline use)")
    ap.add_argument("--make-app", action="store_true", help="build a double-clickable macOS .app next to this script and exit")
    ap.add_argument("--progress", action="store_true", help="update the progress page (used by the app)")
    ap.add_argument("--init-progress", action="store_true", help="write the initial progress page only and exit (used by the app)")
    ap.add_argument("--redact", action="store_true",
                    help="partially mask emails/UUIDs in the report's account section (JSON output is not masked)")
    a = ap.parse_args(argv)
    OPTIONS["redact"] = bool(a.redact)
    if a.make_app:
        make_app()
        return
    out = os.path.realpath(a.out)
    for e in (a.evidence or []) + ([a.home] if a.home and a.root != "/" else []):
        e = os.path.realpath(e)
        if out == e or out.startswith(e.rstrip(os.sep) + os.sep):
            ap.error("--out must not be inside the evidence")
    os.umask(0o022)
    if a.progress or a.init_progress:
        _PROG["on"], _PROG["dir"] = True, a.out
    if a.init_progress:
        os.makedirs(a.out, exist_ok=True)
        prog(1, "Preparing · starting forensic collection")
        return
    try:
        return _run(a)
    except Exception as e:
        prog(100, "Error: %s" % type(e).__name__, error=True)
        raise


def _run(a):
    prog(3, "Checking environment and dependencies")
    rep = Report()
    if a.evidence:
        host = "offline collection"
        src = discover_evidence(a.evidence)
        shown = ", ".join(a.evidence)
        home = a.user_home or infer_home(src)
    else:
        env_banner()
        host = os.uname().nodename if hasattr(os, "uname") else "unknown"
        shown = a.home or os.path.expanduser("~")
        src = discover_live(shown, a.root)
        home = a.user_home or logical_home(shown, a.root)
    if src.claude_chat:
        ensure_deps(auto=not a.no_setup)
    print("[*] collection started: %s (home on the examined Mac: %s)" % (shown, home))
    prog(12, "Collecting disk artifacts · agents + OS")
    events, ctx = collect(src, home, rep, re.compile(a.filter, re.I) if a.filter else None, re.compile(a.exclude, re.I) if a.exclude else None)
    if not a.evidence:
        collect_anchors(shown, os.path.join(shown, "Library"), rep)
    findings = attribute(events, ctx)

    mem_by_agent, core_paths = {}, list(a.memory or [])
    if a.dump_live:
        prog(40, "Dumping memory · collecting RAM cores (tens of seconds)")
        cores, msg = dump_live_process(a.dump_live, os.path.join(a.out, "_cores"))
        print("[mem] live dump: %s" % msg)
        core_paths += cores
    if core_paths:
        expanded = [q for p in core_paths for q in (glob.glob(p) if any(c in p for c in "*?[") else [p])]
        prog(72, "Scanning memory cores · extracting keywords")
        m = collect_memory(expanded, rep, agent=a.mem_agent)
        if m:
            mem_by_agent[a.mem_agent] = m
    live_state = None
    if a.live_state or a.dump_live:
        prog(85, "Volatile state · processes/volumes/handles")
        live_state = collect_live_state()
    prog(94, "Rendering report")
    render(events, findings, rep, ctx, a.out, shown, host, mem_by_agent, live_state)
    _make_readable(a.out)
    prog(100, "Done", done_url="attribution_live.html")

    print("\n[Collection status]")
    for n, st in rep.access:
        print("   %-28s %s" % (n, st))
    fgn = [s for s in ctx.sessions if s["foreign_host"]]
    if fgn:
        print("   %d agent session(s) belong to another host or user and were not used for attribution" % len(fgn))
    for d in ctx.deleted + session_gaps(ctx):
        print("   [R8] " + d)
    print("\n[Findings] rule set %s" % RULESET)
    for r in findings:
        if r["verdict"] != "HOLD":
            print("   %-32s %-10s %-16s %s" % (r["label"], ",".join(r["rules"]), r["action_label"], r["path"]))
            print("      written by: %s · executed by: %s · final state: %s" % (r["author"], r["executor"], r["final_state"]))
            if r["time_mismatch"]:
                print("      WARNING time mismatch: %s" % "; ".join(r["time_mismatch"]))
            if r["mixed_window"]:
                print("      WARNING mixed window: %s" % "; ".join(r["mixed_window"]))
    n = {}
    for r in findings:
        n[r["label"]] = n.get(r["label"], 0) + 1
    print("\n[Summary] events %d · findings %d · %s\n          report %s" % (len(events), len(findings),
          " · ".join("%s %d" % kv for kv in sorted(n.items())) or "none", os.path.join(a.out, "attribution_live.html")))
    return findings
