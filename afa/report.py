"""Timeline, JSON and HTML output."""
from __future__ import annotations
import json, os, re
from datetime import datetime, timezone

from .config import ACTION_LABEL, ACTORS, ACTOR_LABEL, AF_ACTIONS, TAB_ORDER, VERSION, kst_str
from .accounts import OPTIONS, _redact_acct
from .rules import RULES, RULESET
from .attribution import session_gaps
from .live import KEYWORD_LABEL

# ───────────────────────── report ─────────────────────────

def build_timeline(events, limit=1200):
    rows = []
    for e in events:
        if e.action not in AF_ACTIONS | {"refusal", "safeguard_fallback"} or e.source == "os.fsevents":
            continue
        t = e.ts or e.t1
        if t is None:
            continue
        who = "User" if e.origin == "human" else ACTOR_LABEL.get(e.actor_family, "—") if e.layer == "agent" else "—"
        rows.append({"ts": t, "kst": kst_str(t), "actor": who + (" (other host)" if e.foreign else ""),
                     "action": ACTION_LABEL.get(e.action, e.action), "status": e.status, "raw": e.action,
                     "target": ", ".join(e.paths) or e.target, "source": e.source})
    rows.sort(key=lambda r: r["ts"])
    return rows[:limit], len(rows) > limit


def per_agent_summary(events):
    data = {f: {"user": [], "af": [], "reads": 0, "refusals": []} for f in ACTORS}
    for e in events:
        if e.layer != "agent" or e.actor_family not in ACTORS:
            continue
        d = data[e.actor_family]
        if e.action == "user_message":
            d["user"].append((kst_str(e.ts), e.target))
        elif e.action in ("refusal", "safeguard_fallback"):
            d["refusals"].append((kst_str(e.ts), e.target))
        elif e.action in AF_ACTIONS:
            note = "run by user" if e.origin == "human" else e.status
            d["af"].append((kst_str(e.ts), ACTION_LABEL[e.action], ", ".join(e.paths) or e.target,
                            note + (", other host" if e.foreign else "")))
        elif e.action in ("tool_call", "shell_cmd"):
            d["reads"] += 1
    for d in data.values():
        for k in ("user", "af", "refusals"):
            d[k].sort()
    return data


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def render(events, findings, rep, ctx, outdir, home, host, mem_by_agent=None, live_state=None):
    mem_by_agent = mem_by_agent or {}
    os.makedirs(outdir, exist_ok=True)
    _write_json(os.path.join(outdir, "timeline_live.json"),
                sorted((e.row() for e in events), key=lambda r: (r["ts"] or (r["window"] or [None, None])[1] or "9999")))
    _write_json(os.path.join(outdir, "attribution_live.json"),
                {"tool_version": VERSION, "ruleset": RULESET, "rules": RULES, "host": host, "home": home, "logical_home": ctx.home,
                 "generated": datetime.now(timezone.utc).isoformat(), "access": rep.access, "accounts": rep.accounts,
                 "anchors": rep.anchors, "agent_sessions": ctx.sessions, "session_deletion_signs": ctx.deleted,
                 "agents_present": ctx.presence, "session_stores_collected": ctx.collected, "session_stores_unread": sorted(ctx.unread), "findings": findings})
    esc = _esc
    lst = lambda xs: "<ul>%s</ul>" % "".join("<li>%s</li>" % esc(x) for x in xs) if xs else "—"
    CLS = {"AI_CONFIRMED": "multi", "USER_CLI_CONFIRMED": "ok", "USER_GUI_PRESUMED": "ok", "AI_WRITTEN_USER_EXECUTED": "multi",
           "CONFLICT": "bad"}

    def frow(r):
        lk = "<br><span class='note'>linked: %s</span>" % esc("; ".join(r["linked_paths"][:4])) if r["linked_paths"] else ""
        when = r["time_kst"] or r["window_kst"] or "time unknown"
        return ('<tr class="%s"><td>%s<br><span class="note">%s</span></td><td>%s%s</td><td><b>%s</b><br><span class="note">%s</span></td>'
                '<td>%s</td><td>%s</td><td class="r">%s</td><td class="r">%s</td><td class="r">%s</td></tr>'
                % (CLS.get(r["verdict"], "unk" if r["verdict"] in ("HOLD", "SESSION_RECORD_ONLY", "SHELL_RECORD_ONLY") else "no"), esc(r["label"]),
                   esc(", ".join(r["rules"])), esc(r["path"]), lk, esc(r["action_label"]), esc(when), esc(r["author"]), esc(r["executor"]),
                   lst(r["satisfied"]), lst(r["missing"] + ["blocked — " + b for b in r["blocked"]]),
                   lst(["final state: " + r["final_state"]] + r["notes"] + ["auxiliary: " + a for a in r["auxiliary"]])))
    HEAD = ("<tr><th>Verdict / rule</th><th>Path</th><th>Action / time</th><th>Written by</th><th>Executed by</th>"
            "<th>Evidence met</th><th>Evidence missing</th><th>State and notes</th></tr>")
    table = lambda rs: '<div class="wrap"><table>%s%s</table></div>' % (HEAD, "".join(frow(r) for r in rs) or '<tr><td colspan="8" class="z">None</td></tr>')
    main = [r for r in findings if r["verdict"] != "HOLD"]
    hold = [r for r in findings if r["verdict"] == "HOLD"]
    n_conf = sum(1 for r in findings if r["confirmed"])

    tlist, trunc = build_timeline(events)
    tl_rows = "".join('<tr class="%s"><td class="t">%s</td><td>%s</td><td><b>%s</b> <span class="note">%s</span></td><td>%s</td><td class="r">%s</td></tr>'
                      % ("ref" if r["raw"] in ("refusal", "safeguard_fallback") else "af", esc(r["kst"]), esc(r["actor"]), esc(r["action"]),
                         esc(r["status"]), esc(r["target"][:200]), esc(r["source"])) for r in tlist)
    tl_note = "%d rows%s" % (len(tlist), ", truncated; full list in timeline_live.json" if trunc else "")
    acc_rows = "".join('<tr class="%s"><td>%s</td><td>%s</td></tr>' % ("bad" if "Inaccessible" in st else "ok" if st != "Not found" else "no", esc(n), esc(st))
                       for n, st in rep.access)
    ses_rows = "".join("<tr><td><b>%s</b>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='r'>%s</td></tr>" % (
        esc(ACTOR_LABEL[s["agent"]]), " (other host)" if s["foreign_host"] else "", esc(s["session"]), esc(s["identified_by"]["storage_format"]),
        esc(json.dumps(s["identified_by"]["runtime"], ensure_ascii=False)), esc("; ".join(s["auxiliary"]) or "—")) for s in ctx.sessions) or \
        '<tr><td colspan="5" class="z">No agent sessions collected</td></tr>'
    rule_rows = "".join("<tr><td>%s</td><td>%s</td></tr>" % (k, esc(v)) for k, v in RULES.items())
    guard = ["Session deletion sign: " + d for d in ctx.deleted] + session_gaps(ctx)
    guard_html = '<div class="warn">User (GUI) presumption is %s (R8).%s</div>' % ("disabled" if session_gaps(ctx) else "disabled for every change that was not later than the deletion", lst(guard)) if guard else ""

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
    _accts = [_redact_acct(a) for a in (rep.accounts or [])] if OPTIONS["redact"] else list(rep.accounts or [])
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
    memory_tab_btn = '<button class="tb" onclick="show(\'memory\')">Live (RAM/state)</button>' if (mem_by_agent or live_state) else ""
    present = [f for f in TAB_ORDER if any(agg[f][k] for k in ("user", "af", "refusals", "reads")) or f in mem_by_agent]
    agent_tabs = "".join('<button class="tb" onclick="show(\'%s\')">%s</button>' % (f, esc(ACTOR_LABEL[f])) for f in present)
    agent_panels = "".join(agent_panel(f) for f in present)

    tpl = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>AI Forensic Attributor — Live</title>
<style>:root{--fg:#1a1a1a;--mut:#666;--line:#e2e2e2;--ok:#e7f5e7;--okf:#1b7a1b;--bad:#fde8e8;--badf:#c0392b;--unk:#fff6e0;--unkf:#b8860b;--th:#f6f6f7;--acc:#1c4fb3}
*{box-sizing:border-box}body{font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:var(--fg);max-width:1240px;margin:0 auto;padding:26px 20px}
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
.note{color:var(--mut);font-size:12px;margin:6px 0}tr.no td:first-child{background:#f3f4f6;font-weight:600}ul{margin:2px 0;padding-left:16px}code{font-size:12px}
.wrap{overflow-x:auto}</style></head><body>
<h1>AI Forensic Attributor — Attribution Report</h1>
<p class="sub">@@HOST@@ · @@HOME@@ · @@GEN@@ · rule set @@RULESET@@</p>
<div class="tabs"><button class="tb" onclick="show('overview')">Overview</button>
<button class="tb" onclick="show('hold')">Hold (@@NHOLD@@)</button>
@@AGENTTABS@@
<button class="tb" onclick="show('timeline')">Timeline</button>
<button class="tb" onclick="show('sessions')">Agent identification</button>
<button class="tb" onclick="show('account')">Accounts/IDs</button>
<button class="tb" onclick="show('collect')">Collection</button>
<button class="tb" onclick="show('rules')">Rules</button>@@MEMTAB@@</div>
<section class="tab" id="tab-overview">
<div class="kpi"><div><b>@@NFIND@@</b><span>Findings</span></div><div><b>@@NCONF@@</b><span>Confirmed</span></div><div><b>@@NPRES@@</b><span>Presumed</span></div>
<div><b>@@NHOLD@@</b><span>On hold</span></div><div><b>@@NEV@@</b><span>Collected events</span></div></div>
@@GUARD@@
<h3>Findings by path, action and event window</h3>@@MAIN@@</section>
<section class="tab" id="tab-hold"><h3>Operating system records only: actor not determined</h3>@@HOLD@@</section>
<section class="tab" id="tab-sessions"><h3>Agent identification</h3>
<p class="note">Agents are identified by session storage format and runtime fields. Approval settings and guard traces are auxiliary. Sessions from another host or user are listed but not used for attribution.</p>
<div class="wrap"><table><tr><th>Agent</th><th>Session</th><th>Storage format</th><th>Runtime</th><th>Auxiliary</th></tr>@@SES@@</table></div></section>
<section class="tab" id="tab-account"><h3>Accounts and identifiers (@@NACCT@@ identified)</h3>
<div class="wrap"><table><tr><th>Agent</th><th>Email</th><th>Account ID</th><th>Plan</th><th>Organization</th><th>Device ID</th><th>Auth</th><th>Source</th></tr>@@ACCT@@</table></div>
<h3>First installation / first run anchors</h3>
<table><tr><th>Agent</th><th>First seen</th><th>Estimated installation</th><th>Basis</th></tr>@@ANCH@@</table></section>
@@AGENTPANELS@@
<section class="tab" id="tab-timeline"><h3>Action timeline (@@TLNOTE@@)</h3>
<div class="wrap"><table><tr><th>Time (KST)</th><th>Actor</th><th>Action</th><th>Target</th><th>Source</th></tr>@@TL@@</table></div>
<p class="note">FSEvents records have no individual time; findings show the log window instead. Shell history without timestamps is not listed here.</p></section>
<section class="tab" id="tab-collect"><h3>Artifact collection status</h3>
<table><tr><th>Artifact</th><th>Status</th></tr>@@ACC@@</table>
<p class="note">A missing or inaccessible artifact is not counter-evidence.</p></section>
<section class="tab" id="tab-rules"><h3>Rules</h3><table><tr><th>No.</th><th>Rule</th></tr>@@RULES@@</table></section>
@@MEMSECTION@@
<script>
function show(id){document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('on')});
document.querySelectorAll('.tb').forEach(function(b){b.classList.toggle('on',b.getAttribute('onclick').indexOf("'"+id+"'")>=0)});
var el=document.getElementById('tab-'+id);if(el)el.classList.add('on');}
show('overview');
</script></body></html>"""
    sub = {"HOST": esc(host), "HOME": esc(home), "GEN": datetime.now().strftime("%Y-%m-%d %H:%M"), "RULESET": RULESET,
           "NHOLD": len(hold), "NFIND": len(findings), "NCONF": n_conf, "NPRES": sum(1 for r in findings if r["level"] == "presumed"), "NEV": len(events), "AGENTTABS": agent_tabs, "GUARD": guard_html,
           "MAIN": table(main), "HOLD": table(hold), "SES": ses_rows, "ACCT": acct_rows, "NACCT": n_acct, "ANCH": anch_rows,
           "AGENTPANELS": agent_panels, "TLNOTE": tl_note, "TL": tl_rows, "ACC": acc_rows, "RULES": rule_rows,
           "MEMTAB": memory_tab_btn, "MEMSECTION": memory_section}
    doc = re.sub(r"@@([A-Z]+)@@", lambda m: str(sub[m.group(1)]), tpl)
    with open(os.path.join(outdir, "attribution_live.html"), "w", encoding="utf-8") as f:
        f.write(doc)
