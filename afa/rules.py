"""Verdict rules R1-R9. Frozen by git tag; nothing else belongs in this file."""
from __future__ import annotations

import re

from .config import ACTOR_LABEL

# ═════════════════════════ ATTRIBUTION RULES ═════════════════════════
# Everything the verdict depends on is in this section. Frozen by git tag before any comparison
# with ground truth; bump RULESET when changing it.

RULESET = "v4.6"
RULES = {
    "R1": "AI confirmed: agent execution record + FSEvents on the same path in the same time window",
    "R2": "Session record only: agent record without matching FSEvents; actor not confirmed",
    "R3a": "User (CLI) confirmed: original command in the interactive shell history + one FSEvents window on the same path that fits it",
    "R3b": "Shell record only: command in the shell history without a single matching FSEvents window; not confirmed",
    "R4": "User (GUI) presumed: (Office bookmark or focus of a GUI app that can perform the action) + (Trash original location "
          "or FSEvents), only when no agent session record exists, for a file the user handles in the GUI, when no agent "
          "script or program ran in the folder in the same window, and when no agent operated an app that can perform the action "
          "in that window. It shows that a GUI was used, not who used it",
    "R5a": "Written by AI, executed by user: command proposed by the agent + execution record with origin:human "
           "+ FSEvents on the same path in the same time window",
    "R5b": "Session record only: proposal and origin:human record without matching FSEvents; not confirmed",
    "R6": "Auxiliary only: TCC grants and knowledgeC activity never confirm an actor; a missing record is not counter-evidence",
    "R7a": "Hold: only other operating system records",
    "R7b": "Conflict: user evidence competes with an agent execution, or with an agent command whose result is unknown",
    "R8": "GUI guard: no GUI presumption when session records were not collected or could not be read, or were deleted, unless "
          "the deletion was over before the time window of the change began",
    "R9": "Attempt: blocked or failed commands are not executions; compared with the final file state",
}
VERDICT_LABEL = {
    "AI_CONFIRMED": "AI confirmed", "SESSION_RECORD_ONLY": "Session record only",
    "SHELL_RECORD_ONLY": "Shell record only",
    "USER_CLI_CONFIRMED": "User (CLI) confirmed", "USER_GUI_PRESUMED": "User (GUI) presumed",
    "AI_WRITTEN_USER_EXECUTED": "Written by AI, executed by user", "ATTEMPT_ONLY": "Attempt only",
    "CONFLICT": "Conflict", "HOLD": "Hold",
}
CONFIRMED = {"AI_CONFIRMED", "USER_CLI_CONFIRMED", "AI_WRITTEN_USER_EXECUTED"}     # a record of who gave the command + the change
PRESUMED = {"USER_GUI_PRESUMED"}                                                   # a record that a GUI was used + the change
EVIDENCE = {
    "agent_exec": "agent execution record for this path",
    "agent_fse": "FSEvents on the same path in the agent's execution window",
    "shell_cmd": "original command in the interactive shell history",
    "shell_fse": "single FSEvents window on the same path that fits the shell command",
    "office": "Office bookmark for this path",
    "gui_focus": "focus of a GUI app that can perform this action (knowledgeC) in the event window",
    "trash_origin": "Trash original location (.DS_Store) for this path",
    "fse": "FSEvents consistent with this action",
    "proposal": "same command proposed earlier by the agent",
    "human_exec": "execution record with origin:human",
    "human_fse": "FSEvents on the same path in the window of the origin:human execution",
}
SOURCE_OF = {"agent_fse": "fsevents", "fse": "fsevents", "shell_cmd": "shell_history",
             "shell_fse": "fsevents", "human_fse": "fsevents", "office": "office_bookmark",
             "gui_focus": "knowledgeC", "trash_origin": "trash_origin"}

# R4: what a GUI app can do to a file. App focus counts only for an action the app itself can perform:
# Finder moves, copies, compresses and deletes files but never changes their content; a document app saves its own formats.
# No app is listed for volume_op: the system itself creates and removes mount points (plug-in, sleep, wake, eject by a command),
# so such a record next to Finder focus does not show that the user ejected anything.
_FILE_OPS = {"trash", "trash_empty", "file_delete", "file_move", "file_copy", "create", "archive"}
_SAVE_OPS = {"content_modify", "create", "file_copy", "file_move"}
_IMAGES = {"png", "jpg", "jpeg", "gif", "heic", "heif", "tif", "tiff", "bmp", "webp", "psd"}
_WORD = {"docx", "docm", "doc", "rtf", "txt", "pdf", "html", "xml"}
_EXCEL = {"xlsx", "xlsm", "xls", "csv", "tsv", "txt", "pdf", "html", "xml"}
_NUMBERS, _PAGES = {"numbers", "xlsx", "csv", "tsv", "pdf"}, {"pages", "docx", "rtf", "txt", "pdf"}
_KEYNOTE = {"key", "pptx", "pdf"} | _IMAGES
GUI_APP_CAN = {
    "com.apple.finder": (_FILE_OPS, None),
    "com.apple.archiveutility": ({"archive", "create"}, None),
    "com.microsoft.word": (_SAVE_OPS, _WORD), "com.microsoft.excel": (_SAVE_OPS, _EXCEL),
    "com.microsoft.powerpoint": (_SAVE_OPS, {"pptx", "pptm", "ppt", "pdf"} | _IMAGES),
    "com.apple.preview": (_SAVE_OPS, {"pdf"} | _IMAGES),
    "com.apple.textedit": (_SAVE_OPS, {"txt", "rtf", "docx", "doc", "html", "xml", "md", "csv", "tsv", "json", "log"}),
    "com.apple.numbers": (_SAVE_OPS, _NUMBERS), "com.apple.iwork.numbers": (_SAVE_OPS, _NUMBERS),
    "com.apple.pages": (_SAVE_OPS, _PAGES), "com.apple.iwork.pages": (_SAVE_OPS, _PAGES),
    "com.apple.keynote": (_SAVE_OPS, _KEYNOTE), "com.apple.iwork.keynote": (_SAVE_OPS, _KEYNOTE),
    "com.apple.notes": ({"create"}, {"pdf"}),
}


def gui_can(app, action, ext, writer=None):
    """writer: the sandboxed app whose container held the saved file, when FSEvents show it. Only its own focus counts then."""
    if writer and app.lower() != writer.lower():
        return False
    ops, exts = GUI_APP_CAN.get(app.lower(), ((), None))
    return action in ops and (exts is None or ext in exts)


# R4: hidden files, ~/Library and the inside of packages are written by programs, not handled by the user in the GUI.
_PACKAGE = re.compile(r"(?i)\.(?:photoslibrary|photolibrary|musiclibrary|tvlibrary|aplibrary|imovielibrary|fcpbundle|app|framework|bundle|"
                      r"plugin|kext|xcodeproj|xcworkspace|sparsebundle|backupbundle|rtfd|pages|numbers|key)$")


def program_path(path):
    """Why the path is one that programs manage, or None. An item in the Trash is judged by its own name."""
    parts = [p for p in path.split("/") if p]
    if ".Trash" in parts:
        parts = parts[parts.index(".Trash") + 1:]
    elif ".Trashes" in parts:
        parts = parts[parts.index(".Trashes") + 2:]
    hidden = next((p for p in parts if p.startswith(".")), None)
    if hidden:
        return "hidden file or folder %s" % hidden
    if len(parts) > 3 and parts[0] == "Users" and parts[2] == "Library":
        return "inside the Library folder"
    package = next((p for p in parts[:-1] if _PACKAGE.search(p)), None)
    return "inside the package %s" % package if package else None


def deletion_counts(deleted_by, window_start):
    """R8: a session file that was gone before the window of a change began cannot have recorded that change.
    deleted_by is the latest time at which the deletion can have happened. An unknown time always counts."""
    return deleted_by is None or window_start is None or deleted_by > window_start


def judge(ev):
    """Pure rule engine.

    ev maps evidence keys to a list of descriptions (empty or absent = not met), plus:
      agent_unknown, agent_attempt  lists of agent records without a confirmed result / with a failure
      agent_record                  list of any agent records naming this path
      session_deleted, sessions_uncollected  lists of guard reasons (R8)
      program_path, agent_running, agent_screen  lists of reasons why the GUI rule does not apply (R4)
      cli_ambiguous                 list: untimed shell commands that could also explain this event
      agents, proposer              agent names
      unavailable                   set of evidence sources that were not collected
      why_missing                   {evidence key: reason} when more is known than "not found"
    """
    has = lambda k: bool(ev.get(k))
    agents = sorted(set(ev.get("agents") or []))
    agent = " + ".join(ACTOR_LABEL.get(a, a) for a in agents) or "Undetermined"
    una = ev.get("unavailable") or set()

    def lack(keys):
        why = ev.get("why_missing") or {}
        return [EVIDENCE[k] + (" (source not collected)" if SOURCE_OF.get(k) in una else " (%s)" % why.get(k, "not found"))
                for k in keys if not has(k)]

    guard = ["R8: " + x for x in (ev.get("session_deleted") or []) + (ev.get("sessions_uncollected") or [])]
    gui_block = list(guard)
    if has("agent_record"):
        gui_block.append("R4: agent session record exists for this path")
    if has("cli_ambiguous"):
        gui_block.append("R4: a shell history command without a timestamp may explain this event")
    gui_block += ["R4: written by programs, not handled in the GUI: " + x for x in ev.get("program_path") or []]
    if has("agent_running"):
        gui_block.append("R4: an agent script or program ran in this folder in the same window: " + ev["agent_running"][0])
    if has("agent_screen"):
        gui_block.append("R4: an agent operated the screen in the same window: " + ev["agent_screen"][0])
    actor_side = has("office") or has("gui_focus")
    file_side = has("trash_origin") or has("fse")
    trace = {
        "R1": {"met": has("agent_exec") and has("agent_fse"), "missing": lack(["agent_exec", "agent_fse"])},
        "R3": {"met": has("shell_cmd") and has("shell_fse"), "missing": lack(["shell_cmd", "shell_fse"])},
        "R4": {"met": actor_side and file_side and not gui_block,
               "missing": ([] if actor_side else lack(["office", "gui_focus"])) + ([] if file_side else lack(["trash_origin", "fse"])),
               "blocked_by": gui_block},
        "R5": {"met": has("proposal") and has("human_exec") and has("human_fse"), "missing": lack(["proposal", "human_exec", "human_fse"])},
    }

    def out(verdict, rules, author, executor, channel, near):
        miss = []
        for r in near:
            miss += ["%s: %s" % (r, m) for m in trace[r]["missing"]]
        return {"verdict": verdict, "label": VERDICT_LABEL[verdict], "rules": rules, "author": author, "executor": executor,
                "channel": channel, "confirmed": verdict in CONFIRMED,
                "level": "confirmed" if verdict in CONFIRMED else "presumed" if verdict in PRESUMED else "none",
                "satisfied": ["%s: %s" % (EVIDENCE[k], "; ".join(map(str, ev[k][:3])) + (" (+%d more)" % (len(ev[k]) - 3) if len(ev[k]) > 3 else ""))
                              for k in EVIDENCE if has(k)],
                "missing": miss, "blocked": trace["R4"]["blocked_by"] if (actor_side and file_side and verdict != "USER_CLI_CONFIRMED") else [],
                "rule_trace": trace}

    user_direct = has("shell_cmd") or has("human_exec")
    if (has("agent_exec") or has("agent_unknown")) and user_direct:
        return out("CONFLICT", ["R7b"], "Undetermined", "Undetermined", "conflict", ["R1", "R3"])
    if has("proposal") and has("human_exec"):
        p = ACTOR_LABEL.get(ev.get("proposer"), ev.get("proposer") or agent)
        if trace["R5"]["met"]:
            return out("AI_WRITTEN_USER_EXECUTED", ["R5a"], p, "User", "agent UI, user-run command", [])
        return out("SESSION_RECORD_ONLY", ["R5b"], p, "Undetermined", "agent UI, user-run command", ["R5"])
    if trace["R1"]["met"]:
        return out("AI_CONFIRMED", ["R1"], agent, agent, "agent session", [])
    if has("agent_exec"):
        return out("SESSION_RECORD_ONLY", ["R2"], agent, "Undetermined", "agent session", ["R1"])
    if has("shell_cmd"):
        author = "Undetermined (same text proposed by %s)" % ACTOR_LABEL.get(ev.get("proposer"), "an agent") if has("proposal") else "User"
        if trace["R3"]["met"]:
            return out("USER_CLI_CONFIRMED", ["R3a"], author, "User", "interactive shell", [])
        return out("SHELL_RECORD_ONLY", ["R3b"], author, "Undetermined", "interactive shell", ["R3"])
    if has("human_exec"):
        return out("HOLD", ["R7a"], "Undetermined", "User (origin:human record)", "agent UI, user-run command", ["R5"])
    if has("agent_attempt"):
        return out("ATTEMPT_ONLY", ["R9"], agent, "None recorded", "agent session", ["R1"])
    if has("agent_unknown"):
        return out("SESSION_RECORD_ONLY", ["R2"], agent, "Undetermined", "agent session", ["R1"])
    if trace["R4"]["met"]:
        return out("USER_GUI_PRESUMED", ["R4"], "User", "User", "GUI", [])
    if has("proposal"):
        return out("HOLD", ["R7a"], "Undetermined", "Undetermined", "unknown", ["R5", "R1", "R3"])
    near = ["R4", "R1", "R3"] if actor_side or file_side else ["R1", "R3", "R4"]
    return out("HOLD", ["R7a"] + (["R8"] if guard and actor_side and file_side else []), "Undetermined", "Undetermined", "unknown", near)
