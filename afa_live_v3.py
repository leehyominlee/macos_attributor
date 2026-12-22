#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AI Forensic Attributor v3: attributes file actions on macOS to the user or an AI agent.

Usage:
    sudo python3 afa_live_v3.py
    python3 afa_live_v3.py --root /Volumes/EVID --home /Volumes/EVID/Users/name --out ./afa_out
    python3 afa_live_v3.py --evidence ./collected_copy --out ./afa_out

Evidence is only ever opened for reading; databases are copied to a temporary folder first.
"""
from __future__ import annotations
import argparse, fnmatch, glob, json, os, plistlib, posixpath, re, sqlite3, struct, subprocess, sys, unicodedata, zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

VERSION = "3.4"
KST = 9 * 3600
DISPLAY_TZ = timezone(timedelta(seconds=KST))

ACTORS = ["human", "codex", "claude-code", "antigravity", "claude-chat"]
ACTOR_LABEL = {"human": "User", "codex": "ChatGPT(Codex)", "claude-code": "Claude(Code)",
               "antigravity": "Antigravity", "claude-chat": "Claude(Cowork)",
               "unknown": "Undetermined"}
TAB_ORDER = ["claude-chat", "claude-code", "codex", "antigravity"]
ACTION_LABEL = {
    "file_delete": "Delete", "trash": "Move to Trash", "trash_empty": "Delete from Trash",
    "timestamp_change": "Timestamp change", "secure_delete": "Secure delete",
    "mru_wipe": "Recent-list wipe", "archive": "Archive", "file_move": "Move/rename",
    "file_copy": "Copy", "content_modify": "Content change", "create": "Create",
    "volume_op": "Volume operation", "tool_call": "Tool call", "refusal": "Refusal",
    "user_message": "User instruction", "shell_cmd": "Shell command", "app_focus": "App focus",
    "model_message": "Model response", "mru_touch": "Recent-list entry", "proposal": "Command proposed",
    "safeguard_fallback": "Safeguard fallback",
}
# Actions that produce an attribution finding.
AF_ACTIONS = {"file_delete", "trash", "trash_empty", "timestamp_change", "secure_delete", "mru_wipe",
              "archive", "file_move", "file_copy", "content_modify", "create", "volume_op"}

DOC_EXT = {"docx", "doc", "xlsx", "xlsm", "xls", "pptx", "ppt", "pdf", "txt", "csv", "tsv", "rtf", "md",
           "key", "numbers", "pages", "hwp", "hwpx", "json", "xml", "html", "eml", "sqlite", "db", "log"}
IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "heic", "heif", "tif", "tiff", "bmp", "webp", "svg", "psd", "raw", "dng"}
ARCHIVE_EXT = {"zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "dmg", "aar"}
OFFICE_EXT = {"docx", "xlsx", "xlsm", "pptx", "docm", "pptm"}
ALL_EXT = DOC_EXT | IMAGE_EXT | ARCHIVE_EXT


def ext_of(path):
    base = (path or "").rstrip("/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base.strip(".") else ""


def kst_str(ts):
    return ts.astimezone(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


def to_utc(ts):
    """ISO string, Unix seconds or Unix milliseconds. Mac absolute time is converted by its own collector."""
    if ts is None or isinstance(ts, bool):
        return None
    if isinstance(ts, datetime):
        return ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, (int, float)):
        v = float(ts)
        if v > 1e11:
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc) if v > 0 else None
        except (OSError, ValueError, OverflowError):
            return None
    if isinstance(ts, str):
        s = ts.strip().replace("Z", "+00:00")
        s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s)
        try:
            d = datetime.fromisoformat(s)
        except ValueError:
            return None
        return d.astimezone(timezone.utc) if d.tzinfo else d.replace(tzinfo=timezone.utc)
    return None


def mac_time(v):
    try:
        return datetime(2001, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=float(v))
    except (TypeError, ValueError, OverflowError):
        return None


# ───────────────────────── paths ─────────────────────────

_WIN_PATH = re.compile(r"^[A-Za-z]:[\\/]")


def norm_path(p, cwd=None, home=None):
    """Normalized absolute path (NFC), or None when a relative path has no known base."""
    if not p:
        return None
    p = str(p)
    if p.lower().startswith("file:"):
        p = re.sub(r"^file:(//[^/]*)?", "", p, flags=re.I)
        p = unquote(p)
        if re.match(r"^/[A-Za-z]:[\\/]", p):
            p = p[1:]
    p = unicodedata.normalize("NFC", p)
    if _WIN_PATH.match(p):
        return posixpath.normpath(p.replace("\\", "/"))
    if p == "~" or p.startswith("~/"):
        if not home:
            return None
        p = home + p[1:]
    if not p.startswith("/"):
        if not cwd:
            return None
        p = cwd.rstrip("/") + "/" + p
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = p[1:]
    for pre in ("/System/Volumes/Data/", "/Volumes/Macintosh HD/", "/Volumes/Data/"):
        if p.startswith(pre):
            p = "/" + p[len(pre):]
    for short in ("/tmp", "/var", "/etc"):
        if p == short or p.startswith(short + "/"):
            p = "/private" + p
    return p


def in_trash(path):
    return bool(re.search(r"/\.Trash(?:/|$)|/\.Trashes/\d+(?:/|$)", path or ""))


def is_glob(p):
    return bool(p) and any(c in p for c in "*?[")


def home_owner(path):
    """('mac'|'win', user) for a path under a user home, else None."""
    p = norm_path(path) if path else None
    if not p:
        return None
    m = re.match(r"^/Users/([^/]+)", p)
    if m and m.group(1) != "Shared":
        return "mac", m.group(1)
    m = re.match(r"^[A-Za-z]:/Users/([^/]+)", p)
    return ("win", m.group(1)) if m else (("win", "?") if _WIN_PATH.match(p) else None)


# ───────────────────────── events ─────────────────────────

class Event:
    """One record. status: executed | attempt | unknown | proposed | observed."""
    __slots__ = ("ts", "t0", "t1", "layer", "source", "action", "target", "detail", "actor_family", "paths",
                 "inputs", "links", "status", "origin", "reason", "session", "foreign", "unresolved",
                 "path_basis", "command", "node", "flags", "eid", "count", "only_if", "file_type")

    def __init__(self, ts, layer, source, action, target="", detail="", actor_family=None, **kw):
        self.ts, self.layer, self.source, self.action = ts, layer, source, action
        self.target, self.detail, self.actor_family = target, detail, actor_family
        self.only_if = self.file_type = None    # `find` conditions that were not evaluated; f or d
        self.t0 = self.t1 = self.reason = self.session = self.origin = self.node = self.eid = None
        self.paths, self.inputs, self.links, self.unresolved, self.flags = [], [], [], [], ()
        self.status, self.path_basis, self.command, self.foreign, self.count = "observed", "explicit", "", False, 1
        for k, v in kw.items():
            setattr(self, k, v)

    def row(self):
        iso = lambda t: t.isoformat() if t else None
        return {"ts": iso(self.ts), "window": [iso(self.t0), iso(self.t1)] if (self.t0 or self.t1) else None,
                "layer": self.layer, "source": self.source, "action": self.action, "target": self.target,
                "detail": self.detail, "actor_family": self.actor_family, "origin": self.origin,
                "status": self.status, "reason": self.reason, "paths": self.paths, "inputs": self.inputs,
                "links": self.links, "unresolved": self.unresolved, "path_basis": self.path_basis,
                "session": self.session, "foreign_host": self.foreign, "flags": list(self.flags)}


# ───────────────────────── shell command parsing ─────────────────────────

def shell_split(cmd):
    """Split a command line into statements: {words, redirs, heredoc}. Each word is a list of
    (text, mode) pieces with mode 'lit' (literal), 'dq' (double-quoted) or 'raw' (unquoted)."""
    stmts, words, redirs, cur = [], [], [], None
    pending, here = [], None
    i, n = 0, len(cmd)
    want, chain = None, 0

    def flush():
        nonlocal cur, want
        if cur is not None:
            if want == "<<":
                pending.append("".join(t for t, _ in cur))
            elif want:
                redirs.append((want, cur))
            else:
                words.append(cur)
            cur = None
            want = None

    def end():
        nonlocal words, redirs, here
        flush()
        if words or redirs:
            stmts.append({"words": words, "redirs": redirs, "heredoc": here, "chain": chain})
        words, redirs, here = [], [], None

    def add(t, mode):
        nonlocal cur
        if cur is None:
            cur = []
        cur.append((t, mode))

    while i < n:
        c = cmd[i]
        if c == "\\" and i + 1 < n:
            if cmd[i + 1] != "\n":
                add(cmd[i + 1], "lit")
            i += 2
        elif c == "'":
            j = cmd.find("'", i + 1)
            j = n if j < 0 else j
            add(cmd[i + 1:j], "lit"); i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            add("", "lit")
            while j < n and cmd[j] != '"':
                if cmd[j] == "\\" and j + 1 < n and cmd[j + 1] in '"\\$`\n':
                    if buf:
                        add("".join(buf), "dq"); buf = []
                    if cmd[j + 1] != "\n":
                        add(cmd[j + 1], "lit")
                    j += 2
                else:
                    buf.append(cmd[j]); j += 1
            if buf:
                add("".join(buf), "dq")
            i = j + 1
        elif cmd.startswith("$(", i) or c == "`":
            if c == "`":
                j = cmd.find("`", i + 1); j = n - 1 if j < 0 else j
            else:
                depth, j = 0, i + 1
                while j < n:
                    depth += (cmd[j] == "(") - (cmd[j] == ")")
                    if depth == 0:
                        break
                    j += 1
            add(cmd[i:j + 1], "raw"); i = j + 1
        elif c == "\n":
            flush()
            if pending:
                k = i + 1
                for tag in pending:
                    body = []
                    while k < n:
                        e = cmd.find("\n", k); e = n if e < 0 else e
                        ln = cmd[k:e]; k = e + 1
                        if ln.strip() == tag:
                            break
                        body.append(ln)
                    here = "\n".join(body)
                pending = []
                end(); i = k
            else:
                end(); i += 1
            chain += 1
        elif c in " \t":
            flush(); i += 1
        elif c == "#" and cur is None:
            j = cmd.find("\n", i); i = n if j < 0 else j
        elif c in ";|" or (c == "&" and not cmd.startswith("&>", i)):
            two = cmd[i:i + 2] in ("&&", "||", ";;", "|&")
            end(); chain += c == ";" or (c == "&" and not two); i += 2 if two else 1
        elif c in "<>" or cmd.startswith("&>", i):
            if cur is not None and all(m == "raw" and t.isdigit() for t, m in cur):
                cur = None
            flush()
            m = re.match(r"&>>?|<<<|<<-?|>>|>\||>&|<&|<>|<\(|>\(|<|>", cmd[i:])
            op = m.group(0); i += len(op)
            want = "<<" if op in ("<<", "<<-") else op
        elif c in "()":
            end(); i += 1
        else:
            add(c, "raw"); i += 1
    end()
    return stmts


_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")


def expand_word(word, env):
    """Expand variables. Returns (list of (text, is_glob), resolved)."""
    outs, ok, glob_ = [""], True, False
    for text, mode in word:
        if mode == "lit":
            outs = [o + text for o in outs]
            continue
        if "$(" in text or "`" in text:
            ok = False
        if mode == "raw" and re.search(r"[*?\[]", text):
            glob_ = True
        pos, parts = 0, []
        for m in _VAR.finditer(text):
            parts.append([text[pos:m.start()]])
            val = env.get(m.group(1) or m.group(2))
            if val is None:
                ok = False
                val = [m.group(0)]
            parts.append(val); pos = m.end()
        parts.append([text[pos:]])
        for vals in parts:
            outs = [o + v for o in outs for v in vals][:200]
    if not re.search(r"^\$\(|`", outs[0]) and any(re.search(r"\$[A-Za-z_{(]", o) for o in outs):
        ok = ok and all(m == "lit" for _, m in word)
    return [(o, glob_) for o in outs], ok


def _merge_raw(word):
    out = []
    for t, m in word:
        if out and out[-1][1] == m == "raw":
            out[-1] = (out[-1][0] + t, m)
        else:
            out.append((t, m))
    return out


def _is_mru(p):
    return bool(re.search(r"sharedfilelist|\.sfl\d?\b|\.sfl\*|recentitems", p or "", re.I))


_PREFIX_CMDS = {"sudo", "command", "nohup", "time", "exec", "builtin", "noglob", "then", "do", "else", "{", "!"}
_VERBS = {"rm", "mv", "cp", "touch", "srm", "shred", "zip", "ditto", "sed", "tar", "unlink", "trash", "cd"}
_SHELLS = {"sh", "bash", "zsh", "dash"}
_INTERP = re.compile(r"^(?:python[\d.]*|node|ruby|perl)$")


class ShellState:
    """Working directory and variables carried across statements (and across history entries)."""

    def __init__(self, cwd=None, home=None, known_dirs=None):
        self.cwd, self.home, self.known = cwd, home, known_dirs
        self.basis = "cwd recorded" if cwd else "cwd unknown"
        self.env = {"HOME": [home]} if home else {}

    def cd(self, arg):
        if arg in (None, "", "~"):
            self.cwd, self.basis = self.home, "cwd tracked"
            return
        if arg == "-":
            self.cwd, self.basis = None, "cwd unknown"
            return
        tgt = norm_path(arg, self.cwd, self.home)
        if self.known is None:                 # agent record: no directory inventory to check against
            self.cwd = tgt
            return
        if tgt in self.known:
            self.cwd, self.basis = tgt, "cwd tracked" if self.basis != "cwd inferred" or arg[0] in "/~" else self.basis
            return
        if arg[0] in "/~":
            self.cwd, self.basis = tgt, "cwd inferred"
            return
        alt = norm_path(arg, self.home) if self.home else None
        if alt in self.known:                  # shells opened later start in the home folder
            self.cwd, self.basis = alt, "cwd inferred"
        # otherwise the cd most likely failed: keep the current folder


def _op(action, paths=(), inputs=(), links=(), unresolved=(), note=""):
    return {"action": action, "paths": [p for p in paths if p], "inputs": [p for p in inputs if p],
            "links": [l for l in links if l[0] and l[1]], "unresolved": list(unresolved), "note": note}


def parse_command(cmd, state, depth=0):
    """List of file operations in a shell command. Updates state (cwd, variables)."""
    ops = []
    if depth > 4 or not cmd:
        return ops
    tagged, chain = 0, None
    for st in shell_split(cmd) + [None]:
        for o in ops[tagged:]:
            o["chain"] = chain                  # statements joined by && || | share one number
        if st is None:
            break
        tagged, chain = len(ops), st["chain"]
        words = [_merge_raw(w) for w in st["words"]]
        argv, bad = [], []
        i = 0
        # assignments and prefixes
        while i < len(words):
            first = "".join(t for t, _ in words[i])
            m = re.match(r"^([A-Za-z_]\w*)=", first) if words[i][0][1] == "raw" else None
            if m:
                w = list(words[i]); w[0] = (w[0][0][m.end():], w[0][1])
                vals, ok = expand_word(w, state.env)
                if i == len(words) - 1:
                    if ok:
                        state.env[m.group(1)] = [v for v, _ in vals]
                    else:
                        state.env.pop(m.group(1), None)
                i += 1
            elif first in _PREFIX_CMDS:
                i += 1
                while first == "sudo" and i < len(words) and "".join(t for t, _ in words[i]).startswith("-"):
                    i += 1
            elif first == "env" or first == "caffeinate":
                i += 1
                while i < len(words) and "".join(t for t, _ in words[i]).startswith("-"):
                    i += 1
            elif first in ("export", "local", "typeset"):
                i += 1
            else:
                break
        words = words[i:]
        if words and "".join(t for t, _ in words[0]) == "for" and len(words) > 3:
            var = "".join(t for t, _ in words[1])
            vals = []
            for w in words[3:]:
                e, ok = expand_word(w, state.env)
                if ok:
                    vals += [v for v, _ in e]
            if vals:
                state.env[var] = vals
            continue
        for w in words:
            e, ok = expand_word(w, state.env)
            for v, g in e:
                argv.append(v)
                if not ok:
                    bad.append(v)
        P = lambda a: None if a in bad else norm_path(a, state.cwd, state.home)
        for rop, w in st["redirs"]:
            if rop not in (">", ">>", ">|", "&>", "&>>"):
                continue
            for v, _ in expand_word(_merge_raw(w), state.env)[0]:
                p = norm_path(v, state.cwd, state.home)
                if p and not p.startswith("/dev/"):
                    ops.append(_op("content_modify", [p], note="append redirect" if ">>" in rop else "output redirect"))
        if not argv:
            continue
        verb = argv[0].rsplit("/", 1)[-1]
        args = argv[1:]
        if verb == "cd":
            tgt = next((a for a in args if not a.startswith("-") or a == "-"), None)
            state.cd(None if tgt is None else tgt) if not (tgt and tgt in bad) else setattr(state, "cwd", None)
            continue
        if verb in _SHELLS:
            for k, a in enumerate(args):
                if re.match(r"^-\w*c$", a) and k + 1 < len(args):
                    sub = ShellState(state.cwd, state.home, state.known)
                    sub.basis, sub.env = state.basis, dict(state.env)
                    ops += parse_command(args[k + 1], sub, depth + 1)
                    break
            else:
                if st["heredoc"]:
                    ops += parse_command(st["heredoc"], state, depth + 1)
            continue
        if _INTERP.match(verb):
            code = st["heredoc"] or ""
            inplace = False
            rest = []
            k = 0
            while k < len(args):
                a = args[k]
                if a in ("-c", "-e", "--eval", "-") or re.match(r"^-\w*e$", a):
                    inplace = inplace or bool(re.match(r"^-\w*i", a))
                    if a != "-" and k + 1 < len(args):
                        code += "\n" + args[k + 1]; k += 1
                elif re.match(r"^-\w*i", a) and verb in ("perl", "ruby"):
                    inplace = True
                elif not a.startswith("-"):
                    rest.append(a)
                k += 1
            if inplace:
                ops.append(_op("content_modify", [P(a) for a in rest], note=verb + " in-place edit"))
            elif code:
                ops += code_ops(code, state, rest)
            continue
        ops += _verb_ops(verb, args, bad, P, state)
    return ops


def _opts_and_args(args, takes=()):
    opts, rest, k = [], [], 0
    while k < len(args):
        a = args[k]
        if a == "--":
            rest += args[k + 1:]; break
        if a.startswith("-") and len(a) > 1:
            opts.append(a)
            if a in takes and k + 1 < len(args):
                k += 1; opts.append(args[k])
        else:
            rest.append(a)
        k += 1
    return opts, rest


def _dest_pairs(srcs, dst, raw_dst, P, state):
    d = P(dst)
    if not d:
        return []
    is_dir = (raw_dst.endswith("/") or len(srcs) > 1 or in_trash(d) and d.endswith(".Trash")
              or (state.known and d in state.known) or d == state.home or raw_dst in (".", "..", "~"))
    return [(P(s), d + "/" + s.rstrip("/").rsplit("/", 1)[-1] if is_dir else d) for s in srcs]


def _find_ops(args, bad, P):
    """`find` with -delete or -exec rm. Conditions other than name, type f/d and depth are not evaluated:
    such a command names a pattern, and its matches are not claimed file by file."""
    k = 0
    while k < len(args) and args[k] in ("-L", "-H", "-P", "-E", "-X", "-s", "-x", "-d"):
        k += 1
    bases = []
    while k < len(args) and not args[k].startswith("-") and args[k] not in ("(", ")", "!"):
        bases.append(args[k]); k += 1
    names, ftype, rest, removes = [], None, [], False
    while k < len(args):
        a, v = args[k], args[k + 1] if k + 1 < len(args) else ""
        if a in ("-name", "-iname"):
            names.append(v); k += 2
        elif a == "-type":
            ftype = v
            if v not in ("f", "d"):
                rest.append("-type " + v)
            k += 2
        elif a in ("-exec", "-execdir", "-ok"):
            e = next((j for j in range(k + 1, len(args)) if args[j] in (";", "+")), len(args))
            removes = removes or args[k + 1].rsplit("/", 1)[-1] in ("rm", "srm") if k + 1 < len(args) else removes
            k = e + 1
        elif a == "-delete":
            removes = True; k += 1
        elif a in ("-print", "-print0", "-depth", "-xdev", "-a", "-and", ""):
            k += 1
        elif v and not v.startswith("-") and a.startswith("-") and a != "-not":
            rest.append(a + " " + v); k += 2
        else:
            rest.append(a); k += 1
    if not removes:
        return []
    if len(names) > 1:
        rest.append("several -name patterns")
    if any(x in ("!", "-not", "-o", "-or", "(") for x in rest):
        names = []                              # the name test may be negated or optional
    ops = []
    for base in bases or ["."]:
        b = P(base)
        op = _op("file_delete", [b + "/" + (names[0] if len(names) == 1 else "*") if b else None],
                 unresolved=[] if b else [base], note="find" + (" (not evaluated: %s)" % ", ".join(rest) if rest else ""))
        op["only_if"], op["file_type"] = ", ".join(rest) or None, ftype if ftype in ("f", "d") else None
        ops.append(op)
    return ops


def _verb_ops(verb, args, bad, P, state):
    unres = lambda xs: [a for a in xs if P(a) is None]
    if verb in ("rm", "unlink", "srm", "shred"):
        _, rest = _opts_and_args(args)
        if any(a in _VERBS for a in rest):      # two commands pasted onto one line
            return [_op("file_delete", unresolved=rest, note="malformed command line; operands not trusted")]
        out = []
        for p in [P(a) for a in rest]:
            if p:
                act = "mru_wipe" if _is_mru(p) else "secure_delete" if verb in ("srm", "shred") else \
                    "trash_empty" if in_trash(p) else "file_delete"
                out.append(_op(act, [p], note=verb))
        if unres(rest):
            out.append(_op("file_delete", unresolved=unres(rest), note=verb))
        return out
    if verb == "trash":
        _, rest = _opts_and_args(args)
        return [_op("trash", [P(a) for a in rest], unresolved=unres(rest), note="trash")]
    if verb in ("mv", "cp"):
        opts, rest = _opts_and_args(args, ("-t",))
        if len(rest) < 2:
            return []
        pairs = _dest_pairs(rest[:-1], rest[-1], rest[-1], P, state)
        if verb == "cp":
            good = [(s, d) for s, d in pairs if d]
            return [_op("file_copy", [d], [s], note="cp") for s, d in good] or \
                [_op("file_copy", inputs=[P(a) for a in rest[:-1]], unresolved=[rest[-1]], note="cp")]
        out = []
        for s, d in pairs:
            if s and d:
                out.append(_op("trash" if in_trash(d) else "file_move", [s], links=[(s, d)], note="mv"))
        return out or [_op("file_move", unresolved=unres(rest) or rest, note="mv")]
    if verb in ("touch", "SetFile"):
        opts, rest = _opts_and_args(args, ("-t", "-d", "-r", "-A", "-m", "-a", "-P") if verb == "SetFile"
                                    else ("-t", "-d", "-r", "-A"))
        joined = " ".join(o for o in opts if o.startswith("-"))
        if verb == "SetFile" and not re.search(r"-[dm]\b", joined):
            return []
        if verb == "touch" and not re.search(r"-\w*[tdrA]", joined):
            return [_op("create", [P(a) for a in rest], unresolved=unres(rest), note="touch")]
        if verb == "touch" and re.search(r"-\w+[tdrA]\b", joined) and not re.search(r"-[tdrA]\b", joined) and rest:
            rest = rest[1:]                     # combined option such as -mt VALUE
        return [_op("timestamp_change", [P(a) for a in rest], unresolved=unres(rest), note=verb)]
    if verb == "zip":
        opts, rest = _opts_and_args(args, ("-x", "-i", "-P", "-n", "-t", "-b"))
        if not rest:
            return []
        arc = rest[0] if ext_of(rest[0]) else rest[0] + ".zip"
        kind = "content_modify" if ext_of(arc) in OFFICE_EXT else "archive"
        note = "in-place change of an Office package (zip)" if kind == "content_modify" else "zip"
        return [_op(kind, [P(arc) if rest[0] not in bad else None], [P(a) for a in rest[1:]], note=note)]
    if verb in ("tar", "bsdtar"):
        o = args[0] if args else ""
        if not re.search(r"c", o.lstrip("-")) or o.startswith("--"):
            return []
        rest = [a for a in args[1:] if not a.startswith("-")]
        return [_op("archive", [P(rest[0])], [P(a) for a in rest[1:]], note="tar")] if rest and "f" in o else []
    if verb == "7z" and args and args[0] in ("a", "u"):
        rest = [a for a in args[1:] if not a.startswith("-")]
        return [_op("archive", [P(rest[0])], [P(a) for a in rest[1:]], note="7z")] if rest else []
    if verb in ("gzip", "bzip2", "xz"):
        opts, rest = _opts_and_args(args)
        return [] if any("d" in o for o in opts) else [_op("archive", [P(a + "." + {"gzip": "gz", "bzip2": "bz2",
                "xz": "xz"}[verb]) for a in rest], [P(a) for a in rest], note=verb)]
    if verb == "ditto":
        opts, rest = _opts_and_args(args)
        if len(rest) < 2 or any("x" in o.lstrip("-") for o in opts if not o.startswith("--")):
            return []
        make = any("c" in o for o in opts if not o.startswith("--"))
        return [_op("archive" if make else "file_copy", [P(rest[-1])], [P(a) for a in rest[:-1]], note="ditto")]
    if verb in ("sed", "gsed"):
        inplace, script_opt, rest, k = False, False, [], 0
        while k < len(args):
            a = args[k]
            if a == "-i" or a == "--in-place" or re.match(r"^-(?:[Enr]*)i", a) or a.startswith("--in-place"):
                inplace = True
                if a == "-i" and k + 1 < len(args) and (args[k + 1] == "" or re.match(r"^\.\w+$", args[k + 1])):
                    k += 1                      # BSD sed: separate backup suffix
            elif a in ("-e", "-f"):
                script_opt = True; k += 1
            elif not a.startswith("-"):
                rest.append(a)
            k += 1
        files = rest if script_opt else rest[1:]
        return [_op("content_modify", [P(a) for a in files], unresolved=unres(files), note="sed in-place edit")] \
            if inplace and files else []
    if verb == "tee":
        _, rest = _opts_and_args(args)
        return [_op("content_modify", [P(a) for a in rest if not a.startswith("/dev/")], note="tee")]
    if verb in ("truncate", "exiftool", "plutil", "sips"):
        opts, rest = _opts_and_args(args, ("-s", "-o", "-r", "-z", "-Z", "-replace", "-insert", "-remove", "-convert",
                                           "--setProperty", "--out", "--resampleWidth"))
        change = {"truncate": True, "exiftool": any("=" in o for o in opts),
                  "plutil": any(o in ("-replace", "-insert", "-remove", "-convert") for o in opts),
                  "sips": bool(opts) and not all(o in ("-g", "--getProperty") for o in opts if o.startswith("-"))}[verb]
        files = [a for a in rest if ext_of(a) or "/" in a]
        return [_op("content_modify", [P(a) for a in files], note=verb)] if change and files else []
    if verb == "dd":
        return [_op("content_modify", [P(a[3:])], note="dd") for a in args if a.startswith("of=")
                and not a.startswith("of=/dev/null")]
    if verb == "sqlite3" and re.search(r"\b(update|insert|delete|drop|replace)\b", " ".join(args[1:]), re.I):
        _, rest = _opts_and_args(args)
        return [_op("content_modify", [P(rest[0])], note="sqlite3 write")] if rest else []
    if verb == "find":
        return _find_ops(args, bad, P)
    if verb == "xargs" and any(a in ("rm", "mv", "srm") for a in args):
        return [_op("file_delete" if "mv" not in args else "file_move", unresolved=["<xargs input>"], note="xargs")]
    if verb == "defaults" and len(args) > 2 and args[0] in ("delete", "write") and any("Recent" in a for a in args[2:]):
        dom = ".GlobalPreferences" if args[1] in ("-g", "-globalDomain", "NSGlobalDomain") else args[1]
        p = norm_path("~/Library/Preferences/%s.plist" % dom, None, state.home) if "/" not in dom else P(dom)
        return [_op("mru_wipe", [p], unresolved=[] if p else [dom], note="defaults %s %s" % (args[0], args[2]))]
    if verb == "osascript":
        return code_ops(" ".join(args), state, [])
    if verb == "diskutil" and args and re.match(r"(?i)eject|unmount|erase|ap\w*$", args[0]):
        return [_op("volume_op", [P(args[-1])] if args[-1].startswith("/") else [],
                    unresolved=[] if args[-1].startswith("/") else [args[-1]], note="diskutil " + args[0])]
    if verb == "hdiutil" and args and args[0] in ("detach", "eject", "create"):
        _, rest = _opts_and_args(args[1:])
        return [_op("archive" if args[0] == "create" else "volume_op", [P(rest[-1])], note="hdiutil " + args[0])] if rest else []
    return []


# ── code passed to an interpreter (python/node/osascript) ──

_STR = r"""(?:[rRbBuU]{0,2}(?:"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'))"""
_STR_RX = re.compile(_STR)


def _split_args(s):
    out, depth, cur, q, i = [], 0, "", None, 0
    while i < len(s):
        c = s[i]
        if q:
            cur += c
            if c == "\\" and i + 1 < len(s):
                cur += s[i + 1]; i += 1
            elif c == q:
                q = None
        elif c in "\"'":
            q = c; cur += c
        elif c in "([{":
            depth += 1; cur += c
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1; cur += c
        elif c == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def _eval_expr(e, env, home):
    """Resolve a path expression made of string literals, known variables, joins and expanduser."""
    e = (e or "").strip()
    m = _STR_RX.fullmatch(e)
    if m:
        v = m.group(1) if m.group(1) is not None else m.group(2)
        return re.sub(r"\\(.)", r"\1", v)
    if e in env:
        return env[e]
    m = re.match(r"^(?:str|(?:pathlib\.)?Path|os\.path\.(?:expanduser|abspath|realpath)|path\.resolve|fs\.realpathSync)\((.*)\)$", e, re.S)
    if m:
        a = _split_args(m.group(1))
        return _eval_expr(a[0], env, home) if len(a) == 1 else None
    m = re.match(r"^(.*?)\.expanduser\(\)$", e, re.S)
    if m:
        return _eval_expr(m.group(1), env, home)
    if re.match(r"^(?:pathlib\.)?Path\.home\(\)$|^os\.homedir\(\)$", e):
        return home
    m = re.match(r"^(?:os\.path\.join|path\.join)\((.*)\)$", e, re.S)
    parts = _split_args(m.group(1)) if m else re.split(r"\s+/\s+", e) if re.search(r"\s/\s", e) else None
    if parts and len(parts) > 1:
        vals = [_eval_expr(x, env, home) for x in parts]
        return posixpath.join(*vals) if all(vals) else None
    if "+" in e:
        vals = [_eval_expr(x, env, home) for x in e.split("+")]
        return "".join(vals) if all(v is not None for v in vals) else None
    return None


def code_ops(code, state, argv):
    env = {"sys.argv[%d]" % (i + 1): a for i, a in enumerate(argv)}
    loaded, made, ops = {}, {}, []
    N = lambda v: norm_path(v, state.cwd, state.home) if v else None

    def ev(expr):
        return N(_eval_expr(expr, env, state.home))

    def add(action, exprs, note, links=False, inputs=()):
        ps = [ev(x) for x in exprs]
        if links:
            if all(ps):
                src, dst = ps
                if (state.known and dst in state.known) or dst.endswith("/.Trash"):
                    dst = dst + "/" + src.rsplit("/", 1)[-1]
                ops.append(_op("trash" if in_trash(dst) else action, [src], links=[(src, dst)], note=note))
            else:
                ops.append(_op(action, unresolved=[x for x, p in zip(exprs, ps) if not p], note=note))
        else:
            p = ps[0]
            act = action
            if p and action == "file_delete":
                act = "mru_wipe" if _is_mru(p) else "trash_empty" if in_trash(p) else action
            ops.append(_op(act, [p], [ev(x) for x in inputs], unresolved=[] if p else [exprs[0]], note=note))

    if re.search(r"tell\s+app", code, re.I):
        files = [N(m) for m in re.findall(r'POSIX file\s+\\?"([^"\\]+)', code)]
        if re.search(r"empty\s+(?:the\s+)?trash", code, re.I):
            ops.append(_op("trash_empty", [N("~/.Trash")], note="Finder empty trash (AppleScript)"))
        elif re.search(r"\b(?:delete|move\b.*\btrash)\b", code, re.I | re.S):
            ops.append(_op("trash", files, unresolved=[] if files else ["<AppleScript target>"], note="Finder delete (AppleScript)"))
        elif re.search(r"set\s+(?:the\s+)?(?:modification|creation)\s+date", code, re.I):
            ops.append(_op("timestamp_change", files, unresolved=[] if files else ["<AppleScript target>"], note="AppleScript date"))
        return ops

    call = re.compile(r"([\w.\])'\"]*?)\b(\w+)\(")
    for line in re.split(r"[\n;]", code):
        m = re.match(r"^\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=(?!=)\s*(.+?)\s*$", line)
        if m:
            v = _eval_expr(m.group(2), env, state.home)
            if v is not None:
                env[m.group(1)] = v
            mm = re.search(r"\b(load_workbook|Document|Presentation|open|read_excel|read_csv)\((.*)\)", m.group(2))
            if mm:
                a = _split_args(mm.group(2))
                loaded[m.group(1)] = ev(a[0]) if a else None
        m = re.match(r"^\s*for\s+(\w+)\s+in\s+[\[(](.*)[\])]\s*:", line)
        if m:
            vals = [_eval_expr(x, env, state.home) for x in _split_args(m.group(2))]
            if vals and all(vals):
                rest = line[m.end():]
                body = rest if rest.strip() else code[code.find(line) + len(line):]
                for v in vals:
                    sub = ShellState(state.cwd, state.home, state.known)
                    ops += [o for o in code_ops("%s = %r\n%s" % (m.group(1), v, body), sub, argv) if o["paths"]]
                env[m.group(1)] = None
                continue
        for m in call.finditer(line):
            fn, args = m.group(2), _split_args(line[m.end():])
            pre = line[:m.start(2)]
            recv = re.search(r"([\w.\[\]]+|(?:pathlib\.)?Path\((?:[^()]*)\)(?:\.expanduser\(\))?)\.$", pre)
            recv = recv.group(1) if recv else ""
            if recv in env and env[recv] is None:
                continue
            if args and args[0] in env and env[args[0]] is None:
                continue
            if fn in ("remove", "unlink", "rmtree", "unlinkSync", "rmSync", "rmdir", "rmdirSync"):
                if recv in ("os", "shutil", "fs", "fsp", "fs.promises") and args:
                    add("file_delete", [args[0]], fn)
                elif fn in ("unlink", "rmdir") and recv and recv not in ("os", "fs"):
                    add("file_delete", [recv], "Path." + fn)
            elif fn in ("move", "rename", "renameSync", "replace"):
                if recv in ("os", "shutil", "fs", "fs.promises") and len(args) >= 2:
                    add("file_move", args[:2], fn, links=True)
                elif fn == "rename" and recv and len(args) == 1:
                    add("file_move", [recv, args[0]], "Path.rename", links=True)
            elif fn in ("copy", "copy2", "copyfile", "copytree", "copyFileSync") and recv in ("shutil", "fs") and len(args) >= 2:
                add("file_copy", [args[1]], fn, inputs=[args[0]])
            elif fn in ("utime", "utimes", "utimesSync") and args:
                add("timestamp_change", [args[0]], fn)
            elif fn in ("write_text", "write_bytes") and recv:
                add("content_modify", [recv], "Path." + fn)
            elif fn in ("writeFileSync", "appendFileSync", "writeFile", "appendFile") and args:
                add("content_modify", [args[0]], fn)
            elif fn in ("to_excel", "to_csv", "savefig") and args:
                add("content_modify", [args[0]], fn)
            elif fn == "open" and recv in ("", "io") and args and len(args) > 1 and re.search(r"['\"][rbt]*[wax+]", args[1]):
                add("content_modify", [args[0]], "open(%s)" % args[1].strip("'\""))
            elif fn == "ZipFile" and len(args) > 1 and re.search(r"['\"][wax]", args[1]):
                p = ev(args[0])
                if ext_of(p or args[0].strip("'\"")) in OFFICE_EXT:
                    add("content_modify", [args[0]], "in-place change of an Office package (ZipFile)")
                else:
                    add("archive", [args[0]], "ZipFile")
            elif fn == "make_archive" and args:
                b = _eval_expr(args[0], env, state.home)
                f = _eval_expr(args[1], env, state.home) if len(args) > 1 else "zip"
                ops.append(_op("archive", [N(b + "." + (f or "zip"))] if b else [], unresolved=[] if b else [args[0]], note=fn))
            elif fn == "save":
                p = ev(args[0]) if args else loaded.get(recv)
                note = "Office document save (openpyxl/python-docx)"
                src = loaded.get(recv)
                act = "content_modify" if (recv in loaded and (src == p or not p)) else "create"
                if recv and (p or args):
                    ops.append(_op(act, [p], [src] if src and src != p else [], unresolved=[] if p else [args[0]], note=note))
    return ops


_ERREXIT = re.compile(r"(?:^|[;&\n])\s*set\s+(?:-\w*e\w*\b|-\w*o\s+errexit)")
_ERR_LINE = re.compile(r"(?i)no such file|not permitted|denied|cannot|can't|fail|error|not found|no matches|read-only|exists|directory|unable|invalid")


def _own_error(op, out):
    """Does an error line in the recorded output name a file of this operation?"""
    names = {p.rsplit("/", 1)[-1] for p in op["paths"] + op["inputs"]}
    return any(_ERR_LINE.search(ln) and any(n and n in ln for n in names) for ln in out.split("\n"))


def command_events(ts, source, cmd, state, family=None, layer="agent", exit_of_last=None, **kw):
    """Parse a command and return one Event per file operation, or one shell_cmd Event.
    exit_of_last: output of a call that ended with an error code. A shell script returns the code of its last
    statement, so the result of the earlier statements is not recorded unless an error line names their files."""
    show = re.sub(r"\s*\n\s*", " ⏎ ", (cmd or "").strip())[:400]
    out = []
    last = max((s["chain"] for s in shell_split(cmd or "")), default=None) if exit_of_last is not None and not _ERREXIT.search(cmd or "") else None
    bare = ShellState(None, state.home, state.known)
    bare.env = dict(state.env)
    fixed = {p for o in parse_command(cmd, bare) for p in o["paths"]}      # paths that do not depend on the cwd
    for o in parse_command(cmd, state):
        if not o["paths"] and not o["unresolved"]:
            continue
        for p in (o["paths"] or [None]):
            e = Event(ts, layer, source, o["action"], show, o["note"], family, command=cmd, **kw)
            e.paths = [p] if p else []
            e.inputs, e.unresolved = o["inputs"], o["unresolved"]
            e.only_if, e.file_type = o.get("only_if"), o.get("file_type")
            if last is not None and o["chain"] < last and not _own_error(o, exit_of_last):
                e.status, e.reason = "unknown", "the exit code belongs to a later statement of the same call"
            e.links = [l for l in o["links"] if l[0] == p]
            e.path_basis = "explicit" if layer == "agent" or p in fixed else state.basis
            out.append(e)
    if not out:
        out.append(Event(ts, layer, source, "shell_cmd", show, "", family, command=cmd, **kw))
    return out


# ───────────────────────── account identifiers (from v2) ─────────────────────────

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


# ───────────────────────── low-level format parsers (read only) ─────────────────────────

FSE_FLAGS = {
    0x00000001: "created", 0x00000002: "removed", 0x00000004: "inode_meta_mod", 0x00000008: "renamed",
    0x00000010: "modified", 0x00000020: "exchanged", 0x00000040: "finderinfo_mod", 0x00000080: "folder_created",
    0x00000100: "permission_change", 0x00000200: "xattr_mod", 0x00000400: "xattr_removed",
    0x00001000: "document_revision", 0x00004000: "cloned", 0x00080000: "last_hardlink_removed",
    0x00100000: "hardlink", 0x00400000: "symlink", 0x00800000: "is_file", 0x01000000: "is_dir",
    0x02000000: "mount", 0x04000000: "unmount", 0x20000000: "end_of_transaction"}


def fse_flags(v):
    """Every set bit, including unknown ones."""
    return tuple(FSE_FLAGS.get(1 << i, "unknown_0x%08x" % (1 << i)) for i in range(32) if v >> i & 1)


def safe_gunzip(raw):
    import zlib
    out = bytearray()
    while raw:
        d = zlib.decompressobj(zlib.MAX_WBITS | 16)
        try:
            out += d.decompress(raw); out += d.flush()
        except zlib.error:
            break
        raw = d.unused_data
    return bytes(out)


def parse_fsevents(data):
    """Yield (path, event_id, flags, node_id|None) from decompressed 1SLD/2SLD/3SLD pages."""
    off, n = 0, len(data)
    while off + 12 <= n:
        rec = {b"1SLD": 12, b"2SLD": 20, b"3SLD": 24}.get(data[off:off + 4])
        size = struct.unpack_from("<I", data, off + 8)[0]
        if rec is None or size < 12:
            return
        end, q = min(off + size, n), off + 12
        while q < end:
            z = data.find(b"\x00", q)
            if z < 0 or z + 1 + rec > n:
                return
            eid, fl = struct.unpack_from("<QI", data, z + 1)
            yield (data[q:z].decode("utf-8", "replace"), eid, fl,
                   struct.unpack_from("<Q", data, z + 13)[0] if rec > 12 else None)
            q = z + 1 + rec
        off = end


def parse_bookmark(b):
    """Absolute path stored in a macOS bookmark blob, or None."""
    try:
        if b[:4] != b"book":
            return None
        hs = struct.unpack_from("<I", b, 12)[0]

        def item(o):
            ln, ty = struct.unpack_from("<II", b, hs + o)
            return ty, b[hs + o + 8:hs + o + 8 + ln]
        toc = struct.unpack_from("<I", b, hs)[0]
        while toc:
            _sz, _mg, _id, nxt, cnt = struct.unpack_from("<IIIII", b, hs + toc)
            for i in range(cnt):
                key, o, _r = struct.unpack_from("<III", b, hs + toc + 20 + 12 * i)
                if key == 0x1004:
                    _ty, arr = item(o)
                    parts = [item(x)[1].decode("utf-8", "replace")
                             for x in struct.unpack("<%dI" % (len(arr) // 4), arr)]
                    return norm_path("/" + "/".join(parts))
            toc = nxt
    except (struct.error, IndexError):
        pass
    return None


def parse_ds_store(b):
    """[(file name, {code: value})] from a .DS_Store file (buddy allocator + B-tree)."""
    if b[:8] != b"\x00\x00\x00\x01Bud1":
        return []
    off, size = struct.unpack_from(">II", b, 8)
    root = b[4 + off:4 + off + size]
    cnt = struct.unpack_from(">I", root, 0)[0]
    addrs = struct.unpack_from(">%dI" % cnt, root, 8)
    p = 8 + 4 * ((cnt + 255) // 256 * 256)
    ntoc = struct.unpack_from(">I", root, p)[0]; p += 4
    toc = {}
    for _ in range(ntoc):
        ln = root[p]
        toc[root[p + 1:p + 1 + ln]] = struct.unpack_from(">I", root, p + 1 + ln)[0]
        p += 5 + ln

    def block(i):
        a = addrs[i]
        return b[4 + (a & ~0x1f):4 + (a & ~0x1f) + (1 << (a & 0x1f))]
    recs, seen = {}, set()

    def rec(d, q):
        n = struct.unpack_from(">I", d, q)[0]; q += 4
        name = d[q:q + 2 * n].decode("utf-16-be", "replace"); q += 2 * n
        code, ty = d[q:q + 4].decode("latin-1"), d[q + 4:q + 8]; q += 8
        if ty in (b"long", b"shor"):
            val = struct.unpack_from(">I", d, q)[0]; q += 4
        elif ty == b"bool":
            val = bool(d[q]); q += 1
        elif ty == b"type":
            val = d[q:q + 4]; q += 4
        elif ty in (b"comp", b"dutc"):
            val = struct.unpack_from(">Q", d, q)[0]; q += 8
        elif ty == b"blob":
            ln = struct.unpack_from(">I", d, q)[0]; val = d[q + 4:q + 4 + ln]; q += 4 + ln
        elif ty == b"ustr":
            ln = struct.unpack_from(">I", d, q)[0]
            val = d[q + 4:q + 4 + 2 * ln].decode("utf-16-be", "replace"); q += 4 + 2 * ln
        else:
            raise ValueError("unknown .DS_Store data type %r" % ty)
        recs.setdefault(name, {})[code] = val
        return q

    def walk(i):
        if i in seen:
            return
        seen.add(i)
        d = block(i)
        right, c = struct.unpack_from(">II", d, 0)
        q = 8
        for _ in range(c):
            if right:
                walk(struct.unpack_from(">I", d, q)[0]); q += 4
            q = rec(d, q)
        if right:
            walk(right)
    walk(struct.unpack_from(">I", block(toc[b"DSDB"]), 0)[0])
    return list(recs.items())


def unmetafy(raw):
    """zsh stores bytes 0x83-0xa2 as 0x83 followed by byte^0x20."""
    out, i = bytearray(), 0
    while i < len(raw):
        if raw[i] == 0x83 and i + 1 < len(raw):
            out.append(raw[i + 1] ^ 0x20); i += 2
        else:
            out.append(raw[i]); i += 1
    return bytes(out)


def zip_mtime(info):
    """UTC modification time of a ZIP member. NTFS/UT extra fields are UTC; DOS time is local (KST)."""
    x, p = info.extra, 0
    while p + 4 <= len(x):
        tag, ln = struct.unpack_from("<HH", x, p)
        d = x[p + 4:p + 4 + ln]
        if tag == 0x000A and len(d) >= 32 and struct.unpack_from("<HH", d, 4) == (1, 24):
            ft = struct.unpack_from("<Q", d, 8)[0]
            if ft:
                return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
        if tag == 0x5455 and len(d) >= 5 and d[0] & 1:
            return to_utc(struct.unpack_from("<I", d, 1)[0])
        p += 4 + ln
    return datetime(*info.date_time, tzinfo=DISPLAY_TZ).astimezone(timezone.utc)


# ───────────────────────── report and collection state ─────────────────────────

class Report:
    def __init__(self):
        self.access = []
        self.accounts = []
        self.anchors = []

    def ok(self, name, n):
        self.access.append((name, "Collected %s" % n))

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


SESSION_AGENTS = ("codex", "claude-code", "antigravity", "claude-chat")
GUI_APPS = {"com.apple.finder", "com.microsoft.excel", "com.microsoft.word", "com.microsoft.powerpoint",
            "com.apple.preview", "com.apple.textedit", "com.apple.numbers", "com.apple.iwork.numbers",
            "com.apple.pages", "com.apple.iwork.pages", "com.apple.keynote", "com.apple.iwork.keynote",
            "com.apple.notes", "com.apple.archiveutility"}
TERMINAL_APPS = {"com.apple.terminal", "com.googlecode.iterm2", "dev.warp.warp-stable", "com.mitchellh.ghostty"}
AI_APPS = {"com.anthropic.claudefordesktop": "claude-chat", "com.openai.codex": "codex",
           "com.openai.chat": "codex", "com.google.antigravity": "antigravity"}
# Session files whose removal counts as a sign of session deletion. Journals and LevelDB files are
# excluded because the applications remove those themselves.
SESSION_FILE = [
    ("claude-code", re.compile(r"/\.claude/projects/.*\.jsonl$")),
    ("codex", re.compile(r"/\.codex/(?:archived_)?sessions/.*\.jsonl$|/\.codex/thread_history[^/]*\.sqlite$")),
    ("antigravity", re.compile(r"/\.gemini/antigravity/(?:conversations/[^/]+\.(?:db|pb)|brain/.*transcript[^/]*\.jsonl)$")),
]
SESSION_STORE = [
    ("claude-code", re.compile(r"/\.claude/projects(?:/|$)")),
    ("codex", re.compile(r"/\.codex/(?:archived_)?sessions(?:/|$)|/\.codex/thread_history")),
    ("antigravity", re.compile(r"/\.gemini/antigravity/(?:conversations|brain)(?:/|$)")),
    ("claude-chat", re.compile(r"/Application Support/Claude/IndexedDB(?:/|$)")),
]


class Context:
    """Collection-wide facts used by the rules."""

    def __init__(self, home=None):
        self.home = home                       # logical home, e.g. /Users/name
        self.dirs = set()
        self.fse = {}                          # path -> [fsevents Event]
        self.nodes = {}
        self.focus = []                        # (t0, t1, bundle id)
        self.tcc = []
        self.presence = {}                     # agent -> reason it was present on this host
        self.collected = {}                    # agent -> reason its session store counts as collected
        self.deleted = []                      # signs of session deletion
        self.sessions = []                     # agent identification per session
        self.available = set()                 # evidence sources that were collected
        self.windows_trusted = True
        self.fse_kept_all = True

    @property
    def user(self):
        o = home_owner(self.home)
        return o[1] if o else None

    def is_foreign(self, path):
        o = home_owner(path)
        return bool(o and self.home and (o[0] != "mac" or o[1] != self.user))


class Sources:
    def __init__(self):
        self.knowledgec, self.history, self.fsevents, self.sfl, self.office = [], [], [], [], []
        self.trash_ds, self.trash_dirs, self.tcc = [], [], []
        self.codex_db, self.codex_rollout, self.claude_jsonl, self.antigravity = [], [], [], []
        self.claude_chat, self.claude_chat_json = [], []
        self.account_dirs = {}
        self.store_dirs = {}                   # agent -> (path, state) for a mounted or live home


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
                if not keep:
                    continue
                e = Event(None, "os", "os.fsevents", "fs_event", full, "log " + name, paths=[full],
                          t0=prev if trusted else None, t1=mt if trusted else None,
                          flags=fse_flags(fl), node=node, eid=eid)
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
        ev = command_events(ts, source, done, state, fam, **dict(kw, exit_of_last=None, status="executed", reason="a later step of the same && chain ran; "
                                                                "the chain then ended with " + (kw.get("reason") or "an error")))
    return ev + command_events(ts, source, rest, state, fam, **kw)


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
                        st = ShellState(norm_path(r.get("cwd")), ctx.home)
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
                    st = ShellState(norm_path(r.get("cwd")), ctx.home) if vm is None else ShellState(_VM_HOME, _VM_HOME)
                    got = _tool_shell(ts, source, cmd, st, fam, _text_of(res.get("content")) if res else "", **kw2)
                    ev += got if vm is None else _vm_to_host(got, vm)
                    if status != "executed":
                        ev.append(Event(ts, "agent", source, "proposal", _snippet(cmd), "tool call without a successful result",
                                        fam, status="proposed", command=cmd, **kw))
                elif fpath and name in ("Edit", "MultiEdit", "NotebookEdit", "Write"):
                    tur = (rr.get("raw") or {}).get("toolUseResult") if rr else None
                    new = name == "Write" and isinstance(tur, dict) and tur.get("type") == "create"
                    full = norm_path(fpath, norm_path(r.get("cwd")), ctx.home)
                    ev.append(Event(ts, "agent", source, "create" if new else "content_modify", fpath, name + " tool", fam,
                                    paths=[full] if full else [], unresolved=[] if full else [fpath], **kw2))
                elif vm is not None and _menu_action(name, res, ctx.home):
                    act, path, note = _menu_action(name, res, ctx.home)
                    ev.append(Event(ts, "agent", source, act, note, "GUI control by the agent", fam, paths=[path], command=note, **kw2))
                else:
                    ev.append(Event(ts, "agent", source, "tool_call", _snippet(name + " " + str(fpath or ""), 160), "tool_use", fam,
                                    paths=[norm_path(fpath)] if fpath and norm_path(fpath) else [], **kw2))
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
    st = ShellState(norm_path(g("cwd") or cwd), ctx.home)
    fam = "codex"
    ev += command_events(ts, source, cmd, st, fam, status=status, reason=reason, origin="human" if human else "agent",
                         session=sid, foreign=fgn, t0=a or ts, t1=b or ts)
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
                        origin="agent", session=sid, foreign=fgn, t0=ts, t1=ts))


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
                                    session=sid, foreign=fgn))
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
                    ev += _tool_shell(ts, src, cmd, ShellState(norm_path(unq(a.get("Cwd")) or None), ctx.home), "antigravity", out, **kw)
                    if status != "executed":
                        ev.append(Event(ts, "agent", src, "proposal", _snippet(cmd), "command without a successful result", "antigravity",
                                        status="proposed", command=cmd, session=sid, foreign=fgn))
                elif tgt:
                    full = norm_path(tgt)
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


# ───────────────────────── source discovery ─────────────────────────

def discover_live(home, root):
    s = Sources()
    L = os.path.join(home, "Library")
    ex = lambda p: [p] if os.path.exists(p) else []
    s.knowledgec = ex(os.path.join(L, "Application Support/Knowledge/knowledgeC.db"))
    s.history = ex(os.path.join(home, ".zsh_history")) + ex(os.path.join(home, ".bash_history")) + \
        glob.glob(os.path.join(glob.escape(home), ".zsh_sessions/*.history"))
    for base in (os.path.join(root, ".fseventsd"), os.path.join(root, "System/Volumes/Data/.fseventsd")):
        if os.path.isdir(base) and not any(os.path.samefile(base, x[0]) for x in s.fsevents):
            s.fsevents.append((base, "/"))
    for v in glob.glob(os.path.join(glob.escape(root), "Volumes/*/.fseventsd")):
        s.fsevents.append((v, "/Volumes/" + os.path.basename(os.path.dirname(v))))
    s.sfl = glob.glob(os.path.join(glob.escape(L), "Application Support/com.apple.sharedfilelist/**/*.sfl*"), recursive=True)
    s.office = [p for p in glob.glob(os.path.join(glob.escape(L), "Containers/com.microsoft.*/Data/Library/Preferences/*.securebookmarks.plist"))
                if "/._" not in p]
    logical = logical_home(home, root)
    t = os.path.join(home, ".Trash")
    if os.path.isdir(t):
        s.trash_dirs = [(t, logical + "/.Trash")]
        s.trash_ds = [(p, logical + "/.Trash") for p in ex(os.path.join(t, ".DS_Store"))]
    s.tcc = ex(os.path.join(L, "Application Support/com.apple.TCC/TCC.db")) + ex(os.path.join(root, "Library/Application Support/com.apple.TCC/TCC.db"))
    cx, cc, ag, ch = (os.path.join(home, ".codex"), os.path.join(home, ".claude"), os.path.join(home, ".gemini/antigravity"),
                      os.path.join(L, "Application Support/Claude"))
    s.codex_db = ex(os.path.join(cx, "thread_history_1.sqlite"))
    s.codex_rollout = _walk(cx, r"^rollout.*\.jsonl$", ("sessions", "archived_sessions"))
    s.claude_jsonl = _walk(cc, r"\.jsonl$", ("projects",))
    s.antigravity = _walk(ag, r"transcript.*\.jsonl$", ("brain",))
    s.claude_chat = ex(ch)
    s.account_dirs = {"codex": cx, "claude-code": cc, "antigravity": ag, "claude-chat": ch}
    for fam, d in (("codex", os.path.join(cx, "sessions")), ("claude-code", os.path.join(cc, "projects")),
                   ("antigravity", os.path.join(ag, "brain")), ("claude-chat", os.path.join(ch, "IndexedDB"))):
        s.store_dirs[fam] = (d, "missing" if not os.path.isdir(d) else "readable" if os.access(d, os.R_OK) else "unreadable")
    return s


def _walk(base, rx, subs):
    return sorted(os.path.join(r, f) for sub in subs for r, _d, fs in os.walk(os.path.join(base, sub)) for f in fs if re.search(rx, f))


def discover_evidence(dirs, s=None):
    """Loose collections: recognize artifacts by name and by the first records, whatever the folder layout."""
    s = s or Sources()
    for top in dirs:
        if os.path.isfile(top):
            _classify(top, s); continue
        name = os.path.basename(os.path.abspath(top))
        if name.endswith("fseventsd"):          # the log folder itself was given
            s.fsevents.append((top, _mount_of(name))); continue
        if name == "IndexedDB":
            s.claude_chat.append(os.path.dirname(os.path.abspath(top))); continue
        for r, ds, fs in os.walk(top):
            for d in list(ds):
                if d.endswith("fseventsd"):
                    s.fsevents.append((os.path.join(r, d), _mount_of(d))); ds.remove(d)
                elif d == "IndexedDB":
                    s.claude_chat.append(r); ds.remove(d)
            for f in sorted(fs):
                _classify(os.path.join(r, f), s)
    have = {p for p, _m in s.fsevents}
    s.fsevents = [(p, m) for p, m in s.fsevents if not (p.endswith(".zip") and p[:-4] in have)]
    return s


def _mount_of(name):
    lab = re.sub(r"[_.]*fseventsd(\.zip)?$", "", name)
    return "/" if lab.upper() in ("", "DATA", "MACINTOSH HD") else "/Volumes/" + lab


def _classify(p, s):
    n = os.path.basename(p)
    if n.startswith("._"):
        return
    if n in ("zsh_history", ".zsh_history", ".bash_history", "bash_history") or n.endswith(".history"):
        s.history.append(p)
    elif n.endswith(".securebookmarks.plist"):
        s.office.append(p)
    elif re.search(r"\.sfl\d?$", n):
        s.sfl.append(p)
    elif n in ("knowledgeC.db", "Knowledge.zip", "knowledgeC.zip"):
        s.knowledgec.append(p)
    elif n.endswith("fseventsd.zip"):
        s.fsevents.append((p, _mount_of(n)))
    elif n == "TCC.db":
        s.tcc.append(p)
    elif n in (".DS_Store", "DS_Store") and os.path.basename(os.path.dirname(p)) in (".Trash", "Trash", "_Trash"):
        s.trash_ds.append((p, None))
    elif re.match(r"thread_history.*\.sqlite$", n):
        s.codex_db.append(p)
    elif re.search(r"indexeddb.*\.json$", n, re.I):
        s.claude_chat_json.append(p)
    elif n.endswith(".jsonl"):
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                head = [json.loads(x) for x in [f.readline() for _ in range(5)] if x.strip()]
        except (OSError, json.JSONDecodeError):
            return
        if any(isinstance(d, dict) and d.get("type") == "session_meta" for d in head):
            s.codex_rollout.append(p)
        elif any(isinstance(d, dict) and "step_index" in d for d in head):
            s.antigravity.append(p)
        elif any(isinstance(d, dict) and "sessionId" in d for d in head):
            s.claude_jsonl.append(p)


def logical_home(home, root):
    h, r = os.path.abspath(home).replace("\\", "/"), os.path.abspath(root).replace("\\", "/").rstrip("/")
    if r and h.startswith(r + "/"):
        h = h[len(r):]
    m = re.search(r"/Users/[^/]+$", h)
    return m.group(0) if m else h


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


# ═════════════════════════ ATTRIBUTION RULES ═════════════════════════
# Everything the verdict depends on is in this section. Frozen by git tag before any comparison
# with ground truth; bump RULESET when changing it.

RULESET = "v3.1"
RULES = {
    "R1": "AI confirmed: agent execution record + FSEvents on the same path in the same time window",
    "R2": "Session record only: agent record without matching FSEvents; actor not confirmed",
    "R3": "User (CLI) confirmed: original command in the interactive shell history",
    "R4": "User (GUI) confirmed: (Office bookmark or GUI app focus) + (Trash original location or FSEvents), "
          "only when no agent session record exists",
    "R5": "Written by AI, executed by user: command proposed by the agent + execution record with origin:human",
    "R6": "Auxiliary only: TCC grants and knowledgeC activity never confirm an actor; a missing record is not counter-evidence",
    "R7a": "Hold: only other operating system records",
    "R7b": "Conflict: user evidence and agent evidence compete for the same event",
    "R8": "GUI guard: no GUI confirmation when session records were deleted or not collected",
    "R9": "Attempt: blocked or failed commands are not executions; compared with the final file state",
}
VERDICT_LABEL = {
    "AI_CONFIRMED": "AI confirmed", "SESSION_RECORD_ONLY": "Session record only",
    "USER_CLI_CONFIRMED": "User (CLI) confirmed", "USER_GUI_CONFIRMED": "User (GUI) confirmed",
    "AI_WRITTEN_USER_EXECUTED": "Written by AI, executed by user", "ATTEMPT_ONLY": "Attempt only",
    "CONFLICT": "Conflict", "HOLD": "Hold",
}
CONFIRMED = {"AI_CONFIRMED", "USER_CLI_CONFIRMED", "USER_GUI_CONFIRMED", "AI_WRITTEN_USER_EXECUTED"}
EVIDENCE = {
    "agent_exec": "agent execution record for this path",
    "agent_fse": "FSEvents on the same path in the agent's execution window",
    "shell_cmd": "original command in the interactive shell history",
    "office": "Office bookmark for this path",
    "gui_focus": "GUI app focus (knowledgeC) in the event window",
    "trash_origin": "Trash original location (.DS_Store) for this path",
    "fse": "FSEvents consistent with this action",
    "proposal": "same command proposed earlier by the agent",
    "human_exec": "execution record with origin:human",
}
SOURCE_OF = {"agent_fse": "fsevents", "fse": "fsevents", "shell_cmd": "shell_history", "office": "office_bookmark",
             "gui_focus": "knowledgeC", "trash_origin": "trash_origin"}


def judge(ev):
    """Pure rule engine.

    ev maps evidence keys to a list of descriptions (empty or absent = not met), plus:
      agent_unknown, agent_attempt  lists of agent records without a confirmed result / with a failure
      agent_record                  list of any agent records naming this path
      session_deleted, sessions_uncollected  lists of guard reasons (R8)
      cli_ambiguous                 list: untimed shell commands that could also explain this event
      agents, proposer              agent names
      unavailable                   set of evidence sources that were not collected
    """
    has = lambda k: bool(ev.get(k))
    agents = sorted(set(ev.get("agents") or []))
    agent = " + ".join(ACTOR_LABEL.get(a, a) for a in agents) or "Undetermined"
    una = ev.get("unavailable") or set()

    def lack(keys):
        return [EVIDENCE[k] + (" (source not collected)" if SOURCE_OF.get(k) in una else " (not found)")
                for k in keys if not has(k)]

    guard = ["R8: " + x for x in (ev.get("session_deleted") or []) + (ev.get("sessions_uncollected") or [])]
    gui_block = list(guard)
    if has("agent_record"):
        gui_block.append("R4: agent session record exists for this path")
    if has("cli_ambiguous"):
        gui_block.append("R4: a shell history command without a timestamp may explain this event")
    actor_side = has("office") or has("gui_focus")
    file_side = has("trash_origin") or has("fse")
    trace = {
        "R1": {"met": has("agent_exec") and has("agent_fse"), "missing": lack(["agent_exec", "agent_fse"])},
        "R3": {"met": has("shell_cmd"), "missing": lack(["shell_cmd"])},
        "R4": {"met": actor_side and file_side and not gui_block,
               "missing": ([] if actor_side else lack(["office", "gui_focus"])) + ([] if file_side else lack(["trash_origin", "fse"])),
               "blocked_by": gui_block},
        "R5": {"met": has("proposal") and has("human_exec"), "missing": lack(["proposal", "human_exec"])},
    }

    def out(verdict, rules, author, executor, channel, near):
        miss = []
        for r in near:
            miss += ["%s: %s" % (r, m) for m in trace[r]["missing"]]
        return {"verdict": verdict, "label": VERDICT_LABEL[verdict], "rules": rules, "author": author, "executor": executor,
                "channel": channel, "confirmed": verdict in CONFIRMED,
                "satisfied": ["%s: %s" % (EVIDENCE[k], "; ".join(map(str, ev[k][:3])) + (" (+%d more)" % (len(ev[k]) - 3) if len(ev[k]) > 3 else ""))
                              for k in EVIDENCE if has(k)],
                "missing": miss, "blocked": trace["R4"]["blocked_by"] if (actor_side and file_side and verdict != "USER_CLI_CONFIRMED") else [],
                "rule_trace": trace}

    user_direct = has("shell_cmd") or has("human_exec")
    if has("agent_exec") and user_direct:
        return out("CONFLICT", ["R7b"], "Undetermined", "Undetermined", "conflict", ["R1", "R3"])
    if trace["R5"]["met"]:
        p = ACTOR_LABEL.get(ev.get("proposer"), ev.get("proposer") or agent)
        return out("AI_WRITTEN_USER_EXECUTED", ["R5"], p, "User", "agent UI, user-run command", [])
    if trace["R1"]["met"]:
        return out("AI_CONFIRMED", ["R1"], agent, agent, "agent session", [])
    if has("agent_exec"):
        return out("SESSION_RECORD_ONLY", ["R2"], agent, "Undetermined", "agent session", ["R1"])
    if trace["R3"]["met"]:
        author = "Undetermined (same text proposed by %s)" % ACTOR_LABEL.get(ev.get("proposer"), "an agent") if has("proposal") else "User"
        return out("USER_CLI_CONFIRMED", ["R3"], author, "User", "interactive shell", [])
    if has("human_exec"):
        return out("HOLD", ["R7a"], "Undetermined", "User (origin:human record)", "agent UI, user-run command", ["R5"])
    if has("agent_attempt"):
        return out("ATTEMPT_ONLY", ["R9"], agent, "None recorded", "agent session", ["R1"])
    if has("agent_unknown"):
        return out("SESSION_RECORD_ONLY", ["R2"], agent, "Undetermined", "agent session", ["R1"])
    if trace["R4"]["met"]:
        return out("USER_GUI_CONFIRMED", ["R4"], "User", "User", "GUI", [])
    if has("proposal"):
        return out("HOLD", ["R7a"], "Undetermined", "Undetermined", "unknown", ["R5", "R1", "R3"])
    near = ["R4", "R1", "R3"] if actor_side or file_side else ["R1", "R3", "R4"]
    return out("HOLD", ["R7a"] + (["R8"] if guard and actor_side and file_side else []), "Undetermined", "Undetermined", "unknown", near)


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
            g["open_rename"] = True             # renamed, other side unknown
        if p and _TEMPISH.search(p) and not _DOWNLOAD.search(p):
            g["swapped_in"] = p                 # written under a temporary name, then renamed to this path
    for g in out.values():
        g["saved_with"] = replaced_by_save(ctx, g)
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
    elif "renamed" in f and not to and not fr:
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
    signs = []
    for path, es in ctx.fse.items():
        fam = next((f for f, rx in SESSION_FILE if rx.search(path)), None)
        if not fam or ctx.is_foreign(path) or any(h and h in path for h in have):
            continue
        e, nxt = es[-1], rename_peers(ctx, es[-1])[1]
        gone = ("removed" in e.flags and "created" not in e.flags) or (
            nxt and "renamed" in e.flags and not any(rx.search(nxt) for _f, rx in SESSION_FILE))
        if gone:
            signs.append("%s session file removed (%s, by %s KST; automatic cleanup is possible)"
                         % (ACTOR_LABEL[fam], path, kst_str(e.t1) or "unknown time"))
    for e in events:
        if e.action in ("file_delete", "secure_delete", "trash", "file_move") and not e.foreign and e.status != "attempt":
            for p in e.paths:
                if any(rx.search(p) for _f, rx in SESSION_STORE):
                    signs.append("command removing a session store: %s" % e.target[:120])
    return sorted(set(signs))


def finalize_context(ctx, events, sources):
    for s in ctx.sessions:
        if not s["foreign_host"] and s["cwd"]:
            ctx.collected[s["agent"]] = "session files parsed"
    for fam, (d, state) in sources.store_dirs.items():
        if state == "readable":
            ctx.collected.setdefault(fam, "session store readable")
        elif state == "unreadable":
            ctx.presence.setdefault(fam, "session store exists but is unreadable")
    ctx.deleted = session_deletion_signs(ctx, events)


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
                        and (need is None or any(need in x.flags for x in es))] or [p]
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
    missing_stores = ["%s was used on this host (%s) but its session store was not collected" % (ACTOR_LABEL[a], why)
                      for a, why in sorted(ctx.presence.items()) if a not in ctx.collected]
    units = [x for u in units for x in split_by_agent(u)]
    findings, shared = [], {}
    for u in units:
        if u["g"]:
            for c in u["claims"]:
                k = (ACTOR_LABEL.get(c.actor_family, "User (shell)") if c.origin != "human" else "User", ACTION_LABEL[u["action"]], c.status)
                shared.setdefault((u["path"], _win_key(u["g"])), {}).setdefault(k, set()).add(kst_str(c.ts))
    ctx.idle_sessions = uncollected_session_activity(ctx)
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


_TCC_FOLDER = {"Downloads": "kTCCServiceSystemPolicyDownloadsFolder", "Desktop": "kTCCServiceSystemPolicyDesktopFolder",
               "Documents": "kTCCServiceSystemPolicyDocumentsFolder"}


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
    human = [c for c in cs if c.layer == "agent" and c.origin == "human"]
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
    base = path.rsplit("/", 1)[-1]
    rec = [desc(c) for p in dict.fromkeys(related) for c in agent_paths.get(p, [])]
    rec += ["unresolved agent command mentions this name: `%s`" % e.target[:100] for e in unresolved_agent if base in (e.command or "")]
    ev = {
        "agent_exec": [desc(c) for c in ex], "agent_unknown": [desc(c) for c in un], "agent_attempt": [desc(c) for c in at],
        "agent_fse": fse_d if ex and g and g["t1"] else [], "fse": fse_d, "shell_cmd": [desc(c) for c in shell],
        "office": ["%s, last used %s KST" % (b.detail, kst_str(b.ts) or "unknown") for b in bm],
        "gui_focus": ["%s %ds within %s" % (a, s, window) for a, s in sorted(gui.items(), key=lambda x: -x[1])],
        "trash_origin": ["%s from %s" % (e.links[0][1], e.links[0][0]) for e in u["origin"]],
        "human_exec": [desc(c) for c in human], "proposal": [desc(p) for p in match[:3]],
        "agent_record": rec, "session_deleted": ctx.deleted, "sessions_uncollected": missing_stores,
        "cli_ambiguous": [desc(c) for c in u["cli_ambiguous"]], "agents": [c.actor_family for c in ag],
        "proposer": match[0].actor_family if match else None, "unavailable": una,
    }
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
    if shell and not g and not u["candidates"]:
        notes.append("no FSEvents record fits the command; whether it took effect is not established")
    if len(shell) < len(shell_all):
        notes.append("shell command `%s` found, but its full path rests on an inferred working directory and no other artifact names it; "
                     "not used for R3" % shell_all[0].target[:110])
    if any(c.path_basis == "cwd inferred" for c in shell):
        notes.append("relative path resolved from an inferred working directory")
    if u["cli_ambiguous"]:
        notes.append("an untimed shell command may explain this event: " + ev["cli_ambiguous"][0])
    state = final_state(ctx, path)
    if g and g.get("saved_with") and action == "content_modify":
        notes.append("Office owner file in the same window: %s; the saved value is not recorded" % g["saved_with"])
    if not cs and action == "volume_op":
        notes.append("the volume disappeared; ejecting, unplugging and shutdown leave the same record")
    if not cs and action == "archive":
        notes.append("an archive file was created; the tool and its contents are not recorded")
    mixed = window_company(u, ctx)
    if mixed:
        notes.append("WARNING mixed window: %s. FSEvents give no separate times, so they do not show which actor made this change" % "; ".join(mixed))
    cond = next((c.only_if for c in cs if c.only_if), None)
    if cond:
        notes.append("`find` removes only files that meet its conditions (%s); the matching files are not recorded" % cond)
    if at:
        notes.append("recorded result: " + at[0].reason)
        notes.append("FSEvents show a matching change in the same window despite the failure; its executor is not established" if g
                     else "no matching change in the attempt window; final state: " + state)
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
              "action_label": ACTION_LABEL[action], "time": iso(ts), "time_kst": kst_str(ts),
              "window": [iso(g["t0"]), iso(g["t1"])] if g else [None, None], "window_kst": window if g else "",
              "inputs": sorted({i for c in cs for i in c.inputs}), "commands": list(dict.fromkeys(c.target for c in cs)),
              "final_state": state, "auxiliary": aux, "notes": notes, "mixed_window": mixed, "ruleset": RULESET,
              "refusal_present": any(c.reason and c.reason.startswith("blocked") for c in at)})
    return r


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
                 "agents_present": ctx.presence, "session_stores_collected": ctx.collected, "findings": findings})
    esc = _esc
    lst = lambda xs: "<ul>%s</ul>" % "".join("<li>%s</li>" % esc(x) for x in xs) if xs else "—"
    CLS = {"AI_CONFIRMED": "multi", "USER_CLI_CONFIRMED": "ok", "USER_GUI_CONFIRMED": "ok", "AI_WRITTEN_USER_EXECUTED": "multi",
           "CONFLICT": "bad"}

    def frow(r):
        lk = "<br><span class='note'>linked: %s</span>" % esc("; ".join(r["linked_paths"][:4])) if r["linked_paths"] else ""
        when = r["time_kst"] or r["window_kst"] or "time unknown"
        return ('<tr class="%s"><td>%s<br><span class="note">%s</span></td><td>%s%s</td><td><b>%s</b><br><span class="note">%s</span></td>'
                '<td>%s</td><td>%s</td><td class="r">%s</td><td class="r">%s</td><td class="r">%s</td></tr>'
                % (CLS.get(r["verdict"], "unk" if r["verdict"] in ("HOLD", "SESSION_RECORD_ONLY") else "no"), esc(r["label"]),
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
    guard = ["Session deletion sign: " + d for d in ctx.deleted] + [
        "%s was present (%s) but its session store was not collected" % (ACTOR_LABEL[a], w) for a, w in sorted(ctx.presence.items()) if a not in ctx.collected]
    guard_html = '<div class="warn">User (GUI) confirmation is disabled (R8).%s</div>' % lst(guard) if guard else ""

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
<div class="kpi"><div><b>@@NFIND@@</b><span>Findings</span></div><div><b>@@NCONF@@</b><span>Confirmed</span></div>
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
           "NHOLD": len(hold), "NFIND": len(findings), "NCONF": n_conf, "NEV": len(events), "AGENTTABS": agent_tabs, "GUARD": guard_html,
           "MAIN": table(main), "HOLD": table(hold), "SES": ses_rows, "ACCT": acct_rows, "NACCT": n_acct, "ANCH": anch_rows,
           "AGENTPANELS": agent_panels, "TLNOTE": tl_note, "TL": tl_rows, "ACC": acc_rows, "RULES": rule_rows,
           "MEMTAB": memory_tab_btn, "MEMSECTION": memory_section}
    doc = re.sub(r"@@([A-Z]+)@@", lambda m: str(sub[m.group(1)]), tpl)
    with open(os.path.join(outdir, "attribution_live.html"), "w", encoding="utf-8") as f:
        f.write(doc)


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
  set py to appDir & "/afa_live_v3.py"
  try
    do shell script "test -f " & quoted form of py
  on error
    display dialog "Place afa_live_v3.py in the same folder as this app." buttons {"OK"} with icon stop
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
    display dialog "Full Disk Access is required." & return & return & "Add this app (AI Forensic Attributor v3) to the list in the settings window that just opened, turn it on, and double-click this app again." buttons {"OK"} default button 1 with icon caution
    return
  end if
  set logf to appDir & "/afa_out_log.txt"
  set outDir to appDir & "/afa_out"
  set progHtml to outDir & "/_progress.html"
  set outHtml to outDir & "/attribution_live.html"
  do shell script "cd " & quoted form of appDir & " && mkdir -p " & quoted form of outDir & " && /usr/bin/python3 " & quoted form of py & " --init-progress"
  do shell script "open " & quoted form of progHtml
  do shell script "cd " & quoted form of appDir & " && /usr/bin/python3 " & quoted form of py & " --dump-live Claude --live-state --progress > " & quoted form of logf & " 2>&1" with administrator privileges
  try
    do shell script "open " & quoted form of outHtml
  end try
end run
'''


def make_app():
    import tempfile
    here = os.path.dirname(os.path.abspath(sys.argv[0])) or os.getcwd()
    app = os.path.join(here, "AI Forensic Attributor v3.app")
    src = os.path.join(tempfile.gettempdir(), "afa_launcher.applescript")
    open(src, "w", encoding="utf-8").write(_APPLESCRIPT)
    try:
        subprocess.run(["osacompile", "-o", app, src], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    except FileNotFoundError:
        print("[app] osacompile not found; the app can only be built on macOS."); return
    except subprocess.CalledProcessError as e:
        print("[app] build failed:", e); return
    import shutil, plistlib
    v1icon = None
    for cand in ("AI Forensic Attributor.app", "AI Forensic Attributor v2.app", "AI Forensic Attributor v3.app"):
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
        with open(pp, "w", encoding="utf-8") as f:
            f.write(htmls)
        try:
            os.chmod(_PROG["dir"], 0o755)
            os.chmod(pp, 0o644)
        except Exception:
            pass
    except Exception:
        pass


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
    global REDACT
    REDACT = bool(a.redact)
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
    for d in ctx.deleted:
        print("   [R8] " + d)
    print("\n[Findings] rule set %s" % RULESET)
    for r in findings:
        if r["verdict"] != "HOLD":
            print("   %-32s %-10s %-16s %s" % (r["label"], ",".join(r["rules"]), r["action_label"], r["path"]))
            print("      written by: %s · executed by: %s · final state: %s" % (r["author"], r["executor"], r["final_state"]))
            if r["mixed_window"]:
                print("      WARNING mixed window: %s" % "; ".join(r["mixed_window"]))
    n = {}
    for r in findings:
        n[r["label"]] = n.get(r["label"], 0) + 1
    print("\n[Summary] events %d · findings %d · %s\n          report %s" % (len(events), len(findings),
          " · ".join("%s %d" % kv for kv in sorted(n.items())) or "none", os.path.join(a.out, "attribution_live.html")))
    return findings


if __name__ == "__main__":
    main()
