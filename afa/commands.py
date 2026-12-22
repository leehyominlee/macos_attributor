"""Shell command and embedded script parsing: which paths a command acts on."""
from __future__ import annotations
import posixpath, re

from .config import OFFICE_EXT, ext_of
from .paths import Event, in_trash, norm_path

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


def _is_remote(a):
    """host:path, remote:path or scheme://... as used by rsync, scp and rclone."""
    return bool(re.match(r"(?!file:)[A-Za-z][\w+.-]*://|[^/:]+:", a))


def _transfer_ops(verb, args, P, state):
    """rsync, scp, rclone and install: local copies, downloads and copies sent to another host."""
    drop = to_file = False
    if verb == "rclone":
        sub_cmd = next((a for a in args if not a.startswith("-")), "")
        if sub_cmd not in ("copy", "copyto", "sync", "move", "moveto"):
            return []
        args = list(args); args.remove(sub_cmd)
        opts, rest = _opts_and_args(args, ("--config", "--include", "--exclude", "--filter", "--filter-from", "--files-from",
                                           "--transfers", "--checkers", "--bwlimit", "--log-file", "--log-level", "--max-age", "--min-age"))
        drop, to_file = sub_cmd.startswith("move"), sub_cmd.endswith("to")
    elif verb == "rsync":
        opts, rest = _opts_and_args(args, ("-e", "--rsh", "-f", "--filter", "--exclude", "--exclude-from", "--include", "--include-from",
                                           "--files-from", "--rsync-path", "--log-file", "--password-file", "--port", "--bwlimit",
                                           "--backup-dir", "--suffix", "--temp-dir", "-T", "--partial-dir", "--timeout", "-B", "-M"))
        drop = "--remove-source-files" in opts
    elif verb == "scp":
        opts, rest = _opts_and_args(args, ("-i", "-P", "-o", "-F", "-c", "-l", "-S", "-J", "-D", "-X"))
    else:
        opts, rest = _opts_and_args(args, ("-m", "-o", "-g", "-f", "-B", "-S", "-t"))
        if any(re.match(r"-\w*d", o) for o in opts):
            return []                           # install -d only creates folders
    if verb in ("rsync", "rclone") and any(o == "--dry-run" or re.match(r"-[A-Za-z]*n", o) for o in opts):
        return []
    if len(rest) < 2:
        return []
    srcs, dst, out = rest[:-1], rest[-1], []
    local = [s for s in srcs if not _is_remote(s)]
    if _is_remote(dst):
        out += [_op("upload", [P(s)], unresolved=[] if P(s) else [s], note="%s to another host" % verb) for s in local]
    else:
        for s in srcs:
            name = s.split(":", 1)[1] if _is_remote(s) else s
            if verb == "rclone":                # the destination is a folder, except for copyto and moveto
                d = P(dst)
                if d and not to_file and ext_of(name):
                    d += "/" + name.rsplit("/", 1)[-1]
            elif verb == "rsync" and s.endswith("/"):
                d = P(dst)                      # the contents of the folder go into the destination
            else:
                raw = dst if len(srcs) == 1 else dst.rstrip("/") + "/"
                d = next((d for _, d in _dest_pairs([name], raw, raw, P, state)), None)
            out.append(_op("file_copy", [d], [P(s)] if s in local else [s], unresolved=[] if d else [dst], note=verb))
    if drop:
        out += [_op("file_delete", [P(s)], unresolved=[] if P(s) else [s], note="%s removes the source after the transfer" % verb) for s in local]
    return out


def _curl_uploads(args, P):
    """Files that curl sends: -T FILE, -F name=@FILE, -d @FILE and their long forms."""
    files, k = [], 0
    while k < len(args):
        a, v = args[k], args[k + 1] if k + 1 < len(args) else ""
        if a.startswith("--") and "=" in a:
            a, v = a.split("=", 1)
        elif re.match(r"-[TFd].", a):
            a, v = a[:2], a[2:]
        elif a in ("-T", "--upload-file", "-F", "--form", "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii"):
            k += 1
        if a in ("-T", "--upload-file"):
            files.append(v)
        elif a in ("-F", "--form"):
            m = re.match(r"[^=]*=[@<]\"?([^;\"]+)", v)
            files += [m.group(1)] if m else []
        elif a in ("-d", "--data", "--data-binary", "--data-ascii") and v.startswith("@"):
            files.append(v[1:])
        k += 1
    return [_op("upload", [P(f)], unresolved=[] if P(f) else [f], note="curl upload") for f in files if f and f != "-"]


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
    if verb in ("rsync", "scp", "rclone", "install"):
        return _transfer_ops(verb, args, P, state)
    if verb == "curl":
        return _curl_uploads(args, P)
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
