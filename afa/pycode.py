"""Reads Python code that an agent ran: which files it acts on. The code is parsed, never executed."""
from __future__ import annotations
import ast, posixpath, re, shlex

from .config import ARCHIVE_EXT, OFFICE_EXT, ext_of
from .paths import in_trash, is_glob, norm_path

_UNKNOWN_WORD = '"$__unknown__"'               # stands for a value that the code text does not give
_OPENERS = {"openpyxl.load_workbook", "docx.Document", "pptx.Presentation", "PIL.Image.open", "pandas.read_excel", "pandas.read_csv"}
_SAVERS = {"to_excel", "to_csv", "to_json", "to_parquet", "savefig"}
_RUNNERS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
_PASS_ON = {"str", "os.fspath", "list", "tuple", "sorted", "set", "reversed", "iter", "os.path.expanduser", "os.path.normpath", "tqdm.tqdm"}


class CodeValue:
    """A value that is not a string or a list. kind: file, zip, doc, glob, temp, enum, walk, or
    folder: a path whose folder is known but not its name."""

    def __init__(self, kind, path=None, mode="r"):
        self.kind, self.path, self.mode = kind, path, mode


class _Return(Exception):
    pass


class _TooLong(Exception):
    pass


def _text_of_node(n):
    try:
        return ast.unparse(n)[:80]
    except Exception:
        return "expression"


def _stops_with_error(body):
    """The branch ends the script with an error, so it did not run when the script finished."""
    s = body[-1] if body else None
    if isinstance(s, ast.Raise):
        return True
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and re.fullmatch(r"(?:sys\.)?exit|quit|os\._exit", _text_of_node(s.value.func)):
        a = s.value.args
        return bool(a) and not (isinstance(a[0], ast.Constant) and a[0].value in (0, None))
    return False


def _leaves(body):
    return bool(body) and (isinstance(body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break)) or _stops_with_error(body))


def _assigned(body):
    return {n.id for s in body for n in ast.walk(s) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}


class PyReader:
    """Follows the statements of a script with the values that its text gives. A value that depends on input, on the
    content of a file or on a number that is counted stays unknown, and a path built from it is reported as unresolved.

    acts: dicts in the order of the code. action None means that the file is only read; "shell" means a command line."""

    def __init__(self, cwd, home, argv=(), known=None):
        self.cwd, self.home, self.known = cwd, home, known or set()
        self.argv, self.env, self.names = ["<script>"] + list(argv), {"__name__": "__main__"}, {}
        self.funcs, self.methods, self.acts, self.stops = {}, {}, [], []
        self.conds, self.dirs, self.depth, self.steps, self.top = [], set(), 0, 0, (0, 0, True)

    def read(self, code):
        """Raises SyntaxError when the text is not Python for this interpreter."""
        tree = ast.parse(code)
        try:
            for s in tree.body:
                self.top = (s.lineno, s.end_lineno, isinstance(s, (ast.Expr, ast.Assign)))
                self.stmt(s)
        except (_TooLong, _Return, RecursionError):
            pass
        return self.acts

    # ── results ──

    def full(self, v):
        return norm_path(v, self.cwd, self.home) if isinstance(v, str) and v else None

    def act(self, action, value, node, note, inputs=(), to=None, temp=False):
        p = self.full(value)
        only = " and ".join(self.conds) if p and is_glob(p) and self.conds else None
        self.acts.append({"action": action, "path": p, "expr": _text_of_node(node), "note": note, "inputs": [x for x in map(self.full, inputs) if x],
                          "to": self.full(to), "only_if": only, "cond": bool(self.conds), "top": self.top, "temp": temp})
        if len(self.acts) > 500:
            raise _TooLong()

    def shell(self, line, cwd=None):
        self.acts.append({"action": "shell", "line": line, "cwd": self.full(cwd) if cwd else self.cwd, "cond": bool(self.conds), "top": self.top})

    # ── statements ──

    def block(self, body):
        for s in body:
            self.stmt(s)

    def branch(self, body, why):
        """Runs statements that may not have run. Returns the variables afterwards, or None when the branch leaves."""
        before, acts = dict(self.env), len(self.acts)
        self.conds.append(why)
        try:
            self.block(body)
            after = None if _leaves(body) else self.env
        except _Return:
            after = None
        finally:
            self.conds.pop()
        if _stops_with_error(body):
            del self.acts[acts:]
        self.env = before
        return after

    def same(self, vs):
        """One value for several possible ones: the value if they agree, else the folder that they share."""
        if all(v is vs[0] or (isinstance(v, str) and isinstance(vs[0], str) and v == vs[0]) for v in vs):
            return vs[0]
        d = {v.path if isinstance(v, CodeValue) and v.kind == "folder" else posixpath.dirname(v) if isinstance(v, str) else None for v in vs}
        return CodeValue("folder", d.pop()) if len(d) == 1 and all(d) else None

    def merge(self, envs):
        envs = [e for e in envs if e is not None]
        if envs:
            self.env = {k: self.same([e.get(k) for e in envs]) for k in set().union(*envs)}

    def stmt(self, s):
        self.steps += 1
        if self.steps > 20000:
            raise _TooLong()
        if isinstance(s, ast.Import):
            for a in s.names:
                self.names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(s, ast.ImportFrom):
            for a in s.names:
                self.names[a.asname or a.name] = "%s.%s" % (s.module, a.name)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.funcs[s.name] = s
        elif isinstance(s, ast.ClassDef):
            self.methods.update({f.name: f for f in s.body if isinstance(f, ast.FunctionDef)})
        elif isinstance(s, ast.Assign):
            v = self.ev(s.value)
            for t in s.targets:
                self.bind(t, v)
        elif isinstance(s, ast.AnnAssign):
            self.bind(s.target, self.ev(s.value) if s.value else None)
        elif isinstance(s, ast.AugAssign):
            a, b = self.ev(s.target), self.ev(s.value)
            self.bind(s.target, a + b if isinstance(s.op, ast.Add) and isinstance(a, str) and isinstance(b, str) else None)
        elif isinstance(s, ast.If):
            t = self.ev(s.test)
            if isinstance(t, bool):
                self.block(s.body if t else s.orelse)
            else:
                why = _text_of_node(s.test)
                self.merge([self.branch(s.body, why), self.branch(s.orelse, "not (%s)" % why) if s.orelse else self.env])
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.loop(s.target, self.ev(s.iter), lambda: self.block(s.body), s.body)
            self.block(s.orelse)
        elif isinstance(s, ast.While):
            self.ev(s.test)
            self.loop(None, None, lambda: self.block(s.body), s.body)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for i in s.items:
                v = self.ev(i.context_expr)
                if i.optional_vars is not None:
                    self.bind(i.optional_vars, v)
            self.block(s.body)
        elif isinstance(s, ast.Try) or type(s).__name__ == "TryStar":
            self.block(s.body)
            self.merge([self.env] + [self.branch(h.body, "after an error") for h in s.handlers])
            self.block(s.orelse); self.block(s.finalbody)
        elif isinstance(s, ast.Return):
            self.result = self.ev(s.value) if s.value else None
            if not self.conds[self.base:]:
                raise _Return()
            self.maybe = True                   # returned under a condition: the result is not certain
        elif isinstance(s, ast.Raise):
            self.stop(s, s.exc.args if isinstance(s.exc, ast.Call) else [])
        elif isinstance(s, ast.Expr):
            self.ev(s.value)
        elif isinstance(s, ast.Assert):
            self.ev(s.test)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    self.env.pop(t.id, None)

    base, result, maybe = 0, None, False

    def stop(self, node, args):
        """Keeps the fixed text that the script prints when it gives up, to find it in the recorded output."""
        if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str) and len(args[0].value.strip()) > 7:
            self.stops.append((args[0].value.strip(), self.top))

    def bind(self, t, v):
        if isinstance(t, ast.Name):
            self.env[t.id] = v
        elif isinstance(t, (ast.Tuple, ast.List)):
            vs = list(v) if isinstance(v, (list, tuple)) and len(v) == len(t.elts) else [None] * len(t.elts)
            for x, y in zip(t.elts, vs):
                self.bind(x.value if isinstance(x, ast.Starred) else x, None if isinstance(x, ast.Starred) else y)
        elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
            self.env[t.value.id] = None         # one element changed

    def loop(self, target, values, run, body):
        names = _assigned(body)
        if isinstance(values, (list, tuple)) and len(values) <= 200 and target is not None:
            for v in values:
                self.bind(target, v)
                run()
            return
        for n in names:                         # unknown number of rounds: nothing counted in the loop is known
            self.env[n] = None
        if target is not None:
            item = values.path if isinstance(values, CodeValue) and values.kind == "glob" else None
            if isinstance(values, CodeValue) and values.kind == "enum":
                item = [None, values.path.path if isinstance(values.path, CodeValue) and values.path.kind == "glob" else None]
            if isinstance(values, CodeValue) and values.kind == "walk":
                item = [values.path, CodeValue("glob", "*"), CodeValue("glob", "*")]
            self.bind(target, item)
        run()
        for n in names:
            self.env[n] = None

    # ── expressions ──

    def dotted(self, n):
        """Full name of a module member (os.path.join), or None for anything that starts with a variable."""
        if isinstance(n, ast.Name):
            return None if n.id in self.env else self.names.get(n.id, n.id)
        if isinstance(n, ast.Attribute):
            b = self.dotted(n.value)
            return b + "." + n.attr if b else None
        return None

    def ev(self, n):
        self.steps += 1
        if self.steps > 20000:
            raise _TooLong()
        if n is None:
            return None
        if isinstance(n, ast.Constant):
            return n.value if isinstance(n.value, (str, int)) and not isinstance(n.value, bool) else None
        if isinstance(n, ast.Name):
            return self.env.get(n.id)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            out = []
            for e in n.elts:
                v = self.ev(e.value if isinstance(e, ast.Starred) else e)
                if isinstance(e, ast.Starred):
                    if not isinstance(v, (list, tuple)):
                        return None
                    out += v
                else:
                    out.append(v)
            return out
        if isinstance(n, ast.Dict):
            d = {}
            for k, v in zip(n.keys, n.values):
                a, b = self.ev(k), self.ev(v)
                d[a if isinstance(a, (str, int)) else ("?", len(d))] = b
            return d
        if isinstance(n, ast.JoinedStr):
            vs = [self.ev(v.value) if isinstance(v, ast.FormattedValue) and v.format_spec is None and v.conversion == -1
                  else self.ev(v) if isinstance(v, ast.Constant) else None for v in n.values]
            return "".join(map(str, vs)) if all(isinstance(v, (str, int)) for v in vs) else None
        if isinstance(n, ast.BinOp):
            a, b = self.ev(n.left), self.ev(n.right)
            if isinstance(a, CodeValue) and a.kind == "temp":
                return a
            if isinstance(a, str) and b is None and isinstance(n.op, ast.Div):
                return CodeValue("folder", a)
            if isinstance(a, str) and isinstance(b, str):
                return posixpath.join(a, b) if isinstance(n.op, ast.Div) else a + b if isinstance(n.op, ast.Add) else None
            if isinstance(a, list) and isinstance(b, list) and isinstance(n.op, ast.Add):
                return a + b
            if isinstance(a, str) and isinstance(n.op, ast.Mod) and b is not None:
                vs = tuple(b) if isinstance(b, list) else (b,)
                try:
                    return a % vs if all(isinstance(v, (str, int)) for v in vs) else None
                except (TypeError, ValueError):
                    return None
            return None
        if isinstance(n, ast.Compare):
            a, b = self.ev(n.left), [self.ev(c) for c in n.comparators]
            if len(b) == 1 and isinstance(a, str) and isinstance(b[0], str) and not is_glob(a) and not is_glob(b[0]):
                if isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
                    return (a == b[0]) is isinstance(n.ops[0], ast.Eq)
            return None
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand)
            if isinstance(n.op, ast.Not):
                return not v if isinstance(v, bool) else None
            return -v if isinstance(n.op, ast.USub) and isinstance(v, int) else None
        if isinstance(n, ast.Attribute):
            return self.attribute_of(n)
        if isinstance(n, ast.Subscript):
            return self.item(n)
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value)
            self.bind(n.target, v)
            return v
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.comprehension(n)
        if isinstance(n, ast.Call):
            return self.call(n)
        if isinstance(n, ast.IfExp):
            t = self.ev(n.test)
            if isinstance(t, bool):
                return self.ev(n.body if t else n.orelse)
            self.conds.append(_text_of_node(n.test))
            a, b = self.ev(n.body), self.ev(n.orelse)
            self.conds.pop()
            return self.same([a, b])
        if isinstance(n, ast.BoolOp):
            self.ev(n.values[0])
            self.conds.append(_text_of_node(n.values[0]))
            for v in n.values[1:]:
                self.ev(v)
            self.conds.pop()
            return None
        if isinstance(n, (ast.Await, ast.Starred)):
            return self.ev(n.value)
        return None

    def comprehension(self, n):
        g = n.generators[0]
        keep, out = dict(self.env), []
        known = len(n.generators) == 1 and not g.ifs
        values = self.ev(g.iter)

        def one():
            for c in g.ifs:
                self.ev(c)
            self.conds += [_text_of_node(c) for c in g.ifs]
            out.append(self.ev(n.elt))
            if g.ifs:
                del self.conds[-len(g.ifs):]
        if len(n.generators) > 1:
            return None
        self.loop(g.target, values, one, [])
        self.env = keep
        if isinstance(values, CodeValue):
            return CodeValue("glob", out[0]) if known and out and isinstance(out[0], str) else None
        return out if known and isinstance(values, (list, tuple)) else None

    def item(self, n):
        name = self.dotted(n.value)
        k = None if isinstance(n.slice, ast.Slice) else self.ev(n.slice)
        if name == "os.environ":
            return self.home if k == "HOME" else None
        b = self.argv if name == "sys.argv" else self.ev(n.value)
        try:
            if isinstance(n.slice, ast.Slice):
                lo, hi = (self.ev(x) if x is not None else None for x in (n.slice.lower, n.slice.upper))
                if n.slice.step is not None or (n.slice.lower is not None and not isinstance(lo, int)) or (n.slice.upper is not None and not isinstance(hi, int)):
                    return None
                return b[lo:hi] if isinstance(b, (list, tuple)) or (isinstance(b, str) and not is_glob(b)) else None
            return b[k] if isinstance(b, (list, tuple, dict)) and k is not None else None
        except (IndexError, KeyError, TypeError):
            return None

    def attribute_of(self, n):
        name = self.dotted(n)
        if name:
            return self.argv if name == "sys.argv" else "/" if name == "os.sep" else None
        b = self.ev(n.value)
        if isinstance(b, CodeValue):
            return b if b.kind == "temp" and n.attr == "name" else b.path if n.attr in ("name", "filename") and b.kind in ("file", "zip") else None
        if isinstance(b, str):
            base = posixpath.basename(b.rstrip("/"))
            return {"parent": posixpath.dirname(b.rstrip("/")) or ".", "name": base, "stem": posixpath.splitext(base)[0],
                    "suffix": posixpath.splitext(base)[1]}.get(n.attr)
        return None

    # ── calls ──

    def call(self, n):
        name = self.dotted(n.func)
        args = self.ev(ast.List(elts=n.args)) if n.args else []
        known_args = args is not None
        args = args or []
        kw = {k.arg: self.ev(k.value) for k in n.keywords}
        arg = lambda i, k=None: args[i] if len(args) > i else kw.get(k)
        node = lambda i, k=None: n.args[i] if len(n.args) > i else next((x.value for x in n.keywords if x.arg == k), n)
        if name in self.funcs:
            return self.inline(self.funcs[name], args, kw, 0) if known_args else None
        if name:
            return self.module_call(name, n, args, kw, arg, node)
        if isinstance(n.func, ast.Attribute):
            return self.method_call(n.func.attr, self.ev(n.func.value), n, args, kw, arg, node)
        self.ev(n.func)
        return None

    def inline(self, f, args, kw, skip):
        if self.depth > 5:
            return None
        names = [a.arg for a in f.args.posonlyargs + f.args.args][skip:]
        outer, base, result, maybe = self.env, self.base, self.result, self.maybe
        local = dict(outer)
        for a, d in zip(reversed(names), reversed(f.args.defaults)):
            local[a] = self.ev(d)
        for a in names[:len(names) - len(f.args.defaults)] + [a.arg for a in f.args.kwonlyargs]:
            local[a] = None
        local.update(zip(names, args))
        local.update({k: v for k, v in kw.items() if k})
        if f.args.vararg:
            local[f.args.vararg.arg] = list(args[len(names):])
        self.env, self.base, self.result, self.maybe, self.depth = local, len(self.conds), None, False, self.depth + 1
        try:
            self.block(f.body)
            got = None
        except _Return:
            got = None if self.maybe else self.result
        finally:
            self.env, self.base, self.result, self.maybe, self.depth = outer, base, result, maybe, self.depth - 1
        return got

    def reads(self, v, n):
        if isinstance(v, str):
            self.act(None, v, n, "read")

    def opened(self, kind, v, mode, n, pos):
        """open() and ZipFile(): reading, writing, or a new archive."""
        mode, v = mode if isinstance(mode, str) else "r", None if isinstance(v, CodeValue) and v.kind == "folder" else v
        if not isinstance(v, str) and not (v is None and re.search(r"[wax+]", mode)):
            return CodeValue("temp") if isinstance(v, CodeValue) and v.kind == "temp" else CodeValue(kind)
        if not re.search(r"[wax+]", mode):
            self.reads(v, n)
        elif kind == "zip" and ext_of(v or "") not in OFFICE_EXT:
            self.act("archive", v, pos, "ZipFile")
        elif kind == "zip":
            self.act("content_modify", v, pos, "in-place change of an Office package (ZipFile)")
        else:
            self.act("archive" if ext_of(v or "") in ARCHIVE_EXT else "content_modify", v, pos, "open(%s)" % mode)
        return CodeValue(kind, v, mode)

    def into(self, dst, src, guess):
        """shutil functions put the file into the destination when that is a folder."""
        if not isinstance(dst, str) or not isinstance(src, str):
            return dst
        d = self.full(dst)
        if dst.endswith("/") or (d or "").endswith("/.Trash") or d in self.known or d in self.dirs or (guess and ext_of(src) and not ext_of(dst)):
            return posixpath.join(dst, posixpath.basename(src.rstrip("/")))
        return dst

    def moved(self, src, dst, n, a, b, note, guess=False):
        if isinstance(src, CodeValue) and src.kind == "temp":
            return self.act("replaced", dst, b, note, temp=True)
        if isinstance(dst, CodeValue) and dst.kind == "folder" and self.full(src):
            return self.act("trash" if in_trash(self.full(dst.path)) else "file_move", src, a, note)
        dst = self.into(dst, src, guess)
        if self.full(src) and not self.full(dst):
            return self.act("file_move", None, b, note, inputs=[src])
        self.act("trash" if in_trash(self.full(dst)) else "file_move", src, a, note, to=dst)

    def copied(self, src, dst, a, b, note):
        if isinstance(src, CodeValue) and src.kind == "temp":
            return self.act("replaced", dst, b, note, temp=True)
        self.act("file_copy", self.into(dst, src, True), b, note, inputs=[src])

    def runs(self, v, kw):
        cwd = kw.get("cwd")
        if isinstance(v, str):
            self.shell(v if "shell" in kw else shlex.quote(v), cwd)
        elif isinstance(v, list) and v:
            self.shell(" ".join(shlex.quote(x) if isinstance(x, str) else str(x) if isinstance(x, int) else _UNKNOWN_WORD for x in v), cwd)

    def module_call(self, name, n, args, kw, arg, node):
        a0, last = arg(0), name.rsplit(".", 1)[-1]
        if name in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "os.path.join"):
            temp = next((a for a in args if isinstance(a, CodeValue) and a.kind == "temp"), None)
            if len(args) > 1 and args[-1] is None and all(isinstance(a, str) for a in args[:-1]):
                return CodeValue("folder", posixpath.join(*args[:-1]))
            return temp or (posixpath.join(*args) if args and all(isinstance(a, str) for a in args) else None if args else ".")
        if name in ("pathlib.Path.home",):
            return self.home
        if name in ("pathlib.Path.cwd", "os.getcwd"):
            return self.cwd
        if name in ("os.path.abspath", "os.path.realpath"):
            return self.full(a0)
        if name in _PASS_ON:
            return a0 if name != "str" or isinstance(a0, (str, CodeValue)) else str(a0) if isinstance(a0, int) else None
        if name in ("os.path.basename", "os.path.dirname", "os.path.splitext", "os.path.split"):
            return None if not isinstance(a0, str) else list(getattr(posixpath, last)(a0)) if last.startswith("split") else getattr(posixpath, last)(a0)
        if name in ("os.environ.get", "os.getenv"):
            return self.home if a0 == "HOME" else None
        if name in ("glob.glob", "glob.iglob"):
            root = kw.get("root_dir")
            return CodeValue("glob", a0) if isinstance(a0, str) and not root else None
        if name in ("os.listdir",):
            return CodeValue("glob", "*")
        if name == "os.walk":
            return CodeValue("walk", a0) if isinstance(a0, str) else None
        if name == "enumerate":
            return [[None, x] for x in a0] if isinstance(a0, (list, tuple)) else CodeValue("enum", a0)
        if name == "zip":
            return [list(t) for t in zip(*args)] if args and all(isinstance(a, (list, tuple)) for a in args) else None
        if name.startswith("tempfile."):
            return [None, CodeValue("temp")] if last == "mkstemp" else CodeValue("temp")
        if name in ("os.chdir",):
            self.cwd = None if self.conds else self.full(a0)
        elif name in ("os.mkdir", "os.makedirs"):
            self.dirs.add(self.full(a0))
        elif name in ("open", "io.open", "codecs.open", "gzip.open", "bz2.open", "lzma.open"):
            return self.opened("file", arg(0, "file"), arg(1, "mode"), n, node(0, "file"))
        elif name == "zipfile.ZipFile":
            return self.opened("zip", arg(0, "file"), arg(1, "mode"), n, node(0, "file"))
        elif name == "tarfile.open":
            return self.opened("file", arg(0, "name"), arg(1, "mode"), n, node(0, "name"))
        elif name in ("os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"):
            if not (isinstance(a0, CodeValue) and a0.kind == "temp"):
                self.act("file_delete", a0, node(0, "path"), last)
        elif name in ("os.rename", "os.replace", "os.renames", "shutil.move"):
            self.moved(a0, arg(1, "dst"), n, node(0, "src"), node(1, "dst"), last, guess=name == "shutil.move")
        elif name in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree"):
            self.copied(a0, arg(1, "dst"), node(0, "src"), node(1, "dst"), last)
        elif name == "os.utime":
            self.act("timestamp_change", a0, node(0), "utime")
        elif name == "os.truncate":
            self.act("content_modify", a0, node(0), "truncate")
        elif last == "send2trash":
            for v in a0 if isinstance(a0, list) else [a0]:
                self.act("trash", v, node(0), "send2trash")
        elif name == "shutil.make_archive":
            f = arg(1, "format")
            self.act("archive", "%s.%s" % (a0, {"gztar": "tar.gz", "bztar": "tar.bz2", "xztar": "tar.xz"}.get(f, f)) if isinstance(a0, str) and isinstance(f, str)
                     else None, node(0, "base_name"), last)
        elif name in ("os.system", "os.popen"):
            self.shell(a0) if isinstance(a0, str) else None
        elif name in _RUNNERS:
            self.runs(arg(0, "args"), kw)
        elif name in _OPENERS:
            self.reads(a0, n)
            return CodeValue("doc", a0 if isinstance(a0, str) else None)
        elif name in ("openpyxl.Workbook",):
            return CodeValue("doc")
        elif name == "pandas.ExcelWriter":
            self.act("content_modify", a0, node(0, "path"), last)
        elif last in _SAVERS and args:
            self.act("content_modify", a0, node(0), last)
        elif name in ("sys.exit", "exit", "quit"):
            self.stop(n, n.args)
        return None

    def method_call(self, fn, b, n, args, kw, arg, node):
        a0, recv = arg(0), n.func.value
        if isinstance(b, list) and fn in ("append", "extend", "insert", "remove", "pop", "clear"):
            if fn == "append" and not self.conds:
                b.append(a0)
            elif fn == "extend" and not self.conds and isinstance(a0, list):
                b.extend(a0)
            else:
                b[:] = [None]                   # the content of the list is no longer known
            return None
        if isinstance(b, dict):
            return {"items": lambda: [[k if isinstance(k, str) else None, v] for k, v in b.items()], "keys": lambda: [k for k in b if isinstance(k, str)],
                    "values": lambda: list(b.values()), "get": lambda: b.get(a0) if isinstance(a0, str) else None}.get(fn, lambda: None)()
        if isinstance(b, CodeValue) and b.kind == "temp":
            if fn in ("replace", "rename") and len(args) == 1:
                self.act("replaced", a0, node(0), "Path." + fn, temp=True)
            return b if fn in ("joinpath", "with_suffix", "with_name", "resolve", "absolute") else None
        if fn == "save":
            p = a0 if isinstance(a0, str) else b.path if isinstance(b, CodeValue) and b.kind == "doc" and not args else None
            if isinstance(a0, CodeValue) or not (p or args):
                return None
            src = b.path if isinstance(b, CodeValue) else None
            same = bool(src) and self.full(src) == self.full(p)
            self.act("content_modify" if same else "create", p, node(0), "Office document save (openpyxl/python-docx)" if ext_of(p or "") in OFFICE_EXT
                     or not p else "save", inputs=[src] if src and not same else [])
            return None
        if fn in _SAVERS and args:
            self.act("content_modify", a0, node(0), fn)
            return None
        if fn in self.methods and not isinstance(b, str):
            return self.inline(self.methods[fn], args, kw, 1)
        if b is None:
            # The object is not known. These names exist only for paths, so the code did act on some file.
            if fn in ("unlink", "rmdir"):
                self.act("file_delete", None, recv, "Path." + fn)
            elif fn in ("write_text", "write_bytes"):
                self.act("content_modify", None, recv, "Path." + fn)
            elif fn == "rename" and len(args) == 1:
                self.act("file_move", None, recv, "Path.rename")
            return None
        if not isinstance(b, str):
            return None
        if fn in ("unlink", "rmdir"):
            self.act("file_delete", b, recv, "Path." + fn)
        elif fn in ("rename", "replace", "move") and len(args) == 1:
            self.moved(b, a0, n, recv, node(0), "Path." + fn)
            return a0 if isinstance(a0, str) else None
        elif fn == "copy" and len(args) == 1:
            self.copied(b, a0, recv, node(0), "Path.copy")
        elif fn in ("write_text", "write_bytes"):
            self.act("content_modify", b, recv, "Path." + fn)
        elif fn in ("read_text", "read_bytes"):
            self.reads(b, recv)
        elif fn == "open":
            return self.opened("file", b, arg(0, "mode"), n, recv)
        elif fn == "touch":
            self.act("create", b, recv, "Path.touch")
        elif fn == "mkdir":
            self.dirs.add(self.full(b))
        elif fn in ("expanduser", "as_posix", "strip", "__str__", "__fspath__"):
            return b.strip() if fn == "strip" and not args else b
        elif fn in ("resolve", "absolute"):
            return self.full(b)
        elif fn in ("lower", "upper") and not is_glob(b):
            return getattr(b, fn)()
        elif fn == "replace" and len(args) == 2 and all(isinstance(a, str) for a in args):
            return b.replace(*args)
        elif fn == "format" and not kw and all(isinstance(a, (str, int)) for a in args):
            try:
                return b.format(*args)
            except (IndexError, KeyError, ValueError):
                return None
        elif fn == "join" and isinstance(a0, list):
            return b.join(a0) if all(isinstance(a, str) for a in a0) else None
        elif fn == "joinpath":
            return posixpath.join(b, *args) if all(isinstance(a, str) for a in args) else None
        elif fn in ("with_name", "with_stem") and a0 is None:
            return CodeValue("folder", posixpath.dirname(b) or ".")
        elif fn == "with_name" and isinstance(a0, str):
            return posixpath.join(posixpath.dirname(b), a0)
        elif fn == "with_suffix" and isinstance(a0, str):
            return posixpath.splitext(b)[0] + a0
        elif fn == "with_stem" and isinstance(a0, str):
            return posixpath.join(posixpath.dirname(b), a0 + posixpath.splitext(b)[1])
        elif fn in ("glob", "rglob") and isinstance(a0, str):
            return CodeValue("glob", posixpath.join(b, a0))
        elif fn == "iterdir":
            return CodeValue("glob", posixpath.join(b, "*"))
        return None
