"""The generated file must match the modules, and every module must import what it uses."""
import builtins, importlib, os, sys, types, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import build  # noqa: E402


def global_names(code):
    import dis
    for i in dis.get_instructions(code):
        if i.opname in ("LOAD_GLOBAL", "LOAD_NAME"):
            yield i.argval
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            yield from global_names(c)


class Build(unittest.TestCase):
    def test_generated_file_is_up_to_date(self):
        with open(build.TARGET, encoding="utf-8", newline="") as f:
            self.assertEqual(f.read(), build.build(), "run python build.py")

    def test_modules_import_every_name_they_use(self):
        for m in build.ORDER:
            mod = importlib.import_module("afa." + m)
            with open(mod.__file__, encoding="utf-8") as f:
                code = compile(f.read(), mod.__file__, "exec")
            missing = {n for n in global_names(code) if not hasattr(mod, n) and not hasattr(builtins, n)}
            self.assertEqual(missing, set(), m)

    def test_every_module_is_built(self):
        found = {f[:-3] for f in os.listdir(os.path.join(ROOT, "afa")) if f.endswith(".py") and f != "__init__.py"}
        self.assertEqual(found, set(build.ORDER))


if __name__ == "__main__":
    unittest.main()
