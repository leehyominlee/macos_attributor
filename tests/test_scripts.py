"""Scripts that agents ran: paths built by code, script files, temporary files, scripts that stopped with an error."""
import tempfile, unittest

from fixtures import HOME, Case, Claude, afa, at, flags, iso, write_jsonl

D = HOME + "/Downloads/"


def ops(cmd, state=None):
    """{(action, file name)}; a path outside the folder is given in full."""
    out = set()
    for o in afa.parse_command(cmd, state or afa.ShellState(D[:-1], HOME)):
        out |= {(o["action"], p.replace(D, "")) for p in o["paths"]} or ({(o["action"], None)} if o["unresolved"] else set())
    return out


def py(code, *args):
    return ops("python3 - %s <<'PY'\n%s\nPY" % (" ".join(args), code))


class Paths(unittest.TestCase):
    def test_paths_built_by_the_code(self):
        head = "from pathlib import Path\nimport os, shutil\nroot = Path.cwd()\n"
        for code, want in {
            "(root/'e.docx').unlink()": {("file_delete", "e.docx")},
            "(root / 'd.pdf').rename(root / 'd2.pdf')": {("file_move", "d.pdf")},
            "shutil.copy2(root/'b.xlsx', root/'b2.xlsx')": {("file_copy", "b2.xlsx")},
            "trash = Path.home()/'.Trash'\nos.replace(root/'c.png', trash/'c.png')": {("trash", "c.png")},
            "shutil.move('c.png', os.path.expanduser('~/.Trash'))": {("trash", "c.png")},
            "n = 'e'\nos.remove(f'{root}/{n}.docx')": {("file_delete", "e.docx")},
            "for n in ['a', 'b']:\n    os.remove(os.path.join(root, n + '.txt'))": {("file_delete", "a.txt"), ("file_delete", "b.txt")},
            "for s, d in {'a.txt': 'b.txt'}.items():\n    os.rename(s, d)": {("file_move", "a.txt")},
            "p = Path('a.txt')\np.with_name('b.txt').write_text('x')": {("content_modify", "b.txt")},
            "def kill(x):\n    os.remove(x)\nkill('a.txt')": {("file_delete", "a.txt")},
            "def name(x):\n    return x + '.txt'\nos.remove(name('a'))": {("file_delete", "a.txt")},
            "if __name__ == '__main__':\n    os.remove('a.txt')": {("file_delete", "a.txt")},
            "os.chdir('sub')\nos.remove('a.txt')": {("file_delete", "sub/a.txt")},
        }.items():
            self.assertEqual(py(head + code), want, code)

    def test_arguments_and_other_programs(self):
        self.assertEqual(py("import sys, os\nos.remove(sys.argv[1])", "a.txt"), {("file_delete", "a.txt")})
        self.assertEqual(py("import sys, os\nfor p in sys.argv[1:]: os.remove(p)", "a.txt", "b.txt"), {("file_delete", "a.txt"), ("file_delete", "b.txt")})
        self.assertEqual(py("import subprocess\nsubprocess.run(['rm', '-f', 'my file.txt'])"), {("file_delete", "my file.txt")})
        self.assertEqual(py("import os\nos.system('mv a.txt b.txt')"), {("file_move", "a.txt")})
        self.assertEqual(py("import subprocess\nsubprocess.run(['rm', input()])"), {("file_delete", None)})

    def test_what_did_not_run_is_not_claimed(self):
        for code in ("import os\ndef kill():\n    os.remove('a.txt')",                       # never called
                     "print(\"os.remove('a.txt')\")", "# import os; os.remove('a.txt')",
                     "s = 'a.b'\ns.replace('a', 'b')",
                     "import os\nif not os.path.exists('x'):\n    os.remove('a.txt')\n    raise SystemExit('nothing to do')",
                     "import os, sys\nif len(sys.argv) > 1:\n    os.remove('a.txt')\n    sys.exit('wrong usage')",
                     "import os\nif 'a' == 'b':\n    os.remove('a.txt')",
                     "open('a.txt').read()", "import zipfile\nzipfile.ZipFile('a.docx').namelist()"):
            self.assertEqual(py(code), set(), code)

    def test_unknown_values_stay_unresolved(self):
        for code in ("import os\nos.remove(input())", "import os\nfor p in open('list.txt'):\n    os.remove(p.strip())",
                     "import os\np = 'a.txt'\nif os.path.exists('b.txt'):\n    p = 'b.txt'\nos.remove(p)",
                     "import os\nn = 0\nwhile n < 3:\n    n += 1\n    os.remove('a%d.txt' % n)",
                     "import os\ndef pick(x):\n    if os.path.exists(x):\n        return 'a.txt'\n    return 'b.txt'\nos.remove(pick('q'))"):
            self.assertEqual(py(code), {("file_delete", None)}, code)

    def test_a_filtered_listing_is_not_claimed_file_by_file(self):
        code = "import os\nfor f in os.listdir('.'):\n    if f.endswith('.tmp'):\n        os.remove(f)"
        o = [x for x in afa.parse_command("python3 - <<'E'\n%s\nE" % code, afa.ShellState(D[:-1], HOME))]
        self.assertEqual((o[0]["paths"], o[0]["only_if"]), ([D + "*"], "f.endswith('.tmp')"))
        o = afa.parse_command("python3 -c \"import glob,os\nfor f in glob.glob('*.tmp'): os.remove(f)\"", afa.ShellState(D[:-1], HOME))
        self.assertEqual((o[0]["paths"], o[0]["only_if"]), ([D + "*.tmp"], None))

    def test_destination_with_an_unknown_name(self):
        for dst in ("t if not t.exists() else t.with_name('c-' + uuid.uuid4().hex + '.png')", "t.parent / f'c-{time.time()}.png'"):
            self.assertEqual(py("import shutil, uuid, time\nfrom pathlib import Path\nt = Path.home()/'.Trash/c.png'\nd = %s\nshutil.move('c.png', str(d))" % dst),
                             {("trash", "c.png")}, dst)
        self.assertEqual(py("import os\nfrom pathlib import Path\nd = Path('x')/input()\nos.remove(d)\nopen(d, 'w')"), {("file_delete", None), ("content_modify", None)})

    def test_text_that_is_not_python_is_still_searched(self):
        self.assertEqual(py("import os\nprint 'old syntax'\nos.remove('a.txt')"), {("file_delete", "a.txt")})

    def test_endless_code_ends(self):
        py("def f():\n    f()\n    f()\n    f()\nf()")
        py("import os\nx = ['a'] * 9\n" + "".join("%sfor i%d in ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']:\n" % (" " * k, k) for k in range(9)) + " " * 9 + "os.remove('a')")


class Files(unittest.TestCase):
    def test_script_file_of_the_same_session(self):
        mem = afa.SessionMemory()
        st = lambda: afa.ShellState(D[:-1], HOME, memory=mem)
        ops("cat > /tmp/e.py <<'E'\nimport sys\nopen(sys.argv[1], 'wb').write(b'x')\nE", st())
        self.assertEqual(ops("python3 -I /tmp/e.py a.docx", st()), {("content_modify", "a.docx")})
        ops("cat > /tmp/e.sh <<'E'\nrm \"$1\"\nE", st())
        self.assertEqual(ops("bash /tmp/e.sh a.docx", st()), {("file_delete", "a.docx")})
        self.assertEqual(ops("python3 /tmp/other.py a.docx", st()), set())
        self.assertEqual(ops("python3 -m e /tmp/e.py", st()), set())
        ops("sed -i '' s/a/b/ /tmp/e.py", st())     # changed in a way that is not followed: its text is no longer known
        self.assertEqual(ops("python3 /tmp/e.py a.docx", st()), set())

    def test_replacement_by_a_temporary_file(self):
        want = ("content_modify", "a.csv")
        self.assertIn(want, ops("sed s/1/2/ a.csv > a.tmp && mv a.tmp a.csv"))
        self.assertIn(want, py("import os\nd = open('a.csv').read()\nopen('.a.tmp', 'w').write(d)\nos.replace('.a.tmp', 'a.csv')"))
        self.assertIn(want, py("import os, tempfile\nd = open('a.csv').read()\nh, t = tempfile.mkstemp()\nos.replace(t, 'a.csv')"))
        self.assertNotIn(want, ops("mv b.csv a.csv"))                                      # b.csv was not written here
        self.assertNotIn(want, ops("sed s/1/2/ b.csv > a.tmp && mv a.tmp a.csv"))          # a.csv was never read
        self.assertNotIn(want, ops("sed s/1/2/ a.csv > a.tmp && mv a.tmp ~/.Trash/a.csv"))
        self.assertNotIn(want, ops("sed s/1/2/ a.csv > b.csv && rm a.csv && mv b.csv a.csv"))      # the old file was deleted first
        self.assertNotIn(want, ops("ls a.csv; echo 1 > b.csv; cp b.csv a.csv"))                    # only its name was used


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="afa_test_")
        self.c = Case(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def verdicts(self, c):
        return {(f["path"].replace(D, ""), f["action"]): f["verdict"] for f in c.run().findings}

    def test_swap_is_confirmed_on_the_document(self):
        code = "from pathlib import Path\np=Path('a.docx'); t=Path('.a.tmp.docx')\nd=p.read_bytes()\nt.write_bytes(d)\nt.replace(p)"
        self.c.claude(Claude().tool(at(1), command="python3 - <<'E'\n%s\nE" % code))
        self.c.fse((at(4), [(D + ".a.tmp.docx", flags("created", "modified", "renamed"), 9), (D + "a.docx", flags("renamed"), 9)]))
        self.assertEqual(self.verdicts(self.c)[("a.docx", "content_modify")], "AI_CONFIRMED")

    def test_without_fsevents_the_script_confirms_nothing(self):
        self.c.claude(Claude().tool(at(1), command="python3 -c \"from pathlib import Path; (Path.cwd()/'a.docx').unlink()\""))
        self.c.fse((at(4), [(D + "b.docx", flags("removed"), 9)]))
        self.assertEqual(self.verdicts(self.c)[("a.docx", "file_delete")], "SESSION_RECORD_ONLY")

    def test_script_written_in_another_session_is_not_used(self):
        self.c.claude(Claude(sid="one").tool(at(1), command="cat > /tmp/e.py <<'E'\nimport sys,os\nos.remove(sys.argv[1])\nE"))
        self.c.claude(Claude(sid="two").tool(at(2), command="python3 /tmp/e.py a.docx"))
        self.c.fse((at(4), [(D + "a.docx", flags("removed"), 9)]))
        self.assertEqual(self.verdicts(self.c)[("a.docx", "file_delete")], "HOLD")

    def test_write_tool_then_run(self):
        self.c.claude(Claude().tool(at(1), name="Write", file_path="/tmp/e.py", content="import sys,os\nos.remove(sys.argv[1])\n")
                      .tool(at(2), command="python3 /tmp/e.py a.docx"))
        self.c.fse((at(4), [(D + "a.docx", flags("removed"), 9)]))
        self.assertEqual(self.verdicts(self.c)[("a.docx", "file_delete")], "AI_CONFIRMED")

    def test_user_who_runs_the_script_of_the_agent(self):
        self.c.claude(Claude().tool(at(1), name="Write", file_path="/tmp/e.py", content="import sys,os\nos.remove(sys.argv[1])\n")
                      .user_bash(at(2), "python3 /tmp/e.py a.docx"))
        self.c.fse((at(4), [(D + "a.docx", flags("removed"), 9)]))
        self.assertNotEqual(self.verdicts(self.c)[("a.docx", "file_delete")], "AI_CONFIRMED")

    SCRIPT = "python3 - <<'E'\nimport os\nos.remove('a.txt')\nos.remove('b.txt')\nos.remove('c.txt')\nE"
    ERROR = "Traceback (most recent call last):\n  File \"<stdin>\", line 3, in <module>\nFileNotFoundError: b.txt"

    def stopped(self, cmd, ok, output):
        self.c.claude(Claude().tool(at(1), command=cmd, ok=ok, output=output))
        self.c.fse((at(4), [(D + n, flags("removed"), i) for i, n in enumerate(("a.txt", "b.txt", "c.txt"), 9)]))
        v = self.verdicts(self.c)
        return [v[(n, "file_delete")] for n in ("a.txt", "b.txt", "c.txt")]

    def test_script_that_stopped_while_the_call_succeeded(self):
        self.assertEqual(self.stopped(self.SCRIPT + "\nls", True, self.ERROR), ["AI_CONFIRMED", "ATTEMPT_ONLY", "ATTEMPT_ONLY"])

    def test_script_that_stopped_and_failed_the_call(self):
        self.assertEqual(self.stopped(self.SCRIPT, False, "Exit code 1\n" + self.ERROR), ["AI_CONFIRMED", "ATTEMPT_ONLY", "ATTEMPT_ONLY"])

    def test_blocked_call_ran_no_part_of_the_script(self):
        self.assertEqual(self.stopped(self.SCRIPT, False, "Permission to use Bash has been denied\n" + self.ERROR), ["ATTEMPT_ONLY"] * 3)

    def test_two_scripts_and_one_error_confirm_nothing(self):
        two = self.SCRIPT + "\npython3 - <<'E'\nimport os\nx = 1\ny = 2\nE"
        self.assertNotIn("AI_CONFIRMED", self.stopped(two, True, self.ERROR))

    def test_message_of_a_script_that_gave_up(self):
        cmd = "python3 - <<'E'\nimport os\nif os.path.exists('q'):\n    raise SystemExit('target exists; stopped')\nfor n in 'abc':\n    os.remove(n + '.txt')\nE\nls"
        cmd = cmd.replace("'abc'", "['a', 'b', 'c']")
        self.assertEqual(self.stopped(cmd, True, "target exists; stopped"), ["ATTEMPT_ONLY"] * 3)

    def test_cowork_mark_next_to_a_removed_line_break(self):
        clean = lambda c: afa._OPEN_BOX.sub(" ", c)
        self.assertEqual(ops(clean("sha256sum *;\u2423 cp -n b.xlsx b2.xlsx && echo copied")), {("file_copy", "b2.xlsx")})
        self.assertEqual(clean("rm 'a\u2423b.txt'"), "rm 'a\u2423b.txt'")


if __name__ == "__main__":
    unittest.main()
