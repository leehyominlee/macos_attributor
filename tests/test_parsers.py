"""Formats, command parsing and the eight listed defects."""
import json, os, shutil, struct, sys, tempfile, unicodedata, unittest, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures import HOME, Case, Claude, afa, at, ds_store_bytes, flags, fse_page, iso, write_jsonl  # noqa: E402

D = HOME + "/Downloads/"


def ops(cmd, cwd=HOME + "/Downloads"):
    return [(o["action"], o["paths"]) for o in afa.parse_command(cmd, afa.ShellState(cwd, HOME))]


class Commands(unittest.TestCase):
    def check(self, cmd, action, *names):
        self.assertEqual(ops(cmd), [(action, [n if n.startswith("/") else D + n]) for n in names], cmd)

    def test_content_change_is_not_archive(self):
        self.check("sed -i '' 's/1/2/' a.csv", "content_modify", "a.csv")
        self.check("sed -i.bak s/1/2/ a.csv", "content_modify", "a.csv")
        self.check("perl -pi -e 's/1/2/' a.csv", "content_modify", "a.csv")
        self.check("zip -u a.xlsx xl/worksheets/sheet1.xml", "content_modify", "a.xlsx")
        self.check("python3 - <<'E'\nimport openpyxl\nw=openpyxl.load_workbook('a.xlsx')\nw.save('a.xlsx')\nE", "content_modify", "a.xlsx")
        self.check("python3 -c \"import zipfile; z=zipfile.ZipFile('a.xlsx','w')\"", "content_modify", "a.xlsx")
        self.check("zip b.zip a.xlsx", "archive", "b.zip")
        self.assertEqual(ops("sed s/1/2/ a.csv"), [])

    def test_images_spaces_variables(self):
        self.assertEqual(ops("rm a.png b.jpg"), [("file_delete", [D + "a.png"]), ("file_delete", [D + "b.jpg"])])
        self.check("rm 'my file.png'", "file_delete", "my file.png")
        self.check("rm my\\ file.png", "file_delete", "my file.png")
        self.check('F=x.png\nrm "$F"', "file_delete", "x.png")
        self.check("cd /tmp && rm x.png", "file_delete", "/private/tmp/x.png")
        self.check("mv a.png ~/.Trash/", "trash", "a.png")
        self.check("touch -t 202601010000 a.png", "timestamp_change", "a.png")

    def test_quoted_text_is_not_a_command(self):
        self.assertEqual(ops("echo 'rm a.png'"), [])
        self.assertEqual(ops("grep rm a.png"), [])
        self.assertEqual(ops("echo hi 2>/dev/null"), [])

    def test_unresolved(self):
        o = afa.parse_command("rm \"$NOPE/a.png\"", afa.ShellState(HOME, HOME))
        self.assertEqual((o[0]["paths"], len(o[0]["unresolved"])), ([], 1))
        o = afa.parse_command("rm a b → rm c", afa.ShellState(HOME, HOME))
        self.assertEqual(o[0]["paths"], [])

    def test_failed_cd_in_history(self):
        s = afa.ShellState(HOME, HOME, {HOME, HOME + "/Downloads"})
        for c in ("cd D", "cd Downloads"):
            afa.parse_command(c, s)
        self.assertEqual(s.cwd, HOME + "/Downloads")


class Paths(unittest.TestCase):
    def test_normalization(self):
        nfd = unicodedata.normalize("NFD", "복사본")
        self.assertEqual(afa.norm_path("file:///Users/t/contract%20" + __import__("urllib.parse").parse.quote(nfd) + ".docx"), "/Users/t/contract 복사본.docx")
        self.assertEqual(afa.norm_path("/System/Volumes/Data/Users/t/a/../b.png"), "/Users/t/b.png")
        self.assertIsNone(afa.norm_path("a.png"))


class Formats(unittest.TestCase):
    def test_every_flag_is_reported(self):
        self.assertEqual(afa.fse_flags(0x00800002), ("removed", "is_file"))
        self.assertIn("is_dir", afa.fse_flags(0x01000080))
        for i in range(32):
            self.assertEqual(len(afa.fse_flags(1 << i)), 1)
        self.assertEqual(afa.fse_flags(0x800), ("unknown_0x00000800",))

    def test_all_page_versions(self):
        for m in (b"1SLD", b"2SLD", b"3SLD"):
            r = list(afa.parse_fsevents(fse_page([("Users/t/a.png", 2, 7), ("Users/t/b", 1, 8)], m) * 2))
            self.assertEqual((len(r), r[0][0], r[0][2], r[1][3]), (4, "Users/t/a.png", 2, None if m == b"1SLD" else 8))

    def test_ds_store(self):
        r = dict(afa.parse_ds_store(ds_store_bytes([("a 2.png", "Users/t/Downloads/", "a.png")])))
        self.assertEqual((r["a 2.png"]["ptbL"], r["a 2.png"]["ptbN"]), ("Users/t/Downloads/", "a.png"))

    def test_history(self):
        raw = b"cd ~/Downloads\\\n\nrm a.docx\n: 1792466400:0;ls\n" + bytes([0x83, 0x83 ^ 0x20]) + b"\n"
        h = afa.history_entries(raw)
        self.assertEqual([c for _t, c in h[:3]], ["cd ~/Downloads", "rm a.docx", "ls"])
        self.assertIsNotNone(h[2][0])
        self.assertEqual(afa.unmetafy(bytes([0x83, 0x83 ^ 0x20])), b"\x83")

    def test_zip_time_from_ntfs_field(self):
        z = zipfile.ZipInfo("x", (2026, 1, 1, 0, 0, 0))
        ft = int((at(0) - afa.datetime(1601, 1, 1, tzinfo=afa.timezone.utc)).total_seconds()) * 10 ** 7
        z.extra = struct.pack("<HHIHHQQQ", 0x0A, 32, 0, 1, 24, ft, ft, ft)
        self.assertEqual(afa.zip_mtime(z), at(0))

    def test_fallback_needs_a_response_field(self):
        self.assertIsNone(afa.fallback_signal({"model": "claude-opus-5", "content": [{"type": "text", "text": "claude-opus-4-8"}], "usage": {"fallback_credit": None}}))
        self.assertTrue(afa.fallback_signal({"usage": {"iterations": [{"type": "message"}, {"type": "fallback_message", "model": "m"}]}}))


class Collection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="afa_test_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.c = Case(self.tmp)

    def test_rename_links_previous_and_next_path(self):
        c = self.c.fse((at(5), [(D + "a.png", flags("renamed"), 5), (D + "b.png", flags("renamed"), 5)])).run()
        f = c.find("a.png", "file_move")
        self.assertEqual((f["linked_paths"], f["final_state"]), ([D + "b.png"], "absent: renamed to " + D + "b.png"))

    def test_window_not_single_time(self):
        f = self.c.fse((at(5), []), (at(9), [(D + "a.png", flags("removed"), 5)])).run().find("a.png")
        self.assertEqual((f["window"], f["time"]), ([at(5).isoformat(), at(9).isoformat()], None))

    def test_trash_item_has_no_trash_time(self):
        c = self.c.trash(("a.png", "Users/tester/Downloads/", "a.png")).run()
        e = next(e for e in c.events if e.source == "os.trash_origin")
        self.assertEqual((e.ts, e.target), (None, D + "a.png"))

    def test_edit_tools_and_codex(self):
        self.c.claude(Claude().tool(at(1), name="Edit", file_path=D + "a.txt"))
        item = lambda **k: {"timestamp": iso(at(2)), "type": "event_msg", "payload": {"type": "item_completed", "item": k}}
        write_jsonl(self.c.path("sessions", "rollout-1.jsonl"), [
            {"timestamp": iso(at(0)), "type": "session_meta", "payload": {"id": "c1", "cwd": D, "originator": "codex_cli", "cli_version": "1"}},
            item(type="CommandExecution", command=["/bin/zsh", "-lc", "rm x.png"], cwd="file://" + D, status="completed", exit_code=0, source="agent"),
            item(type="CommandExecution", command=["/bin/zsh", "-lc", "rm y.png"], cwd=D, status="failed", exit_code=1),
            item(type="FileChange", status="completed", changes=[{"path": D + "z.txt", "kind": {"type": "update", "move_path": None}}])])
        c = self.c.fse((at(4), [(D + "x.png", flags("removed"), 1), (D + "a.txt", flags("modified"), 2)])).run()
        got = {f["path"][len(D):]: (f["action"], f["verdict"]) for f in c.findings}
        self.assertEqual(got, {"a.txt": ("content_modify", "AI_CONFIRMED"), "x.png": ("file_delete", "AI_CONFIRMED"),
                               "y.png": ("file_delete", "ATTEMPT_ONLY"), "z.txt": ("content_modify", "SESSION_RECORD_ONLY")})
        self.assertEqual({s["agent"] for s in c.ctx.sessions}, {"codex", "claude-code"})

    def test_antigravity_results(self):
        call = lambda i, cmd: {"step_index": i, "source": "MODEL", "type": "PLANNER_RESPONSE", "created_at": iso(at(i)), "model": "g",
                               "tool_calls": [{"name": "run_command", "args": {"CommandLine": cmd, "Cwd": HOME + "/Downloads"}}]}
        res = lambda i, code: {"step_index": i, "source": "MODEL", "type": "GENERIC", "created_at": iso(at(i)), "status": "DONE", "content": "Command exited with code %d." % code}
        write_jsonl(self.c.path("brain", "x", "transcript_full.jsonl"), [call(1, "rm a.png"), res(2, 1), call(3, "rm b.png"), res(4, 0)])
        c = self.c.fse((at(5), [(D + "b.png", flags("removed"), 1)])).run()
        self.assertEqual((c.find("a.png")["verdict"], c.find("b.png")["verdict"]), ("ATTEMPT_ONLY", "AI_CONFIRMED"))

    def test_report_is_english_and_evidence_untouched(self):
        self.c.claude(Claude().prompt(at(1), "hello").tool(at(3), command="rm a.docx")).shell("rm q.png").fse((at(5), [(D + "a.docx", flags("removed"), 5)]))
        self.c.knowledge((at(1), at(2), "com.apple.finder")).trash(("a.docx", "Users/tester/Downloads/", "a.docx"))
        snap = lambda: {os.path.join(r, f): (open(os.path.join(r, f), "rb").read(), os.stat(os.path.join(r, f)).st_mtime_ns)
                        for r, _d, fs in os.walk(self.c.dir) for f in fs}
        before = snap()
        afa.main(["--evidence", self.c.dir, "--out", self.c.out, "--user-home", HOME, "--no-setup"])
        self.assertEqual(before, snap())
        html = open(os.path.join(self.c.out, "attribution_live.html"), encoding="utf-8").read()
        self.assertNotRegex(html, r"[\uac00-\ud7a3]|@@")
        d = json.load(open(os.path.join(self.c.out, "attribution_live.json"), encoding="utf-8"))
        for f in d["findings"]:
            self.assertTrue(f["rules"] and "missing" in f and "satisfied" in f and "author" in f and "executor" in f)

    def test_output_inside_evidence_is_refused(self):
        with self.assertRaises(SystemExit):
            afa.main(["--evidence", self.c.dir, "--out", os.path.join(self.c.dir, "out")])


if __name__ == "__main__":
    unittest.main()
