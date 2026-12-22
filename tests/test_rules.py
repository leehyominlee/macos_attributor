"""One test per rule, plus tests that remove one piece of evidence at a time."""
import copy, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures import HOME, Case, Claude, afa, at, flags  # noqa: E402

D = HOME + "/Downloads/"
REMOVED = lambda n, node=5: (D + n, flags("removed"), node)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="afa_test_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def case(self):
        return Case(tempfile.mkdtemp(dir=self.tmp))

    def verdict(self, f, verdict, rule):
        self.assertEqual((f["verdict"], f["rules"][0]), (verdict, rule), f)


class RuleEngine(unittest.TestCase):
    """judge() alone: verdict for each rule and for each removal."""
    FULL = {
        "R1": ({"agent_exec": ["x"], "agent_fse": ["x"], "fse": ["x"], "agents": ["codex"], "agent_record": ["x"]}, "AI_CONFIRMED",
               {"agent_fse": "SESSION_RECORD_ONLY", "agent_exec": "HOLD"}),
        "R3": ({"shell_cmd": ["x"]}, "USER_CLI_CONFIRMED", {"shell_cmd": "HOLD"}),
        "R4 office+fse": ({"office": ["x"], "fse": ["x"]}, "USER_GUI_CONFIRMED", {"office": "HOLD", "fse": "HOLD"}),
        "R4 office+trash": ({"office": ["x"], "trash_origin": ["x"]}, "USER_GUI_CONFIRMED", {"office": "HOLD", "trash_origin": "HOLD"}),
        "R4 focus+fse": ({"gui_focus": ["x"], "fse": ["x"]}, "USER_GUI_CONFIRMED", {"gui_focus": "HOLD", "fse": "HOLD"}),
        "R4 focus+trash": ({"gui_focus": ["x"], "trash_origin": ["x"]}, "USER_GUI_CONFIRMED", {"gui_focus": "HOLD", "trash_origin": "HOLD"}),
        "R5": ({"proposal": ["x"], "human_exec": ["x"], "proposer": "claude-code"}, "AI_WRITTEN_USER_EXECUTED",
               {"proposal": "HOLD", "human_exec": "HOLD"}),
    }

    def test_full_and_leave_one_out(self):
        for name, (ev, verdict, removals) in self.FULL.items():
            with self.subTest(rule=name):
                r = afa.judge(ev)
                self.assertEqual(r["verdict"], verdict)
                self.assertTrue(r["confirmed"] and r["satisfied"] and r["rules"])
            for key, expected in removals.items():
                with self.subTest(rule=name, removed=key):
                    e = copy.deepcopy(ev); e.pop(key)
                    r = afa.judge(e)
                    self.assertEqual(r["verdict"], expected)
                    self.assertFalse(r["confirmed"])
                    if key not in ("agent_exec",):
                        self.assertTrue(any(afa.EVIDENCE[key] in m for m in r["missing"]), r["missing"])

    def test_gui_is_blocked(self):
        base = {"office": ["x"], "gui_focus": ["x"], "trash_origin": ["x"], "fse": ["x"]}
        self.assertEqual(afa.judge(base)["verdict"], "USER_GUI_CONFIRMED")
        for k in ("agent_record", "session_deleted", "sessions_uncollected", "cli_ambiguous"):
            with self.subTest(block=k):
                r = afa.judge(dict(base, **{k: ["reason"]}))
                self.assertEqual(r["verdict"], "HOLD")
                self.assertTrue(r["blocked"])

    def test_deletion_guard_only_limits_gui(self):
        g = {"session_deleted": ["x"]}
        self.assertEqual(afa.judge(dict(g, shell_cmd=["x"]))["verdict"], "USER_CLI_CONFIRMED")
        self.assertEqual(afa.judge(dict(g, agent_exec=["x"], agent_fse=["x"], agents=["codex"]))["verdict"], "AI_CONFIRMED")

    def test_conflict(self):
        for k in ("shell_cmd", "human_exec"):
            r = afa.judge({"agent_exec": ["x"], "agent_fse": ["x"], "agents": ["codex"], k: ["x"]})
            self.assertEqual((r["verdict"], r["rules"]), ("CONFLICT", ["R7b"]))

    def test_unknown_result_never_confirms(self):
        self.assertEqual(afa.judge({"agent_unknown": ["x"], "fse": ["x"], "agents": ["codex"]})["verdict"], "SESSION_RECORD_ONLY")

    def test_uncollected_source_is_named(self):
        r = afa.judge({"agent_exec": ["x"], "agents": ["codex"], "unavailable": {"fsevents"}})
        self.assertIn("source not collected", " ".join(r["missing"]))


class EndToEnd(Base):
    def test_R1_ai_confirmed_and_removals(self):
        def build(session=True, fse=True, when=10, name="a.png"):
            c = self.case()
            if session:
                c.claude(Claude().tool(at(10), command="rm a.png"))
            if fse:
                c.fse((at(5), [(D + "zz.txt", flags("modified"), 9)]), (at(when + 2), [REMOVED(name)]))
            return c.run()
        f = build().find("a.png")
        self.verdict(f, "AI_CONFIRMED", "R1")
        self.assertEqual((f["author"], f["executor"]), ("Claude(Code)", "Claude(Code)"))
        self.verdict(build(fse=False).find("a.png"), "SESSION_RECORD_ONLY", "R2")
        self.verdict(build(session=False).find("a.png"), "HOLD", "R7a")
        self.verdict(build(name="b.png").find("a.png"), "SESSION_RECORD_ONLY", "R2")
        late = [f for f in build(when=600).findings if f["path"].endswith("a.png")]
        # window (5 min, 602 min] contains the execution: coarse but valid
        self.assertEqual([f["verdict"] for f in late], ["AI_CONFIRMED"])

    def test_R1_other_window(self):
        c = self.case().claude(Claude().tool(at(10), command="rm a.png")).fse(
            (at(30), [(D + "zz.txt", flags("modified"), 9)]), (at(60), [REMOVED("a.png")])).run()
        self.assertEqual(sorted(f["verdict"] for f in c.findings if f["path"].endswith("a.png")), ["HOLD", "SESSION_RECORD_ONLY"])

    def test_R1_needs_fitting_flags(self):
        c = self.case().claude(Claude().tool(at(10), command="rm a.png")).fse((at(12), [(D + "a.png", flags("xattr_mod"), 5)])).run()
        self.verdict(c.find("a.png"), "SESSION_RECORD_ONLY", "R2")

    def test_same_name_other_folder_is_separate(self):
        c = self.case().claude(Claude().tool(at(10), command="rm a.png")).fse(
            (at(12), [REMOVED("a.png"), (HOME + "/Desktop/a.png", flags("removed"), 6)])).run()
        self.verdict(c.find("a.png"), "AI_CONFIRMED", "R1")
        self.verdict(c.find(HOME + "/Desktop/a.png"), "HOLD", "R7a")

    def test_R3_cli(self):
        c = self.case().shell("cd ~/Downloads", "rm a.docx").fse((at(5), [REMOVED("a.docx")])).run()
        f = c.find("a.docx")
        self.verdict(f, "USER_CLI_CONFIRMED", "R3")
        self.assertEqual((f["author"], f["executor"]), ("User", "User"))
        c = self.case().fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx"), "HOLD", "R7a")

    def test_R3_untimed_command_with_several_windows(self):
        c = self.case().shell("cd ~/Downloads", "rm a.docx").office((D + "a.docx", at(1))).fse(
            (at(5), [REMOVED("a.docx")]), (at(20), [REMOVED("a.docx", 6)])).run()
        rs = [f for f in c.findings if f["path"] == D + "a.docx"]
        self.assertEqual(sorted(f["verdict"] for f in rs), ["HOLD", "HOLD", "USER_CLI_CONFIRMED"])
        self.assertTrue(any("2 FSEvents windows fit" in n for f in rs for n in f["notes"]))

    def gui(self, office=True, focus=True, trash=True, fse=True, extra=None):
        c = self.case()
        if office:
            c.office((D + "a.docx", at(1)))
        if focus:
            c.knowledge((at(2), at(4), "com.apple.finder"))
        if trash:
            c.trash(("a.docx", "Users/tester/Downloads/", "a.docx"))
        logs = [(D + "a.docx", flags("renamed"), 5), (HOME + "/.Trash/a.docx", flags("renamed"), 5)] if fse else []
        c.fse((at(5), logs + (extra or [])))
        return c

    def test_R4_gui_and_removals(self):
        T, F = True, False
        for o, k, t, e, want in [(T, T, T, T, "USER_GUI_CONFIRMED"), (F, T, T, T, "USER_GUI_CONFIRMED"), (T, F, T, T, "USER_GUI_CONFIRMED"),
                                 (T, T, F, T, "USER_GUI_CONFIRMED"), (T, T, T, F, "USER_GUI_CONFIRMED"), (F, F, T, T, "HOLD")]:
            with self.subTest(office=o, focus=k, trash=t, fse=e):
                f = self.gui(o, k, t, e).run().find("a.docx", "trash")
                self.assertEqual(f["verdict"], want, f)
        self.assertEqual([f for f in self.gui(T, T, F, F).run().findings if f["path"].endswith("a.docx")], [])

    def test_R4_blocked_by_agent_record(self):
        c = self.gui().claude(Claude().tool(at(300), command="mv a.docx ~/.Trash/")).run()
        self.assertNotIn("USER_GUI_CONFIRMED", [f["verdict"] for f in c.findings])

    def test_R8_deleted_session(self):
        gone = (HOME + "/.claude/projects/p/old.jsonl", flags("removed"), 77)
        c = self.gui(extra=[gone]).run()
        f = c.find("a.docx", "trash")
        self.assertEqual((f["verdict"], f["rules"]), ("HOLD", ["R7a", "R8"]))
        self.assertTrue(any("session file removed" in b for b in f["blocked"]))

    def test_R8_store_not_collected(self):
        c = self.gui(focus=False).knowledge((at(1), at(2), "com.openai.codex")).run()
        self.assertEqual(c.find("a.docx", "trash")["verdict"], "HOLD")

    def test_R8_wal_cleanup_is_not_a_deletion_sign(self):
        c = self.case().fse((at(5), [(HOME + "/.gemini/antigravity/conversations/x.db-wal", flags("removed"), 7)])).run()
        self.assertEqual(c.ctx.deleted, [])

    def r5(self, proposed=True, human=True, origin=True, fse=True):
        s = Claude()
        if proposed:
            s.say(at(1), "Run this yourself:\n```bash\nrm a.docx\n```")
        if human:
            s.user_bash(at(3), "rm a.docx", origin)
        c = self.case().claude(s)
        c.fse((at(5), [REMOVED("a.docx")] if fse else []))
        return c.run()

    def test_R5_and_removals(self):
        f = self.r5().find("a.docx")
        self.verdict(f, "AI_WRITTEN_USER_EXECUTED", "R5")
        self.assertEqual((f["author"], f["executor"]), ("Claude(Code)", "User"))
        self.assertEqual(self.r5(proposed=False).find("a.docx")["verdict"], "HOLD")
        self.assertEqual(self.r5(human=False).find("a.docx")["verdict"], "HOLD")
        self.assertEqual(self.r5(origin=False).find("a.docx")["verdict"], "HOLD")

    def test_R5_blocked_agent_command_run_by_user(self):
        s = Claude().tool(at(1), ok=False, output="Permission denied by user", command="rm a.docx").user_bash(at(3), "rm a.docx")
        f = self.case().claude(s).fse((at(5), [REMOVED("a.docx")])).run().find("a.docx")
        self.verdict(f, "AI_WRITTEN_USER_EXECUTED", "R5")

    def test_human_prompt_is_not_an_execution(self):
        c = self.case().claude(Claude().prompt(at(1), "rm a.docx please").tool(at(2), command="rm a.docx")).fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx"), "AI_CONFIRMED", "R1")

    def test_R6_auxiliary_never_confirms(self):
        c = self.case().tcc(("kTCCServiceSystemPolicyDownloadsFolder", "com.openai.codex", 2, 1)).knowledge(
            (at(1), at(4), "com.apple.Terminal")).fse((at(5), [REMOVED("a.docx")])).run()
        f = c.find("a.docx")
        self.verdict(f, "HOLD", "R7a")
        self.assertEqual(len(f["auxiliary"]), 2)

    def test_R7b_conflict(self):
        c = self.case().claude(Claude().tool(at(3), command="rm a.docx")).shell("cd ~/Downloads", "rm a.docx").fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx"), "CONFLICT", "R7b")

    def test_R9_attempt(self):
        s = Claude().tool(at(3), ok=False, output="Exit code 1\nrm: a.docx: Operation not permitted", command="rm a.docx")
        f = self.case().claude(s).fse((at(5), [(D + "a.docx", flags("modified"), 5)])).run().find("a.docx", "file_delete")
        self.verdict(f, "ATTEMPT_ONLY", "R9")
        self.assertIn("present", f["final_state"])
        self.assertTrue(f["refusal_present"])

    def test_R9_attempt_then_change(self):
        s = Claude().tool(at(3), ok=False, output="Exit code 1", command="rm a.docx && false")
        f = self.case().claude(s).fse((at(5), [REMOVED("a.docx")])).run().find("a.docx")
        self.verdict(f, "ATTEMPT_ONLY", "R9")
        self.assertTrue(any("despite the failure" in n for n in f["notes"]))

    def test_R3_inferred_path_needs_another_artifact(self):
        c = self.case().shell("rm q.docx").run()
        self.verdict(c.find(HOME + "/q.docx"), "HOLD", "R7a")
        c = self.case().shell("rm q.docx").fse((at(5), [(HOME + "/q.docx", flags("removed"), 5)])).run()
        self.verdict(c.find(HOME + "/q.docx"), "USER_CLI_CONFIRMED", "R3")

    def test_wildcard_skips_system_temporary_files(self):
        S = HOME + "/Library/Application Support/com.apple.sharedfilelist/x.RecentDocuments.sfl4"
        c = self.case().shell("rm ~/Library/Application\\ Support/com.apple.sharedfilelist/x.RecentDocuments.sfl*").fse(
            (at(5), [(S, flags("removed"), 5), (S + ".sb-1-a", flags("renamed"), 6)]), (at(9), [(S, flags("renamed", "modified"), 6)])).run()
        self.assertEqual([(f["path"], f["verdict"], f["window"][1]) for f in c.findings if f["verdict"] != "HOLD"],
                         [(S, "USER_CLI_CONFIRMED", at(5).isoformat())])

    def test_session_from_other_host_is_not_used(self):
        c = self.case().claude(Claude(cwd="C:\\Users\\other\\x").tool(at(3), command="rm /Users/tester/Downloads/a.docx")).fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx"), "HOLD", "R7a")
        self.assertTrue(c.ctx.sessions[0]["foreign_host"])

    def test_copied_log_times_are_not_used(self):
        c = self.case().claude(Claude().tool(at(3), command="rm a.docx"))
        c.fse(*[(at(5), [REMOVED("a.docx")] if i == 3 else []) for i in range(12)])
        for n in os.listdir(c.path("DATA_.fseventsd")):
            os.utime(c.path("DATA_.fseventsd", n), (at(9999).timestamp(),) * 2)
        self.assertIn("SESSION_RECORD_ONLY", [f["verdict"] for f in c.run().findings if f["path"].endswith("a.docx")])


if __name__ == "__main__":
    unittest.main()
