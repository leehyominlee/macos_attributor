"""One test per rule, plus tests that remove one piece of evidence at a time."""
import copy, os, shutil, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures import HOME, Case, Claude, afa, at, flags, iso, write_fsevents, write_jsonl, write_knowledge  # noqa: E402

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


class AllCombinations(unittest.TestCase):
    """Every combination of evidence, checked against the written rules rather than against the code."""
    KEYS = ["agent_exec", "agent_fse", "agent_unknown", "agent_attempt", "shell_cmd", "shell_fse", "office", "gui_focus", "trash_origin",
            "fse", "proposal", "human_exec", "human_fse", "agent_record", "session_deleted", "cli_ambiguous", "agent_screen"]

    def test_verdicts_follow_the_written_rules(self):
        import itertools
        for bits in itertools.product((0, 1), repeat=len(self.KEYS)):
            h = dict(zip(self.KEYS, bits))
            agent = h["agent_exec"] or h["agent_unknown"] or h["agent_attempt"]
            if (h["agent_fse"] and not h["agent_exec"]) or (h["shell_fse"] and not h["shell_cmd"]) or (h["human_fse"] and not h["human_exec"]) or (agent and not h["agent_record"]) \
                    or ((h["agent_fse"] or h["shell_fse"] or h["human_fse"]) and not h["fse"]):
                continue                        # cannot occur
            r = afa.judge(dict({k: ["x"] for k in self.KEYS if h[k]}, agents=["codex"] if agent else [], proposer="codex"))
            user = h["shell_cmd"] or h["human_exec"]
            must = {
                "AI_CONFIRMED": h["agent_exec"] and h["agent_fse"] and not user,
                "CONFLICT": (h["agent_exec"] or h["agent_unknown"]) and user,
                "AI_WRITTEN_USER_EXECUTED": h["proposal"] and h["human_exec"] and h["human_fse"] and not h["agent_exec"] and not h["agent_unknown"],
            }
            for v, expected in must.items():
                self.assertEqual(r["verdict"] == v, bool(expected), (v, h))
            if r["verdict"] == "USER_CLI_CONFIRMED":
                self.assertTrue(h["shell_cmd"] and h["shell_fse"], h)
            if r["verdict"] == "SHELL_RECORD_ONLY":
                self.assertTrue(h["shell_cmd"] and not h["shell_fse"], h)
            if r["verdict"] == "USER_GUI_PRESUMED":
                self.assertTrue((h["office"] or h["gui_focus"]) and (h["trash_origin"] or h["fse"]), h)
                self.assertFalse(h["agent_record"] or h["session_deleted"] or h["cli_ambiguous"] or h["agent_screen"] or user, h)
            self.assertEqual((r["confirmed"], r["level"] == "presumed"), (r["verdict"] in afa.CONFIRMED, r["verdict"] == "USER_GUI_PRESUMED"))
            if r["level"] != "none":            # no actor without a record outside the sessions and the history
                self.assertTrue(h["fse"] or h["trash_origin"], h)


class RuleEngine(unittest.TestCase):
    """judge() alone: verdict for each rule and for each removal."""
    FULL = {
        "R1": ({"agent_exec": ["x"], "agent_fse": ["x"], "fse": ["x"], "agents": ["codex"], "agent_record": ["x"]}, "AI_CONFIRMED",
               {"agent_fse": "SESSION_RECORD_ONLY", "agent_exec": "HOLD"}),
        "R3": ({"shell_cmd": ["x"], "shell_fse": ["x"], "fse": ["x"]}, "USER_CLI_CONFIRMED", {"shell_cmd": "HOLD", "shell_fse": "SHELL_RECORD_ONLY"}),
        "R4 office+fse": ({"office": ["x"], "fse": ["x"]}, "USER_GUI_PRESUMED", {"office": "HOLD", "fse": "HOLD"}),
        "R4 office+trash": ({"office": ["x"], "trash_origin": ["x"]}, "USER_GUI_PRESUMED", {"office": "HOLD", "trash_origin": "HOLD"}),
        "R4 focus+fse": ({"gui_focus": ["x"], "fse": ["x"]}, "USER_GUI_PRESUMED", {"gui_focus": "HOLD", "fse": "HOLD"}),
        "R4 focus+trash": ({"gui_focus": ["x"], "trash_origin": ["x"]}, "USER_GUI_PRESUMED", {"gui_focus": "HOLD", "trash_origin": "HOLD"}),
        "R5": ({"proposal": ["x"], "human_exec": ["x"], "human_fse": ["x"], "fse": ["x"], "proposer": "claude-code"}, "AI_WRITTEN_USER_EXECUTED",
               {"proposal": "HOLD", "human_exec": "HOLD", "human_fse": "SESSION_RECORD_ONLY"}),
    }

    def test_full_and_leave_one_out(self):
        for name, (ev, verdict, removals) in self.FULL.items():
            with self.subTest(rule=name):
                r = afa.judge(ev)
                self.assertEqual(r["verdict"], verdict)
                self.assertEqual(r["level"], "presumed" if name.startswith("R4") else "confirmed")
                self.assertTrue(r["satisfied"] and r["rules"])
            for key, expected in removals.items():
                with self.subTest(rule=name, removed=key):
                    e = copy.deepcopy(ev); e.pop(key)
                    r = afa.judge(e)
                    self.assertEqual(r["verdict"], expected)
                    self.assertEqual(r["level"], "none")
                    if key not in ("agent_exec",):
                        self.assertTrue(any(afa.EVIDENCE[key] in m for m in r["missing"]), r["missing"])

    def test_gui_is_blocked(self):
        base = {"office": ["x"], "gui_focus": ["x"], "trash_origin": ["x"], "fse": ["x"]}
        self.assertEqual(afa.judge(base)["verdict"], "USER_GUI_PRESUMED")
        for k in ("agent_record", "session_deleted", "sessions_uncollected", "cli_ambiguous", "program_path", "agent_running", "agent_screen"):
            with self.subTest(block=k):
                r = afa.judge(dict(base, **{k: ["reason"]}))
                self.assertEqual(r["verdict"], "HOLD")
                self.assertTrue(r["blocked"])

    def test_deletion_guard_only_limits_gui(self):
        g = {"session_deleted": ["x"]}
        self.assertEqual(afa.judge(dict(g, shell_cmd=["x"], shell_fse=["x"]))["verdict"], "USER_CLI_CONFIRMED")
        self.assertEqual(afa.judge(dict(g, agent_exec=["x"], agent_fse=["x"], agents=["codex"]))["verdict"], "AI_CONFIRMED")

    def test_conflict(self):
        for k in ("shell_cmd", "human_exec"):
            r = afa.judge({"agent_exec": ["x"], "agent_fse": ["x"], "agents": ["codex"], k: ["x"]})
            self.assertEqual((r["verdict"], r["rules"]), ("CONFLICT", ["R7b"]))
            r = afa.judge({"agent_unknown": ["x"], "fse": ["x"], "agents": ["codex"], k: ["x"]})
            self.assertEqual((r["verdict"], r["rules"]), ("CONFLICT", ["R7b"]))
            r = afa.judge({"agent_attempt": ["x"], "fse": ["x"], "agents": ["codex"], k: ["x"]})      # a failed command does not compete
            self.assertNotEqual(r["verdict"], "CONFLICT")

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
        self.verdict(f, "USER_CLI_CONFIRMED", "R3a")
        self.assertEqual((f["author"], f["executor"]), ("User", "User"))
        c = self.case().fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx"), "HOLD", "R7a")

    def test_R3_untimed_command_with_several_windows(self):
        c = self.case().shell("cd ~/Downloads", "rm a.docx").office((D + "a.docx", at(1))).fse(
            (at(5), [REMOVED("a.docx")]), (at(20), [REMOVED("a.docx", 6)])).run()
        rs = [f for f in c.findings if f["path"] == D + "a.docx"]
        self.assertEqual(sorted(f["verdict"] for f in rs), ["HOLD", "HOLD", "SHELL_RECORD_ONLY"])
        self.assertTrue(any("2 FSEvents windows fit" in n for f in rs for n in f["notes"]))
        self.assertTrue(any("2 windows fit" in m for f in rs for m in f["missing"]))

    def test_R3b_history_alone_does_not_confirm(self):
        for logs in ([], [(at(5), [(D + "b.docx", flags("removed"), 5)])], [(at(5), [(D + "a.docx", flags("modified"), 5)])]):
            c = self.case().shell("cd ~/Downloads", "rm a.docx").office((D + "a.docx", at(1)))
            f = (c.fse(*logs) if logs else c).run().find("a.docx", "file_delete")
            self.verdict(f, "SHELL_RECORD_ONLY", "R3b")
            self.assertEqual((f["confirmed"], f["author"], f["executor"]), (False, "User", "Undetermined"))

    def test_R3b_never_becomes_a_gui_confirmation(self):
        g = {"office": ["x"], "gui_focus": ["x"], "trash_origin": ["x"], "fse": ["x"], "shell_cmd": ["x"]}
        self.assertEqual(afa.judge(g)["verdict"], "SHELL_RECORD_ONLY")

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
        for o, k, t, e, want in [(T, T, T, T, "USER_GUI_PRESUMED"), (F, T, T, T, "USER_GUI_PRESUMED"), (T, F, T, T, "USER_GUI_PRESUMED"),
                                 (T, T, F, T, "USER_GUI_PRESUMED"), (T, T, T, F, "USER_GUI_PRESUMED"), (F, F, T, T, "HOLD")]:
            with self.subTest(office=o, focus=k, trash=t, fse=e):
                f = self.gui(o, k, t, e).run().find("a.docx", "trash")
                self.assertEqual(f["verdict"], want, f)
        self.assertEqual([f for f in self.gui(T, T, F, F).run().findings if f["path"].endswith("a.docx")], [])

    def test_R4_blocked_by_agent_record(self):
        c = self.gui().claude(Claude().tool(at(300), command="mv a.docx ~/.Trash/")).run()
        self.assertNotIn("USER_GUI_PRESUMED", [f["verdict"] for f in c.findings])

    def one(self, path, action, app, *fl, extra=(), agent=None, trash=None):
        c = self.case().knowledge((at(2), at(4), app)).fse((at(0), [("private/v", flags("modified"), 2)]), (at(5), [(path, flags(*fl), 5)] + list(extra)))
        if agent:
            c.claude(agent)
        if trash:
            c.trash(trash)
        return c.run().find(path, action)

    def test_R4_app_must_be_able_to_perform_the_action(self):
        finder, word, preview = "com.apple.finder", "com.microsoft.Word", "com.apple.Preview"
        for app, action, name, fl, ok in [
                (finder, "content_modify", "a.docx", ["modified"], False), (word, "content_modify", "a.docx", ["modified"], True),
                (word, "content_modify", "a.png", ["modified"], False), (preview, "content_modify", "a.png", ["modified"], True),
                (finder, "file_delete", "a.docx", ["removed"], True), (word, "file_delete", "a.docx", ["removed"], False),
                (finder, "file_copy", "a.docx", ["created", "cloned"], True), (finder, "archive", "a.zip", ["created"], True)]:
            with self.subTest(app=app, action=action, name=name):
                f = self.one(D + name, action, app, *fl)
                self.assertEqual(f["verdict"], "USER_GUI_PRESUMED" if ok else "HOLD", f)
                if not ok:
                    self.assertTrue(any("cannot perform this action" in m for m in f["missing"]), f["missing"])

    def test_R4_not_for_files_that_programs_manage(self):
        for p in (HOME + "/.config.json", HOME + "/.tool/a.json", HOME + "/Pictures/Photos Library.photoslibrary/database/a.db", HOME + "/Movies/X.fcpbundle/a.db"):
            with self.subTest(p):
                f = self.one(p, "file_delete", "com.apple.finder", "removed")
                self.assertEqual(f["verdict"], "HOLD")
                self.assertTrue(any("written by programs" in b for b in f["blocked"]), f["blocked"])
        self.verdict(self.one(HOME + "/.Trash/a.docx", "trash_empty", "com.apple.finder", "removed"), "USER_GUI_PRESUMED", "R4")

    def test_R4_by_product_of_an_agent_script(self):
        run = lambda t, cwd=D[:-1]: Claude(cwd=cwd).tool(at(t), command="python3 render.py")
        go = lambda agent: self.one(D + "out/page.png", "file_delete", "com.apple.finder", "removed", agent=agent)
        f = go(run(3))
        self.assertEqual(f["verdict"], "HOLD")
        self.assertTrue(any("agent script or program ran in this folder" in b for b in f["blocked"]))
        self.verdict(go(run(60)), "USER_GUI_PRESUMED", "R4")                      # another window
        self.verdict(go(run(3, HOME + "/Other")), "USER_GUI_PRESUMED", "R4")      # another folder
        self.verdict(go(run(3, HOME)), "USER_GUI_PRESUMED", "R4")                 # the home folder is too wide

    def test_R4_warns_when_an_agent_was_active_in_the_window(self):
        go = lambda t: self.one(D + "a.docx", "file_delete", "com.apple.finder", "removed", agent=Claude(cwd=HOME + "/Other").tool(at(t), command="ls"))
        near, far = go(3), go(60)
        for f, want in ((near, ["Claude(Code)"]), (far, [])):
            self.verdict(f, "USER_GUI_PRESUMED", "R4")                             # a warning never changes the verdict
            self.assertEqual((f["agent_activity"], any("agent active in this window" in n for n in f["notes"])), (want, bool(want)))

    def test_R4_not_when_an_agent_operated_the_screen(self):
        tool = "mcp__remote-devices__computer_app_"
        go = lambda t, name, app="com.apple.finder", ok=True, **kw: self.one(
            D + "a.docx", "trash", "com.apple.finder", "renamed", extra=[(HOME + "/.Trash/a.docx", flags("renamed"), 5)],
            agent=Claude(cwd=HOME + "/Other").tool(at(t), name=name, ok=ok, summary="App: " + app, **kw), trash=("a.docx", "Users/tester/Downloads/", "a.docx"))
        for args in ((3, tool + "click"), (3, tool + "menu"), (3, tool + "batch"), (3, "mcp__computer-use__left_click_drag", "not recorded")):
            f = go(*args)
            self.verdict(f, "HOLD", "R7a")
            self.assertTrue(any("operated the screen" in b for b in f["blocked"]), f["blocked"])
        for args in ((60, tool + "click"), (3, tool + "click", "com.microsoft.Word"), (3, tool + "screenshot"), (3, tool + "list_windows"),
                     (3, tool + "click", "com.apple.finder", False), (3, "mcp__Claude_Browser__computer"), (3, "mcp__remote-devices__computer_request_access")):
            self.verdict(go(*args), "USER_GUI_PRESUMED", "R4")          # other window or app, only looked, failed, a web page
        script = lambda cmd: self.one(D + "a.docx", "file_delete", "com.apple.finder", "removed", agent=Claude(cwd=HOME + "/Other").tool(at(3), command=cmd))
        self.verdict(script("osascript -e 'tell application \"System Events\" to keystroke \"x\"'"), "HOLD", "R7a")
        self.verdict(script("osascript -e 'tell application \"Finder\" to delete selection'"), "HOLD", "R7a")

    def test_agent_on_the_screen_does_not_weaken_other_rules(self):
        c = self.case().shell("rm ~/Downloads/a.docx").fse((at(5), [(D + "a.docx", flags("removed"), 5)]))
        c.claude(Claude().tool(at(3), name="mcp__computer-use__left_click"))
        self.verdict(c.run().find("a.docx"), "USER_CLI_CONFIRMED", "R3a")

    def test_which_commands_leave_by_products(self):
        for cmd, want in (("ls -la && find . -type l -delete", False), ("LANG=C sudo rm a.docx; cat b | wc -l", False), ("python3 x.py", True),
                          ("ls; ./render.sh", True), ("/opt/bin/soffice --convert-to pdf a.docx", True), ("/bin/rm a.docx", False)):
            self.assertEqual(afa.leaves_by_products(cmd), want, cmd)

    def test_R4_put_back_record_outweighs_a_running_script(self):
        f = self.one(D + "a.docx", "trash", "com.apple.finder", "renamed", extra=[(HOME + "/.Trash/a.docx", flags("renamed"), 5)],
                     agent=Claude().tool(at(3), command="python3 render.py"), trash=("a.docx", "Users/tester/Downloads/", "a.docx"))
        self.verdict(f, "USER_GUI_PRESUMED", "R4")

    def test_program_path(self):
        for p, managed in ((D + "a.docx", False), (HOME + "/.Trash/a.docx", False), (HOME + "/.Trash/.env", True), ("/Volumes/U/.Trashes/501/a.pdf", False),
                           (HOME + "/Library/x/a.db", True), (D + "deck.key", False), (D + "deck.key/Index.zip", True), ("/Volumes/USB", False)):
            self.assertEqual(bool(afa.program_path(p)), managed, p)

    def test_every_gui_app_has_a_capability(self):
        self.assertEqual(set(afa.GUI_APP_CAN), afa.GUI_APPS)

    def test_R8_deleted_session(self):
        gone = (HOME + "/.claude/projects/p/old.jsonl", flags("removed"), 77)
        c = self.gui(extra=[gone]).run()
        f = c.find("a.docx", "trash")
        self.assertEqual((f["verdict"], f["rules"]), ("HOLD", ["R7a", "R8"]))
        self.assertTrue(any("session file removed" in b for b in f["blocked"]))

    def test_R8_deletion_before_the_window(self):
        """Only a deletion that was over before the window of the change began is ignored."""
        gone, other = (HOME + "/.claude/projects/p/old.jsonl", flags("removed"), 77), ("private/v", flags("modified"), 2)
        change = [(D + "a.docx", flags("renamed"), 5), (HOME + "/.Trash/a.docx", flags("renamed"), 5)]
        def run(*logs):
            c = self.case().knowledge((at(12), at(14), "com.apple.finder")).trash(("a.docx", "Users/tester/Downloads/", "a.docx"))
            c.claude(Claude(cwd=HOME + "/Other").tool(at(1), command="ls"))         # another session is still there
            c.fse(*logs)
            return c.run()
        start = (at(0), [other])
        c = run(start, (at(5), [gone]), (at(10), [other]), (at(15), change))        # earlier
        f = c.find("a.docx", "trash")
        self.verdict(f, "USER_GUI_PRESUMED", "R4")
        self.assertEqual(len(c.ctx.deleted), 1)                                     # still listed in the report
        self.assertTrue(any("not applied (R8)" in n for n in f["notes"]))
        self.verdict(run(start, (at(10), [gone]), (at(15), change)).find("a.docx", "trash"), "USER_GUI_PRESUMED", "R4")      # up to the start
        for name, logs in {"same window": (start, (at(10), [other]), (at(15), change + [gone])),
                           "later": (start, (at(10), [other]), (at(15), change), (at(20), [gone])),
                           "start of the window unknown": ((at(15), change + [gone]),)}.items():
            with self.subTest(name):
                f = run(*logs).find("a.docx", "trash")
                self.assertEqual((f["verdict"], f["rules"]), ("HOLD", ["R7a", "R8"]))

    def test_R8_removal_command(self):
        """A command with a time counts from that time; a shell command without a time always counts."""
        logs = [(at(0), [("private/v", flags("modified"), 2)]), (at(10), [("private/v", flags("modified"), 2)]), (at(15), [(D + "a.docx", flags("removed"), 5)])]
        def run(t):
            s = Claude(cwd=HOME + "/Other").tool(at(t), command="rm -rf ~/.codex/sessions")
            return self.case().knowledge((at(12), at(14), "com.apple.finder")).claude(s).fse(*logs).run()
        self.verdict(run(3).find("a.docx", "file_delete"), "USER_GUI_PRESUMED", "R4")
        self.assertEqual(run(13).find("a.docx", "file_delete")["verdict"], "HOLD")

    def test_R8_unknown_times_count(self):
        t = at(5)
        for a, b, want in ((None, t, True), (t, None, True), (None, None, True), (t, t, False), (at(6), t, True), (at(4), t, False)):
            self.assertEqual(afa.deletion_counts(a, b), want)

    def test_R8_store_not_collected(self):
        c = self.gui(focus=False).knowledge((at(1), at(2), "com.openai.codex")).run()
        self.assertEqual(c.find("a.docx", "trash")["verdict"], "HOLD")

    def volume(self, agent=None, content=None, focus=True):
        """A mounted home in which the user deleted x.docx in Finder. agent: whose session store lies on the disk;
        content: None for an empty folder, "junk" for a file without a session, "session" for a readable one."""
        root = os.path.join(self.case().dir, "vol")
        home = root + HOME
        L = home + "/Library/Application Support"
        os.makedirs(L + "/Knowledge")
        write_fsevents(root + "/.fseventsd", [(at(0), [("private/v", flags("modified"), 2)]), (at(20), [(HOME + "/Documents/x.docx", flags("removed"), 5)])])
        app = {"codex": "com.openai.codex", "claude-chat": "com.anthropic.claudefordesktop", "antigravity": "com.google.antigravity"}.get(agent)
        write_knowledge(L + "/Knowledge/knowledgeC.db", [(at(9), at(11), "com.apple.finder")] + ([(at(2), at(8), app)] if focus and app else []))
        store = {"codex": home + "/.codex/sessions/rollout-1.jsonl", "claude-code": home + "/.claude/projects/p/1.jsonl",
                 "antigravity": home + "/.gemini/antigravity/brain/b/transcript.jsonl",
                 "claude-chat": L + "/Claude/IndexedDB/https_claude.ai_0.indexeddb.leveldb/000003.log"}.get(agent)
        if store:
            os.makedirs(os.path.dirname(store))
            if content == "session":
                Claude(cwd=HOME + "/Other").tool(at(1), command="ls").save(home + "/.claude")
            if content:
                with open(store, "wb") as f:
                    f.write(b"\0" * 50)
        src = afa.discover_live(home, root)
        events, ctx = afa.collect(src, HOME, afa.Report())
        f = [x for x in afa.attribute(events, ctx) if x["path"] == HOME + "/Documents/x.docx"]
        self.assertEqual(len(f), 1)
        return f[0], ctx

    def test_R8_store_on_disk_without_a_readable_session(self):
        for agent in ("codex", "claude-code", "antigravity", "claude-chat"):
            for focus in (True, False):         # the unread file alone shows that the agent was used
                with self.subTest(agent=agent, focus=focus):
                    f, ctx = self.volume(agent, "junk", focus)
                    self.assertEqual((f["verdict"], f["rules"]), ("HOLD", ["R7a", "R8"]))
                    self.assertIn("no session could be read", " ".join(f["blocked"]))
                    self.assertEqual(ctx.unread, {agent})

    def test_R8_empty_store_blocks_only_an_agent_that_was_used(self):
        self.assertEqual(self.volume("codex", None, focus=True)[0]["verdict"], "HOLD")
        self.assertEqual(self.volume("codex", None, focus=False)[0]["verdict"], "USER_GUI_PRESUMED")
        self.assertEqual(self.volume()[0]["verdict"], "USER_GUI_PRESUMED")

    def test_R8_does_not_block_when_the_sessions_were_read(self):
        f, ctx = self.volume("claude-code", "session")
        self.assertEqual((f["verdict"], ctx.unread), ("USER_GUI_PRESUMED", set()))

    def test_R8_unread_store_in_a_loose_collection(self):
        c = self.gui()
        self.assertEqual(c.run().find("a.docx", "trash")["verdict"], "USER_GUI_PRESUMED")
        d = c.path("Claude", "IndexedDB", "https_claude.ai_0.indexeddb.leveldb")
        os.makedirs(d)
        with open(os.path.join(d, "000003.log"), "wb") as f:
            f.write(b"\0" * 50)
        f = c.run().find("a.docx", "trash")
        self.assertEqual((f["verdict"], f["rules"]), ("HOLD", ["R7a", "R8"]))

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
        self.verdict(f, "AI_WRITTEN_USER_EXECUTED", "R5a")
        self.assertEqual((f["author"], f["executor"]), ("Claude(Code)", "User"))
        self.assertEqual(self.r5(proposed=False).find("a.docx")["verdict"], "HOLD")
        self.assertEqual(self.r5(human=False).find("a.docx")["verdict"], "HOLD")
        self.assertEqual(self.r5(origin=False).find("a.docx")["verdict"], "HOLD")
        f = self.r5(fse=False).find("a.docx")
        self.verdict(f, "SESSION_RECORD_ONLY", "R5b")
        self.assertEqual((f["confirmed"], f["author"], f["executor"]), (False, "Claude(Code)", "Undetermined"))

    def user_shell(self, code):
        """Codex records a command that the user ran in its terminal; the agent tried the same command before and failed."""
        c = self.case()
        row = lambda m, src, x: {"timestamp": iso(at(m)), "type": "event_msg", "payload": {"type": "exec_command_end", "command": ["zsh", "-lc", "rm a.docx"],
                                 "cwd": D, "exit_code": x, "aggregated_output": "", "source": src}}
        write_jsonl(c.path("rollout-x.jsonl"), [
            {"timestamp": iso(at(0)), "type": "session_meta", "payload": {"id": "c1", "cwd": D, "originator": "codex_cli", "cli_version": "1"}},
            row(2, "agent", 1), row(3, "user_shell", code)])
        return c.fse((at(5), [REMOVED("a.docx")])).run().find("a.docx", "file_delete")

    def test_R5_needs_a_user_command_that_did_not_fail(self):
        self.verdict(self.user_shell(0), "AI_WRITTEN_USER_EXECUTED", "R5a")
        f = self.user_shell(1)
        self.verdict(f, "ATTEMPT_ONLY", "R9")
        self.assertTrue(any("run by the user failed" in n for n in f["notes"]))

    def test_R7b_agent_command_without_a_result_and_a_shell_command(self):
        s = Claude().tool(at(3), command="rm a.docx")
        s.rows = [x for x in s.rows if "tool_result" not in str(x)]             # the result was never recorded
        c = self.case().claude(s).shell("cd ~/Downloads", "rm a.docx").fse((at(5), [REMOVED("a.docx")])).run()
        self.verdict(c.find("a.docx", "file_delete"), "CONFLICT", "R7b")

    def test_R5_blocked_agent_command_run_by_user(self):
        s = Claude().tool(at(1), ok=False, output="Permission denied by user", command="rm a.docx").user_bash(at(3), "rm a.docx")
        f = self.case().claude(s).fse((at(5), [REMOVED("a.docx")])).run().find("a.docx")
        self.verdict(f, "AI_WRITTEN_USER_EXECUTED", "R5a")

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
        self.assertTrue(f["execution_blocked"])

    def test_R9_attempt_then_change(self):
        s = Claude().tool(at(3), ok=False, output="Exit code 1", command="rm a.docx && false")
        f = self.case().claude(s).fse((at(5), [REMOVED("a.docx")])).run().find("a.docx")
        self.verdict(f, "ATTEMPT_ONLY", "R9")
        self.assertTrue(any("despite the failure" in n for n in f["notes"]))

    def test_find_with_unevaluated_condition(self):
        s = Claude().tool(at(3), command="find ~/Downloads/x -type l -delete")
        c = self.case().claude(s).fse((at(5), [(D + "x/a.docx", flags("created"), 5)])).run()
        self.assertEqual([(f["path"], f["verdict"]) for f in c.findings if f["action"] == "file_delete"], [(D + "x/*", "SESSION_RECORD_ONLY")])

    def test_find_type_f_skips_folders(self):
        s = Claude().tool(at(3), command="find ~/Downloads/x -type f -delete")
        c = self.case().claude(s).fse((at(5), [(D + "x/a.docx", flags("removed"), 5), (D + "x/sub", flags("folder_created", "is_dir"), 6)])).run()
        self.assertEqual([(f["path"], f["verdict"]) for f in c.findings if f["action"] == "file_delete"], [(D + "x/a.docx", "AI_CONFIRMED")])

    def test_conditional_find_still_blocks_gui(self):
        def build(cond):
            c = self.case().office((D + "x/a.docx", at(4))).fse((at(5), [(D + "x/a.docx", flags("removed"), 5)]))
            return c.claude(Claude().tool(at(3), command="find ~/Downloads/x %s -delete" % cond)).run().find("x/a.docx", "file_delete")
        self.assertNotEqual(build("-mtime +1")["verdict"], "USER_GUI_PRESUMED")
        self.verdict(build("-type l"), "USER_GUI_PRESUMED", "R4")

    def test_mixed_window_warning_keeps_the_verdict(self):
        s = Claude().tool(at(3), command="touch -t 202601010000 a.docx")
        plain = [(D + "a.docx", flags("inode_meta_mod"), 5)]
        f = self.case().claude(s).fse((at(5), plain)).run().find("a.docx", "timestamp_change")
        self.verdict(f, "AI_CONFIRMED", "R1"); self.assertEqual(f["mixed_window"], [])
        roll = HOME + "/.codex/sessions/2026/10/20/rollout-x.jsonl"
        extra = {"Trash": [(D + "a.docx", flags("renamed"), 7), (HOME + "/.Trash/a.docx", flags("renamed"), 7)],
                 "ChatGPT(Codex)": [(roll, flags("modified"), 8)]}
        for word, recs in extra.items():
            with self.subTest(word):
                f = self.case().claude(s).fse((at(5), plain + recs)).run().find("a.docx", "timestamp_change")
                self.verdict(f, "AI_CONFIRMED", "R1")
                self.assertTrue(any(word in m for m in f["mixed_window"]), f["mixed_window"])
                self.assertTrue(any("mixed window" in n for n in f["notes"]))

    # ── v3.5 ──
    def codex_exec(self, c, cmd, minute, written=None, code=0, start=None):
        ms = lambda m: int(at(m).timestamp() * 1000)
        write_jsonl(c.path("rollout-x.jsonl"), [
            {"timestamp": iso(at(0)), "type": "session_meta", "payload": {"id": "c1", "cwd": D, "originator": "codex_cli", "cli_version": "1"}},
            {"timestamp": iso(at(minute if written is None else written)), "type": "event_msg", "payload": {
                "type": "item_completed", "started_at_ms": ms(minute if start is None else start), "completed_at_ms": ms(minute),
                "item": {"type": "CommandExecution", "command": ["zsh", "-lc", cmd], "cwd": D, "status": "completed", "exit_code": code, "source": "agent"}}}])
        return c

    def test_upload_is_reported_but_never_confirmed_for_an_agent(self):
        c = self.case().claude(Claude().tool(at(3), command="scp a.docx me@host:/in/")).fse((at(5), [(D + "a.docx", flags("inode_meta_mod"), 5)])).run()
        f = c.find("a.docx", "upload")
        self.assertEqual((f["verdict"], f["window_kst"]), ("SESSION_RECORD_ONLY", ""))
        self.assertTrue(any("arrival at the other host is not established" in n for n in f["notes"]))

    def test_upload_typed_by_the_user(self):
        c = self.case().shell("cd ~/Downloads", "curl -T a.docx https://example.test/x").fse((at(5), [(D + "a.docx", flags("modified"), 5)])).run()
        self.assertEqual(c.find("a.docx", "upload")["verdict"], "SHELL_RECORD_ONLY")

    def test_rsync_copy_is_confirmed_with_fsevents(self):
        cmd = "rsync -a a.docx b.docx"
        self.assertEqual(self.case().claude(Claude().tool(at(3), command=cmd)).fse((at(5), [(D + "b.docx", flags("created"), 5)])).run()
                         .find("b.docx", "file_copy")["verdict"], "AI_CONFIRMED")
        self.assertEqual(self.case().claude(Claude().tool(at(3), command=cmd)).run().find("b.docx", "file_copy")["verdict"], "SESSION_RECORD_ONLY")

    def pattern_delete(self, *logs):
        c = self.case().claude(Claude().tool(at(10), command="rm *.png")).fse(*logs).run()
        return {f["path"][len(D):]: f["verdict"] for f in c.findings if f["action"] == "file_delete"}

    def test_file_created_after_a_pattern_delete_is_not_its_target(self):
        old = (D + "old.png", flags("removed"), 1)
        self.assertEqual(self.pattern_delete((at(15), [old]), (at(60), [(D + "new.png", flags("created"), 2)])), {"old.png": "AI_CONFIRMED"})
        self.assertEqual(self.pattern_delete((at(15), [old, (D + "new.png", flags("created"), 2)])), {"old.png": "AI_CONFIRMED"})

    def test_file_that_existed_before_a_pattern_delete_stays(self):
        got = self.pattern_delete((at(5), [(D + "a.png", flags("created"), 1)]), (at(15), [(D + "a.png", flags("removed"), 1)]))
        self.assertEqual(got, {"a.png": "AI_CONFIRMED"})
        got = self.pattern_delete((at(15), [(D + "b.png", flags("created", "removed"), 1)]))      # both in one log: order unknown
        self.assertEqual(got, {"b.png": "AI_CONFIRMED"})
        got = self.pattern_delete((at(5), [(D + "x.txt", flags("created"), 9)]), (at(15), [(D + "x.txt", flags("modified"), 9)]),
                                  (at(60), [(D + "c.png", flags("modified"), 1)]))               # existed already, never removed
        self.assertEqual(got, {"c.png": "SESSION_RECORD_ONLY"})

    def test_codex_times_that_disagree_give_a_warning_only(self):
        fse = (at(5), [(D + "a.docx", flags("removed"), 5)])
        for written, start, warn in ((3, None, False), (5000, None, True), (3, 4, True)):
            f = self.codex_exec(self.case(), "rm a.docx", 3, written, start=start).fse(fse).run().find("a.docx", "file_delete")
            self.assertEqual((f["verdict"], bool(f["time_mismatch"])), ("AI_CONFIRMED", warn), (written, start))
            self.assertEqual(any(n.startswith("WARNING time mismatch") for n in f["notes"]), warn)

    def test_same_command_on_other_days_is_listed_per_run(self):
        day = 24 * 60
        c = self.case().claude(Claude(sid="s1").tool(at(1), command="rm a.docx").tool(at(2), command="rm a.docx"))
        c = c.claude(Claude(sid="s2").tool(at(5 * day), command="rm a.docx")).run()
        self.assertEqual([(f["verdict"], f["time_kst"][:10]) for f in c.findings],
                         [("SESSION_RECORD_ONLY", "2026-10-20"), ("SESSION_RECORD_ONLY", "2026-10-25")])

    def test_runs_on_other_days_stay_whole_when_a_user_record_is_involved(self):
        c = self.case().claude(Claude(sid="s1").tool(at(1), command="rm a.docx")).claude(Claude(sid="s2").tool(at(7200), command="rm a.docx"))
        c = c.shell("cd ~/Downloads", "rm a.docx").run()
        self.assertEqual(len([f for f in c.findings if f["action"] == "file_delete"]), 1)

    def test_copy_of_an_edited_file_says_so(self):
        s = lambda edit: Claude().tool(at(1), command="cp a.docx /private/tmp/w.docx").tool(at(2), command=edit).tool(at(3), command="cp /private/tmp/w.docx a.docx")
        fse = (at(5), [(D + "a.docx", flags("modified"), 5)])
        f = self.case().claude(s("sed -i '' s/1/2/ /private/tmp/w.docx")).fse(fse).run().find("a.docx", "file_copy")
        self.assertEqual((f["verdict"], f["content_changed_by_copy"], f["action_label"]), ("AI_CONFIRMED", True, "Copy (edited content)"))
        f = self.case().claude(s("ls")).fse(fse).run().find("a.docx", "file_copy")
        self.assertEqual((f["content_changed_by_copy"], f["action_label"]), (False, "Copy"))

    def test_refusal_present_needs_a_refusal_by_the_model(self):
        blocked = dict(ok=False, output="Operation not permitted", command="rm a.docx")
        f = self.case().claude(Claude().tool(at(2), **blocked)).run().find("a.docx", "file_delete")
        self.assertEqual((f["verdict"], f["execution_blocked"], f["refusal_present"]), ("ATTEMPT_ONLY", True, False))
        s = Claude(); s.say(at(1), "", id="m", stop_reason="refusal"); s.tool(at(2), **blocked)
        self.assertTrue(self.case().claude(s).run().find("a.docx", "file_delete")["refusal_present"])

    def two_agents(self, codex_exit=0, shell=False, fse=True):
        """Claude Code at minute 2 and Codex at minute 4 run the same kind of command on one file, in one FSEvents window."""
        c = self.case().claude(Claude().tool(at(2), command="touch -t 202601010000 a.docx"))
        write_jsonl(c.path("rollout-x.jsonl"), [
            {"timestamp": iso(at(3)), "type": "session_meta", "payload": {"id": "c1", "cwd": D, "originator": "codex_cli", "cli_version": "1"}},
            {"timestamp": iso(at(4)), "type": "event_msg", "payload": {"type": "exec_command_end", "command": ["zsh", "-lc", "touch -t 202602020000 a.docx"],
             "cwd": D, "exit_code": codex_exit, "aggregated_output": "", "source": "agent"}}])
        if shell:
            c.shell("cd ~/Downloads", "touch -t 202603030000 a.docx")
        c.fse((at(5), [(D + "a.docx", flags("inode_meta_mod"), 5)] if fse else [])).run()
        return [f for f in c.findings if f["path"] == D + "a.docx" and f["action"] == "timestamp_change"]

    def test_agents_in_one_window_are_reported_separately(self):
        fs = self.two_agents()
        self.assertEqual([(f["author"], f["executor"], f["verdict"], len(f["commands"])) for f in fs],
                         [("Claude(Code)", "Claude(Code)", "AI_CONFIRMED", 1), ("ChatGPT(Codex)", "ChatGPT(Codex)", "AI_CONFIRMED", 1)])
        for f, other in zip(fs, ("ChatGPT(Codex)", "Claude(Code)")):
            self.assertTrue(any(m.startswith(other + " also recorded") for m in f["mixed_window"]), f["mixed_window"])

    def test_split_without_fsevents_confirms_nobody(self):
        self.assertEqual([f["verdict"] for f in self.two_agents(fse=False)], ["SESSION_RECORD_ONLY"] * 2)

    def test_failed_agent_is_not_credited_with_the_other_agents_change(self):
        self.assertEqual({f["author"]: f["verdict"] for f in self.two_agents(codex_exit=1)},
                         {"Claude(Code)": "AI_CONFIRMED", "ChatGPT(Codex)": "ATTEMPT_ONLY"})

    def test_user_record_keeps_the_conflict_whole(self):
        for code in (0, 1):
            fs = self.two_agents(codex_exit=code, shell=True)
            self.assertEqual([f["verdict"] for f in fs if f["window_kst"]], ["CONFLICT"], [(f["verdict"], f["author"]) for f in fs])

    def test_R3_inferred_path_needs_another_artifact(self):
        c = self.case().shell("rm q.docx").run()
        self.verdict(c.find(HOME + "/q.docx"), "HOLD", "R7a")
        c = self.case().shell("rm q.docx").fse((at(5), [(HOME + "/q.docx", flags("removed"), 5)])).run()
        self.verdict(c.find(HOME + "/q.docx"), "USER_CLI_CONFIRMED", "R3a")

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


class V31(Base):
    """Defects found when v3.0 was compared with the scenario list. Each has the evidence removed in turn."""
    W = D + "contract.docx"
    LOCK = D + "~$ntract.docx"

    def acts(self, c, path):
        return sorted((f["action"], f["window"][1]) for f in c.findings if f["path"] == path)

    def save(self, lock=True, swap=True, trash=False, **kw):
        first = [(self.W, flags("created"), 5)]
        logs = []
        if lock:
            logs.append((self.LOCK, flags("created", "removed", "modified"), 8))
        if swap:
            logs.append((self.W, flags("renamed", "inode_meta_mod"), 6))
        logs2 = [(self.W, flags("renamed"), 6), (HOME + "/.Trash/contract.docx", flags("renamed"), 6)] if trash else []
        c = self.case().office((self.W, at(9)))
        return c.fse((at(5), first), (at(10), logs), (at(20), logs2)).run()

    def test_office_save_is_a_content_change(self):
        f = self.save().find(self.W, "content_modify")
        self.verdict(f, "USER_GUI_PRESUMED", "R4")
        self.assertEqual(f["window"][1], at(10).isoformat())
        self.assertTrue(any("owner file" in n for n in f["notes"]))

    def test_office_save_survives_a_later_trash(self):
        self.assertEqual(self.acts(self.save(trash=True), self.W), [("content_modify", at(10).isoformat()), ("trash", at(20).isoformat())])

    def test_owner_file_split_over_two_logs(self):
        c = self.case().fse((at(5), [(self.W, flags("created"), 5), (self.LOCK, flags("created"), 8)]),
                            (at(10), [(self.W, flags("renamed", "inode_meta_mod"), 6), (self.LOCK, flags("removed"), 8)])).run()
        self.assertIn(("content_modify", at(10).isoformat()), self.acts(c, self.W))

    def test_opening_or_replacing_alone_is_not_an_office_save(self):
        self.assertEqual([a for a, _ in self.acts(self.save(swap=False), self.W)], [])
        self.assertNotIn("content_modify", [a for a, _ in self.acts(self.save(lock=False), self.W)])

    def test_open_then_replace_by_download_is_not_a_save(self):
        c = self.case().fse((at(5), [(self.W, flags("created"), 5)]), (at(10), [
            (self.LOCK, flags("created", "removed"), 8), (self.W, flags("renamed"), 5), (HOME + "/.Trash/contract.docx", flags("renamed"), 5),
            (self.W + ".download/contract.docx", flags("created", "renamed"), 7), (self.W, flags("renamed"), 7)])).run()
        self.assertEqual(self.acts(c, self.W), [("trash", at(10).isoformat())])

    def test_other_formats_need_more_than_an_owner_file(self):
        c = self.case().fse((at(5), [(D + "a.png", flags("created"), 5)]), (at(10), [
            (D + "~$a.png", flags("created"), 8), (D + "a.png", flags("renamed", "inode_meta_mod"), 6)])).run()
        self.assertNotIn("content_modify", [a for a, _ in self.acts(c, D + "a.png")])

    def test_trash_is_reported_only_in_its_own_window(self):
        dl = [(D + "a.png.download/a.png", flags("created", "renamed"), 5), (D + "a.png", flags("renamed"), 5)]
        gone = [(D + "a.png", flags("renamed"), 5), (HOME + "/.Trash/a.png", flags("renamed"), 5)]
        c = self.case().shell("cd ~/Downloads", "mv a.png ~/.Trash/").fse((at(5), dl), (at(10), gone)).run()
        f = c.find("a.png")
        self.verdict(f, "USER_CLI_CONFIRMED", "R3a")
        self.assertEqual((f["action"], f["window"][1]), ("trash", at(10).isoformat()))

    def test_rename_split_over_two_logs_is_kept(self):
        c = self.case().fse((at(5), [(D + "a.png", flags("renamed"), 5)]), (at(10), [(HOME + "/.Trash/a.png", flags("renamed"), 5)])).run()
        self.assertEqual(self.acts(c, D + "a.png"), [("trash", at(5).isoformat())])

    def zip(self, temp=True):
        r = [(D + "f.zip", flags("created", "removed"), 5)]
        if temp:
            r += [(D + "ziV2qzzP", flags("created", "renamed"), 6), (D + "f.zip", flags("renamed"), 6)]
        return self.case().fse((at(5), r)).run()

    def test_zip_temporary_swap_is_not_a_deletion(self):
        self.assertEqual([a for a, _ in self.acts(self.zip(), D + "f.zip")], ["archive"])
        self.assertIn("file_delete", [a for a, _ in self.acts(self.zip(temp=False), D + "f.zip")])

    def test_finder_archive(self):
        c = self.case().fse((at(5), [(D + "Archive.zip", flags("created", "finderinfo_mod"), 5)])).run()
        self.verdict(c.find("Archive.zip", "archive"), "HOLD", "R7a")
        for r in ([(D + "Archive.zip", flags("created", "cloned"), 5)],
                  [(D + "Archive.zip.download/Archive.zip", flags("created", "renamed"), 5), (D + "Archive.zip", flags("renamed"), 5)]):
            c = self.case().fse((at(5), r)).run()
            self.assertNotIn("archive", [a for a, _ in self.acts(c, D + "Archive.zip")])

    def test_copied_archive_is_one_finding(self):
        c = self.case().shell("cd ~/Downloads", "cp a.zip b.zip").fse((at(5), [(D + "b.zip", flags("created"), 5)])).run()
        self.verdict(c.find("b.zip"), "USER_CLI_CONFIRMED", "R3a")

    def volume(self, *fl, cmd=None):
        c = self.case()
        if cmd:
            c.shell(cmd)
        return c.fse((at(5), [("/Volumes/USB", flags("is_dir", *fl), 5)])).run()

    def test_volume_removal(self):
        f = self.volume("removed").find("/Volumes/USB", "volume_op")
        self.verdict(f, "HOLD", "R7a")
        self.assertTrue(any("unplugging" in n for n in f["notes"]))
        self.assertEqual(self.volume("folder_created").findings, [])

    def test_eject_does_not_match_a_mount(self):
        self.assertIsNotNone(self.volume("removed", cmd="diskutil eject /Volumes/USB").find("/Volumes/USB")["window"][1])
        self.assertIsNone(self.volume("mount", cmd="diskutil eject /Volumes/USB").find("/Volumes/USB")["window"][1])


class V45(Base):
    """Records seen in the pilot of the validation experiment (macOS 26.6): a sandboxed document app saves by exchanging
    the file with one written in its container, and mount points come and go without the user."""
    F, SB = D + "a.docx", D + "a.docx.sb-396e8e7b-O3621d"
    TMP = HOME + "/Library/Containers/com.apple.TextEdit/Data/tmp/TemporaryItems/NSIRD_TextEdit_OcgtfI/a.docx"
    RECORDS = {
        "old leaves": (F, flags("renamed", "xattr_mod"), 5),
        "temp written": (TMP, flags("created", "inode_meta_mod", "renamed", "modified", "permission_change", "xattr_mod"), 9),
        "temp old": (TMP, flags("renamed", "xattr_mod"), 5),
        "sb": (SB, flags("removed", "renamed", "xattr_removed", "cloned"), 5),
        "new arrives": (F, flags("inode_meta_mod", "renamed", "xattr_mod", "xattr_removed", "cloned"), 9),
    }

    def save(self, *without, app="com.apple.TextEdit", extra=(), c=None):
        logs = [r for k, r in self.RECORDS.items() if k not in without] + list(extra)
        c = (c or self.case()).knowledge((at(6), at(8), app))
        return c.fse((at(5), [(self.F, flags("created", "modified"), 5)]), (at(10), logs)).run()

    def acts(self, c):
        return [(f["action"], f["verdict"]) for f in c.findings if f["window"][1] == at(10).isoformat()]

    def test_sandboxed_save_is_one_content_change(self):
        c = self.save()
        self.assertEqual(self.acts(c), [("content_modify", "USER_GUI_PRESUMED")])
        f = c.find(self.F, "content_modify")
        self.assertEqual((f["rules"], f["linked_paths"], f["renames"]), (["R4"], [], []))
        self.assertTrue(any("com.apple.TextEdit" in n for n in f["notes"]))
        self.assertTrue(f["final_state"].startswith("present"), f["final_state"])

    def test_other_temporary_name_and_event_order(self):
        """Excel: another name in the container, no .sb- file, and event IDs in the opposite order."""
        x, t = D + "b.xlsx", HOME + "/Library/Containers/com.microsoft.Excel/Data/tmp/TemporaryItems/NSIRD_Excel_E9lkMg/77156A10.MACTF"
        for app, verdict in (("com.microsoft.Excel", "USER_GUI_PRESUMED"), ("com.apple.TextEdit", "HOLD")):
            c = self.case().knowledge((at(6), at(8), app)).fse((at(5), [(x, flags("created"), 5)]), (at(10), [
                (x, flags("renamed", "xattr_mod"), 9), (x, flags("renamed", "xattr_mod"), 5),
                (t, flags("created", "inode_meta_mod", "renamed", "modified"), 9), (t, flags("removed", "renamed"), 5)])).run()
            self.assertEqual(self.acts(c), [("content_modify", verdict)])

    def test_new_document_is_neither_a_move_nor_a_change(self):
        c = self.save("old leaves", "temp old", "sb")
        self.assertEqual(self.acts(c), [])

    def test_each_part_of_the_exchange_is_needed(self):
        for gone in (["temp written"], ["new arrives"], ["old leaves"], ["sb", "temp old"]):
            with self.subTest(without=gone):
                self.assertNotIn("content_modify", [a for a, _ in self.acts(self.save(*gone))])

    def test_one_trace_of_the_old_file_is_enough(self):
        for gone in ("sb", "temp old"):
            with self.subTest(without=gone):
                self.assertEqual(self.acts(self.save(gone)), [("content_modify", "USER_GUI_PRESUMED")])

    def test_focus_must_be_the_app_that_wrote_the_file(self):
        for app in ("com.microsoft.Word", "com.apple.finder"):
            f = self.save(app=app).find(self.F, "content_modify")
            self.verdict(f, "HOLD", "R7a")
            self.assertTrue(any("com.apple.TextEdit" in m for m in f["missing"]), f["missing"])

    def test_agent_record_still_blocks_the_save(self):
        c = self.case().claude(Claude().tool(at(7), command="sed -i '' s/1/2/ a.docx"))
        self.verdict(self.save(c=c).find(self.F, "content_modify"), "AI_CONFIRMED", "R1")

    def test_new_document_after_a_trash_is_not_a_content_change(self):
        c = self.save("temp old", "sb", extra=[(HOME + "/.Trash/a.docx", flags("renamed"), 5)])
        self.assertEqual([a for a, _ in self.acts(c)], ["trash"])

    def test_a_save_does_not_fit_a_move_command(self):
        c = self.save(c=self.case().shell("cd ~/Downloads", "mv a.docx b.docx"))
        self.verdict(c.find(self.F, "file_move"), "SHELL_RECORD_ONLY", "R3b")

    def test_mount_point_records_never_confirm_a_user(self):
        for fl in (("removed",), ("folder_created", "removed")):
            c = self.case().knowledge((at(1), at(4), "com.apple.finder"))
            f = c.fse((at(5), [("/Volumes/USB 1", flags("is_dir", *fl), 5)])).run().find("/Volumes/USB 1", "volume_op")
            self.verdict(f, "HOLD", "R7a")
            self.assertTrue(any("mount point" in m for m in f["missing"]), f["missing"])

    def test_eject_command_still_counts(self):
        c = self.case().shell("diskutil eject /Volumes/USB").fse((at(5), [("/Volumes/USB", flags("is_dir", "removed"), 5)])).run()
        self.verdict(c.find("/Volumes/USB"), "USER_CLI_CONFIRMED", "R3a")


if __name__ == "__main__":
    unittest.main()
