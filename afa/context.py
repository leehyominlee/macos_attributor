"""Collection report, shared context and source locations."""
from __future__ import annotations
import re

from .paths import home_owner
from .accounts import _ACCT_KEYS
from .commands import SessionMemory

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
        self.saves = {}                        # (node, log) -> records in the temporary save folder of an app
        self.focus = []                        # (t0, t1, bundle id)
        self.tcc = []
        self.presence = {}                     # agent -> reason it was present on this host
        self.collected = {}                    # agent -> reason its session store counts as collected
        self.unread = set()                    # agents whose session store was found but gave no session
        self.deleted = []                      # signs of session deletion
        self.deleted_by = {}                   # sign -> latest time of the deletion, None if unknown
        self.sessions = []                     # agent identification per session
        self.available = set()                 # evidence sources that were collected
        self.windows_trusted = True
        self.fse_kept_all = True
        self.log_windows = None                # time windows of the FSEvents logs, filled on first use
        self.screen = []                       # (t0, t1, app, description) of agents operating the screen
        self.memories = {}                     # (agent, session) -> what its commands did to files so far

    def memory(self, agent, session):
        return self.memories.setdefault((agent, session), SessionMemory())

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
