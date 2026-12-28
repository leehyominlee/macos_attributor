"""Constants, labels and time conversion."""
from __future__ import annotations
import re
from datetime import datetime, timedelta, timezone

VERSION = "3.11"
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
    "file_copy": "Copy", "upload": "Upload/send", "content_modify": "Content change", "create": "Create",
    "volume_op": "Volume operation", "tool_call": "Tool call", "refusal": "Refusal",
    "user_message": "User instruction", "shell_cmd": "Shell command", "app_focus": "App focus",
    "model_message": "Model response", "mru_touch": "Recent-list entry", "proposal": "Command proposed",
    "safeguard_fallback": "Safeguard fallback",
}
# Actions that produce an attribution finding.
AF_ACTIONS = {"file_delete", "trash", "trash_empty", "timestamp_change", "secure_delete", "mru_wipe",
              "archive", "file_move", "file_copy", "content_modify", "create", "volume_op", "upload"}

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
