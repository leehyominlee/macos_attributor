"""Low-level readers for macOS file formats. Read only."""
from __future__ import annotations
import struct
from datetime import datetime, timedelta, timezone

from .config import DISPLAY_TZ, to_utc
from .paths import norm_path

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
