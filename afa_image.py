#!/usr/bin/env python3
"""Analyse a disk image (AFF4 or raw) of a Mac on Windows, macOS or Linux.

The image is opened read-only. The files that the rules use are copied out with their original times and
their SHA-256 is recorded. The frozen tool afa_live_v3.py, which is not changed by this script, then
analyses the copy.

    python afa_image.py image.aff4 --list
    python afa_image.py image.aff4 --user NAME --out ./afa_out

Output: OUT/evidence (the copy), OUT/evidence_files.csv (hash and time of every file), OUT/image.json
(image, volume and versions) and OUT/report (the report of afa_live_v3.py).
Needs: pip install libfsapfs-python (tested with 20261030)
"""
from __future__ import annotations
import argparse, bisect, csv, hashlib, io, json, os, re, stat, struct, subprocess, sys, zipfile, zlib


class ImageError(Exception):
    pass


# ───────────────────────── image readers ─────────────────────────

def snappy_block(b):
    """Decompress one raw Snappy block."""
    n = shift = i = 0
    while True:
        c = b[i]; i += 1
        n |= (c & 127) << shift; shift += 7
        if c < 128:
            break
    out = bytearray()
    while i < len(b):
        t = b[i]; i += 1
        if t & 3 == 0:
            size = t >> 2
            if size >= 60:
                k = size - 59
                size = int.from_bytes(b[i:i + k], "little"); i += k
            out += b[i:i + size + 1]; i += size + 1
            continue
        if t & 3 == 1:
            size, back = (t >> 2 & 7) + 4, (t >> 5) << 8 | b[i]; i += 1
        else:
            k = 2 if t & 3 == 2 else 4
            size, back = (t >> 2) + 1, int.from_bytes(b[i:i + k], "little"); i += k
        if not 0 < back <= len(out):
            raise ImageError("damaged Snappy block")
        for _ in range(size):
            out.append(out[-back])
    if len(out) != n:
        raise ImageError("damaged Snappy block")
    return bytes(out)


def _turtle(text):
    """{subject: {predicate: [values]}} for the simple Turtle that AFF4 writers produce."""
    out, subj, pred = {}, None, None
    text = re.sub(r"(?m)^\s*@(?:prefix|base)\b.*$", "", text)
    for m in re.finditer(r'<([^>]*)>|"((?:[^"\\]|\\.)*)"(?:\^\^(?:<[^>]*>|[\w:]+))?|([;,.])(?=\s|$)|([^\s;,<>"]+)', text):
        iri, lit, sep, word = m.groups()
        if sep:
            subj, pred = (None if sep == "." else subj), (pred if sep == "," else None)
            continue
        v = iri if iri is not None else lit if lit is not None else word
        if iri is None and lit is None:
            v = v.rsplit(":", 1)[-1]
        elif iri is not None and "#" in v:
            v = v.rsplit("#", 1)[-1]
        if subj is None:
            subj = v; out.setdefault(subj, {})
        elif pred is None:
            pred = "type" if v == "a" else v
        else:
            out[subj].setdefault(pred, []).append(v)
    return out


class _Reader(io.RawIOBase):
    """Seekable, read-only view. Subclasses implement _at(offset, size)."""
    size, pos = 0, 0

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def get_size(self): return self.size

    def seek(self, off, whence=0):
        self.pos = off + (0, self.pos, self.size)[whence]
        return self.pos

    def read(self, n=-1):
        n = max(0, self.size - self.pos) if n is None or n < 0 else max(0, min(n, self.size - self.pos))
        b = self._at(self.pos, n) if n else b""
        self.pos += len(b)
        return b

    def readinto(self, buf):
        b = self.read(len(buf)); buf[:len(b)] = b
        return len(b)


class Slice(_Reader):
    def __init__(self, src, start, size):
        self.src, self.start, self.size = src, start, size

    def _at(self, off, n):
        self.src.seek(self.start + off)
        return self.src.read(n)


class _Stream:
    """AFF4 ImageStream: chunks stored in numbered segments, each with an index of (offset, length)."""

    def __init__(self, z, fh, names, urn, p):
        self.z, self.fh, self.names, self.urn = z, fh, names, urn
        one = lambda k, d=None: (p.get(k) or [d])[0]
        self.size, self.chunk = int(one("size")), int(one("chunkSize", 32768))
        self.per = int(one("chunksInSegment") or one("chunksPerSegment") or 1024)
        self.method = str(one("compressionMethod", "NullCompressor"))
        low = self.method.lower()
        self.kind = ("null" if "null" in low or "stored" in low else "snappy" if "snappy" in low
                     else "zlib" if "zlib" in low or "rfc1950" in low else "deflate" if "deflate" in low or "rfc1951" in low else None)
        if self.kind is None:
            raise ImageError("compression method not supported: " + self.method)
        self.seg, self.cache = {}, {}

    def _segment(self, i):
        if i not in self.seg:
            name = "%s/%08d" % (self.urn, i)
            info, idx = self.names.get(name), self.names.get(name + ".index")
            if info is None or idx is None:
                raise ImageError("segment missing in the image: %08d (is the image split or incomplete?)" % i)
            start = None
            if info.compress_type == zipfile.ZIP_STORED:
                self.fh.seek(info.header_offset)
                h = self.fh.read(30)
                if h[:4] != b"PK\3\4":
                    raise ImageError("damaged ZIP entry for segment %08d" % i)
                start = info.header_offset + 30 + sum(struct.unpack("<HH", h[26:30]))
            self.seg[i] = (start, info, list(struct.iter_unpack("<QI", self.z.read(idx))))
        return self.seg[i]

    def _chunk(self, c):
        if c in self.cache:
            return self.cache[c]
        start, info, idx = self._segment(c // self.per)
        want = min(self.chunk, self.size - c * self.chunk)
        try:
            off, n = idx[c % self.per]
        except IndexError:
            raise ImageError("chunk %d missing in the image" % c)
        if start is None:
            raw = self.z.read(info)[off:off + n]
        else:
            self.fh.seek(start + off); raw = self.fh.read(n)
        if len(raw) != n:
            raise ImageError("image is truncated at chunk %d" % c)
        if self.kind != "null" and n < self.chunk:      # a chunk that does not shrink is stored as it is
            raw = snappy_block(raw) if self.kind == "snappy" else zlib.decompress(raw, 15 if self.kind == "zlib" else -15)
        if len(raw) < want:
            raise ImageError("chunk %d is too short" % c)
        if len(self.cache) >= 512:
            self.cache.pop(next(iter(self.cache)))
        self.cache[c] = raw
        return raw

    def at(self, off, n):
        out = []
        while n > 0:
            c, o = divmod(off, self.chunk)
            b = self._chunk(c)[o:o + n]
            if not b:
                raise ImageError("read past the end of the stored data")
            out.append(b); off += len(b); n -= len(b)
        return b"".join(out)


class Aff4Image(_Reader):
    """Disk image in an AFF4 (ZIP) container. Ranges without stored data read as zeros and are counted in `unstored`."""

    def __init__(self, path):
        self.fh = open(path, "rb")
        try:
            self.z = zipfile.ZipFile(self.fh)
        except zipfile.BadZipFile:
            raise ImageError("not a readable AFF4 container (ZIP directory missing or damaged)")
        from urllib.parse import unquote
        self.names = {unquote(i.filename).lstrip("/"): i for i in self.z.infolist()}
        vol = self.z.comment.decode("utf-8", "replace").strip("\0 ")
        for k in list(self.names):                      # names may be stored relative to the volume
            if vol and not k.startswith("aff4:"):
                self.names.setdefault(vol.rstrip("/") + "/" + k, self.names[k])
        if "information.turtle" not in self.names:
            raise ImageError("no information.turtle: not an AFF4 v1 image")
        self.meta = _turtle(self.z.read(self.names["information.turtle"]).decode("utf-8", "replace"))
        has = lambda p, t: t in p.get("type", [])
        images = [u for u, p in self.meta.items() if p.get("dataStream") and (has(p, "Image") or has(p, "DiskImage") or has(p, "DiscontiguousImage") or has(p, "ContiguousImage"))]
        if len(images) != 1:
            raise ImageError("expected one disk image in the container, found %d (logical images are not supported)" % len(images))
        self.description = self.meta[images[0]]
        urn = self.description["dataStream"][0]
        p, self.unstored, self.streams = self.meta.get(urn, {}), 0, {}
        if has(p, "Map"):
            self.size = int(p["size"][0])
            ids = [x.strip() for x in self.z.read(self._name(urn + "/idx")).decode("utf-8").splitlines() if x.strip()]
            m = sorted((o, n, t, ids[i]) for o, n, t, i in struct.iter_unpack("<QQQI", self.z.read(self._name(urn + "/map"))))
            if any(a[0] + a[1] > b[0] for a, b in zip(m, m[1:])):
                raise ImageError("overlapping ranges in the AFF4 map")
        elif has(p, "ImageStream"):
            self.size = int(p["size"][0]); m = [(0, self.size, 0, urn)]
        else:
            raise ImageError("unknown data stream type in the AFF4 image")
        self.map, self.starts = m, [x[0] for x in m]
        self.stored = sum(x[1] for x in m)
        self.hashes = {u: q["hash"] for u, q in self.meta.items() if q.get("hash")}

    def _name(self, n):
        if n not in self.names:
            raise ImageError("missing in the image: " + n)
        return self.names[n]

    def _target(self, urn, off, n):
        s = urn.rsplit("#", 1)[-1]
        if s == "Zero":
            return bytes(n)
        m = re.fullmatch(r"SymbolicStream([0-9A-Fa-f]{2})", s)
        if m:
            return bytes([int(m.group(1), 16)]) * n
        if s in ("UnknownData", "UnreadableData"):
            self.unstored += n
            return bytes(n)
        if urn not in self.streams:
            if urn not in self.meta:
                raise ImageError("data stream not in this container (split image?): " + urn)
            self.streams[urn] = _Stream(self.z, self.fh, self.names, urn, self.meta[urn])
        return self.streams[urn].at(off, n)

    def _at(self, off, n):
        out, i = [], max(0, bisect.bisect_right(self.starts, off) - 1)
        while n > 0:
            while i < len(self.map) and self.map[i][0] + self.map[i][1] <= off:
                i += 1
            start, size, t, urn = self.map[i] if i < len(self.map) else (self.size, 0, 0, "")
            if off < start:
                k = min(n, start - off); out.append(bytes(k)); self.unstored += k
            else:
                k = min(n, start + size - off); out.append(self._target(urn, t + off - start, k))
            off += k; n -= k
        return b"".join(out)


def open_image(path):
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic == b"PK\3\4":
        return Aff4Image(path)
    fh = open(path, "rb")
    return Slice(fh, 0, fh.seek(0, 2))


APFS_GUID = bytes.fromhex("ef57347c0000aa11aa1100306543ecac")


def apfs_containers(img):
    """Readers for the APFS containers of an image: the image itself, or the APFS partitions of a GPT disk."""
    def head(off, n):
        img.seek(off)
        return img.read(n)
    if head(32, 4) == b"NXSB":
        return [img]
    for sector in (512, 4096):
        h = head(sector, 92)
        if h[:8] == b"EFI PART":
            lba, count, size = struct.unpack("<QII", h[72:88])
            out = []
            for i in range(min(count, 256)):
                e = head(lba * sector + i * size, 48)
                if e[:16] == APFS_GUID:
                    a, b = struct.unpack("<QQ", e[32:48])
                    out.append(Slice(img, a * sector, (b - a + 1) * sector))
            if out:
                return out
    raise ImageError("no APFS container found in the image")


# ───────────────────────── APFS: volumes already decrypted at acquisition ─────────────────────────

def fletcher64(block):
    """Checksum of an APFS object (first 8 bytes of the block are the stored value)."""
    lo = hi = 0
    for w in struct.unpack("<%dI" % ((len(block) - 8) // 4), block[8:]):
        lo += w; hi += lo
    lo %= 0xFFFFFFFF; hi %= 0xFFFFFFFF
    c1 = 0xFFFFFFFF - (lo + hi) % 0xFFFFFFFF
    return struct.pack("<II", c1, 0xFFFFFFFF - (lo + c1) % 0xFFFFFFFF)


class ApfsView(_Reader):
    """APFS container whose volumes were decrypted at acquisition.

    Acquisition tools can store decrypted blocks of a volume that is still flagged as encrypted. A volume is
    treated so only if the root node of its file system tree passes its checksum without decryption. For such
    a volume the flag is corrected in the bytes handed to the APFS library; the image is not changed."""

    def __init__(self, src):
        self.src, self.size, self.patch, self.decrypted, self.roles = src, src.size, {}, [], {}
        u = struct.unpack_from
        first = self._raw(0, 4096)
        self.bs = bs = u("<I", first, 36)[0]
        if not 4096 <= bs <= 65536:
            raise ImageError("unexpected APFS block size: %d" % bs)
        block = lambda n: self._raw(n * bs, bs)
        first = block(0)
        ok = lambda b: len(b) == bs and fletcher64(b) == b[:8]
        base, count = u("<Q", first, 112)[0], u("<I", first, 104)[0]
        if count >> 31:
            raise ImageError("APFS checkpoint area in separate extents is not supported")
        nx = max((b for b in map(block, range(base, base + count)) if b[32:36] == b"NXSB" and ok(b)),
                 key=lambda b: u("<Q", b, 16)[0], default=None)
        if nx is None:
            raise ImageError("no valid APFS container superblock")
        self.xid = u("<Q", nx, 16)[0]

        def lookup(omap, oid, xid):
            """(flags, physical block) of the newest version of an object, from an object map."""
            b = block(u("<Q", block(omap), 48)[0])
            for _ in range(16):
                flags, level, n, toc, toc_len = u("<HHIHH", b, 32)
                keys, end, best = 56 + toc + toc_len, bs - (40 if flags & 1 else 0), None
                for i in range(n):
                    k, v = u("<HH", b, 56 + toc + i * 4)
                    o, x = u("<QQ", b, keys + k)
                    if (o, x) <= (oid, xid) and (best is None or (o, x) > best[:2]):
                        best = (o, x, end - v)
                if best is None:
                    return None
                if level == 0:
                    f, _size, addr = u("<IIQ", b, best[2])
                    return (f, addr) if best[0] == oid else None
                b = block(u("<Q", b, best[2])[0])
            return None

        for oid in u("<100Q", nx, 184):
            at = oid and lookup(u("<Q", nx, 160)[0], oid, self.xid)
            if not at:
                continue
            v = block(at[1])
            if v[32:36] != b"APSB":
                continue
            name = v[704:960].split(b"\0")[0].decode("utf-8", "replace")
            self.roles[bytes(v[240:256])] = u("<H", v, 964)[0]
            flags = u("<Q", v, 264)[0]
            if flags & 1:                               # APFS_FS_UNENCRYPTED
                continue
            root = lookup(u("<Q", v, 128)[0], u("<Q", v, 136)[0], u("<Q", v, 16)[0])
            if root and ok(block(root[1])):
                w = bytearray(v)
                struct.pack_into("<Q", w, 264, flags | 1)
                w[:8] = fletcher64(bytes(w))
                self.patch[at[1] * bs] = bytes(w)
                self.decrypted.append(name)

    def _raw(self, off, n):
        self.src.seek(off)
        return self.src.read(n)

    def _at(self, off, n):
        b = self._raw(off, n)
        for a, w in self.patch.items():
            if a < off + n and off < a + len(w):
                b = bytearray(b)
                s, e = max(a, off), min(a + len(w), off + n)
                b[s - off:e - off] = w[s - a:e - a]
        return bytes(b)


# ───────────────────────── files to copy ─────────────────────────

L = "Library/Application Support/"
# Relative to the home folder. "tree": everything below; otherwise a pattern for names in that folder (or below it, "deep").
HOME_ITEMS = [
    (L + "Knowledge", r"knowledgeC\.db(-wal|-shm)?$", ""),
    ("", r"\.(zsh|bash)_history$", ""),
    (".zsh_sessions", r".*\.history$", ""),
    (L + "com.apple.sharedfilelist", r".*\.sfl[^/]*$", "deep"),
    (L + "com.apple.TCC", r"TCC\.db(-wal|-shm)?$", ""),
    (".codex", r"(thread_history_1\.sqlite(-wal|-shm)?|installation_id)$", ""),
    (".codex/sessions", None, "tree"), (".codex/archived_sessions", None, "tree"),
    (".claude/projects", None, "tree"),
    (".gemini/antigravity", r"(installation_id|antigravity_state\.pbtxt)$", ""),
    (".gemini/antigravity/brain", None, "tree"), (".gemini/antigravity/conversations", None, "tree"),
    (".gemini/config", r"config\.json$", ""),
    (L + "Claude/IndexedDB", None, "tree"),
    (".Trash", None, "names"),
]
ROOT_ITEMS = [(".fseventsd", None, "tree"), (L + "com.apple.TCC", r"TCC\.db(-wal|-shm)?$", "")]
# Sign-in files hold access tokens. They only feed the account table of the report, never a verdict.
ACCOUNT_ITEMS = [("", r"\.claude\.json$", ""), (".codex", r"auth\.json$", ""), (".gemini", r"jetski-standalone-oauth-token$", "")]

_RESERVED = re.compile(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$")


def safe_name(name, windows=None):
    """Name that the file system of this computer can hold."""
    windows = os.name == "nt" if windows is None else windows
    if not windows:
        return name.replace("/", "_")
    n = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name)
    if n[-1:] in (".", " "):
        n = n[:-1] + "_"
    return "_" + n if _RESERVED.match(n) else n


def _set_times(path, mtime, birth):
    """Set the modification time (ns) and, on Windows, the creation time too."""
    os.utime(path, ns=(mtime, mtime))
    if os.name == "nt" and birth and birth > 0:
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k.SetFileTime.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPVOID, wintypes.LPVOID]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k.CreateFileW(path, 0x100, 7, None, 3, 0x02000000, None)     # write attributes; folders allowed
        if h and h != wintypes.HANDLE(-1).value:
            t = birth // 100 + 116444736000000000
            k.SetFileTime(h, ctypes.byref(wintypes.FILETIME(t & 0xFFFFFFFF, t >> 32)), None, None)
            k.CloseHandle(h)


class Extractor:
    def __init__(self, volume, img, dest):
        self.vol, self.img, self.dest, self.rows, self.dirs = volume, img, dest, [], []

    def entry(self, path):
        e = self.vol.get_root_directory()
        for part in [p for p in path.split("/") if p]:
            e = e.get_sub_file_entry_by_name(part) if e is not None else None
        return e

    def _row(self, path, e, state, sha="", local=""):
        self.rows.append({"path": path, "size": e.size, "modified_ns": e.get_modification_time_as_integer(),
                          "created_ns": e.get_creation_time_as_integer(), "sha256": sha, "state": state, "copied_as": local})

    def _mkdir(self, path, e, local):
        os.makedirs(local, exist_ok=True)
        self.dirs.append((local, e.get_modification_time_as_integer(), e.get_creation_time_as_integer()))

    def _local(self, folder, path, name):
        n = safe_name(name)
        local, i = os.path.join(folder, n), 1
        while os.path.lexists(local):                   # names that differ only in case or in Unicode form
            i += 1; local = os.path.join(folder, "%s~%d" % (n, i))
        return local, "" if os.path.basename(local) == name else os.path.basename(local)

    def _file(self, path, e, folder, content=True):
        local, renamed = self._local(folder, path, e.name)
        if stat.S_ISLNK(e.file_mode):
            return self._row(path, e, "symbolic link, not copied")
        if not content:
            if stat.S_ISDIR(e.file_mode):
                os.mkdir(local)
            else:
                open(local, "xb").close()
            _set_times(local, e.get_modification_time_as_integer(), e.get_creation_time_as_integer())
            return self._row(path, e, "name only", "", renamed)
        h, done, before = hashlib.sha256(), 0, getattr(self.img, "unstored", 0)
        try:
            with open(local, "xb") as f:
                e.seek_offset(0, 0)
                while done < e.size:
                    b = e.read_buffer(min(1 << 20, e.size - done))
                    if not b:
                        break
                    f.write(b); h.update(b); done += len(b)
        except (OSError, ImageError) as x:
            self._row(path, e, "NOT COMPLETE: " + str(x).split(". ")[0][:120], h.hexdigest(), renamed)
        else:
            state = ("copied" if done == e.size else "NOT COMPLETE: %d of %d bytes" % (done, e.size))
            if getattr(self.img, "unstored", 0) > before:
                state = "NOT COMPLETE: part of the file is not stored in the image"
            self._row(path, e, state, h.hexdigest(), renamed)
        if os.path.exists(local):
            _set_times(local, e.get_modification_time_as_integer(), e.get_creation_time_as_integer())

    def _tree(self, path, e, local, rx, deep):
        for c in sorted(e.sub_file_entries, key=lambda c: c.name):
            p = path + "/" + c.name
            if stat.S_ISDIR(c.file_mode):
                if deep:
                    d, _renamed = self._local(local, p, c.name)
                    self._mkdir(p, c, d); self._tree(p, c, d, rx, deep)
            elif rx is None or re.match(rx, c.name):
                self._file(p, c, local)

    def copy(self, base, items):
        """base: path in the volume, "" for its root."""
        for rel, rx, mode in items:
            path, local, e = "", self.dest, self.entry("")
            for part in [p for p in (base + "/" + rel).split("/") if p]:
                e = e.get_sub_file_entry_by_name(part)
                if e is None:
                    break
                if not stat.S_ISDIR(e.file_mode):
                    self._row(path + "/" + part, e, "NOT COMPLETE: a folder was expected"); e = None
                    break
                path += "/" + part; local = os.path.join(local, safe_name(part))
                self._mkdir(path, e, local)
            if e is None:
                continue
            if mode == "names":                         # the tool uses the names and the .DS_Store file only
                for c in sorted(e.sub_file_entries, key=lambda c: c.name):
                    self._file(path + "/" + c.name, c, local, content=c.name == ".DS_Store")
            else:
                self._tree(path, e, local, rx, mode in ("tree", "deep"))

    def finish(self):
        for local, m, b in reversed(self.dirs):         # last, because writing into a folder changes its time
            _set_times(local, m, b)


# ───────────────────────── command line ─────────────────────────

def _users(vol):
    u = vol.get_root_directory()
    u = u.get_sub_file_entry_by_name("Users") if u is not None else None
    return [c.name for c in u.sub_file_entries if stat.S_ISDIR(c.file_mode) and c.name not in ("Shared", "Guest")
            and not c.name.startswith(".")] if u is not None else []


def open_volumes(img, unlock=None):
    """[(volume, name, state, users)] of every APFS container in the image."""
    try:
        import pyfsapfs
    except ImportError:
        raise ImageError("the APFS library is not installed: pip install libfsapfs-python")
    out, keep = [], []
    for part in apfs_containers(img):
        view = ApfsView(part)
        c = pyfsapfs.container(); c.open_file_object(view); keep.append((view, c))
        for v in c.volumes:
            state = "decrypted at acquisition" if v.name in view.decrypted else "not encrypted"
            if v.is_locked():
                state = "encrypted, locked"
                if unlock:
                    import getpass
                    (v.set_recovery_password if unlock == "recovery" else v.set_password)(getpass.getpass("%s for volume %s: " % (
                        "Recovery key" if unlock == "recovery" else "Password", v.name)))
                    if v.unlock():
                        state = "encrypted, unlocked"
            out.append((v, v.name, state, [] if v.is_locked() else _users(v)))
    return out, keep


def verify(img):
    """Compare the stored data with the hashes written at acquisition. Reads the whole image."""
    if not getattr(img, "hashes", None):
        raise ImageError("the image holds no hash to compare with")
    ok = True
    for urn, vals in img.hashes.items():
        s = _Stream(img.z, img.fh, img.names, urn, img.meta[urn])
        want = {{32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(v)): v.lower() for v in vals}
        hs, off = {k: hashlib.new(k) for k in want if k}, 0
        while off < s.size:
            b = s.at(off, min(s.per * s.chunk, s.size - off)); s.cache.clear(); off += len(b)
            for h in hs.values():
                h.update(b)
        for k, h in hs.items():
            same = h.hexdigest() == want[k]; ok &= same
            print("   %-6s %s %s" % (k, h.hexdigest(), "matches" if same else "DOES NOT MATCH " + want[k]))
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description="AI Forensic Attributor: analyse an AFF4 or raw disk image of a Mac")
    ap.add_argument("image", help="AFF4 or raw image (opened read-only)")
    ap.add_argument("--list", action="store_true", help="list the volumes and users and exit")
    ap.add_argument("--verify", action="store_true", help="check the stored data against the acquisition hashes and exit (reads the whole image)")
    ap.add_argument("--user", default=None, metavar="NAME", help="user folder to analyse (may be left out if there is only one)")
    ap.add_argument("--volume", default=None, metavar="NAME", help="volume to use if several hold user folders")
    ap.add_argument("--unlock", choices=("password", "recovery"), default=None, help="ask for the password or the recovery key of an encrypted volume")
    ap.add_argument("--accounts", action="store_true", help="also copy the sign-in files, which hold access tokens (account table only)")
    ap.add_argument("--extract-only", action="store_true", help="copy the files but do not run the analysis")
    ap.add_argument("--out", default="afa_out", help="output folder; must be new or empty")
    a = ap.parse_args(argv)
    try:
        return _main(a)
    except (ImageError, OSError) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 2


def _main(a):
    img = open_image(a.image)
    if a.verify:
        print("[*] checking the acquisition hashes")
        return 0 if verify(img) else 1
    vols, _keep = open_volumes(img, a.unlock)
    if a.list:
        for _v, name, state, users in vols:
            print("%-24s %-26s %s" % (name, state, "users: " + ", ".join(users) if users else ""))
        return 0
    have = [x for x in vols if x[3] and a.volume in (None, x[1])]
    if len(have) != 1:
        locked = [x[1] for x in vols if x[2] == "encrypted, locked"]
        raise ImageError("several volumes hold user folders, choose one with --volume: " + ", ".join(x[1] for x in have) if have
                         else "no volume with user folders" + (". Locked: %s. Use --unlock password or --unlock recovery" % ", ".join(locked) if locked else ""))
    vol, name, state, users = have[0]
    if a.user is None and len(users) != 1 or a.user is not None and a.user not in users:
        raise ImageError("choose a user with --user: " + ", ".join(users))
    user = a.user or users[0]
    out = os.path.abspath(a.out)
    if os.path.isdir(out) and os.listdir(out):
        raise ImageError("the output folder is not empty: " + out)
    dest = os.path.join(out, "evidence")
    os.makedirs(dest)

    print("[*] volume %s (%s), user %s" % (name, state, user))
    x = Extractor(vol, img, dest)
    x.copy("", ROOT_ITEMS)
    x.copy("Users/" + user, HOME_ITEMS + (ACCOUNT_ITEMS if a.accounts else []))
    x.finish()
    with open(os.path.join(out, "evidence_files.csv"), "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, ["path", "size", "modified_ns", "created_ns", "sha256", "state", "copied_as"])
        w.writeheader(); w.writerows(x.rows)
    bad = [r for r in x.rows if r["state"].startswith("NOT")]
    renamed = [r for r in x.rows if r["copied_as"]]
    print("[*] %d files copied, %d names from the Trash, %d not complete" % (
        sum(r["state"] == "copied" for r in x.rows), sum(r["state"] == "name only" for r in x.rows), len(bad)))
    for r in bad:
        print("   [!] %s: %s" % (r["path"], r["state"]))
    if renamed:
        print("   [!] %d name(s) cannot be written on this computer and were changed: see copied_as in evidence_files.csv" % len(renamed))

    tool = os.path.join(os.path.dirname(os.path.abspath(__file__)), "afa_live_v3.py")
    import pyfsapfs
    info = {"image": os.path.basename(a.image), "image_size": os.path.getsize(a.image), "format": "AFF4" if isinstance(img, Aff4Image) else "raw",
            "acquisition_hashes": getattr(img, "hashes", {}), "acquisition_hashes_checked": False, "volume": name, "volume_state": state, "user": user,
            "files_not_complete": len(bad), "names_changed": len(renamed), "libfsapfs": pyfsapfs.get_version(), "python": sys.version.split()[0],
            "afa_image_sha256": _sha(__file__), "tool_sha256": _sha(tool) if os.path.exists(tool) else None}
    with open(os.path.join(out, "image.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(info, f, ensure_ascii=False, indent=1)
    if a.extract_only:
        return 1 if bad else 0
    if os.path.isdir(os.path.join(dest, "Users", safe_name(user), *(L + "Claude/IndexedDB").split("/"))):
        import importlib.util
        if importlib.util.find_spec("ccl_chromium_reader") is None:
            print("   [!] ccl_chromium_reader is not installed: Claude Cowork sessions cannot be read, and R8 can block GUI confirmations")
    sys.stdout.flush()
    r = subprocess.run([sys.executable, tool, "--no-setup", "--root", dest, "--home", os.path.join(dest, "Users", safe_name(user)),
                        "--out", os.path.join(out, "report")], env=dict(os.environ, PYTHONIOENCODING="utf-8")).returncode
    return r or (1 if bad else 0)


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
