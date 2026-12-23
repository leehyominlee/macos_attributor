"""Tests for afa_image.py. The APFS library is replaced by small stand-ins, so it need not be installed."""
import hashlib, io, os, stat, struct, sys, tempfile, unittest, zipfile, zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import afa_image as A

VOL, IMG, MAP = "aff4://vol", "aff4://img", "aff4://map"
CH = 4096


def snappy_literal(b):
    n, out = len(b), bytearray()
    while n > 127:
        out.append(n & 127 | 128); n >>= 7
    out.append(n)
    return bytes(out) + bytes([61 << 2]) + struct.pack("<H", len(b) - 1) + b


def make_aff4(path, data, ranges, size, method="NullCompressor", pack=lambda b: b, drop=None, targets=None):
    """data: stored bytes; ranges: [(image offset, length, stored offset, target)]"""
    with zipfile.ZipFile(path, "w") as z:
        z.comment = VOL.encode()
        off, idx, seg = 0, b"", b""
        for i in range(0, len(data), CH):
            raw = data[i:i + CH]; c = pack(raw)
            c = c if len(c) < CH else raw
            idx += struct.pack("<QI", len(seg), len(c)); seg += c
        n = "aff4%3A%2F%2Fmap/data/00000000"
        if drop != "segment":
            z.writestr(n, seg)
        z.writestr(n + ".index", idx)
        z.writestr("aff4%3A%2F%2Fmap/idx", "\n".join(targets or [MAP + "/data"]) + "\n")
        z.writestr("aff4%3A%2F%2Fmap/map", b"".join(struct.pack("<QQQI", *r) for r in ranges))
        z.writestr("information.turtle", """@prefix aff4: <http://aff4.org/Schema#> .
<%s>
    aff4:dataStream <%s> ;
    aff4:size %d ;
    a aff4:DiscontiguousImage, aff4:Image .

<%s>
    aff4:size %d ;
    a aff4:Map .

<%s/data>
    aff4:chunkSize %d ;
    aff4:chunksInSegment 1024 ;
    aff4:compressionMethod %s ;
    aff4:hash "%s"^^aff4:SHA1, "%s"^^aff4:MD5 ;
    aff4:size %d ;
    a aff4:ImageStream .
""" % (IMG, MAP, size, MAP, size, MAP, CH, method, hashlib.sha1(data).hexdigest(), hashlib.md5(data).hexdigest(), len(data)))


class Aff4(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.p = os.path.join(self.t.name, "i.aff4")
        self.data = os.urandom(CH) + b"abcd" * CH + os.urandom(100)
        self.open = []

    def tearDown(self):
        for i in self.open:
            i.fh.close()
        self.t.cleanup()

    def image(self, *a, **k):
        make_aff4(self.p, *a, **k)
        i = A.open_image(self.p); self.open.append(i)
        return i

    def test_unsorted_map_with_gap(self):
        d, cut = self.data, 5000
        i = self.image(d, [(50000, len(d) - cut, cut, 0), (1000, cut, 0, 0)], 90000)
        want = bytearray(90000); want[1000:1000 + cut] = d[:cut]; want[50000:50000 + len(d) - cut] = d[cut:]
        self.assertEqual(i.read(), bytes(want))
        self.assertEqual(i.unstored, 90000 - len(d))
        for off, n in ((999, 3), (5990, 50), (49999, 2), (89999, 10), (90000, 5)):
            i.seek(off); self.assertEqual(i.read(n), bytes(want[off:off + n]))

    def test_compression_methods(self):
        z = lambda w: lambda b: (lambda c: c.compress(b) + c.flush())(zlib.compressobj(9, zlib.DEFLATED, w))
        for method, pack in (("<https://www.ietf.org/rfc/rfc1950.txt>", z(15)), ("<https://tools.ietf.org/html/rfc1951>", z(-15)),
                             ("<http://code.google.com/p/snappy/>", snappy_literal)):
            with self.subTest(method):
                i = self.image(self.data, [(0, len(self.data), 0, 0)], len(self.data), method, pack)
                self.assertEqual(i.read(), self.data); i.fh.close()

    def test_unknown_compression_is_refused(self):
        with self.assertRaisesRegex(A.ImageError, "not supported"):
            self.image(self.data, [(0, 100, 0, 0)], 100, "<https://example.org/new>").read()

    def test_symbolic_and_unreadable_targets(self):
        N = "http://aff4.org/Schema#"
        i = self.image(self.data, [(0, 10, 0, 0), (10, 10, 0, 1), (20, 10, 0, 2), (30, 10, 0, 3)], 40,
                       targets=[MAP + "/data", N + "Zero", N + "SymbolicStreamFF", N + "UnreadableData"])
        self.assertEqual(i.read(), self.data[:10] + bytes(10) + b"\xff" * 10 + bytes(10))
        self.assertEqual(i.unstored, 10)

    def test_missing_segment_is_an_error_not_zeros(self):
        with self.assertRaisesRegex(A.ImageError, "segment missing"):
            self.image(self.data, [(0, 100, 0, 0)], 100, drop="segment").read()

    def test_overlapping_map_is_refused(self):
        with self.assertRaisesRegex(A.ImageError, "overlapping"):
            self.image(self.data, [(0, 100, 0, 0), (50, 100, 0, 0)], 200)

    def test_verify(self):
        out, sys.stdout = sys.stdout, io.StringIO()
        try:
            i = self.image(self.data, [(0, len(self.data), 0, 0)], len(self.data))
            self.assertTrue(A.verify(i))
            i.hashes = {u: [v[0][::-1]] for u, v in i.hashes.items()}
            self.assertFalse(A.verify(i))
        finally:
            sys.stdout = out

    def test_other_zip_is_refused(self):
        with zipfile.ZipFile(self.p, "w") as z:
            z.writestr("a.txt", "x")
        with self.assertRaisesRegex(A.ImageError, "not an AFF4"):
            A.open_image(self.p)


class Snappy(unittest.TestCase):
    def test_copies(self):
        self.assertEqual(A.snappy_block(b"\x0c\x0cabcd" + bytes([(8 - 4) << 2 | 1, 4])), b"abcd" * 3)     # overlapping copy
        self.assertEqual(A.snappy_block(b"\x08\x0cabcd" + bytes([(4 - 1) << 2 | 2, 4, 0])), b"abcdabcd")

    def test_damaged(self):
        for b in (b"\x08\x0cabcd", b"\x08\x0cabcd" + bytes([(4 - 1) << 2 | 2, 9, 0])):
            self.assertRaises(A.ImageError, A.snappy_block, b)


# ── a minimal APFS container: superblock, object maps and one volume ──

def _obj(b, xid=5):
    b = bytearray(b.ljust(4096, b"\0")); struct.pack_into("<Q", b, 16, xid); b[:8] = A.fletcher64(bytes(b))
    return bytes(b)


def _put(size=4096, **at):
    b = bytearray(size)
    for k, v in at.items():
        b[int(k[1:]):int(k[1:]) + len(v)] = v
    return bytes(b)


def container(flags, root_ok=True):
    q, u = lambda x: struct.pack("<Q", x), lambda x: struct.pack("<I", x)
    omap = lambda tree: _obj(_put(_48=q(tree)))
    leaf = lambda oid, addr: _obj(_put(_32=struct.pack("<HHIHH", 3, 0, 1, 0, 4), _56=struct.pack("<HH", 0, 16),
                                       _60=struct.pack("<QQ", oid, 5), _4040=struct.pack("<IIQ", 0, 4096, addr)))
    nx = _obj(_put(_32=b"NXSB", _36=u(4096), _104=u(1), _112=q(1), _160=q(2), _184=q(1026)))
    vol = _obj(_put(_32=b"APSB", _128=q(5), _136=q(1028), _264=q(flags), _704=b"Data"))
    root = _obj(b"\0" * 40 + b"tree") if root_ok else os.urandom(4096)
    return b"".join([nx, nx, omap(3), leaf(1026, 4), vol, omap(6), leaf(1028, 7), root])


class Raw(A._Reader):
    def __init__(self, b): self.b, self.size = b, len(b)
    def _at(self, off, n): return self.b[off:off + n]


class Apfs(unittest.TestCase):
    FLAG = 4 * 4096 + 264

    def test_decrypted_volume_is_recognised(self):
        raw = container(0x100); v = A.ApfsView(Raw(raw))
        self.assertEqual(v.decrypted, ["Data"])
        got = v.read()
        self.assertEqual(got[self.FLAG], 1)
        self.assertEqual(A.fletcher64(got[4 * 4096:5 * 4096]), got[4 * 4096:4 * 4096 + 8])
        self.assertEqual(got[:4 * 4096] + got[5 * 4096:], raw[:4 * 4096] + raw[5 * 4096:])
        v.seek(self.FLAG - 3); self.assertEqual(v.read(8), got[self.FLAG - 3:self.FLAG + 5])

    def test_encrypted_volume_stays_locked(self):
        raw = container(0x100, root_ok=False); v = A.ApfsView(Raw(raw))
        self.assertEqual((v.decrypted, v.read()), ([], raw))

    def test_unencrypted_volume_is_not_touched(self):
        raw = container(1); v = A.ApfsView(Raw(raw))
        self.assertEqual((v.decrypted, v.read()), ([], raw))

    def test_partition_table(self):
        for sector in (512, 4096):
            part = container(1); start = 65536 // sector
            disk = bytearray(65536) + part
            disk[sector:sector + 88] = b"EFI PART".ljust(72, b"\0") + struct.pack("<QII", 2, 128, 128) + bytes(0)
            disk[2 * sector:2 * sector + 48] = A.APFS_GUID + bytes(16) + struct.pack("<QQ", start, start + len(part) // sector - 1)
            self.assertEqual(A.apfs_containers(Raw(bytes(disk)))[0].read(), part)
        self.assertRaises(A.ImageError, A.apfs_containers, Raw(bytes(65536)))


T0 = 1790000000_123456700


class Node:
    """Stand-in for a pyfsapfs file entry."""
    def __init__(self, name, body=b"", kids=None, link=False, size=None, fail=False):
        self.name, self.body, self.sub_file_entries, self.fail = name, body, kids or [], fail
        self.file_mode = stat.S_IFLNK if link else stat.S_IFDIR if kids is not None else stat.S_IFREG
        self.size = len(body) if size is None else size

    def get_sub_file_entry_by_name(self, n): return next((k for k in self.sub_file_entries if k.name == n), None)
    def get_modification_time_as_integer(self): return T0
    def get_creation_time_as_integer(self): return T0 - 10**12
    def seek_offset(self, o, w): self.pos = o

    def read_buffer(self, n):
        if self.fail:
            raise OSError("read failed")
        b = self.body[self.pos:self.pos + n]; self.pos += len(b)
        return b


class Extract(unittest.TestCase):
    def run_copy(self, home):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        root = Node("", kids=[Node(".fseventsd", kids=[Node("0000000000000001", b"log")]), Node("Users", kids=[Node("u", kids=home)])])
        vol = type("V", (), {"get_root_directory": lambda s: root})()
        x = A.Extractor(vol, None, self.t.name); x.copy("", A.ROOT_ITEMS); x.copy("Users/u", A.HOME_ITEMS); x.finish()
        return {r["path"]: r for r in x.rows}

    def at(self, *p): return os.path.join(self.t.name, *p)

    def test_content_times_and_hash(self):
        r = self.run_copy([Node(".zsh_history", b"ls\n"), Node("secret.txt", b"x"), Node(".codex", kids=[Node("auth.json", b"token")])])
        self.assertEqual(set(r), {"/.fseventsd/0000000000000001", "/Users/u/.zsh_history"})      # nothing else, no sign-in files
        self.assertEqual(r["/Users/u/.zsh_history"]["sha256"], hashlib.sha256(b"ls\n").hexdigest())
        for p in (self.at(".fseventsd", "0000000000000001"), self.at(".fseventsd"), self.at("Users", "u", ".codex")):
            self.assertLess(abs(os.stat(p).st_mtime_ns - T0), 1000)
            if os.name == "nt":
                self.assertLess(abs(os.stat(p).st_birthtime_ns - (T0 - 10**12)), 1000)

    def test_trash_names_only(self):
        r = self.run_copy([Node(".Trash", kids=[Node(".DS_Store", b"ds"), Node("a.pdf", b"private"), Node("d", kids=[Node("in.txt", b"1")])])])
        self.assertEqual(sorted(os.listdir(self.at("Users", "u", ".Trash"))), [".DS_Store", "a.pdf", "d"])
        self.assertEqual(os.path.getsize(self.at("Users", "u", ".Trash", "a.pdf")), 0)
        self.assertEqual(r["/Users/u/.Trash/a.pdf"]["state"], "name only")
        self.assertEqual(os.listdir(self.at("Users", "u", ".Trash", "d")), [])

    def test_incomplete_files_are_reported(self):
        r = self.run_copy([Node(".zsh_history", b"ls", size=9), Node(".bash_history", b"ls", fail=True)])
        for n in (".zsh_history", ".bash_history"):
            self.assertTrue(r["/Users/u/" + n]["state"].startswith("NOT COMPLETE"))

    def test_links_and_unwritable_names(self):
        r = self.run_copy([Node(".claude", kids=[Node("projects", kids=[Node("l.jsonl", link=True), Node("a.jsonl", b"1"), Node("A.jsonl", b"2")])])])
        self.assertIn("not copied", r["/Users/u/.claude/projects/l.jsonl"]["state"])
        got = sorted(open(self.at("Users", "u", ".claude", "projects", n)).read() for n in os.listdir(self.at("Users", "u", ".claude", "projects")))
        self.assertEqual(got, ["1", "2"])                # names that differ only in case are both kept

    def test_safe_name(self):
        for a, b in (("a:b?.txt", "a_b_.txt"), ("end.", "end_"), ("con.txt", "_con.txt"), ("보고서 1.pdf", "보고서 1.pdf")):
            self.assertEqual(A.safe_name(a, True), b)
        self.assertEqual(A.safe_name("a:b?", False), "a:b?")


if __name__ == "__main__":
    unittest.main()
