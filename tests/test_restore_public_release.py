import io
import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from restore_public_release import restore_tar, verify_commitment, COMMITTED_ARTIFACTS

class RestorePublicReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.archive = self.root / "input.tar"
        self.dest = self.root / "restore"

    def make(self, entries):
        with tarfile.open(self.archive, "w") as t:
            for name, kind, data in entries:
                m = tarfile.TarInfo(name)
                m.type = kind
                if kind == tarfile.REGTYPE:
                    m.size = len(data)
                    t.addfile(m, io.BytesIO(data))
                else:
                    m.linkname = "../outside"
                    t.addfile(m)

    def test_exact_inventory(self):
        self.make([(".", tarfile.DIRTYPE, b""), ("./a", tarfile.REGTYPE, b"one"), ("./dir", tarfile.DIRTYPE, b""), ("./dir/b", tarfile.REGTYPE, b"two")])
        self.assertEqual(restore_tar(self.archive, self.dest, {"a", "dir/b"}), 2)
        self.assertEqual((self.dest/"dir/b").read_bytes(), b"two")

    def test_rejects_traversal_absolute_extra_duplicate_missing_links_and_devices(self):
        valid = ("./a", tarfile.REGTYPE, b"one")
        for entries in (
            [valid, ("../outside", tarfile.REGTYPE,b"x")],
            [valid, ("/outside", tarfile.REGTYPE,b"x")],
            [valid, ("./extra", tarfile.REGTYPE,b"x")],
            [valid, ("a", tarfile.REGTYPE,b"x")],
            [],
            [("a",tarfile.SYMTYPE,b"")],
            [("a",tarfile.LNKTYPE,b"")],
            [("a",tarfile.FIFOTYPE,b"")],
        ):
            with self.subTest(entries=entries):
                self.make(entries)
                with self.assertRaises(ValueError):
                    restore_tar(self.archive, self.dest, {"a"})
                self.assertFalse(self.dest.exists())

    def test_refuses_existing_destination(self):
        self.make([("a",tarfile.REGTYPE,b"one")])
        self.dest.mkdir()
        (self.dest/"a").write_text("existing")
        with self.assertRaises(ValueError):
            restore_tar(self.archive,self.dest,{"a"})
        self.assertEqual((self.dest/"a").read_text(),"existing")

    def test_release_commitment_binds_exact_bytes_and_revision(self):
        commit="a"*40
        (self.root/"crypto-evidence").mkdir()
        for name in COMMITTED_ARTIFACTS:
            (self.root/name).write_bytes(name.encode())
        receipt=self.root/"crypto-evidence/release-commitment.json"
        data={"schema":2,"commit":commit,"artifacts":{name:hashlib.sha256((self.root/name).read_bytes()).hexdigest() for name in COMMITTED_ARTIFACTS}}
        receipt.write_text(json.dumps(data))
        self.assertTrue(verify_commitment(self.root,commit))
        with self.assertRaises(ValueError): verify_commitment(self.root,"b"*40)
        for name in COMMITTED_ARTIFACTS:
            path=self.root/name; path.write_bytes(b"tampered")
            with self.assertRaises(ValueError): verify_commitment(self.root,commit)
            path.write_bytes(name.encode())
        data["artifacts"].pop("crypto-evidence/edge-full-manifest.txt")
        receipt.write_text(json.dumps(data))
        with self.assertRaises(ValueError): verify_commitment(self.root,commit)
