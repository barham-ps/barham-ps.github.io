import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"scripts"))
from continuity_probe import observe,ASSETS,ORIGINS
class Continuity(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        for p in ASSETS:(self.root/p).write_text(p)
    def fetch(self,host,path):return ('index.html' if path=='/' else path[1:]).encode()
    def test_two_verified_copies(self):
        r=observe(self.root,self.fetch);self.assertTrue(r["redundant_edge_copy"]);self.assertEqual(r["edge_candidate"],ORIGINS[0])
    def test_primary_failure_and_tampered_mirror(self):
        def f(host,path):
            if host==ORIGINS[0]:raise IOError()
            if host==ORIGINS[2]:return b"wrong"
            return self.fetch(host,path)
        r=observe(self.root,f);self.assertFalse(r["redundant_edge_copy"]);self.assertEqual(r["edge_candidate"],ORIGINS[1]);self.assertFalse(r["public_content_copy"])
    def test_content_only_copy_not_selected_for_edge(self):
        r=observe(self.root,lambda host,path:self.fetch(host,path) if host==ORIGINS[2] else b"bad")
        self.assertIsNone(r["edge_candidate"]);self.assertTrue(r["public_content_copy"])

    def test_both_requested_sites_are_required(self):
        r=observe(self.root,lambda host,path:b"stale" if host==ORIGINS[2] else self.fetch(host,path))
        self.assertTrue(r["redundant_edge_copy"])
        self.assertFalse(r["both_requested_sites_verified"])
    def test_provider_specific_expected_bytes(self):
        other=self.root/"github";other.mkdir()
        for p in ASSETS:(other/p).write_text("github:"+p)
        def f(host,path):
            result=self.fetch(host,path)
            return b"github:"+result if host==ORIGINS[2] else result
        self.assertTrue(observe(self.root,f,github_source=other)["both_requested_sites_verified"])
