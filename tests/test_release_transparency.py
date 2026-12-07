import copy
import pathlib
import sys
import tempfile
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
import release_transparency as rt

class Transparency(unittest.TestCase):
    def test_exact_build_and_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            for p in rt.ALLOWED:
                f=root/p
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_bytes(p.encode())
            for filename in ("index.html", "gaza.json", "tree.css", "tree.js", "explorer.js"):
                (root/"genealogy"/filename).write_bytes((pathlib.Path(__file__).resolve().parents[1]/"genealogy"/filename).read_bytes())
            commit='a'*40
            r=rt.create(root,commit)
            self.assertEqual(rt.verify(root,r,commit),r['root'])
            for idx,(p,item) in enumerate(sorted(r['files'].items())):
                self.assertTrue(rt.verify_proof(p,item['sha256'],item['siblings'],r['root'],idx,len(rt.ALLOWED)))
                self.assertFalse(rt.verify_proof(p,'0'*64,item['siblings'],r['root'],idx,len(rt.ALLOWED)))
            bad=copy.deepcopy(r)
            bad['root']='0'*64
            with self.assertRaises(ValueError): rt.verify(root,bad,commit)
            with self.assertRaises(ValueError): rt.verify(root,r,'b'*40)
            (root/'index.html').write_text('altered')
            with self.assertRaises(ValueError): rt.verify(root,r,commit)
            (root/'unexpected.txt').write_text('unexpected')
            with self.assertRaises(ValueError): rt.create(root,commit)
