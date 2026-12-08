import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'scripts'))
from edge_release_manifest import edge_manifest
from unittest.mock import patch

class EdgeManifestTests(unittest.TestCase):
    def fixture(self,tmp):
        root=Path(tmp)/'repo'
        dist=root/'dist'
        stage=root/'stage'
        for p in [dist,stage,root/'worker',root/'scripts']:
            p.mkdir(parents=True,exist_ok=True)
        for p in [dist/'index.html',stage/'index.html']:
            p.write_text('fixture')
        (stage/'_worker.js').write_text('generated')
        (root/'worker/guard.mjs').write_text('source')
        (root/'wrangler.jsonc').write_text('{}')
        (root/'scripts/build-pages-edge.py').write_text('builder')
        return dist,stage,root

    def fake_manifest(self,dist):
        return hashlib.sha256((dist/'index.html').read_bytes()).hexdigest()+'  index.html\n'

    @patch('edge_release_manifest.public_manifest')
    def test_digest_covers_source_config_and_generated_output(self,manifest):
        manifest.side_effect=self.fake_manifest
        with tempfile.TemporaryDirectory() as tmp:
            d,s,r=self.fixture(tmp)
            first=edge_manifest(d,s,r)
            self.assertEqual(first,edge_manifest(d,s,r))
            for path in [s/'_worker.js',r/'worker/guard.mjs',r/'wrangler.jsonc',r/'scripts/build-pages-edge.py']:
                old=path.read_text()
                path.write_text(old+' changed')
                self.assertNotEqual(first,edge_manifest(d,s,r))
                path.write_text(old)

    @patch('edge_release_manifest.public_manifest')
    def test_changed_static_asset_or_extra_file_fails(self,manifest):
        manifest.side_effect=self.fake_manifest
        with tempfile.TemporaryDirectory() as tmp:
            d,s,r=self.fixture(tmp)
            (s/'index.html').write_text('changed')
            with self.assertRaises(ValueError):edge_manifest(d,s,r)
            (s/'index.html').write_text('fixture')
            (s/'unexpected').write_text('extra')
            with self.assertRaises(ValueError):edge_manifest(d,s,r)

    @patch('edge_release_manifest.public_manifest')
    def test_symlink_fails(self,manifest):
        manifest.side_effect=self.fake_manifest
        with tempfile.TemporaryDirectory() as tmp:
            d,s,r=self.fixture(tmp)
            (s/'index.html').unlink()
            (s/'index.html').symlink_to(d/'index.html')
            with self.assertRaises(ValueError):edge_manifest(d,s,r)
