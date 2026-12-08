import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import os
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from validate_public_build import (validate_file, validate_text, unique_object, validate, validate_source, ALLOWED, NONPUBLIC, GENEALOGY_SHA256)

def jwt(claims):
    enc=lambda x:base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=")
    return enc({"alg":"HS256","typ":"JWT"})+b"."+enc(claims)+b".syntheticsignature"

class PrivacyGateTest(unittest.TestCase):
    def test_secret_detection_and_public_key_compatibility(self):
        for secret in (b"sb_"+b"secret_"+b"x"*32,b"gh"+b"p_"+b"x"*32,b"-----BEGIN "+b"PRIVATE KEY-----",jwt({"role":"service_role"}),jwt({"role":"authenticated"}),jwt({"sub":"synthetic"})):
            with self.subTest(kind=len(secret)):
                with self.assertRaises(ValueError) as e:validate_text(secret)
                self.assertNotIn(secret.decode(),str(e.exception))
        validate_text(b"sb_publishable_"+b"x"*32)
        validate_text(jwt({"role":"anon"}))
        validate_text(b"some ordinary text")
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"personCount":4,"personCount":0}',object_pairs_hook=unique_object)
    def test_frozen_snapshot_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/"genealogy/index.html"; p.parent.mkdir(); p.write_bytes(b"synthetic reviewed")
            with patch.dict(GENEALOGY_SHA256,{"genealogy/index.html":hashlib.sha256(p.read_bytes()).hexdigest()}):
                validate_file(root,"genealogy/index.html")
                p.write_bytes(p.read_bytes()+b"<!-- synthetic unreviewed data -->")
                with self.assertRaisesRegex(ValueError,"Frozen genealogy"):
                    validate_file(root,"genealogy/index.html")
    def test_reject_hardlink_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/"index.html"; p.write_text("synthetic")
            other=root/"copy";os.link(p,other)
            with self.assertRaises(ValueError):validate_file(root,"index.html")
            other.unlink(); p.unlink();p.symlink_to(root/"unavailable")
            with self.assertRaises(ValueError):validate_file(root,"index.html")
    def test_source_inventory_denies_new_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"_config.yml").write_text("exclude:\n"+"".join("  - "+x+"\n" for x in sorted(NONPUBLIC))+"include:\n  - .well-known\n")
            tracked="\0".join(sorted(ALLOWED|{"unreviewed.json"}))+"\0"
            with patch("validate_public_build.subprocess.check_output",return_value=tracked.encode()):
                with self.assertRaisesRegex(ValueError,"Unexpected tracked"):
                    validate_source(root)
    def test_source_inventory_denies_removed_exclusion(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"_config.yml").write_text("exclude:\n  - database\n")
            with self.assertRaisesRegex(ValueError,"Jekyll exclusion"):
                validate_source(root)

if __name__=="__main__":unittest.main()
