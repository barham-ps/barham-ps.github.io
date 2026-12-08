import subprocess
import tempfile
import unittest
from pathlib import Path
from scripts.history_privacy_inventory import inventory

class HistoryInventoryTests(unittest.TestCase):
    def test_history_includes_old_versions(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            def git(*a):
                subprocess.run(["git","-C",t,*a],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            git("init")
            git("config","user.name","Fixture")
            git("config","user.email","fixture@example.invalid")
            (p/"genealogy").mkdir()
            f=p/"genealogy"/"fixture.json"
            f.write_text('{"synthetic":1}')
            git("add",".")
            git("commit","-m","fixture 1")
            f.write_text('{"synthetic":2}')
            git("add",".")
            git("commit","-m","fixture 2")
            refs,blobs,candidates=inventory(p)
            self.assertEqual((refs,blobs,candidates),(1,2,2))
