import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"scripts"))
from security_signal_matrix import matrix,EXPECTED
class SecuritySignals(unittest.TestCase):
    def setUp(self):
        self.commit="a"*40
        self.runs=[dict(id=i,name=name,head_sha=self.commit,app={"id":app},status="completed",conclusion="success") for i,(name,app) in enumerate(EXPECTED.values())]
    def data(self):return {"total_count":len(self.runs),"check_runs":self.runs}
    def test_all(self):self.assertEqual(matrix(self.data(),self.commit)["decision"],"pass")
    def test_new_failure_beats_old_success(self):
        self.runs.append(dict(self.runs[0],id=100,conclusion="failure"))
        self.assertEqual(matrix(self.data(),self.commit)["signals"]["malware"],"failed")
    def test_wrong_app_and_commit_cannot_pass(self):
        self.runs[0]["app"]["id"]=999
        self.runs[1]["head_sha"]="b"*40
        self.assertEqual(matrix(self.data(),self.commit)["counts"]["missing"],2)
    def test_incomplete_data(self):
        with self.assertRaises(ValueError):matrix({"total_count":100,"check_runs":self.runs},self.commit)

    def test_overlapping_page_or_conflicting_check_identity_rejected(self):
        self.runs.append(dict(self.runs[0],conclusion="failure"))
        with self.assertRaises(ValueError):matrix(self.data(),self.commit)
    def test_malformed_inventory_and_provider_identity_rejected(self):
        with self.assertRaises(ValueError):matrix({"total_count":True,"check_runs":[]},self.commit)
        self.runs[0]["app"]={"id":True}
        with self.assertRaises(ValueError):matrix(self.data(),self.commit)
    def test_unattributed_check_is_missing_not_trusted(self):
        self.runs[0]["app"]=None
        self.assertEqual(matrix(self.data(),self.commit)["signals"]["malware"],"missing")
