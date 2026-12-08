import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"scripts"))
from soar_policy import decide,model_check,SIGNALS
class SOAR(unittest.TestCase):
    def test_exhaustive(self):self.assertEqual(model_check(),729)
    def test_missing_invalid_denied(self):
        with self.assertRaises(ValueError):decide({})
        with self.assertRaises(ValueError):decide(dict.fromkeys(SIGNALS,"bogus"))
    def test_safe_hold(self):
        state=dict.fromkeys(SIGNALS,"pass");state["authorization"]="unknown";state["malware"]="fail"
        result=decide(state)
        self.assertFalse(result["release_allowed"])
        self.assertIn("review_privileges",result["actions"])
        self.assertIn("isolate_candidate_artifact",result["actions"])
    def test_all_pass(self):self.assertTrue(decide(dict.fromkeys(SIGNALS,"pass"))["release_allowed"])
