# Created and owned by Shoukhin.
import copy
import unittest
from tool import build,verify,GENESIS
class Tests(unittest.TestCase):
    def test_checkpoint(self):
        chain=build([{"event":"a"},{"event":"b"}])
        self.assertTrue(verify(chain,chain[-1]["hash"],2)["valid"])
    def test_tamper(self):
        chain=build([{"event":"a"},{"event":"b"}])
        chain[0]["record"]["event"]="changed"
        self.assertEqual(verify(chain)["reason"],"digest_mismatch")
    def test_truncation(self):
        chain=build([{"x":1},{"x":2}])
        self.assertTrue(verify(chain[:1])["valid"])
        self.assertEqual(verify(chain[:1],chain[-1]["hash"])["reason"],"checkpoint_mismatch")
        self.assertEqual(verify(chain[:1],expected_count=2)["reason"],"count_mismatch")
    def test_reordering(self):
        chain=build([{"a":1},{"a":2}])
        self.assertEqual(verify(chain[::-1])["reason"],"entry_structure")
    def test_rebuild(self):
        original=build([{"x":1}])
        rewritten=build([{"x":2}])
        self.assertTrue(verify(rewritten)["valid"])
        self.assertFalse(verify(rewritten,original[-1]["hash"])["valid"])
    def test_canonical(self):
        self.assertEqual(build([{"b":1,"a":2}]),build([{"a":2,"b":1}]))
    def test_copy(self):
        record={"x":[1]}
        chain=build([record]);record["x"].append(2)
        self.assertTrue(verify(chain)["valid"])
    def test_empty(self):
        self.assertTrue(verify([],GENESIS,0)["valid"])
    def test_invalid(self):
        for record in ([],{1:"x"},{"x":1.0},{"x":2**80},{"x":"a"*70000}):
            with self.assertRaises(ValueError): build([record])
        with self.assertRaises(ValueError): verify([],expected_count=True)
    def test_diagnostic_redaction(self):
        chain=build([{"x":"synthetic-sensitive-value"}])
        chain[0]["hash"]="0"*64
        self.assertNotIn("synthetic-sensitive-value",str(verify(chain)))
