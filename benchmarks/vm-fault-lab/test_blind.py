import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from classify import predict
from score import evaluate


class BlindTests(unittest.TestCase):
    def test_abstain(self):
        self.assertEqual(predict("Ok", "ConnectionRefused", "Ok"), "unknown")
        self.assertEqual(predict("Ok", "Ok", "WouldBlock"), "unknown")

    def test_separation_and_alignment(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            folder = Path(temp)
            path = folder / "pair-0.log"
            results = "SAMPLE Ok Ok Ok 11\nSAMPLE Ok TimedOut Ok 500\n"
            path.write_text(results + "LAB_COMPLETE\n")
            def score(order):
                (folder / "truth.json").write_text(json.dumps({"orders": [order]}))
                return [(row[6], row[7]) for row in evaluate(folder)]
            self.assertEqual(score("54"), [("healthy", "healthy"), ("policy", "policy")])
            self.assertEqual(score("45"), [("policy", "healthy"), ("healthy", "policy")])
            with self.assertRaises(ValueError):
                score("5")
            path.write_text(results)
            with self.assertRaises(ValueError):
                score("54")


if __name__ == "__main__":
    unittest.main()
