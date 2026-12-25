"""Offline negative controls for release measurements."""
import sys
import unittest

sys.dont_write_bytecode = True
from release import check_headers, validate

GOOD = """workload,operations,udp,tcp,p50_ns,p95_ns,p99_ns
header,2048000,0,0,2,3,4
cold,128,256,0,120000,140000,180000
tcp,128,128,128,150000,200000,300000
readers_1,32768,0,0,80,90,120
readers_4,131072,0,0,125,200,300
cold_plus_1ms,128,256,0,620000,700000,800000
"""


class Release(unittest.TestCase):
    def test_complete_at_detection_boundary(self):
        self.assertEqual(len(validate(GOOD)), 6)

    def test_reject_incomplete_or_misleading_runs(self):
        for bad in (GOOD.replace("620000", "619999"), GOOD.replace("128,128,128", "128,128,0"),
                    GOOD.replace("32768,0", "32768,1"), GOOD.replace("131072", "131071"),
                    GOOD.replace("80,90", "91,90"), GOOD.replace("200,300\n", "200,inf\n"),
                    GOOD.replace("readers_4", "readers_1"), GOOD.rsplit("\n", 2)[0]):
            with self.subTest(log=bad), self.assertRaises(ValueError):
                validate(bad)

    def test_header_allocation(self):
        for label in ("alloc:", "dealloc:", "grow:", "shrink:"):
            with self.assertRaisesRegex(ValueError, "Allocation"):
                check_headers(f"│  {label}  1  │ 1 │")


if __name__ == "__main__":
    unittest.main()
