"""Regression tests for the Kani matrix and per-runner accounting."""

from collections import Counter
import os
import subprocess
import unittest
from unittest.mock import patch

import verify


class MatrixTests(unittest.TestCase):
    def test_heavy_suites_do_not_queue_behind_each_other(self):
        _, harnesses = verify.inventory()
        groups = verify.partition(harnesses)
        # Spread memory-heavy files across runners. Leave the fallback
        # shard free of those suites as new files arrive.
        owner = {f: group for group, files in groups.items() for f in files}
        heavy = {owner[f] for f in verify.SERIAL}
        self.assertEqual(len(heavy), len(verify.SERIAL))
        self.assertNotIn("other", heavy)
        self.assertNotIn(owner["header.rs"], heavy | {"other"})

    def test_every_file_exactly_once_including_new_files(self):
        _, harnesses = verify.inventory()
        harnesses["future"] = "future.rs"
        groups = verify.partition(harnesses)
        self.assertEqual(Counter(f for files in groups.values() for f in files),
                         Counter(set(harnesses.values())))
        self.assertIn("future.rs", groups["other"])

    def test_long_proofs_run_on_different_runners(self):
        _, harnesses = verify.inventory()
        groups = verify.partition(harnesses)
        owner = {file: group for group, files in groups.items() for file in files}
        for left, right in [
            ("negative_with_soa", "two_aliases_with_authority"),
            ("upstream_wire_query", "receive_sequence"),
            ("nested_replay_matches_validation", "nested_pointers_terminate"),
            ("soa_wire_order", "owner_compression_is_byte_exact"),
        ]:
            with self.subTest(left=left, right=right):
                self.assertNotEqual(owner[harnesses[left]], owner[harnesses[right]])

    def test_stale_or_duplicate_assignments_fail(self):
        for files in [("gone.rs",), ("one.rs", "one.rs")]:
            with patch.object(verify, "GROUPS", {"test": files}):
                with self.assertRaises(KeyError):
                    verify.partition({"one": "one.rs"})

    def test_shard_requires_the_exact_harnesses(self):
        expected = {"a": "one.rs", "b": "two.rs"}
        with patch.object(verify, "verify", side_effect=[["a"], ["b"]]):
            self.assertEqual(verify.run_files(expected, 1), expected)
        for results in [([], ["b"]), (["a"], ["a"]), (["b"], ["a"]),
                        (["a"], ["b", "extra"])]:
            with patch.object(verify, "verify", side_effect=results):
                with self.assertRaises(ValueError):
                    verify.run_files(expected, 1)


class HarnessWorkerTests(unittest.TestCase):
    # Kani 0.69.0 prefixes per-harness output only in parallel mode.
    LOG = ("Thread 1: Checking harness output::b...\n"
           "Thread 0: Checking harness a...\n"
           "Complete - 2 successfully verified harnesses, 0 failures, 2 total.\n")

    def test_thread_prefix_preserves_exact_accounting(self):
        self.assertEqual(verify.verified_names(self.LOG, "one.rs"), ["b", "a"])
        for bad in (self.LOG.replace("output::b", "a"), self.LOG.replace("Thread 0", "warning"),
                    self.LOG.replace("2 total", "3 total"), self.LOG.replace("0 failures", "1 failure")):
            with self.assertRaises(ValueError):
                verify.verified_names(bad, "one.rs")

    @patch("builtins.print")
    @patch.object(verify.subprocess, "run")
    def test_shard_worker_budget_and_isolation(self, run, _print):
        for actions in ("true", "false"):
            for file in sorted(verify.SERIAL | {"response.rs"}):
                parallel = actions == "true" and file not in verify.SERIAL
                log = self.LOG if parallel else self.LOG.replace("Thread 0: ", "").replace("Thread 1: ", "")
                run.return_value = subprocess.CompletedProcess([], 0, log)
                expected = {"a": file, "b": file}
                with self.subTest(actions=actions, file=file), \
                     patch.dict(os.environ, GITHUB_ACTIONS=actions), \
                     patch.object(verify.sys, "argv", ["verify.py", "--shard", "sample"]), \
                     patch.object(verify, "inventory", return_value=({}, expected)), \
                     patch.object(verify, "GROUPS", {"sample": (file,)}):
                    verify.main()
                    flags = ["--jobs", "2"] if parallel else []
                    self.assertEqual(run.call_args.args[0][1:],
                                     [f"proofs/{file}", "--output-format", "terse", *flags])

    @patch("builtins.print")
    def test_failed_parallel_process_cannot_pass_with_complete_log(self, _print):
        with patch.object(verify.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, self.LOG)):
            with self.assertRaises(ValueError):
                verify.run_files({"a": "one.rs", "b": "one.rs"}, 1, harness_jobs=2)

    def test_nested_parallelism_is_rejected(self):
        with self.assertRaises(ValueError):
            verify.run_files({}, 2, harness_jobs=2)


if __name__ == "__main__":
    unittest.main()
