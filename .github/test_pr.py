import unittest
from unittest.mock import patch

import pr


class MetadataTests(unittest.TestCase):
    def test_features(self):
        self.assertEqual(pr.features(["src/cache.rs", "src/transport.rs"]),
                         {"feature: cache", "feature: transport"})
        self.assertEqual(pr.features([".github/workflows/pr.yml"]), {"feature: workflow"})
        self.assertEqual(pr.features(["README.md"]), {"feature: docs"})

    @patch("pr.api")
    def test_ci_label(self, api):
        head = {"sha": "abc", "ref": "topic", "repo": {"id": 1}}
        pull = {"state": "open", "base": {"ref": "main"}, "head": head,
                "labels": [{"name": "bug"}, {"name": "feature: cache"}]}
        run = {"head_branch": "topic", "head_repository": {"id": 1}, "pull_requests": [],
               "status": "completed", "conclusion": "success"}
        for runs, method in [([run], "POST"), ([], "DELETE"),
                             ([dict(run, conclusion="failure")], "DELETE"),
                             ([dict(run, status="in_progress")], "DELETE")]:
            api.reset_mock()
            api.side_effect = [pull, [{"filename": "src/cache.rs"}],
                               {"workflow_runs": runs}, pull, None]
            pr.update(1)
            self.assertEqual(api.call_count, 5)
            self.assertEqual(api.call_args.args[1], method)
            if method == "POST":
                self.assertEqual(api.call_args.kwargs["labels"], [pr.PASSED])
                pull["labels"].append({"name": pr.PASSED})
            else:
                self.assertTrue(api.call_args.args[0].endswith("ci%3A%20passed"))

    @patch("pr.update")
    @patch("pr.api")
    def test_workflow_run_routes_only_matching_heads(self, api, update):
        pulls = [{"number": 1, "head": {"sha": "old"}},
                 {"number": 2, "head": {"sha": "current"}}]
        api.return_value = pulls
        for linked in [pulls, []]:
            update.reset_mock()
            pr.main({"workflow_run": {"head_sha": "current", "pull_requests": linked}})
            update.assert_called_once_with(2)
        api.assert_called_once_with("/pulls?base=main&state=open&per_page=100", pages=True)

    @patch("pr.api")
    def test_review(self, api):
        for sha, permission, allowed in [("old", "admin", False), ("abc", "read", False),
                                         ("abc", "write", True)]:
            api.reset_mock()
            api.side_effect = [{"state": "open", "base": {"ref": "main"}, "head": {"sha": "abc"}},
                               {"permission": permission}, None]
            pr.main({"issue": {"number": 1}, "comment": {"body": "/reviewed " + sha,
                     "user": {"login": "tester"}, "html_url": "https://example.org"}})
            self.assertEqual(api.call_count == 3, allowed)


if __name__ == "__main__":
    unittest.main()
