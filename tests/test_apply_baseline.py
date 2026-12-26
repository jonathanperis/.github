import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("apply_baseline", Path(__file__).parents[1] / "scripts/apply_baseline.py")
ab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ab)


class ApplyBaselineTests(unittest.TestCase):
    def test_public_active_requires_checks_and_enforces_full_baseline(self):
        with self.assertRaises(ValueError):
            ab.build_branch_ruleset("public-active", required_checks=[])
        checks = ab.parse_checks(["build", "CodeQL"])
        self.assertEqual([15368, 57789], [c["integration_id"] for c in checks])
        rs = ab.build_branch_ruleset("public-active", required_checks=checks)
        types = {r["type"] for r in rs["rules"]}
        self.assertEqual(
            {"deletion", "non_fast_forward", "required_linear_history", "pull_request",
             "required_status_checks", "code_scanning"},
            types,
        )
        ops = ab.plan_operations("jonathanperis/demo", "public-active",
                                 allowed_actions=["oven-sh/setup-bun@*"], required_checks=checks, has_pages=True)
        paths = [p for _, p, _ in ops]
        self.assertIn("repos/jonathanperis/demo/private-vulnerability-reporting", paths)
        self.assertIn("repos/jonathanperis/demo/actions/permissions/selected-actions", paths)
        self.assertIn("repos/jonathanperis/demo/environments/github-pages", paths)

    def test_private_editorial_skips_ghas_and_allows_direct_push_while_deferring_actions_lock(self):
        rs = ab.build_branch_ruleset("private-editorial")
        types = {r["type"] for r in rs["rules"]}
        self.assertEqual({"deletion", "non_fast_forward", "required_linear_history"}, types)
        ops = ab.plan_operations("jonathanperis/book", "private-editorial", has_pages=True, private_quota_deferred=True)
        paths = [p for _, p, _ in ops]
        self.assertNotIn("repos/jonathanperis/book/private-vulnerability-reporting", paths)
        self.assertNotIn("repos/jonathanperis/book/actions/permissions", paths)
        self.assertIn("repos/jonathanperis/book/actions/permissions/workflow", paths)
        self.assertIn("repos/jonathanperis/book/environments/github-pages", paths)

    def test_ensure_ruleset_updates_existing_or_creates_new(self):
        calls = []

        def fake_api(method, path, payload=None, *, dry_run=True):
            calls.append((method, path))
            if method == "GET":
                return [{"id": 42, "name": "account-release-tags"}]
            return {}

        ab.ensure_ruleset("jonathanperis/demo", ab.build_tag_ruleset(), dry_run=False, api=fake_api)
        self.assertEqual([("GET", "repos/jonathanperis/demo/rulesets"),
                          ("PUT", "repos/jonathanperis/demo/rulesets/42")], calls)


if __name__ == "__main__":
    unittest.main()
