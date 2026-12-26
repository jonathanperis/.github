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

    def test_private_editorial_skips_ghas_allows_direct_push_and_locks_actions(self):
        rs = ab.build_branch_ruleset("private-editorial")
        types = {r["type"] for r in rs["rules"]}
        self.assertEqual({"deletion", "non_fast_forward", "required_linear_history"}, types)
        ops = ab.plan_operations("jonathanperis/book", "private-editorial",
                                 allowed_actions=["oven-sh/setup-bun@*"], has_pages=True, private_quota_deferred=True)
        paths = [p for _, p, _ in ops]
        self.assertNotIn("repos/jonathanperis/book/private-vulnerability-reporting", paths)
        self.assertIn("repos/jonathanperis/book/actions/permissions", paths)
        self.assertIn("repos/jonathanperis/book/actions/permissions/selected-actions", paths)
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

    def test_ensure_pages_main_policy_and_private_app_enforce_actions(self):
        calls = []

        def fake_api(method, path, payload=None, *, dry_run=True):
            calls.append((method, path, payload))
            if path.endswith("/pages") and method == "GET":
                return {"https_enforced": False, "build_type": "workflow", "source": {"branch": "main", "path": "/"}}
            if path.endswith("/deployment-branch-policies") and method == "GET":
                return {"branch_policies": [{"id": 9, "name": "dev", "type": "branch"}]}
            return {}

        ab.ensure_pages_main_policy("jonathanperis/book", dry_run=False, api=fake_api)
        self.assertIn(("PUT", "repos/jonathanperis/book/pages",
                       {"https_enforced": True, "build_type": "workflow", "source": {"branch": "main", "path": "/"}}), calls)
        self.assertIn(("DELETE", "repos/jonathanperis/book/environments/github-pages/deployment-branch-policies/9", None), calls)
        self.assertIn(("POST", "repos/jonathanperis/book/environments/github-pages/deployment-branch-policies",
                       {"name": "main", "type": "branch"}), calls)

        with self.assertRaises(ValueError):
            ab.build_branch_ruleset("private-app", enforce_private_actions=True)
        rs = ab.build_branch_ruleset("private-app", required_checks=ab.parse_checks(["checks"]), enforce_private_actions=True)
        self.assertIn("required_status_checks", {r["type"] for r in rs["rules"]})


if __name__ == "__main__":
    unittest.main()
