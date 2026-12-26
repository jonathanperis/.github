from datetime import datetime, timedelta, timezone
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess

spec = importlib.util.spec_from_file_location("security_audit", Path(__file__).parents[1] / "scripts/security_audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class SecurityAuditTests(unittest.TestCase):
    def test_cli_reports_findings_without_serializing_credential_payloads(self):
        marker = "synthetic-canary-value"
        repository = {"full_name": "jonathanperis/archived", "owner": {"login": "jonathanperis"}, "archived": True}
        snapshot = {"repo": repository["full_name"], "archived": True, "secret_count": 2,
                    "secret_alerts": [{"number": 7, "secret": marker}]}
        for arguments in ([], ["--json"]):
            with self.subTest(arguments=arguments), patch.object(audit.sys, "argv", ["security_audit.py", *arguments]), \
                    patch.object(audit, "api", return_value=[repository]), patch.object(audit, "collect", return_value=snapshot):
                output = io.StringIO()
                with redirect_stdout(output):
                    status = audit.main()
                self.assertEqual(1, status)
                self.assertIn("secret-alerts", output.getvalue())
                self.assertNotIn(marker, output.getvalue())

    def test_healthy_baseline_passes_and_missing_security_settings_do_not(self):
        now = datetime.now(timezone.utc)
        snapshot = {"repo": "jonathanperis/jonathanperis", "archived": False, "pull_requests_enabled": True,
                    "security": {key: {"status": "enabled"} for key in ("secret_scanning", "secret_scanning_push_protection")},
                    "classic": {}, "rules": [
                        {"type": "pull_request", "parameters": {"required_review_thread_resolution": True}},
                        {"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "required_linear_history"},
                        {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True,
                            "required_status_checks": [{"context": "Markdown Lint", "integration_id": 15368},
                                                       {"context": "Analyze", "integration_id": 15368},
                                                       {"context": "CodeQL", "integration_id": 57789}]}},
                        {"type": "code_scanning", "parameters": {"code_scanning_tools": [
                            {"tool": "CodeQL", "security_alerts_threshold": "high_or_higher"}]}}],
                    "actions": {"sha_pinning_required": True, "allowed_actions": "selected"},
                    "selected_actions": {"github_owned_allowed": True, "verified_allowed": False,
                                         "patterns_allowed": ["DavidAnson/markdownlint-cli2-action@*", "Platane/snk@*",
                                                              "crazy-max/ghaction-github-pages@*"]},
                    "fork_approval": {"approval_policy": "all_external_contributors"},
                    "token_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
                    "immutable": {"enabled": True}, "reporting": {"enabled": True}, "updates": {"enabled": True, "paused": False},
                    "workflows": [{"path": ".github/workflows/codeql.yml", "state": "active"}],
                    "analyses": [{"category": "/language:actions", "created_at": now.isoformat(), "error": ""}],
                    "rulesets": [{"target": "tag", "enforcement": "active", "bypass_actors": [],
                                  "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                                  "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}],
                    "collaborators": [{"login": "jonathanperis"}], "secret_alerts": [], "dependency_alerts": [], "code_alerts": []}
        self.assertEqual([], audit.findings_for(snapshot, now))
        snapshot["pull_requests_enabled"] = False
        self.assertEqual(["pull-request-feature"], [item["control"] for item in audit.findings_for(snapshot, now)])
        snapshot["pull_requests_enabled"] = True
        snapshot["security"] = None
        self.assertEqual(["unknown"], [item["level"] for item in audit.findings_for(snapshot, now)])

    def test_standard_rejects_broad_actions_and_untrusted_check_sources(self):
        now = datetime.now(timezone.utc)
        snapshot = {"repo": "jonathanperis/jonathanperis", "archived": False, "classic": {}, "rules": [
                    {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True,
                     "required_status_checks": [{"context": name, "integration_id": 123}
                                                for name in ("Markdown Lint", "Analyze", "CodeQL")]}}],
                    "selected_actions": {"github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": ["*"]},
                    "fork_approval": {"approval_policy": "first_time_contributors"}}
        controls = {item["control"] for item in audit.findings_for(snapshot, now)}
        self.assertTrue({"required-ci-coverage", "action-allowlist", "fork-approval"}.issubset(controls))

    def test_unavailable_scanning_is_not_clean_and_archives_are_distinct(self):
        now = datetime.now(timezone.utc)
        for archived in (False, True):
            with self.subTest(archived=archived):
                snapshot = {"archived": archived, "unavailable": {"secret_alerts": "403"}, "secret_count": 2}
                findings = audit.findings_for(snapshot, now)
                self.assertIn("unknown", {item["level"] for item in findings})
                self.assertEqual(archived, any(item["control"] == "archived-secrets" for item in findings))

    def test_protection_presence_does_not_substitute_for_pr_or_security_gates(self):
        now = datetime.now(timezone.utc)
        classic = {"required_linear_history": {"enabled": True}, "required_status_checks": {"checks": [{"context": "build"}]},
                   "allow_deletions": {"enabled": False}, "allow_force_pushes": {"enabled": False},
                   "enforce_admins": {"enabled": True}}
        snapshot = {"archived": False, "classic": classic, "rules": []}
        controls = {item["control"] for item in audit.findings_for(snapshot, now)}
        self.assertTrue({"pull-requests", "security-gate", "review-conversations"}.issubset(controls))
        self.assertFalse({"force-push", "branch-deletion", "linear-history", "required-ci"} & controls)
        classic["enforce_admins"]["enabled"] = False
        controls = {item["control"] for item in audit.findings_for(snapshot, now)}
        self.assertTrue({"force-push", "branch-deletion", "linear-history", "required-ci"}.issubset(controls))

    def test_stale_scans_and_urgent_findings_survive_other_healthy_signals(self):
        now = datetime.now(timezone.utc)
        snapshot = {"archived": False, "workflows": [{"path": ".github/workflows/codeql.yml", "state": "active"}],
                    "analyses": [{"category": "/language:actions", "created_at": (now - timedelta(days=20)).isoformat(), "error": ""}],
                    "dependency_alerts": [{"number": 1, "severity": "high"}], "code_alerts": [{"number": 2, "severity": None}]}
        controls = {item["control"] for item in audit.findings_for(snapshot, now)}
        self.assertTrue({"codeql-freshness", "dependency_alerts"}.issubset(controls))
        self.assertFalse({"codeql-workflow", "actions-analysis", "code_alerts"} & controls)

    def test_existing_analysis_identity_is_required_for_complete_comparisons(self):
        now = datetime.now(timezone.utc)
        snapshot = {"repo": "jonathanperis/jonathanperis.github.io", "archived": False, "analyses": [
                    {"category": ".github/workflows/codeql.yml:analyze", "created_at": now.isoformat(), "error": ""},
                    {"category": "/language:actions", "created_at": now.isoformat(), "error": ""}]}
        controls = {item["control"] for item in audit.findings_for(snapshot, now)}
        self.assertFalse({"language-coverage", "codeql-freshness"} & controls)
        snapshot["analyses"][0]["category"] = "/language:javascript-typescript"
        self.assertIn("language-coverage", {item["control"] for item in audit.findings_for(snapshot, now)})

    def test_production_custom_ref_policy_rejects_wildcards_and_tags(self):
        now = datetime.now(timezone.utc)
        for name, kind, trusted in (("main", "branch", True), ("*", "branch", False), ("main", "tag", False)):
            with self.subTest(name=name, kind=kind):
                snapshot = {"archived": False, "environments": [{"name": "production-hostinger",
                            "can_admins_bypass": False,
                            "deployment_branch_policy": {"custom_branch_policies": True, "protected_branches": False},
                            "allowed_refs": [{"name": name, "type": kind}]}]}
                self.assertEqual(not trusted, any(item["control"] == "production-environment"
                                                 for item in audit.findings_for(snapshot, now)))

    def test_api_handles_empty_success_pagination_and_permission_failures(self):
        responses = [subprocess.CompletedProcess([], 0, "", ""),
                     subprocess.CompletedProcess([], 0, '[[{"id":1}],[{"id":2}]]', ""),
                     subprocess.CompletedProcess([], 0, '[{"number":1,"severity":"note"}]\n[{"number":101,"severity":"critical"}]\n', ""),
                     subprocess.CompletedProcess([], 1, '{"status":"403","message":"private details"}', "")]
        with patch.object(audit.subprocess, "run", side_effect=responses) as run:
            self.assertEqual({}, audit.api("repos/example/repo/vulnerability-alerts"))
            self.assertEqual([{"id": 1}, {"id": 2}], audit.api("user/repos", paginate=True))
            self.assertEqual([{"number": 1, "severity": "note"}, {"number": 101, "severity": "critical"}],
                             audit.api("repos/example/repo/alerts", paginate=True, projection="map({number,severity})"))
            projected_command = run.call_args.args[0]
            self.assertNotIn("--slurp", projected_command)
            with self.assertRaisesRegex(audit.ApiError, "HTTP 403") as failure:
                audit.api("repos/example/repo/actions/secrets")
            self.assertNotIn("private details", str(failure.exception))
            self.assertTrue(all(call.kwargs.get("capture_output") for call in run.call_args_list))

    def test_public_non_fork_repo_license_check_is_opt_in_and_accurate(self):
        now = datetime.now(timezone.utc)
        for private, fork, spdx, expect_fail in (
            (False, False, None, True),
            (False, False, "MIT", False),
            (False, False, "NOASSERTION", False),
            (False, True, None, False),
            (True, False, None, False),
        ):
            with self.subTest(private=private, fork=fork, spdx=spdx):
                snapshot = {"repo": "jonathanperis/example", "archived": False,
                            "private": private, "fork": fork, "license_spdx": spdx}
                controls = {item["control"] for item in audit.findings_for(snapshot, now)}
                self.assertEqual(expect_fail, "public-repo-license" in controls)

    def test_profile_classification_and_private_companion_fork_rules(self):
        now = datetime.now(timezone.utc)
        self.assertEqual("public-active", audit.profile_for("csharpc"))
        self.assertEqual("public-companion", audit.profile_for("csharpc-levenshtein"))
        self.assertEqual("fork", audit.profile_for("languages", is_fork=True))
        self.assertEqual("private-editorial", audit.profile_for("grande-livro-tarot", is_private=True))
        self.assertEqual("private-app", audit.profile_for("stitched-studio", is_private=True))

        # private-editorial allows direct pushes & skips GHAS while enforcing pinned/allowlisted Actions & token/rules/tags/deps
        editorial = {
            "repo": "jonathanperis/grande-livro-tarot",
            "archived": False,
            "private": True,
            "fork": False,
            "profile": "private-editorial",
            "pull_requests_enabled": False,
            "classic": {},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "required_linear_history"}],
            "actions": {"sha_pinning_required": True, "allowed_actions": "selected"},
            "selected_actions": {"github_owned_allowed": True, "verified_allowed": False,
                                 "patterns_allowed": ["oven-sh/setup-bun@*"]},
            "token_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "immutable": {"enabled": True},
            "updates": {"enabled": True, "paused": False},
            "dependency_alerts": [],
            "rulesets": [{"target": "tag", "enforcement": "active", "bypass_actors": [],
                          "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                          "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}],
            "collaborators": [{"login": "jonathanperis"}],
        }
        self.assertEqual([], audit.findings_for(editorial, now))
        editorial["token_permissions"]["default_workflow_permissions"] = "write"
        self.assertIn("workflow-token", {item["control"] for item in audit.findings_for(editorial, now)})

        # public-companion enforces PRs + linear history + actions pin without requiring CodeQL/CI checks
        companion = {
            "repo": "jonathanperis/csharpc-levenshtein",
            "archived": False,
            "private": False,
            "fork": False,
            "profile": "public-companion",
            "pull_requests_enabled": True,
            "pr_creation_policy": "all",
            "security": {"secret_scanning": {"status": "enabled"},
                         "secret_scanning_push_protection": {"status": "enabled"}},
            "classic": {},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "required_linear_history"},
                      {"type": "pull_request", "parameters": {"required_review_thread_resolution": True}}],
            "actions": {"sha_pinning_required": True, "allowed_actions": "selected"},
            "selected_actions": {"github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": []},
            "fork_approval": {"approval_policy": "all_external_contributors"},
            "token_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "immutable": {"enabled": True},
            "reporting": {"enabled": True},
            "updates": {"enabled": True, "paused": False},
            "dependency_alerts": [],
            "rulesets": [{"target": "tag", "enforcement": "active", "bypass_actors": [],
                          "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                          "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}],
            "collaborators": [{"login": "jonathanperis"}],
        }
        self.assertEqual([], audit.findings_for(companion, now))

    def test_fork_skips_secret_alerts_editorial_pages_and_enforce_private_actions(self):
        now = datetime.now(timezone.utc)
        called = []

        def fake_api(path, *, paginate=False, projection=None):
            called.append(path)
            if path.endswith("/rules/branches/main"):
                return []
            if path.endswith("/rulesets?per_page=100"):
                return []
            if path.endswith("/collaborators"):
                return [{"login": "jonathanperis"}]
            if path.endswith("/actions/secrets"):
                return 0
            if path == "repos/jonathanperis/languages":
                return {"has_pull_requests": False, "pull_request_creation_policy": "all", "security_and_analysis": {}}
            if "/collaborators" in path or "/environments" in path:
                return []
            return {}

        with patch.object(audit, "api", side_effect=fake_api):
            audit.collect({
                "full_name": "jonathanperis/languages",
                "name": "languages",
                "default_branch": "main",
                "archived": False,
                "private": False,
                "fork": True,
                "has_pull_requests": False,
                "permissions": {"admin": True},
            })
        self.assertFalse(any("secret-scanning/alerts" in p for p in called))

        editorial = {
            "repo": "jonathanperis/grande-livro-tarot",
            "archived": False,
            "private": True,
            "fork": False,
            "profile": "private-editorial",
            "pull_requests_enabled": False,
            "classic": {},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "required_linear_history"}],
            "actions": {"sha_pinning_required": False, "allowed_actions": "all"},
            "selected_actions": {"github_owned_allowed": True, "verified_allowed": True, "patterns_allowed": []},
            "token_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "immutable": {"enabled": True},
            "updates": {"enabled": True, "paused": False},
            "dependency_alerts": [],
            "pages": {"https_enforced": False},
            "rulesets": [{"target": "tag", "enforcement": "active", "bypass_actors": [],
                          "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                          "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}],
            "collaborators": [{"login": "jonathanperis"}],
        }
        controls = {item["control"] for item in audit.findings_for(editorial, now)}
        self.assertIn("pages-https", controls)
        self.assertIn("action-pins", controls)
        self.assertIn("allowed-actions", controls)
        self.assertIn("action-allowlist", controls)

        app = {
            "repo": "jonathanperis/stitched-studio",
            "archived": False,
            "private": True,
            "fork": False,
            "profile": "private-app",
            "pull_requests_enabled": True,
            "classic": {},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "required_linear_history"}],
            "actions": {"sha_pinning_required": False, "allowed_actions": "all"},
            "token_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "immutable": {"enabled": True},
            "updates": {"enabled": True, "paused": False},
            "dependency_alerts": [],
            "rulesets": [{"target": "tag", "enforcement": "active", "bypass_actors": [],
                          "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                          "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}],
            "collaborators": [{"login": "jonathanperis"}],
        }
        app_default = {item["control"] for item in audit.findings_for(app, now)}
        self.assertIn("pull-requests", app_default)
        self.assertIn("review-conversations", app_default)
        self.assertIn("required-ci", app_default)
        self.assertIn("ci-up-to-date", app_default)
        self.assertIn("required-ci-coverage", app_default)
        self.assertIn("action-pins", app_default)


if __name__ == "__main__":
    unittest.main()
