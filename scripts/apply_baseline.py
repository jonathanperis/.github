#!/usr/bin/env python3
"""Idempotent repository baseline provisioner using the authenticated gh CLI.

Defaults to --dry-run; pass --apply to execute write requests.
Profiles:
  public-active      Full SECURITY_BASELINE.md posture (public non-fork repos with CI/CodeQL)
  public-companion   Lightweight public companion repo (linear PRs, tag protection, no heavy CI gate)
  private-editorial  Private editorial repo with optional public Pages (GitHub Pro safe; direct push)
  private-app        Private active app repo (GitHub Pro safe; deferred SHA-pinning/CI gate)
"""

import argparse
import json
import subprocess
import sys

PROFILES = ("public-active", "public-companion", "private-editorial", "private-app")


def gh_api(method, path, payload=None, *, dry_run=True):
    if dry_run and method != "GET":
        summary = f" {json.dumps(payload, sort_keys=True)}" if payload is not None else ""
        print(f"[DRY-RUN] {method} {path}{summary}")
        return {}
    cmd = ["gh", "api", "-X", method, path]
    inp = None
    if payload is not None:
        cmd += ["-H", "Accept: application/vnd.github+json", "--input", "-"]
        inp = json.dumps(payload)
    result = subprocess.run(cmd, input=inp, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{method} {path} failed: {result.stderr.strip() or result.stdout.strip()}")
    out = result.stdout.strip()
    return json.loads(out) if out else {}


def build_tag_ruleset():
    return {
        "name": "account-release-tags",
        "target": "tag",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["refs/tags/v*", "refs/tags/build/*"], "exclude": []}},
        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
    }


def build_branch_ruleset(profile, required_checks=None, *, enforce_private_actions=False):
    rules = [
        {"type": "deletion"},
        {"type": "non_fast_forward"},
        {"type": "required_linear_history"},
    ]
    if profile in ("public-active", "public-companion"):
        rules.append({
            "type": "pull_request",
            "parameters": {
                "required_approving_review_count": 0,
                "dismiss_stale_reviews_on_push": True,
                "required_reviewers": [],
                "require_code_owner_review": False,
                "require_last_push_approval": False,
                "required_review_thread_resolution": True,
                "require_extra_approval_for_unattributed_changes": profile == "public-active",
                "allowed_merge_methods": ["rebase"],
            },
        })
    if profile == "public-active" or (profile == "private-app" and enforce_private_actions):
        checks = required_checks or []
        if not checks:
            raise ValueError(f"{profile} profile requires explicit --check entries")
        rules.append({
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": True,
                "do_not_enforce_on_create": False,
                "required_status_checks": checks,
            },
        })
    if profile == "public-active":
        rules.append({
            "type": "code_scanning",
            "parameters": {
                "code_scanning_tools": [
                    {
                        "tool": "CodeQL",
                        "security_alerts_threshold": "high_or_higher",
                        "alerts_threshold": "none",
                    }
                ]
            },
        })
    return {
        "name": "account-security-baseline",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": rules,
    }


def parse_checks(raw_checks):
    checks = []
    for ctx in raw_checks or []:
        checks.append({"context": ctx, "integration_id": 57789 if ctx == "CodeQL" else 15368})
    return checks


def plan_operations(repo, profile, *, allowed_actions=None, required_checks=None, has_pages=False, private_quota_deferred=True):
    base = f"repos/{repo}"
    ops = []

    patch = {"delete_branch_on_merge": True}
    if profile in ("public-active", "public-companion"):
        patch.update({
            "allow_rebase_merge": True,
            "allow_squash_merge": False,
            "allow_merge_commit": False,
            "web_commit_signoff_required": True,
            "has_pull_requests": True,
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        })
        if profile == "public-active":
            patch["allow_auto_merge"] = True
    elif profile == "private-app":
        patch["has_pull_requests"] = True
    ops.append(("PATCH", base, patch))

    ops.append(("PUT", f"{base}/vulnerability-alerts", None))
    ops.append(("PUT", f"{base}/automated-security-fixes", None))
    ops.append(("PUT", f"{base}/immutable-releases", None))
    ops.append(("PUT", f"{base}/actions/permissions/workflow", {
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
    }))

    if profile in ("public-active", "public-companion"):
        ops.append(("PUT", f"{base}/private-vulnerability-reporting", None))
        ops.append(("PUT", f"{base}/actions/permissions/fork-pr-contributor-approval", {
            "approval_policy": "all_external_contributors",
        }))
        ops.append(("PUT", f"{base}/actions/permissions", {
            "enabled": True,
            "allowed_actions": "selected",
            "sha_pinning_required": True,
        }))
        ops.append(("PUT", f"{base}/actions/permissions/selected-actions", {
            "github_owned_allowed": True,
            "verified_allowed": False,
            "patterns_allowed": sorted(set(allowed_actions or [])),
        }))
    elif not private_quota_deferred:
        ops.append(("PUT", f"{base}/actions/permissions", {
            "enabled": True,
            "allowed_actions": "selected",
            "sha_pinning_required": True,
        }))
        ops.append(("PUT", f"{base}/actions/permissions/selected-actions", {
            "github_owned_allowed": True,
            "verified_allowed": False,
            "patterns_allowed": sorted(set(allowed_actions or [])),
        }))

    if has_pages:
        ops.append(("PUT", f"{base}/environments/github-pages", {
            "can_admins_bypass": False,
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        }))

    return ops


def ensure_pages_main_policy(repo, *, dry_run=True, api=gh_api):
    base = f"repos/{repo}"
    if dry_run:
        api("GET", f"{base}/pages", dry_run=True)
        api("PUT", f"{base}/pages", {"https_enforced": True, "build_type": "workflow"}, dry_run=True)
        api("POST", f"{base}/environments/github-pages/deployment-branch-policies",
            {"name": "main", "type": "branch"}, dry_run=True)
        return
    pages = api("GET", f"{base}/pages", dry_run=False)
    if isinstance(pages, dict) and pages.get("https_enforced") is not True:
        payload = {"https_enforced": True, "build_type": pages.get("build_type", "workflow")}
        if pages.get("source"):
            payload["source"] = pages["source"]
        if pages.get("cname"):
            payload["cname"] = pages["cname"]
        api("PUT", f"{base}/pages", payload, dry_run=False)
    policies_res = api("GET", f"{base}/environments/github-pages/deployment-branch-policies", dry_run=False)
    policies = policies_res.get("branch_policies", []) if isinstance(policies_res, dict) else []
    has_main = False
    for pol in policies:
        if pol.get("name") == "main" and pol.get("type") == "branch":
            has_main = True
        elif pol.get("id") is not None:
            api("DELETE", f"{base}/environments/github-pages/deployment-branch-policies/{pol['id']}", dry_run=False)
    if not has_main:
        api("POST", f"{base}/environments/github-pages/deployment-branch-policies",
            {"name": "main", "type": "branch"}, dry_run=False)


def ensure_ruleset(repo, payload, *, dry_run=True, api=gh_api):
    base = f"repos/{repo}"
    if dry_run:
        api("POST", f"{base}/rulesets", payload, dry_run=True)
        return
    existing = api("GET", f"{base}/rulesets", dry_run=False)
    for item in existing if isinstance(existing, list) else []:
        if item.get("name") == payload["name"]:
            api("PUT", f"{base}/rulesets/{item['id']}", payload, dry_run=False)
            return
    api("POST", f"{base}/rulesets", payload, dry_run=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/repo name")
    parser.add_argument("--profile", required=True, choices=PROFILES)
    parser.add_argument("--allow-action", action="append", default=[], help="Third-party action pattern (repeatable)")
    parser.add_argument("--check", action="append", default=[], help="Required status check context (repeatable)")
    parser.add_argument("--has-pages", action="store_true", help="Restrict github-pages environment to main")
    parser.add_argument("--enforce-private-actions", action="store_true",
                        help="Also enforce SHA-pinning/allowlist on private profiles (use after Actions quota resets)")
    parser.add_argument("--apply", action="store_true", help="Apply mutations (default is --dry-run)")
    args = parser.parse_args()

    dry_run = not args.apply
    checks = parse_checks(args.check)
    ops = plan_operations(
        args.repo,
        args.profile,
        allowed_actions=args.allow_action,
        required_checks=checks,
        has_pages=args.has_pages,
        private_quota_deferred=not args.enforce_private_actions,
    )
    tag_rs = build_tag_ruleset()
    branch_rs = build_branch_ruleset(
        args.profile,
        required_checks=checks,
        enforce_private_actions=args.enforce_private_actions,
    )

    for method, path, payload in ops:
        gh_api(method, path, payload, dry_run=dry_run)
    if args.has_pages:
        ensure_pages_main_policy(args.repo, dry_run=dry_run)
    ensure_ruleset(args.repo, tag_rs, dry_run=dry_run)
    ensure_ruleset(args.repo, branch_rs, dry_run=dry_run)

    mode = "DRY-RUN" if dry_run else "APPLIED"
    print(f"[{mode}] Completed {args.repo} ({args.profile}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
