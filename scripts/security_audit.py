#!/usr/bin/env python3
"""Read-only repository security drift audit using the authenticated gh CLI."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import re
import subprocess
import sys
from urllib.parse import quote

REQUIRED_LANGUAGES = {
    ".github": {"actions", "python"},
    "blazor-mudblazor-starter": {"actions", "csharp", "javascript-typescript"},
    "cold-crank": {"actions", "csharp", "python"},
    "cpnucleo": {"actions", "csharp", "javascript-typescript"},
    "csharpc": {"actions", "csharp"},
    "fletch": {"actions", "c-cpp", "javascript-typescript"},
    "itaverso": {"actions", "javascript-typescript", "rust"},
    "jonathanperis": {"actions"},
    "jonathanperis.github.io": {"actions", "javascript-typescript"},
    "solar-system-simulator": {"actions", "c-cpp", "javascript-typescript"},
    "speedy-bird-lynx": {"actions", "javascript-typescript"},
    "super-mango-editor": {"actions", "c-cpp"},
    "super-mango-whimsy": {"actions", "javascript-typescript"},
}
COMPANION_REPOS = {"csharpc-levenshtein"}
FORK_REPOS = {"languages"}
PRIVATE_EDITORIAL_REPOS = {
    "grande-livro-culto-orixas",
    "grande-livro-maconaria",
    "grande-livro-quimbanda",
    "grande-livro-tarot",
}
PRIVATE_APP_REPOS = {"stitched-studio"}
ALLOWED_COLLABORATORS = {"jonathanperis/super-mango-editor": {"fersantos"}}
# Preserve established analysis identities: renaming them leaves required
# configurations behind in GitHub and prevents complete PR comparisons.
ANALYSIS_CATEGORIES = {
    "jonathanperis.github.io": {"javascript-typescript": ".github/workflows/codeql.yml:analyze"},
}
ALLOWED_ACTIONS = {
    ".github": {"dependabot/fetch-metadata@*", "oven-sh/setup-bun@*"},
    "blazor-mudblazor-starter": {"aquasecurity/trivy-action@*", "docker/build-push-action@*", "docker/login-action@*",
                               "docker/setup-buildx-action@*", "docker/setup-qemu-action@*", "oven-sh/setup-bun@*",
                               "jonathanperis/.github/.github/workflows/pages-docs-deploy.yml@*"},
    "cold-crank": set(),
    "cpnucleo": {"codecov/codecov-action@*", "docker/build-push-action@*", "docker/login-action@*",
                 "docker/setup-buildx-action@*", "docker/setup-qemu-action@*", "oven-sh/setup-bun@*",
                 "jonathanperis/.github/.github/workflows/pages-docs-deploy.yml@*"},
    "csharpc": {"NuGet/login@*", "ReactiveCircus/android-emulator-runner@*", "docker/build-push-action@*",
                "docker/login-action@*", "docker/setup-buildx-action@*", "oven-sh/setup-bun@*",
                "softprops/action-gh-release@*"},
    "csharpc-levenshtein": set(),
    "fletch": {"ilammy/msvc-dev-cmd@*"},
    "grande-livro-culto-orixas": {"oven-sh/setup-bun@*"},
    "grande-livro-maconaria": {"oven-sh/setup-bun@*"},
    "grande-livro-quimbanda": {"oven-sh/setup-bun@*"},
    "grande-livro-tarot": {"oven-sh/setup-bun@*"},
    "itaverso": {"Swatinem/rust-cache@*", "docker/build-push-action@*", "docker/login-action@*",
                 "docker/setup-buildx-action@*", "taiki-e/install-action@*"},
    "jonathanperis": {"DavidAnson/markdownlint-cli2-action@*", "Platane/snk@*", "crazy-max/ghaction-github-pages@*"},
    "jonathanperis.github.io": {"oven-sh/setup-bun@*"},
    "solar-system-simulator": {"mymindstorm/setup-emsdk@*"},
    "speedy-bird-lynx": {"gradle/actions@*", "gradle/actions/setup-gradle@9c971963bec38e04b3d30dcc455b5382be2fdbfb",
                         "oven-sh/setup-bun@*", "ruby/setup-ruby@a0102e0972be65f351c307e2d64b9314a57c8073",
                         "softprops/action-gh-release@*",
                         "jonathanperis/.github/.github/workflows/pages-docs-deploy.yml@*"},
    "stitched-studio": set(),
    "super-mango-editor": {"emscripten-core/setup-emsdk@*", "msys2/setup-msys2@*", "mymindstorm/setup-emsdk@*",
                           "oven-sh/setup-bun@*", "softprops/action-gh-release@*"},
    "super-mango-whimsy": {"game-ci/steam-deploy@*", "oven-sh/setup-bun@*"},
}
REQUIRED_CHECKS = {
    ".github": {"Security policy", "Analyze (actions)", "Analyze (python)", "CodeQL"},
    "blazor-mudblazor-starter": {"setup-build-test", "container-test", "docs", "infrastructure", "dependency-review",
                               "Analyze (csharp)", "Analyze (javascript-typescript)", "Analyze (actions)", "CodeQL"},
    "cold-crank": {"Analyze (actions)", "Analyze (python)", "Analyze (csharp)", "CodeQL"},
    "cpnucleo": {"Documentation and dependency audit", "Analyze (csharp)", "Analyze (javascript-typescript)",
                 "Analyze (actions)", "CodeQL"} | {
                     f"{job} ({service})" for job in ("Setup, Build & Test", "Container Healthcheck Test")
                     for service in ("WebApi", "GrpcServer", "IdentityApi", "WebClient")},
    "csharpc": {"Analyze (actions)", "Analyze (csharp)", "CodeQL"},
    "fletch": {"linux", "macos", "windows", "build",
               "Analyze (actions)", "Analyze (javascript-typescript)", "Analyze (c-cpp)", "CodeQL"},
    "itaverso": {"Analyze (actions)", "Analyze (javascript-typescript)", "Analyze (rust)", "CodeQL"},
    "jonathanperis": {"Markdown Lint", "Analyze", "CodeQL"},
    "jonathanperis.github.io": {"build", "analyze", "Analyze (actions)", "CodeQL"},
    "solar-system-simulator": {"Native C/raylib build and tests", "WebAssembly artifact", "Astro docs and Pages artifact checks",
                               "Analyze (c-cpp)", "Analyze (javascript-typescript)", "Analyze (actions)", "CodeQL"},
    "speedy-bird-lynx": {"build", "android", "docs", "Analyze (javascript-typescript)", "Analyze (actions)", "CodeQL"},
    "super-mango-editor": {"Build (Linux x86_64)", "Build (macOS arm64)", "Build (Windows x86_64)", "Build (WebAssembly)",
                           "Analyze (c-cpp)", "Analyze (actions)", "CodeQL"},
    "super-mango-whimsy": {"build", "Analyze (actions)", "Analyze (javascript-typescript)", "CodeQL"},
}


def profile_for(repo_name, *, is_private=False, is_fork=False):
    if is_fork or repo_name in FORK_REPOS:
        return "fork"
    if repo_name in PRIVATE_EDITORIAL_REPOS:
        return "private-editorial"
    if repo_name in PRIVATE_APP_REPOS or is_private:
        return "private-app"
    if repo_name in COMPANION_REPOS:
        return "public-companion"
    return "public-active"


def check_app_id(context):
    return 57789 if context == "CodeQL" else 15368


class ApiError(RuntimeError):
    def __init__(self, status):
        self.status = str(status or "unknown")
        super().__init__(f"GitHub API unavailable (HTTP {self.status})")


def api(path, *, paginate=False, projection=None):
    command = ["gh", "api", path]
    if paginate:
        command.append("--paginate")
        if not projection:
            command.append("--slurp")
    if projection:
        command.extend(["--jq", projection])
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if paginate and projection and result.returncode == 0:
        # gh forbids --slurp with --jq and emits one filtered JSON value per page.
        decoder = json.JSONDecoder()
        remaining = result.stdout.strip()
        pages = []
        try:
            while remaining:
                page, end = decoder.raw_decode(remaining)
                pages.append(page)
                remaining = remaining[end:].lstrip()
        except json.JSONDecodeError:
            raise ApiError(None) from None
        if not pages:
            raise ApiError(None)
        if isinstance(pages[0], int):
            return sum(pages)
        return [item for page in pages for item in page]
    try:
        data = json.loads(result.stdout) if result.stdout.strip() else {}
    except json.JSONDecodeError:
        raise ApiError(None) from None
    if result.returncode:
        error = data[0] if isinstance(data, list) and data else data
        status = error.get("status") if isinstance(error, dict) else None
        if not status:
            match = re.search(r"HTTP (\d{3})", result.stderr)
            status = match.group(1) if match else None
        raise ApiError(status)
    return [item for page in data for item in page] if paginate and not projection else data


def findings_for(snapshot, now, *, enforce_private_actions=False):
    """Assess collected metadata; unavailable controls never count as passing."""
    findings = []
    repo_name = snapshot.get("repo", "").rsplit("/", 1)[-1]
    profile = snapshot.get("profile") or profile_for(
        repo_name,
        is_private=bool(snapshot.get("private")),
        is_fork=bool(snapshot.get("fork")),
    )
    is_private_profile = profile in ("private-editorial", "private-app")
    is_public_active = profile == "public-active"
    check_actions_lock = profile != "fork"

    def finding(level, control, detail):
        findings.append({"level": level, "control": control, "detail": detail})

    def require(condition, control, detail):
        if not condition:
            finding("fail", control, detail)

    for control, status in snapshot.get("unavailable", {}).items():
        finding("unknown", control, f"API unavailable: HTTP {status}")

    secret_alerts = snapshot.get("secret_alerts")
    if secret_alerts is not None:
        require(not secret_alerts, "secret-alerts", f"{len(secret_alerts)} open secret alerts")

    if snapshot["archived"]:
        if snapshot.get("secret_count", 0):
            finding("warn", "archived-secrets", "Archived repository retains Actions secret entries")
        return findings

    if {"private", "fork", "license_spdx"}.issubset(snapshot):
        if not snapshot["private"] and not snapshot["fork"]:
            require(bool(snapshot["license_spdx"]), "public-repo-license",
                    "Public non-fork repository must include a root LICENSE file")

    if profile != "private-editorial" and profile != "fork":
        if "pull_requests_enabled" in snapshot:
            if snapshot["pull_requests_enabled"] is None:
                finding("unknown", "pull-request-feature", "Pull request availability was not returned")
            else:
                require(snapshot["pull_requests_enabled"], "pull-request-feature", "Enable pull requests before requiring them")
    if "pr_creation_policy" in snapshot and profile != "fork":
        require(snapshot["pr_creation_policy"] == "all", "pr-creation-policy", "The shared standard permits public pull requests")

    if not is_private_profile and profile != "fork":
        security = snapshot.get("security")
        if security is None and "security" not in snapshot.get("unavailable", {}):
            finding("unknown", "security", "Security settings omitted; verify token permissions")
        elif security is not None:
            for key in ("secret_scanning", "secret_scanning_push_protection"):
                require(security.get(key, {}).get("status") == "enabled", key, "Must be enabled")

    classic = snapshot.get("classic")
    rules = snapshot.get("rules")
    if classic is not None and rules is not None and profile != "fork":
        # Only count classic controls that also constrain administrators.
        if classic and not classic.get("enforce_admins", {}).get("enabled"):
            classic = {}
        by_type = {rule["type"]: rule for rule in rules}
        pr = by_type.get("pull_request", {}).get("parameters", {})
        if profile in ("public-active", "public-companion"):
            require("pull_request" in by_type or classic.get("required_pull_request_reviews") is not None,
                    "pull-requests", "Default branch must require pull requests")
            require(pr.get("required_review_thread_resolution") or classic.get("required_conversation_resolution", {}).get("enabled"),
                    "review-conversations", "Review conversations must be resolved")
        require("deletion" in by_type or bool(classic) and not classic.get("allow_deletions", {}).get("enabled", True),
                "branch-deletion", "Default branch deletion must be blocked")
        require("non_fast_forward" in by_type or bool(classic) and not classic.get("allow_force_pushes", {}).get("enabled", True),
                "force-push", "Default branch force pushes must be blocked")
        require("required_linear_history" in by_type or classic.get("required_linear_history", {}).get("enabled"),
                "linear-history", "Linear history must be enforced")
        if is_public_active or (profile == "private-app" and enforce_private_actions):
            checks = by_type.get("required_status_checks", {}).get("parameters", {}).get("required_status_checks", [])
            checks = checks or classic.get("required_status_checks", {}).get("checks", [])
            require(bool(checks), "required-ci", "Require the repository's verified PR checks")
            strict = by_type.get("required_status_checks", {}).get("parameters", {}).get("strict_required_status_checks_policy")
            require(strict or classic.get("required_status_checks", {}).get("strict"),
                    "ci-up-to-date", "Require checks against an up-to-date base branch")
            if is_public_active and repo_name in REQUIRED_CHECKS:
                trusted = {check["context"] for check in checks
                           if check.get("integration_id", check.get("app_id")) == check_app_id(check["context"])}
                missing = REQUIRED_CHECKS[repo_name] - trusted
                require(not missing, "required-ci-coverage", "Missing trusted required checks: " + ", ".join(sorted(missing)))
            if is_public_active:
                tools = by_type.get("code_scanning", {}).get("parameters", {}).get("code_scanning_tools", [])
                require(any(tool.get("tool") == "CodeQL" and tool.get("security_alerts_threshold") in
                            ("high_or_higher", "medium_or_higher", "all") for tool in tools),
                        "security-gate", "Require CodeQL to block high/critical findings")

    for field, expected in (("default_workflow_permissions", "read"), ("can_approve_pull_request_reviews", False)):
        if "token_permissions" in snapshot:
            require(snapshot["token_permissions"].get(field) == expected, "workflow-token", f"{field} must be {expected}")
    if "actions" in snapshot and check_actions_lock:
        require(snapshot["actions"].get("sha_pinning_required") is True, "action-pins", "Enforce full-SHA action pins")
        require(snapshot["actions"].get("allowed_actions") == "selected", "allowed-actions", "Restrict allowed Actions")
    if "selected_actions" in snapshot and check_actions_lock:
        selection = snapshot["selected_actions"]
        if repo_name not in ALLOWED_ACTIONS:
            finding("unknown", "action-allowlist", "Declare the required third-party Actions for this repository")
        else:
            require(selection.get("github_owned_allowed") is True and selection.get("verified_allowed") is False
                    and set(selection.get("patterns_allowed", [])) == ALLOWED_ACTIONS[repo_name],
                    "action-allowlist", "Action allowlist differs from the reviewed repository dependencies")
    if "fork_approval" in snapshot and not is_private_profile and profile != "fork":
        require(snapshot["fork_approval"].get("approval_policy") == "all_external_contributors",
                "fork-approval", "Require approval for all external contributor workflow runs")
    if "immutable" in snapshot:
        require(snapshot["immutable"].get("enabled") is True, "immutable-releases", "Enable release immutability")
    if "rulesets" in snapshot and profile != "fork":
        tag_rules = [ruleset for ruleset in snapshot["rulesets"] if ruleset.get("target") == "tag"
                     and ruleset.get("enforcement") == "active"
                     and "refs/tags/v*" in ruleset.get("conditions", {}).get("ref_name", {}).get("include", [])
                     and not ruleset.get("conditions", {}).get("ref_name", {}).get("exclude")]
        require(any({"deletion", "non_fast_forward"}.issubset({rule["type"] for rule in ruleset.get("rules", [])})
                    and "bypass_actors" in ruleset and not ruleset["bypass_actors"] for ruleset in tag_rules),
                "release-tags", "Protect release tags against replacement/deletion without bypasses")
        if any("bypass_actors" not in ruleset for ruleset in tag_rules):
            finding("unknown", "release-tags", "Release-tag bypass actors were not returned")
        active_ids = {rule["ruleset_id"] for rule in snapshot.get("rules", []) if "ruleset_id" in rule}
        for ruleset in snapshot["rulesets"]:
            if ruleset.get("id") in active_ids:
                if "bypass_actors" not in ruleset:
                    finding("unknown", "branch-bypass", "Ruleset bypass actors were not returned")
                else:
                    require(not ruleset["bypass_actors"], "branch-bypass", "Default-branch rules must not have routine bypass actors")
    if "reporting" in snapshot and not is_private_profile and profile != "fork":
        require(snapshot["reporting"].get("enabled") is True, "private-reporting", "Enable private vulnerability reporting")
    if "updates" in snapshot and profile != "fork":
        require(snapshot["updates"].get("enabled") and not snapshot["updates"].get("paused"),
                "security-updates", "Dependabot security updates are disabled or paused")

    if "workflows" in snapshot and is_public_active:
        codeql = [workflow for workflow in snapshot["workflows"] if workflow.get("path") == ".github/workflows/codeql.yml"]
        require(bool(codeql) and all(workflow.get("state") == "active" for workflow in codeql),
                "codeql-workflow", "CodeQL workflow is absent or disabled")
        if snapshot.get("repo") == "jonathanperis/.github":
            monitor = [workflow for workflow in snapshot["workflows"] if workflow.get("path") == ".github/workflows/security-audit.yml"]
            require(bool(monitor) and all(workflow.get("state") == "active" for workflow in monitor),
                    "audit-workflow", "Account security audit workflow is absent or disabled")
    if "analyses" in snapshot and is_public_active:
        analyses = snapshot["analyses"]
        require(bool(analyses), "codeql-analysis", "No default-branch analysis found")
        latest = {}
        for analysis in analyses:
            category = analysis.get("category", "unknown")
            if category not in latest:
                latest[category] = analysis
        require(any("actions" in category for category in latest), "actions-analysis", "Actions-language analysis is missing")
        expected = REQUIRED_LANGUAGES.get(repo_name)
        if expected is None:
            finding("unknown", "language-coverage", "Declare required CodeQL languages for this repository")
        else:
            categories = {ANALYSIS_CATEGORIES.get(repo_name, {}).get(language, f"/language:{language}"): language
                          for language in expected}
            missing = {language for category, language in categories.items() if category not in latest}
            require(not missing, "language-coverage", "Missing analysis languages: " + ", ".join(sorted(missing)))
        for category, analysis in latest.items():
            if expected is not None and category not in categories:
                continue  # Superseded analysis categories are not active scanner configurations.
            timestamp = datetime.fromisoformat(analysis["created_at"].replace("Z", "+00:00"))
            require(timestamp >= now - timedelta(days=14) and not analysis.get("error"),
                    "codeql-freshness", f"Analysis is stale or failed: {category}")

    for kind in ("dependency_alerts", "code_alerts"):
        if kind in snapshot:
            urgent = [alert for alert in snapshot[kind] if alert.get("severity") in ("high", "critical")]
            require(not urgent, kind, f"{len(urgent)} open high/critical alerts")
    for kind in ("deploy_keys", "webhooks", "invitations", "runners"):
        if kind in snapshot:
            require(not snapshot[kind], kind, f"Review {snapshot[kind]} configured access entries")
    if "collaborators" in snapshot:
        owner = snapshot["repo"].split("/", 1)[0]
        allowed = {owner} | ALLOWED_COLLABORATORS.get(snapshot["repo"], set())
        unexpected = [member["login"] for member in snapshot["collaborators"] if member["login"] not in allowed]
        require(not unexpected, "collaborators", "Review unexpected collaborators: " + ", ".join(unexpected))
    if profile == "private-editorial" and "pages" in snapshot and snapshot["pages"]:
        require(snapshot["pages"].get("https_enforced") is True, "pages-https", "Enforce HTTPS on editorial GitHub Pages")
    if "environments" in snapshot:
        for environment in snapshot["environments"]:
            if environment["name"].startswith("production") or environment["name"] in ("github-pages", "security-audit"):
                policy = environment.get("deployment_branch_policy") or {}
                refs = environment.get("allowed_refs", [])
                trusted = (policy.get("custom_branch_policies") and bool(refs)
                           and all(ref.get("name") == "main" and ref.get("type") == "branch" for ref in refs)
                           and environment.get("can_admins_bypass") is False)
                require(trusted, "production-environment", f"Unrestricted deployment environment: {environment['name']}")
    return findings


def collect(repository):
    base = f"repos/{repository['full_name']}"
    repo_name = repository["full_name"].rsplit("/", 1)[-1]
    profile = profile_for(
        repo_name,
        is_private=bool(repository.get("private")),
        is_fork=bool(repository.get("fork")),
    )
    is_private_profile = profile in ("private-editorial", "private-app")
    snapshot = {"repo": repository["full_name"], "archived": repository["archived"],
                "profile": profile, "unavailable": {}}
    if "private" in repository and "fork" in repository:
        snapshot["private"] = repository["private"]
        snapshot["fork"] = repository["fork"]
        snapshot["license_spdx"] = (repository.get("license") or {}).get("spdx_id")

    def read(control, suffix="", *, projection=None, absent=None, paginate=False):
        try:
            value = api(base + suffix, projection=projection, paginate=paginate)
        except ApiError as error:
            if error.status == "404" and absent is not None:
                value = absent
            else:
                snapshot["unavailable"][control] = error.status
                return
        snapshot[control] = value

    # Filter at the gh boundary: never retain or print returned secret values.
    if not is_private_profile and profile != "fork":
        read("secret_alerts", "/secret-scanning/alerts?state=open&per_page=100", projection="[.[] | {number}]", paginate=True)
    read("secret_count", "/actions/secrets", projection=".total_count")
    if repository["archived"]:
        return snapshot
    read("security", projection="{has_pull_requests,pull_request_creation_policy,security_and_analysis}")
    if "security" in snapshot:
        settings = snapshot["security"]
        snapshot["pull_requests_enabled"] = settings["has_pull_requests"]
        snapshot["pr_creation_policy"] = settings["pull_request_creation_policy"]
        snapshot["security"] = settings["security_and_analysis"]
    branch = quote(repository["default_branch"], safe="")
    read("classic", f"/branches/{branch}/protection", absent={})
    read("rules", f"/rules/branches/{branch}")
    try:
        snapshot["rulesets"] = [api(base + "/rulesets/" + str(ruleset["id"]))
                                for ruleset in api(base + "/rulesets?per_page=100", paginate=True)]
    except ApiError as error:
        snapshot["unavailable"]["rulesets"] = error.status
    read("actions", "/actions/permissions")
    if snapshot.get("actions", {}).get("allowed_actions") == "selected":
        read("selected_actions", "/actions/permissions/selected-actions")
    if not is_private_profile and profile != "fork":
        read("fork_approval", "/actions/permissions/fork-pr-contributor-approval")
        read("reporting", "/private-vulnerability-reporting")
    read("token_permissions", "/actions/permissions/workflow")
    read("immutable", "/immutable-releases")
    if profile != "fork":
        read("updates", "/automated-security-fixes")
        read("dependency_alerts", "/dependabot/alerts?state=open&per_page=100",
             projection="map({number,severity:.security_advisory.severity})", paginate=True)
    if profile == "private-editorial":
        read("pages", "/pages", absent=None)
    if profile == "public-active":
        read("workflows", "/actions/workflows?per_page=100", projection=".workflows | map({path,state})", paginate=True)
        read("analyses", f"/code-scanning/analyses?ref=refs/heads/{branch}&per_page=100",
             projection="map({category,created_at,error})", absent=[], paginate=True)
        read("code_alerts", "/code-scanning/alerts?state=open&per_page=100",
             projection="map({number,severity:.rule.security_severity_level})", absent=[], paginate=True)
    for control, suffix in (("deploy_keys", "/keys"), ("webhooks", "/hooks"), ("invitations", "/invitations")):
        read(control, suffix + "?per_page=100", projection="length", paginate=True)
    read("collaborators", "/collaborators?affiliation=all&per_page=100", projection="map({login})", paginate=True)
    read("runners", "/actions/runners", projection=".total_count")
    read("environments", "/environments?per_page=100",
         projection=".environments | map({name,deployment_branch_policy,can_admins_bypass})", paginate=True)
    for environment in snapshot.get("environments", []):
        protected = environment["name"].startswith("production") or environment["name"] in ("github-pages", "security-audit")
        if protected and (environment.get("deployment_branch_policy") or {}).get("custom_branch_policies"):
            name = quote(environment["name"], safe="")
            try:
                environment["allowed_refs"] = api(base + f"/environments/{name}/deployment-branch-policies?per_page=100",
                                                  projection=".branch_policies | map({name,type})", paginate=True)
            except ApiError as error:
                snapshot["unavailable"]["environment-refs:" + environment["name"]] = error.status
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", default="jonathanperis")
    parser.add_argument("--json", action="store_true", help="Emit only sanitized findings as JSON")
    parser.add_argument("--enforce-private-actions", action="store_true",
                        help="Require CI status checks on private-app repos (use after Actions quota resets)")
    args = parser.parse_args()
    try:
        repositories = api("user/repos?affiliation=owner&per_page=100", paginate=True)
        repositories = [repo for repo in repositories if repo["owner"]["login"].lower() == args.owner.lower()]
        if not repositories:
            raise ApiError(None)
        with ThreadPoolExecutor(max_workers=4) as pool:
            snapshots = list(pool.map(collect, sorted(repositories, key=lambda repo: repo["full_name"])))
    except ApiError as error:
        print(f"Audit incomplete: {error}. Verify the account and read-only token permissions.", file=sys.stderr)
        return 2
    now = datetime.now(timezone.utc)
    report = [{"repo": snapshot["repo"], "archived": snapshot["archived"],
               "findings": findings_for(snapshot, now, enforce_private_actions=args.enforce_private_actions)}
              for snapshot in snapshots]
    if args.json:
        print(json.dumps({"checked_at": now.isoformat(), "repositories": report}, indent=2))
    else:
        for result in report:
            print(result["repo"] + (" [archived]" if result["archived"] else ""))
            for finding in result["findings"]:
                print(f"  {finding['level'].upper()}: {finding['control']}: {finding['detail']}")
            if not result["findings"]:
                print("  PASS: checked controls match the baseline")
    levels = {finding["level"] for result in report for finding in result["findings"]}
    return 2 if "unknown" in levels else 1 if "fail" in levels else 0


if __name__ == "__main__":
    sys.exit(main())
