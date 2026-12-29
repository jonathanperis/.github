#!/usr/bin/env python3
"""Read-only repository license compliance audit (remote via gh CLI or local)."""

import argparse
import json
import os
import subprocess
import sys

ALLOWED_PRIVATE_PUBLIC_PAGES = frozenset({
    "grande-livro-culto-orixas",
    "grande-livro-maconaria",
    "grande-livro-quimbanda",
    "grande-livro-tarot",
    "itaverso",
})
ALLOWLIST_NO_LICENSE = frozenset()
FONT_EXTENSIONS = (".woff2", ".ttf", ".otf")
IGNORED_PATH_PARTS = frozenset({
    ".git", "node_modules", "vendor", "dist", "out", "build", "target",
    "bin", "obj", ".astro", ".next", ".cache", "fixtures",
})


class ApiError(RuntimeError):
    def __init__(self, status):
        self.status = str(status or "unknown")
        super().__init__(f"GitHub API unavailable (HTTP {self.status})")


def api(path, *, paginate=False):
    cmd = ["gh", "api", path]
    if paginate:
        cmd.extend(["--paginate", "--slurp"])
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    try:
        data = json.loads(result.stdout) if result.stdout.strip() else {}
    except json.JSONDecodeError:
        raise ApiError(None) from None
    if result.returncode:
        error = data[0] if isinstance(data, list) and data else data
        status = error.get("status") if isinstance(error, dict) else None
        raise ApiError(status)
    return [item for page in data for item in page] if paginate else data


def _is_ignored(rel_path):
    parts = rel_path.replace("\\", "/").split("/")
    return any(part in IGNORED_PATH_PARTS for part in parts[:-1])


def _is_license_filename(name):
    upper = name.upper()
    return "OFL" in upper or "LICENSE" in upper or "LICENCE" in upper


def _is_root_license_filename(name):
    upper = name.upper()
    exact = ("LICENSE", "LICENCE", "COPYING", "UNLICENSE", "CONTENT-LICENSE")
    prefixes = (
        "LICENSE.", "LICENSE-", "LICENCE.", "LICENCE-",
        "COPYING.", "COPYING-", "UNLICENSE.", "CONTENT-LICENSE.", "CONTENT-LICENSE-",
    )
    return upper in exact or upper.startswith(prefixes)


def findings_for(snapshot):
    """Evaluate collected license compliance metadata for a single repository."""
    findings = []
    repo_name = snapshot.get("repo", "").rsplit("/", 1)[-1]

    def finding(level, control, detail):
        findings.append({"level": level, "control": control, "detail": detail})

    for control, status in snapshot.get("unavailable", {}).items():
        if snapshot.get("fork") and (control == "tree" or control.startswith("package-json:")):
            continue
        finding("unknown", control, f"API unavailable: HTTP {status}")

    if snapshot.get("archived"):
        return findings

    if not snapshot.get("private") and not snapshot.get("fork"):
        if repo_name not in ALLOWLIST_NO_LICENSE and not snapshot.get("has_root_license"):
            finding("fail", "public-repo-license", "Public non-fork repository is missing a root LICENSE file")

    if snapshot.get("private") and "pages_public" in snapshot:
        if snapshot["pages_public"] is True and repo_name not in ALLOWED_PRIVATE_PUBLIC_PAGES:
            finding("fail", "private-public-pages", "Private repository exposes public GitHub Pages without allowlist entry")

    paths = None if snapshot.get("fork") else snapshot.get("paths")
    if paths is not None:
        root_license_files = sorted(
            p.replace("\\", "/")
            for p in paths
            if "/" not in p.replace("\\", "/") and _is_root_license_filename(p)
        )
        if len(root_license_files) > 1:
            finding(
                "fail",
                "single-root-license",
                f"Repository has multiple root license files ({len(root_license_files)}): {', '.join(root_license_files)}",
            )

        by_dir = {}
        for rel in paths:
            norm = rel.replace("\\", "/")
            if _is_ignored(norm):
                continue
            parent, _, base = norm.rpartition("/")
            by_dir.setdefault(parent, []).append(base)
        notices_text = (snapshot.get("third_party_notices") or "").lower()
        for parent, files in sorted(by_dir.items()):
            fonts = [f for f in files if f.lower().endswith(FONT_EXTENSIONS)]
            if not fonts:
                continue
            if any(_is_license_filename(f) for f in files):
                continue
            if "ofl" in notices_text or "open font license" in notices_text:
                continue
            if "font" in notices_text and all(os.path.splitext(f)[0].lower().split("-")[0] in notices_text for f in fonts):
                continue
            loc = parent or "."
            finding("fail", "font-license-coverage", f"Fonts in {loc} lack sibling OFL/LICENSE file or THIRD_PARTY_NOTICES.md coverage: {', '.join(sorted(fonts))}")

    package_licenses = None if snapshot.get("fork") else snapshot.get("package_licenses")
    if package_licenses is not None:
        for pkg_path, lic in sorted(package_licenses.items()):
            if not isinstance(lic, str) or not lic.strip():
                finding("fail", "package-json-license", f"{pkg_path} is missing a non-empty \"license\" field")

    return findings


def collect_local_repo(repo_dir):
    name = os.path.basename(os.path.abspath(repo_dir))
    git_dir = os.path.join(repo_dir, ".git")
    paths = []
    if os.path.exists(git_dir):
        res = subprocess.run(["git", "-C", repo_dir, "ls-files"], capture_output=True, text=True, check=False)
        if res.returncode == 0:
            paths = [line for line in res.stdout.splitlines() if line.strip()]
    if not paths:
        for root, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d not in IGNORED_PATH_PARTS]
            for fn in files:
                paths.append(os.path.relpath(os.path.join(root, fn), repo_dir))
    top_names = {p.replace("\\", "/").split("/", 1)[0] for p in paths}
    has_license = any(n.upper() in ("LICENSE", "LICENSE.MD", "LICENSE.TXT") for n in top_names)
    notices = ""
    notices_path = os.path.join(repo_dir, "THIRD_PARTY_NOTICES.md")
    if not os.path.isfile(notices_path):
        notices_path = os.path.join(repo_dir, "THIRD-PARTY-NOTICES.md")
    if os.path.isfile(notices_path):
        with open(notices_path, encoding="utf-8", errors="ignore") as fh:
            notices = fh.read()
    package_licenses = {}
    for rel in paths:
        norm = rel.replace("\\", "/")
        if _is_ignored(norm) or os.path.basename(norm) != "package.json":
            continue
        fp = os.path.join(repo_dir, rel)
        if not os.path.isfile(fp):
            continue
        try:
            with open(fp, encoding="utf-8") as fh:
                data = json.load(fh)
            package_licenses[norm] = data.get("license")
        except (OSError, json.JSONDecodeError):
            package_licenses[norm] = None
    return {
        "repo": name,
        "archived": False,
        "private": False,
        "fork": False,
        "has_root_license": has_license,
        "paths": paths,
        "third_party_notices": notices,
        "package_licenses": package_licenses,
        "unavailable": {},
    }


def collect_remote_repo(repository):
    full_name = repository["full_name"]
    base = f"repos/{full_name}"
    snapshot = {
        "repo": full_name,
        "archived": repository["archived"],
        "private": repository["private"],
        "fork": repository["fork"],
        "has_root_license": repository.get("license") is not None,
        "unavailable": {},
    }
    if repository["archived"]:
        return snapshot
    if repository["private"]:
        try:
            pages = api(f"{base}/pages")
            snapshot["pages_public"] = bool(pages.get("public"))
        except ApiError as error:
            if error.status == "404":
                snapshot["pages_public"] = False
            else:
                snapshot["unavailable"]["private-public-pages"] = error.status
    if repository["fork"]:
        return snapshot
    branch = repository.get("default_branch", "main")
    try:
        tree = api(f"{base}/git/trees/{branch}?recursive=1")
        paths = [entry["path"] for entry in tree.get("tree", []) if entry.get("type") == "blob"]
        snapshot["paths"] = paths
        if any(p.upper() in ("LICENSE", "LICENSE.MD", "LICENSE.TXT") for p in paths):
            snapshot["has_root_license"] = True
        package_licenses = {}
        for rel in paths:
            if _is_ignored(rel) or os.path.basename(rel) != "package.json":
                continue
            try:
                content = api(f"{base}/contents/{rel}?ref={branch}")
                if content.get("encoding") == "base64":
                    import base64
                    raw = base64.b64decode(content["content"]).decode("utf-8", errors="ignore")
                    package_licenses[rel] = json.loads(raw).get("license")
            except (ApiError, json.JSONDecodeError, ValueError):
                snapshot["unavailable"][f"package-json:{rel}"] = "error"
        snapshot["package_licenses"] = package_licenses
    except ApiError as error:
        snapshot["unavailable"]["tree"] = error.status
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--owner", default="jonathanperis", help="GitHub owner login to audit via gh CLI")
    mode.add_argument("--local-root", help="Directory containing local repository checkouts to audit offline")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args()

    if args.local_root:
        root = os.path.abspath(args.local_root)
        repo_dirs = sorted(
            os.path.join(root, entry)
            for entry in os.listdir(root)
            if os.path.isdir(os.path.join(root, entry, ".git"))
        )
        snapshots = [collect_local_repo(d) for d in repo_dirs]
    else:
        try:
            repos = api("user/repos?affiliation=owner&per_page=100", paginate=True)
            repos = [r for r in repos if r["owner"]["login"].lower() == args.owner.lower()]
            snapshots = [collect_remote_repo(r) for r in sorted(repos, key=lambda r: r["full_name"])]
        except ApiError as error:
            print(f"License audit incomplete: {error}", file=sys.stderr)
            return 2

    report = [{"repo": snap["repo"], "findings": findings_for(snap)} for snap in snapshots]
    if args.json:
        print(json.dumps({"repositories": report}, indent=2))
    else:
        for entry in report:
            print(entry["repo"])
            for f in entry["findings"]:
                print(f"  {f['level'].upper()}: {f['control']}: {f['detail']}")
            if not entry["findings"]:
                print("  PASS: license compliance checks passed")

    levels = {f["level"] for entry in report for f in entry["findings"]}
    return 2 if "unknown" in levels else 1 if "fail" in levels else 0


if __name__ == "__main__":
    sys.exit(main())
