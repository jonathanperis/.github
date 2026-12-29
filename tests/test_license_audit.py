import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("license_audit", Path(__file__).parents[1] / "scripts/license_audit.py")
lic_audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lic_audit)


class LicenseAuditTests(unittest.TestCase):
    def test_public_repo_license_control(self):
        base = {"repo": "jonathanperis/demo", "archived": False, "private": False, "fork": False}
        self.assertEqual(["public-repo-license"], [f["control"] for f in lic_audit.findings_for({**base, "has_root_license": False})])
        self.assertEqual([], lic_audit.findings_for({**base, "has_root_license": True}))
        self.assertEqual([], lic_audit.findings_for({**base, "fork": True, "has_root_license": False}))
        self.assertEqual([], lic_audit.findings_for({**base, "private": True, "has_root_license": False}))
        self.assertEqual([], lic_audit.findings_for({**base, "archived": True, "has_root_license": False}))

    def test_private_public_pages_and_allowlist(self):
        snap_blocked = {"repo": "jonathanperis/secret-notes", "archived": False, "private": True, "fork": False, "pages_public": True}
        self.assertEqual(["private-public-pages"], [f["control"] for f in lic_audit.findings_for(snap_blocked)])

        snap_allowed = {"repo": "jonathanperis/itaverso", "archived": False, "private": True, "fork": False, "pages_public": True}
        self.assertEqual([], lic_audit.findings_for(snap_allowed))

        snap_private_no_pages = {"repo": "jonathanperis/secret-notes", "archived": False, "private": True, "fork": False, "pages_public": False}
        self.assertEqual([], lic_audit.findings_for(snap_private_no_pages))

    def test_remote_pages_404_vs_403(self):
        repo = {"full_name": "jonathanperis/priv", "archived": False, "private": True, "fork": False, "license": None, "default_branch": "main"}

        def fake_404(path, **_):
            if path.endswith("/pages"):
                raise lic_audit.ApiError("404")
            return {"tree": []}

        with patch.object(lic_audit, "api", side_effect=fake_404):
            snap = lic_audit.collect_remote_repo(repo)
        self.assertFalse(snap["pages_public"])
        self.assertEqual([], lic_audit.findings_for(snap))

        def fake_403(path, **_):
            if path.endswith("/pages"):
                raise lic_audit.ApiError("403")
            return {"tree": []}

        with patch.object(lic_audit, "api", side_effect=fake_403):
            snap = lic_audit.collect_remote_repo(repo)
        self.assertEqual(["unknown"], [f["level"] for f in lic_audit.findings_for(snap)])

    def test_font_license_coverage(self):
        base = {"repo": "jonathanperis/web", "archived": False, "private": False, "fork": False, "has_root_license": True}
        missing = lic_audit.findings_for({**base, "paths": ["public/fonts/fredoka-latin.woff2"]})
        self.assertEqual(["font-license-coverage"], [f["control"] for f in missing])

        sibling = lic_audit.findings_for({**base, "paths": ["public/fonts/fredoka-latin.woff2", "public/fonts/OFL-Fredoka.txt"]})
        self.assertEqual([], sibling)

        suffix_ofl = lic_audit.findings_for({**base, "paths": ["infra/render/fonts/LilitaOne-Regular.ttf", "infra/render/fonts/LilitaOne-OFL.txt"]})
        self.assertEqual([], suffix_ofl)

        via_notice = lic_audit.findings_for({**base, "paths": ["public/fonts/fredoka-latin.woff2"], "third_party_notices": "Fredoka under SIL Open Font License 1.1"})
        self.assertEqual([], via_notice)

        ignored = lic_audit.findings_for({**base, "paths": ["node_modules/pkg/font.woff2", "dist/fonts/font.woff2"]})
        self.assertEqual([], ignored)

    def test_package_json_license_field(self):
        base = {"repo": "jonathanperis/app", "archived": False, "private": False, "fork": False, "has_root_license": True}
        bad = lic_audit.findings_for({**base, "package_licenses": {"package.json": None, "docs/package.json": "   "}})
        self.assertEqual(2, sum(1 for f in bad if f["control"] == "package-json-license"))

        good = lic_audit.findings_for({**base, "package_licenses": {"package.json": "MIT", "docs/package.json": "UNLICENSED"}})
        self.assertEqual([], good)

    def test_forks_skip_internal_font_and_package_json_checks(self):
        fork = {
            "repo": "jonathanperis/languages",
            "archived": False,
            "private": False,
            "fork": True,
            "has_root_license": False,
            "paths": ["fonts/upstream.woff2"],
            "package_licenses": {"levenshtein/typescript/package.json": None},
            "unavailable": {"tree": "403", "package-json:package.json": "error"},
        }
        self.assertEqual([], lic_audit.findings_for(fork))

        private_fork_pages = {
            **fork,
            "private": True,
            "pages_public": True,
            "unavailable": {"tree": "403", "private-public-pages": "403"},
        }
        controls = {f["control"] for f in lic_audit.findings_for(private_fork_pages)}
        self.assertEqual({"private-public-pages"}, controls)

        repo = {"full_name": "jonathanperis/languages", "archived": False, "private": False, "fork": True, "license": None, "default_branch": "main"}
        with patch.object(lic_audit, "api", side_effect=AssertionError("api should not be called for public forks")):
            snap = lic_audit.collect_remote_repo(repo)
        self.assertEqual([], lic_audit.findings_for(snap))

        private_repo = {**repo, "private": True}
        calls = []

        def fake_pages(path, **_):
            calls.append(path)
            return {"public": True}

        with patch.object(lic_audit, "api", side_effect=fake_pages):
            snap = lic_audit.collect_remote_repo(private_repo)
        self.assertEqual(["repos/jonathanperis/languages/pages"], calls)
        self.assertEqual(["private-public-pages"], [f["control"] for f in lic_audit.findings_for(snap)])

    def test_single_root_license_control(self):
        base = {"repo": "jonathanperis/demo", "archived": False, "private": False, "fork": False, "has_root_license": True}
        self.assertEqual([], lic_audit.findings_for({**base, "paths": ["LICENSE", "README.md"]}))
        self.assertEqual(
            [],
            lic_audit.findings_for({
                **base,
                "paths": ["LICENSE", "vendor/pkg/LICENSE", "licenses/LLVM-LICENSE.TXT"],
            }),
        )
        dual = lic_audit.findings_for({**base, "paths": ["LICENSE", "LICENSE-MIT", "LICENSE-APACHE"]})
        self.assertEqual(["single-root-license"], [f["control"] for f in dual])
        self.assertIn("LICENSE, LICENSE-APACHE, LICENSE-MIT", dual[0]["detail"])

        split_content = lic_audit.findings_for({**base, "paths": ["LICENSE", "CONTENT-LICENSE.md"]})
        self.assertEqual(["single-root-license"], [f["control"] for f in split_content])

        split_assets = lic_audit.findings_for({**base, "private": True, "paths": ["LICENSE", "LICENSE-ASSETS"]})
        self.assertEqual(["single-root-license"], [f["control"] for f in split_assets])

        self.assertEqual([], lic_audit.findings_for({**base, "fork": True, "paths": ["LICENSE", "LICENSE-MIT"]}))
        self.assertEqual([], lic_audit.findings_for({**base, "archived": True, "paths": ["LICENSE", "LICENSE-MIT"]}))

    def test_collect_local_repo_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample"
            (root / "public/fonts").mkdir(parents=True)
            (root / "LICENSE").write_text("MIT License\n")
            (root / "package.json").write_text(json.dumps({"name": "sample", "license": "MIT"}))
            (root / "public/fonts/foo.woff2").write_bytes(b"wOF2")
            (root / "public/fonts/OFL-Foo.txt").write_text("SIL Open Font License 1.1")
            snap = lic_audit.collect_local_repo(str(root))
            self.assertEqual([], lic_audit.findings_for(snap))


if __name__ == "__main__":
    unittest.main()
