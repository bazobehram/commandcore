"""CI path acceptance preflight. The host-side admission remains authoritative."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

path = Path(__file__).with_name("deployment_scope_preflight.py")
spec = importlib.util.spec_from_file_location("deployment_scope_preflight", path)
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


class ScopePreflight(unittest.TestCase):
    def test_new_test_helpers_accepted(self):
        self.assertEqual(
            scope.rejected_changes(
                [
                    ("A", ("tests/device_lab/new_helper.py",)),
                    ("M", ("apps/server/file.py",)),
                    ("M", (".github/workflows/repository-policy.yml",)),
                ]
            ),
            [],
        )

    def test_unknown_scripts_and_renames_blocked(self):
        errors = scope.rejected_changes(
            [
                ("A", ("scripts/new_test.py",)),
                ("R100", ("scripts/new_test.py", "tests/new_test.py")),
                ("T", ("apps/server/file.py",)),
                ("A", ("LICENSE.unreviewed",)),
            ]
        )
        self.assertEqual(len(errors), 4)

    def test_legacy_reviewed_paths_add_modify_only(self):
        for p in scope.LEGACY_CI_ONLY:
            self.assertFalse(scope.rejected_changes([("A", (p,)), ("M", (p,))]))
            self.assertTrue(scope.rejected_changes([("D", (p,))]))
            self.assertTrue(scope.rejected_changes([("R100", (p, "tests/moved.py"))]))

    def test_parser_fail_closed(self):
        for raw in (b"M\0x", b"M\0\0", b"X\0x\0", b"R100\0old\0", b"A\0../x\0"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                scope.parse_name_status(raw)

    def test_actual_git_diff_nul_rename(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", td, *args], stderr=subprocess.DEVNULL
                )

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            (repo / "scripts").mkdir()
            (repo / "tests").mkdir()
            (repo / "scripts/new.py").write_text("fixture")
            git("add", ".")
            git("commit", "-qm", "base")
            old = git("rev-parse", "HEAD").decode().strip()
            git("mv", "scripts/new.py", "tests/new.py")
            git("commit", "-qm", "rename")
            new = git("rev-parse", "HEAD").decode().strip()
            raw = git("diff", "--name-status", "-z", "-M", old, new)
            changes = scope.parse_name_status(raw)
            self.assertEqual(changes, [("R100", ("scripts/new.py", "tests/new.py"))])
            self.assertTrue(scope.rejected_changes(changes))
