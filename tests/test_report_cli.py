"""Public CLI tests: every filesystem fixture is created by this test suite."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sysaudit.py"


@unittest.skipUnless(os.name == "posix", "requires POSIX permission bits")
class ReportCLI(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sysaudit-fixture-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "watched"
        self.root.mkdir()

    def file(self, name, mode, content=b"test\n", directory=None):
        path = (self.root if directory is None else directory) / name
        path.write_bytes(content)
        path.chmod(mode)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "compliance-report", *map(str, args)],
            cwd=self.base, capture_output=True, text=True, timeout=10,
        )

    def report(self, *args):
        result = self.cli("--watch", self.root, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def test_world_writable_and_clean_file(self):
        bad = self.file("example.conf", 0o666)
        good = self.file("normal.conf", 0o644)
        self.assertEqual(self.report(), [
            {"severity": "HIGH", "desc": "World-writable file", "path": str(bad)}
        ])
        self.assertEqual(stat.S_IMODE(bad.stat().st_mode), 0o666)
        self.assertEqual(stat.S_IMODE(good.stat().st_mode), 0o644)
        self.assertEqual(bad.read_bytes(), b"test\n")

    def test_suid_flag_without_execution(self):
        sample = self.file("inert-text", 0o644)
        sample.chmod(0o4644)
        if not (sample.stat().st_mode & stat.S_ISUID):
            why = "filesystem does not retain SUID on a non-executable fixture"
            if os.environ.get("REQUIRE_SUID_FIXTURE") == "1":
                self.fail(why)
            self.skipTest(why)
        self.assertEqual(self.report(), [
            {"severity": "MEDIUM", "desc": "SUID file", "path": str(sample)}
        ])

    def test_explicit_json_file_and_multiple_watch_roots(self):
        self.file("clean", 0o600)
        second = self.base / "second"
        second.mkdir()
        bad = self.file("second.conf", 0o602, directory=second)
        output = self.base / "result.json"
        result = self.cli("--watch", self.root, "--watch", second,
                          "--format", "json", "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(json.loads(output.read_text()), [
            {"severity": "HIGH", "desc": "World-writable file", "path": str(bad)}
        ])

    def test_only_exact_shadow_filename_is_read_as_records(self):
        self.file("shadow-notes", 0o600, b"\xff\xfe")
        self.file("shadow", 0o600, b"dummy:!:20000:0:99999:7:::\n")
        self.assertEqual(self.report(), [])
        sample = self.file("shadow", 0o600, b"dummy::20000:0:99999:7:::\n")
        self.assertEqual(self.report(), [
            {"severity": "HIGH", "desc": "Empty password", "path": str(sample)}
        ])

    def test_malformed_shadow_reports_location_not_content(self):
        self.file("shadow", 0o600, b"dummy::20000:0:99999:7:::\nfixture-record-private\n")
        result = self.cli("--watch", self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("shadow:2:", result.stderr)
        self.assertNotIn("fixture-record-private", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_links_and_special_files_are_skipped(self):
        second = self.base / "outside-watch"
        second.mkdir()
        outside = self.file("outside", 0o666, directory=second)
        (self.root / "file-link").symlink_to(outside)
        (self.root / "dir-link").symlink_to(second, target_is_directory=True)
        (self.root / "dangling").symlink_to(second / "absent")
        fifo = self.root / "pipe"
        os.mkfifo(fifo, 0o600)
        fifo.chmod(0o666)
        self.assertEqual(self.report(), [])

    def test_incomplete_report_is_not_printed_or_published(self):
        self.file("issue", 0o666)
        output = self.base / "result.json"
        output.write_text("unchanged")
        result = self.cli("--watch", self.root, "--watch", self.base / "absent",
                          "--output", output)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(output.read_text(), "unchanged")

    def test_symlink_is_not_accepted_as_watch_root(self):
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        result = self.cli("--watch", alias)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_unsupported_format_is_rejected(self):
        result = self.cli("--watch", self.root, "--format", "yaml")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
