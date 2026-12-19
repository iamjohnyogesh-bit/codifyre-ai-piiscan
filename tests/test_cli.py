"""Tests for the command line interface."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from piiscan.cli import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "notes.txt").write_text("ssn 123-45-6789\n", encoding="utf-8")
        (self.root / "clean.txt").write_text("nothing here\n", encoding="utf-8")

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_text_success(self):
        code, out, err = self.run_cli(str(self.root))
        self.assertEqual(code, 0)
        self.assertIn("***-**-6789", out)
        self.assertEqual(err, "")

    def test_fail_on_findings(self):
        code, _, _ = self.run_cli(str(self.root), "--fail-on-findings")
        self.assertEqual(code, 1)

    def test_fail_on_findings_when_clean(self):
        code, _, _ = self.run_cli(str(self.root / "clean.txt"), "--fail-on-findings")
        self.assertEqual(code, 0)

    def test_json_format(self):
        code, out, _ = self.run_cli(str(self.root), "--format", "json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["total_findings"], 1)

    def test_markdown_format(self):
        code, out, _ = self.run_cli(str(self.root), "--format", "markdown")
        self.assertEqual(code, 0)
        self.assertIn("# piiscan", out)

    def test_html_output(self):
        target = os.path.join(self.tmp.name, "report.html")
        code, _, err = self.run_cli(str(self.root), "--html", target)
        self.assertEqual(code, 0)
        self.assertIn("wrote", err)
        page = Path(target).read_text(encoding="utf-8")
        self.assertIn("Personal data scan", page)
        self.assertNotIn("123-45-6789", page)

    def test_quiet(self):
        code, out, _ = self.run_cli(str(self.root), "--quiet")
        self.assertEqual(code, 0)
        self.assertEqual(out, "")

    def test_unknown_type(self):
        code, _, err = self.run_cli(str(self.root), "--type", "passport")
        self.assertEqual(code, 2)
        self.assertIn("unknown type", err)

    def test_missing_path(self):
        code, _, err = self.run_cli(os.path.join(self.tmp.name, "nope"))
        self.assertEqual(code, 2)
        self.assertIn("no such file or directory", err)

    def test_negative_limit(self):
        code, _, err = self.run_cli(str(self.root), "--limit", "-1")
        self.assertEqual(code, 2)
        self.assertIn("cannot be negative", err)

    def test_bad_max_bytes(self):
        code, _, err = self.run_cli(str(self.root), "--max-bytes", "0")
        self.assertEqual(code, 2)
        self.assertIn("must be positive", err)

    def test_unwritable_html(self):
        code, _, err = self.run_cli(str(self.root), "--html", "/nope/x/report.html")
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


if __name__ == "__main__":
    unittest.main()
