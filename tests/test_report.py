"""Tests for the text, JSON, markdown and HTML reports."""

import datetime as dt
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from piiscan.report import build_html, render_json, render_markdown, render_text
from piiscan.scan import scan_path

SECRETS = ("123-45-6789", "(415) 555-0142", "ada.lovelace@example.com", "4111 1111 1111 1111")


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "notes.txt").write_text(
            "caller (415) 555-0142\n"
            "ssn 123-45-6789\n"
            "mail ada.lovelace@example.com\n"
            "card 4111 1111 1111 1111\n",
            encoding="utf-8",
        )
        (root / "clean.txt").write_text("nothing here\n", encoding="utf-8")
        self.result = scan_path(str(root))

    def test_text_report_masks_everything(self):
        text = render_text(self.result)
        self.assertIn("piiscan", text)
        self.assertIn("4 finding(s) in 1 file(s)", text)
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        self.assertIn("***-**-6789", text)

    def test_text_no_findings(self):
        clean = scan_path(os.path.join(self.tmp.name, "clean.txt"))
        self.assertIn("no personal data found", render_text(clean))

    def test_text_limit(self):
        text = render_text(self.result, limit=2)
        self.assertIn("stopped after 2 findings", text)

    def test_json_report(self):
        payload = json.loads(render_json(self.result))
        self.assertEqual(payload["tool"], "piiscan")
        self.assertEqual(payload["total_findings"], 4)
        self.assertEqual(payload["by_kind"]["ssn"], 1)
        for secret in SECRETS:
            self.assertNotIn(secret, json.dumps(payload))

    def test_markdown_report(self):
        markdown = render_markdown(self.result)
        self.assertIn("| findings | files with findings |", markdown)
        self.assertIn("***-**-6789", markdown)
        for secret in SECRETS:
            self.assertNotIn(secret, markdown)

    def test_html_shell(self):
        page = build_html(self.result, generated_at=dt.datetime(2026, 12, 19, 9, 30))
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("Codifyre AI", page)
        self.assertIn("2026-12-19 09:30", page)
        self.assertIn("MIT licensed", page)

    def test_html_masks_everything(self):
        page = build_html(self.result)
        for secret in SECRETS:
            self.assertNotIn(secret, page)
        self.assertIn("**** **** **** 1111", page)

    def test_html_theme_toggle(self):
        page = build_html(self.result)
        self.assertIn('id="theme-toggle"', page)
        self.assertIn("localStorage", page)
        self.assertIn("classList.toggle", page)
        self.assertNotIn('<body class="dark"', page)

    def test_html_external_assets_are_fonts_only(self):
        page = build_html(self.result)
        self.assertNotIn("@import", page)
        self.assertNotIn('src="http', page)
        for href in re.findall(r'<link[^>]+href="([^"]+)"', page):
            host = href.split("//")[-1].split("/")[0]
            self.assertIn(host, ("fonts.googleapis.com", "fonts.gstatic.com"), href)

    def test_html_lists_skipped_files(self):
        root = Path(self.tmp.name)
        (root / "blob.bin").write_bytes(b"\x00\x01binary")
        result = scan_path(str(root), extensions=[".txt", ".bin"])
        page = build_html(result)
        self.assertIn("Skipped", page)
        self.assertIn("binary", page)


if __name__ == "__main__":
    unittest.main()
