"""Tests for walking a tree and reading files."""

import os
import tempfile
import unittest
from pathlib import Path

from piiscan.scan import ScanError, iter_files, normalise_extensions, scan_file, scan_path


def write(directory, name, text, mode="w"):
    path = Path(directory) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode == "wb":
        with open(path, "wb") as handle:
            handle.write(text)
    else:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    return path


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_finds_masked_values_with_line_numbers(self):
        write(self.root, "notes.txt", "line one\ncall (415) 555-0142\nssn 123-45-6789\n")
        result = scan_path(str(self.root))
        self.assertEqual(result.scanned, 1)
        self.assertEqual(result.total_findings, 2)
        findings = result.files[0].findings
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].masked, "***-***-0142")
        self.assertEqual(findings[1].line, 3)

    def test_clean_directory(self):
        write(self.root, "clean.txt", "nothing to see here\n")
        result = scan_path(str(self.root))
        self.assertEqual(result.total_findings, 0)
        self.assertEqual(result.hits, [])

    def test_skips_binary_and_empty_and_large(self):
        write(self.root, "blob.bin", b"\x00\x01\x02binary", mode="wb")
        write(self.root, "empty.txt", "")
        write(self.root, "big.txt", "x" * 500)
        result = scan_path(str(self.root), max_bytes=100, extensions=[".txt", ".bin"])
        reasons = {os.path.basename(item.path): item.skipped for item in result.files}
        self.assertEqual(reasons["blob.bin"], "binary")
        self.assertEqual(reasons["empty.txt"], "empty")
        self.assertIn("larger than", reasons["big.txt"])
        self.assertEqual(result.scanned, 0)

    def test_extension_filter(self):
        write(self.root, "a.txt", "ssn 123-45-6789\n")
        write(self.root, "b.png", "ssn 123-45-6789\n")
        result = scan_path(str(self.root), extensions=[".txt"])
        self.assertEqual(result.scanned, 1)
        self.assertEqual(os.path.basename(result.files[0].path), "a.txt")

    def test_exclude_glob(self):
        write(self.root, "keep.txt", "ssn 123-45-6789\n")
        write(self.root, "skip-me.txt", "ssn 123-45-6789\n")
        result = scan_path(str(self.root), exclude=["skip-*"])
        names = [os.path.basename(item.path) for item in result.files]
        self.assertEqual(names, ["keep.txt"])

    def test_vcs_directories_are_skipped(self):
        write(self.root, ".git/config.txt", "ssn 123-45-6789\n")
        write(self.root, "node_modules/pkg/readme.txt", "ssn 123-45-6789\n")
        write(self.root, "app.txt", "clean\n")
        result = scan_path(str(self.root))
        self.assertEqual(result.scanned, 1)

    def test_type_filter(self):
        write(self.root, "notes.txt", "ssn 123-45-6789 mail ada@example.com\n")
        result = scan_path(str(self.root), kinds=["email"])
        kinds = {finding.kind for finding in result.files[0].findings}
        self.assertEqual(kinds, {"email"})

    def test_single_file_target(self):
        path = write(self.root, "one.txt", "mail ada@example.com\n")
        result = scan_path(str(path))
        self.assertEqual(result.scanned, 1)
        self.assertEqual(result.total_findings, 1)

    def test_missing_target(self):
        with self.assertRaises(ScanError):
            scan_path(os.path.join(self.tmp.name, "nope"))

    def test_bad_max_bytes(self):
        with self.assertRaises(ScanError):
            scan_path(str(self.root), max_bytes=0)

    def test_by_kind_and_dict(self):
        write(self.root, "notes.txt", "ssn 123-45-6789 mail ada@example.com card 4111 1111 1111 1111\n")
        result = scan_path(str(self.root))
        self.assertEqual(result.by_kind()["ssn"], 1)
        self.assertEqual(result.by_kind()["email"], 1)
        payload = result.to_dict()
        self.assertEqual(payload["total_findings"], 3)
        self.assertEqual(payload["files_with_findings"], 1)
        self.assertIn("masked", payload["files"][0]["findings"][0])

    def test_normalise_extensions(self):
        self.assertEqual(normalise_extensions(["txt", ".CSV"]), (".txt", ".csv"))
        self.assertIn(".md", normalise_extensions(None))

    def test_iter_files_order_is_stable(self):
        write(self.root, "b.txt", "x")
        write(self.root, "a.txt", "x")
        names = [os.path.basename(path) for path in iter_files(self.root, (".txt",))]
        self.assertEqual(names, ["a.txt", "b.txt"])

    def test_unreadable_file_is_skipped(self):
        path = write(self.root, "locked.txt", "ssn 123-45-6789\n")
        os.chmod(path, 0o000)
        self.addCleanup(os.chmod, path, 0o644)
        result = scan_file(path, [])
        self.assertIsNotNone(result.skipped)


if __name__ == "__main__":
    unittest.main()
