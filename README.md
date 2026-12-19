# piiscan

**Codifyre AI** · find personal data in text files, and never print it back.

`piiscan` walks a folder, looks for the personal data that leaks out of real
work, and reports every hit **masked**. It is the check you run before a log
file, a CSV export or a support ticket leaves the building: if a Social
Security number or a card number is in there, you find out here, and the report
itself is safe to share.

Pure Python standard library. No dependencies, no network, read-only.

## What it looks for

| Type | What counts |
| --- | --- |
| Email address | `name@domain.tld`, with the local part reduced to one character |
| Social Security number | `123-45-6789`, rejected when the area is `000`, `666` or `9xx`, the group is `00`, or the serial is `0000` |
| Phone number | `(415) 555-0142`, `415-555-0142`, `+1 415 555 0142`, rejected when the area or exchange starts with `0` or `1`, or every digit is the same |
| Card number | 13 to 19 digits with optional spaces or dashes, **and** a valid Luhn checksum, so an order number is not reported as a card |

Every value is masked before it reaches the report: `***-**-6789`,
`***-***-0142`, `a***@example.com`, `**** **** **** 1111`. The full value is
never stored, printed or written to the dashboard.

## Quickstart

```bash
git clone https://github.com/iamjohnyogesh-bit/codifyre-ai-piiscan.git
cd codifyre-ai-piiscan

python3 -m piiscan examples
```

Real output:

```
piiscan 0.1.0
root: examples
files: 2 scanned, 0 skipped
4 finding(s) in 1 file(s) (email 1, ssn 1, phone 1, card 1)

examples/notes.txt
  4:11  Phone number  ***-***-0142
  5:8  Email address  a***@example.com
  6:35  Social Security number  ***-**-6789
  7:15  Card number  **** **** **** 1111
```

Add an HTML dashboard for a review meeting:

```bash
python3 -m piiscan . --html report.html
```

`report.html` is one file: cards for files scanned, files with findings,
findings and types, then every hit with its file, line and masked value, plus a
list of the files that were skipped and why. Light by default with a dark
toggle remembered in `localStorage` inside a `try/catch`. All CSS and JavaScript
is inline; the only external request is the Geist font from Google Fonts, which
falls back to the system sans stack offline.

## Options

| Option | What it does |
| --- | --- |
| `--type KIND` | only look for `email`, `ssn`, `phone` or `card` (repeatable) |
| `--ext EXT` | only scan these extensions (repeatable) |
| `--exclude GLOB` | skip paths matching a glob (repeatable) |
| `--max-bytes N` | skip files larger than this (default `2000000`) |
| `--format text\|json\|markdown` | report on stdout (default `text`) |
| `--html FILE` | also write the single-file HTML dashboard |
| `--limit N` | findings shown in text output (default `0` = all) |
| `--fail-on-findings` | exit `1` when anything is found, for CI |
| `--quiet` | print nothing on success |

Exit codes: `0` scanned (with or without findings), `1` findings and
`--fail-on-findings`, `2` the path could not be scanned or an argument was
invalid.

## What it skips, and why

- `.git`, `.hg`, `.svn`, `node_modules`, `__pycache__`, `.venv`, `venv`,
  `dist`, `build` and the cache directories, so a scan of a project does not
  drown in vendored files.
- Files that are not one of the common text types, unless you pass `--ext`.
- Binary files (a NUL byte in the first 4 KB), empty files, and files over
  `--max-bytes`. Each one is listed as skipped with the reason, never silently
  dropped.

## In CI

```bash
python3 -m piiscan . --exclude '*.lock' --fail-on-findings
```

The job fails when personal data appears in the tree, and the log shows the
masked finding, not the data.

## What is checked

- **Patterns**: Luhn on real and fake card numbers, the SSA's reserved ranges,
  phone area and exchange rules, email shape rules, and every mask.
- **Scanning**: line numbers, extension and type filters, exclude globs, VCS
  directories, binary, empty and oversized files, unreadable files, a single
  file target, a missing target.
- **Reports**: text, JSON, markdown and HTML, each asserted to contain none of
  the four secret values from the fixture while still showing the mask.

## Install

```bash
python3 -m pip install -e .
piiscan examples
```

Python 3.9 or newer.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

51 tests cover the detectors and their validators, the masks, the file walk and
every skip reason, the three text formats, the HTML dashboard and every CLI exit
code.

## A note on what this is

`piiscan` finds the shapes of personal data in text. It is a safety net, not a
compliance certificate: it cannot see a name, an address or a scanned document,
and a clean run is not proof that a file is safe to share. Use it as one check
among several.

## License

MIT, Copyright (c) 2026 Yogesh Ramasubbu. See [LICENSE](LICENSE).

Built by [Codifyre AI](https://github.com/iamjohnyogesh-bit).
