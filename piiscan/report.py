"""Render a scan as text, JSON, markdown or a single-file HTML dashboard."""

from __future__ import annotations

import datetime as dt
import html
import json
from typing import Dict, List, Optional, Sequence

from . import __version__
from .patterns import DETECTORS
from .scan import ScanResult

_CSS = """
*{box-sizing:border-box}
body{margin:0}
.brand{display:flex;align-items:center;gap:12px}
.logo{display:flex;align-items:center;justify-content:center}
.spacer{flex:1}
.toggle{font-family:inherit}
.scroll{overflow-x:auto}
table{width:100%}
th,td{text-align:left}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.num{font-variant-numeric:tabular-nums}

/* ---- Codifyre AI · craft pass ---------------------------------------------
   Light-first craft layer. Off-white canvas, flat white surfaces with no
   border and no shadow (separation is the surface step alone), one accent,
   Geist type with tracking that tightens as size grows, a 4/8/16/24/32/48
   spacing rhythm, pill controls, tabular numerals, visible focus.
   Codifyre name, logo and data stay as they are; only the craft changes.
   Appended after each dashboard's own CSS so it wins on equal specificity.
   -------------------------------------------------------------------------- */
:root{
  color-scheme:light;
  --canvas:#f6f6f4; --surface:#ffffff; --fill:#f0f0ee;
  --text:#0e0e0e; --secondary:#6b6b6b; --border:#e4e4e2;
  --accent:#fece00; --accent-ink:#0e0e0e; --accent-soft:rgba(254,206,0,.18);
  --ok:#1a7f37; --warn:#9a6700; --bad:#c02b1d;
  /* aliases: the dashboard CSS and markup already speak these names */
  --bg:var(--canvas); --panel:var(--surface); --panel2:var(--fill); --panel-2:var(--fill);
  --border-subtle:var(--border); --muted:var(--secondary);
  --high:#c02b1d; --medium:#9a6700; --low:#6b6b6b;
  --brand:var(--accent); --brand-2:var(--accent);
  --radius-card:24px; --radius-pill:999px; --radius-sm:12px;
  --space-1:4px; --space-2:8px; --space-3:16px; --space-4:24px; --space-5:32px; --space-6:48px;
  --shadow:none;
  --font-sans:"Geist",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  --font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
body.dark{
  color-scheme:dark;
  --canvas:#0e0e0e; --surface:#161616; --fill:#1e1e1c;
  --text:#f6f6f4; --secondary:#9b9b96; --border:#2a2a28;
  --accent:#fece00; --accent-ink:#0e0e0e; --accent-soft:rgba(254,206,0,.2);
  --ok:#5fbf7a; --warn:#e0b341; --bad:#f2726a;
  --high:#f2726a; --medium:#e0b341; --low:#9b9b96;
  --shadow:none;
}
html,body{background:var(--canvas);}
body{
  font-family:var(--font-sans); font-size:16px; line-height:24px; letter-spacing:-.16px;
  color:var(--text); -webkit-font-smoothing:antialiased; text-rendering:optimizeLegibility;
  transition:background-color .2s ease,color .2s ease;
}
.wrap{max-width:1200px; margin:0 auto; padding:0 20px 96px;}
/* top bar: one hairline, generous air */
.topbar{display:flex; align-items:center; gap:12px; padding:28px 0 24px; border-bottom:1px solid var(--border); margin-bottom:48px;}
.brand{gap:12px;}
.logo{width:36px; height:36px; border-radius:12px; background:var(--accent); color:var(--accent-ink);
  font-size:16px; font-weight:600; letter-spacing:-.03em; box-shadow:none;}
.brand-name{font-size:16px; line-height:24px; font-weight:500; letter-spacing:-.03em;}
.brand-sub{font-size:13px; line-height:20px; color:var(--secondary); letter-spacing:-.13px;}
/* controls: pill, quiet hover, visible focus */
.toggle,.btn,button.toggle{
  border:1px solid var(--border); background:var(--surface); color:var(--text);
  border-radius:var(--radius-pill); padding:8px 16px; font-size:14px; line-height:20px;
  font-weight:500; letter-spacing:-.14px; font-family:inherit; cursor:pointer;
  transition:background-color .18s ease,border-color .18s ease,color .18s ease;
}
.toggle:hover,.btn:hover{background:var(--fill); border-color:var(--border);}
:focus-visible{outline:2px solid var(--accent); outline-offset:2px; border-radius:12px;}
/* display and section type: weight 500, tracking tightens with size */
h1{font-size:clamp(2rem,4.4vw,3.25rem); line-height:1.05; font-weight:500; letter-spacing:-.04em; margin:0 0 12px;}
.sub{color:var(--secondary); font-size:16px; line-height:24px; letter-spacing:-.16px; margin:0 0 32px; font-variant-numeric:tabular-nums;}
section{margin-bottom:48px;}
section>h2,section h2{font-size:1.5rem; line-height:1.15; font-weight:500; letter-spacing:-.03em;
  text-transform:none; color:var(--text); margin:0 0 20px;}
h3{font-size:17px; line-height:24px; font-weight:500; letter-spacing:-.03em;}
a{color:inherit; text-decoration:underline; text-underline-offset:3px; text-decoration-thickness:1px;
  text-decoration-color:var(--border);}
a:hover{text-decoration-color:var(--text);}
/* stat cards: flat white on off-white, no border, no shadow */
.grid{display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px; margin-bottom:48px;}
@media (max-width:900px){.grid{grid-template-columns:repeat(2,minmax(0,1fr));}}
.card,.panel,.group,.issue,.day,.stat{
  background:var(--surface); border:none; border-radius:var(--radius-card); box-shadow:none;
}
.card{padding:24px 24px 22px;}
.card .k{font-size:11px; line-height:16px; font-weight:600; text-transform:uppercase; letter-spacing:.09em; color:var(--secondary);}
.card .v{font-size:2rem; line-height:1.1; font-weight:500; letter-spacing:-.03em; margin:12px 0 4px; font-variant-numeric:tabular-nums;}
.card .n{font-size:13px; line-height:20px; color:var(--secondary); letter-spacing:-.13px; overflow-wrap:anywhere;}
/* panels */
.panel{overflow:hidden; margin-bottom:16px;}
.panel h3{margin:0; padding:20px 24px; background:transparent; border-bottom:1px solid var(--border);
  display:flex; gap:12px; align-items:center; flex-wrap:wrap;}
.panel h3 .muted{color:var(--secondary); font-weight:400; font-size:13px; line-height:20px; letter-spacing:-.13px;}
/* tables: hairline rows, tabular figures, no vertical rules */
table{width:100%; border-collapse:collapse; font-size:14px; line-height:22px;}
th,td{text-align:left; padding:12px 24px; border-bottom:1px solid var(--border); white-space:nowrap;
  font-variant-numeric:tabular-nums;}
th{background:transparent; color:var(--secondary); font-size:11px; line-height:16px; font-weight:600;
  text-transform:uppercase; letter-spacing:.09em; border-bottom:1px solid var(--border);}
tbody tr{transition:background-color .15s ease;}
tbody tr:hover td{background:var(--fill);}
tbody tr:last-child td{border-bottom:none;}
.mono,code,pre{font-family:var(--font-mono);}
td.mono{font-size:13px; letter-spacing:-.1px;}
.note{padding:12px 24px; color:var(--secondary); font-size:13px; line-height:20px; letter-spacing:-.13px;
  border-top:1px solid var(--border);}
.panel>.note:first-child{border-top:none;}
.sample{border-top:1px solid var(--border);}
/* pills */
.tag,.badge,.chip{display:inline-flex; align-items:center; height:22px; padding:0 10px;
  border-radius:var(--radius-pill); border:none; background:var(--fill); color:var(--text);
  font-size:11px; line-height:16px; font-weight:500; letter-spacing:.02em; text-transform:none;}
.tag.pk{background:var(--accent); color:var(--accent-ink); font-weight:600; letter-spacing:.04em;}
.badge.high{background:rgba(192,43,29,.12); color:var(--high);}
.badge.medium{background:rgba(154,103,0,.12); color:var(--medium);}
.badge.low{background:var(--fill); color:var(--secondary);}
.chip{background:var(--fill); color:var(--text);}
.null{color:var(--secondary); font-style:normal;}
.scroll{overflow-x:auto;}
.track,.bar,.meter{border-radius:var(--radius-pill); background:var(--fill); overflow:hidden;}
.track>i,.bar>i,.meter>i{border-radius:var(--radius-pill);}
footer{border-top:1px solid var(--border); color:var(--secondary); font-size:13px; line-height:20px;
  letter-spacing:-.13px; padding-top:24px; margin-top:8px;}
.empty,.empty-state{color:var(--secondary); padding:24px;}
@media (max-width:640px){
  .wrap{padding:0 16px 64px;}
  .topbar{padding:20px 0 16px; margin-bottom:32px;}
  .grid{grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; margin-bottom:32px;}
  .card{padding:20px; border-radius:20px;}
  .card .v{font-size:1.65rem; margin:8px 0 2px;}
  .panel{border-radius:20px;}
  .panel h3{padding:16px;}
  th,td{padding:10px 16px;}
  .note{padding:10px 16px;}
  section{margin-bottom:32px;}
}
@media (prefers-reduced-motion:reduce){*{transition:none !important; animation:none !important;}}
"""

_JS = """
(function(){var KEY='codifyre-piiscan-theme';var btn=document.getElementById('theme-toggle');
try{if(window.localStorage.getItem(KEY)==='dark'){document.body.classList.add('dark');}}catch(e){}
function label(){btn.textContent=document.body.classList.contains('dark')?'Light mode':'Dark mode';}
label();
btn.addEventListener('click',function(){var dark=document.body.classList.toggle('dark');
try{window.localStorage.setItem(KEY,dark?'dark':'light');}catch(e){}label();});})();
"""


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _summary_line(result: ScanResult) -> str:
    tally = result.by_kind()
    parts = ", ".join(f"{kind} {count}" for kind, count in tally.items() if count)
    detail = f" ({parts})" if parts else ""
    return f"{result.total_findings} finding(s) in {len(result.hits)} file(s){detail}"


def render_text(result: ScanResult, limit: int = 0) -> str:
    lines = [f"piiscan {__version__}"]
    lines.append(f"root: {result.root}")
    lines.append(f"files: {result.scanned} scanned, {result.skipped} skipped")
    lines.append(_summary_line(result))
    if not result.hits:
        lines.append("")
        lines.append("no personal data found")
        return "\n".join(lines)
    shown = 0
    for item in result.hits:
        lines.append("")
        lines.append(item.path)
        for finding in item.findings:
            if limit and shown >= limit:
                lines.append(f"  ... stopped after {limit} findings")
                return "\n".join(lines)
            label = DETECTORS[finding.kind].label if finding.kind in DETECTORS else finding.kind
            lines.append(f"  {finding.line}:{finding.column}  {label}  {finding.masked}")
            shown += 1
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = {"tool": "piiscan", "version": __version__}
    payload.update(result.to_dict())
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(result: ScanResult) -> str:
    tally = result.by_kind()
    lines = [f"# piiscan {__version__}", ""]
    lines.append(f"Root `{result.root}`: {result.scanned} files scanned, {result.skipped} skipped.")
    lines.append("")
    lines.append("| findings | files with findings | " + " | ".join(tally) + " |")
    lines.append("| ---: | ---: | " + " | ".join("---:" for _ in tally) + " |")
    lines.append(
        f"| {result.total_findings} | {len(result.hits)} | "
        + " | ".join(str(count) for count in tally.values())
        + " |"
    )
    if not result.hits:
        lines.append("")
        lines.append("No personal data found.")
        return "\n".join(lines)
    lines.append("")
    lines.append("| file | line | type | value |")
    lines.append("| --- | ---: | --- | --- |")
    for item in result.hits:
        for finding in item.findings:
            lines.append(f"| {item.path} | {finding.line} | {finding.kind} | {finding.masked} |")
    return "\n".join(lines)


def build_html(result: ScanResult, generated_at: Optional[dt.datetime] = None) -> str:
    """Self-contained HTML dashboard: light by default, dark with a toggle."""

    stamp = generated_at or dt.datetime.now()
    tally = result.by_kind()
    cards = [
        ("Files scanned", str(result.scanned), f"{result.skipped} skipped"),
        ("Files with findings", str(len(result.hits)), "of the files scanned"),
        ("Findings", str(result.total_findings), "every value masked"),
        ("Types", str(sum(1 for count in tally.values() if count)), ", ".join(kind for kind, count in tally.items() if count) or "none found"),
    ]
    card_html = "".join(
        '<div class="card"><div class="k">' + _esc(k) + '</div><div class="v">' + _esc(v)
        + '</div><div class="n">' + _esc(n) + "</div></div>"
        for k, v, n in cards
    )

    rows: List[str] = []
    for item in result.hits:
        for finding in item.findings:
            rows.append(
                "<tr>"
                f'<td class="mono">{_esc(item.path)}</td>'
                f'<td class="num">{finding.line}</td>'
                f"<td>{_esc(DETECTORS[finding.kind].label if finding.kind in DETECTORS else finding.kind)}</td>"
                f'<td class="mono">{_esc(finding.masked)}</td>'
                "</tr>"
            )
    table = (
        '<div class="panel"><h3>Findings<span class="tag">' + _esc(str(result.total_findings)) + "</span></h3>"
        '<div class="scroll sample"><table><thead><tr><th>File</th><th>Line</th><th>Type</th>'
        "<th>Value</th></tr></thead><tbody>"
        + ("".join(rows) if rows else '<tr><td colspan="4">No personal data found.</td></tr>')
        + "</tbody></table></div></div>"
    )

    skipped = [item for item in result.files if item.skipped]
    skipped_note = ""
    if skipped:
        items = "".join(
            '<div class="note">' + _esc(item.path) + " &middot; " + _esc(item.skipped) + "</div>"
            for item in skipped[:20]
        )
        skipped_note = (
            "<section><h2>Skipped</h2><div class=\"panel\">" + items + "</div></section>"
        )

    head = (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light dark">\n'
        "<title>piiscan - personal data scan</title>\n"
        '<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '<link href="https://fonts.googleapis.com/css2?family=Geist:wght@400..800&display=swap" rel="stylesheet">\n'
        "<style>" + _CSS + "</style>\n</head>\n<body>\n"
    )
    body = (
        '<div class="wrap">'
        '<div class="topbar"><div class="brand"><div class="logo">C</div>'
        '<div><div class="brand-name">Codifyre AI</div>'
        '<div class="brand-sub">piiscan ' + _esc(__version__) + "</div></div></div>"
        '<div class="spacer"></div>'
        '<button class="toggle" id="theme-toggle" type="button">Dark mode</button></div>'
        "<h1>Personal data scan</h1>"
        '<p class="sub">' + _esc(result.root) + " &middot; generated "
        + _esc(stamp.strftime("%Y-%m-%d %H:%M")) + "</p>"
        '<div class="grid">' + card_html + "</div>"
        "<section><h2>Findings</h2>" + table + "</section>"
        + skipped_note
        + "<footer>Built by Codifyre AI &middot; piiscan " + _esc(__version__)
        + " &middot; MIT licensed &middot; read-only, and every value is masked in this report.</footer>"
        "</div>"
    )
    return head + body + "\n<script>" + _JS + "</script>\n</body>\n</html>\n"
