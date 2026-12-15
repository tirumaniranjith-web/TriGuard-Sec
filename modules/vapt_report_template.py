"""
VAPT / CERT-In Formal Word (.docx) Report Builder for TriGuard-Sec.
Produces the complete 12-section formatted VAPT assessment report across Web, API,
Mobile, and Thick-Client scans with Cover Page, Document Control, Contents,
Introduction & Engagement Scope, Audit Methodology (+ 5-chevron visual workflow),
Tools Used, Risk Rating (+ severity icons), OWASP Top 10 Application State matrix,
Graphical Representation (Dispersion Pie Chart), Color-coded Executive Summary,
Detailed Observations with Evidence Screenshots, and Overall Conclusion.
"""

from __future__ import annotations

import html
import math
import re
import struct
import subprocess
import tempfile
import zlib
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

ASSET_DIR = Path(__file__).resolve().parent / "report_assets"

SEV_COLORS: dict[str, dict[str, Any]] = {
    "CRITICAL": {"hex": "C00000", "rgb": RGBColor(0xC0, 0x00, 0x00), "text_hex": "FFFFFF", "label": "Critical"},
    "HIGH":     {"hex": "FF0000", "rgb": RGBColor(0xFF, 0x00, 0x00), "text_hex": "FFFFFF", "label": "High"},
    "MEDIUM":   {"hex": "FFC000", "rgb": RGBColor(0xD9, 0x77, 0x06), "text_hex": "000000", "label": "Medium"},
    "LOW":      {"hex": "00B0F0", "rgb": RGBColor(0x00, 0x70, 0xC0), "text_hex": "000000", "label": "Low"},
    "INFO":     {"hex": "7030A0", "rgb": RGBColor(0x70, 0x30, 0xA0), "text_hex": "FFFFFF", "label": "Info"},
}

OWASP_TOP10_2025: list[tuple[int, str, tuple[str, ...]]] = [
    (1,  "Broken Access Control",                    ("CWE-284", "CWE-639", "CWE-200", "CWE-22", "CWE-862", "CWE-863", "BOLA", "IDOR", "EXPORTED", "DIRECTORY", "ADMIN")),
    (2,  "Security Misconfiguration",                ("CWE-16", "CWE-693", "CWE-942", "CWE-489", "CWE-530", "CWE-926", "HEADER", "CSP", "CORS", "HSTS", "BACKUP", "DEBUG", "X-FRAME", "COOKIES", "ASLR", "DEP", "CFG")),
    (3,  "Software Supply Chain Failures",           ("CWE-1104", "CWE-1395", "CVE-", "JQUERY", "OUTDATED", "TRIVY", "VULNERABLE COMPONENT", "DEPENDENCY")),
    (4,  "Cryptographic Failures",                   ("CWE-319", "CWE-327", "CWE-326", "CWE-295", "CWE-798", "CWE-522", "CIPHER", "TLS", "SSL", "CLEARTEXT", "HTTP://", "SECRET", "API KEY", "TOKEN", "JWT")),
    (5,  "Injection",                                ("CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-918", "XSS", "SQLI", "SQL INJECTION", "COMMAND", "SSRF", "DALFOX", "TEMPLATE")),
    (6,  "Insecure Design",                          ("CWE-209", "CWE-400", "CWE-799", "RATE LIMIT", "EXCESSIVE DATA", "INTROSPECTION", "BUSINESS LOGIC")),
    (7,  "Identification and Authentication Failures", ("CWE-287", "CWE-384", "CWE-798", "AUTH", "SESSION", "COOKIE", "PASSWORD", "BRUTE")),
    (8,  "Software and Data Integrity Failures",     ("CWE-502", "CWE-345", "UNSIGNED", "AUTHENTICODE", "SIGNATURE", "DESERIALIZATION")),
    (9,  "Security Logging and Monitoring Failures", ("CWE-778", "LOGGING", "AUDIT TRAIL")),
    (10, "Mishandling of Exceptional Conditions",      ("CWE-248", "CWE-755", "STACK TRACE", "VERBOSE ERROR", "500", "EXCEPTION")),
]


def _find_chrome() -> str:
    for p in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(p).exists():
            return p
    return ""


def _render_html_to_png(html_body: str, out_png: Path, width: int, height: int) -> bool:
    chrome = _find_chrome()
    if not chrome:
        return False
    tmp_html = out_png.with_suffix(".tmp.html")
    try:
        tmp_html.write_text(html_body, encoding="utf-8")
        subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                f"--screenshot={out_png}",
                f"--window-size={width},{height}",
                "--hide-scrollbars",
                tmp_html.as_uri(),
            ],
            capture_output=True,
            timeout=25,
        )
        return out_png.exists() and out_png.stat().st_size > 200
    except Exception:
        return False
    finally:
        tmp_html.unlink(missing_ok=True)


def _encode_rgba_png(width: int, height: int, pixels: bytearray) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(pixels[start:start + stride])

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + _chunk(b"IEND", b"")


def _ensure_risk_icon(sev_key: str) -> Path:
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    out = ASSET_DIR / f"icon_{sev_key.lower()}.png"
    if out.exists() and out.stat().st_size > 150:
        return out

    color_map = {
        "CRITICAL": (192, 0, 0),
        "HIGH":     (255, 0, 0),
        "MEDIUM":   (255, 192, 0),
        "LOW":      (0, 176, 240),
        "INFO":     (112, 48, 160),
    }
    r, g, b = color_map.get(sev_key.upper(), (0, 176, 240))
    size = 72
    cx = cy = (size - 1) / 2.0
    r_outer = 32.0
    r_inner = 27.0
    buf = bytearray([255] * (size * size * 4))  # opaque white background

    for y in range(size):
        for x in range(size):
            dx = x - cx
            dy = y - cy
            d = math.hypot(dx, dy)
            paint = False
            # Ring
            if r_inner <= d <= r_outer:
                paint = True
            # Exclamation stem (top vertical bar)
            if abs(dx) <= 2.7 and -16.5 <= dy <= 4.5:
                paint = True
            # Exclamation dot
            if math.hypot(dx, dy - 12.0) <= 3.3:
                paint = True
            if paint:
                idx = (y * size + x) * 4
                buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3] = r, g, b, 255

    out.write_bytes(_encode_rgba_png(size, size, buf))
    return out


def _ensure_methodology_diagram() -> Path | None:
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    out = ASSET_DIR / "methodology_chevrons.png"
    if out.exists() and out.stat().st_size > 1500:
        return out

    phases = [
        ("Information", "Gathering"),
        ("Planning &", "Analysis"),
        ("Vulnerability", "Detection"),
        ("Penetration", "Testing"),
        ("Reporting", ""),
    ]
    svg_shapes = []
    step_w = 152
    h = 74
    tip = 22
    for i, (l1, l2) in enumerate(phases):
        x0 = 10 + i * (step_w - 8)
        if i == 0:
            pts = f"{x0},8 {x0+step_w-tip},8 {x0+step_w},{h//2+8} {x0+step_w-tip},{h+8} {x0},{h+8} {x0+tip},{h//2+8}"
        else:
            pts = f"{x0},8 {x0+step_w-tip},8 {x0+step_w},{h//2+8} {x0+step_w-tip},{h+8} {x0},{h+8} {x0+tip},{h//2+8}"
        tx = x0 + step_w // 2 + 4
        if l2:
            txt = f"<text x='{tx}' y='39' text-anchor='middle' fill='#ffffff' font-family='Calibri,Segoe UI,Arial' font-size='13.5' font-weight='600'>{html.escape(l1)}</text><text x='{tx}' y='57' text-anchor='middle' fill='#ffffff' font-family='Calibri,Segoe UI,Arial' font-size='13.5' font-weight='600'>{html.escape(l2)}</text>"
        else:
            txt = f"<text x='{tx}' y='48' text-anchor='middle' fill='#ffffff' font-family='Calibri,Segoe UI,Arial' font-size='13.5' font-weight='600'>{html.escape(l1)}</text>"
        svg_shapes.append(
            f"<polygon points='{pts}' fill='url(#chevGrad)' stroke='#ffffff' stroke-width='2.5' filter='url(#drop)'/>{txt}"
        )

    html_doc = f"""<!DOCTYPE html><html><body style="margin:0;background:#fff;">
    <svg xmlns="http://www.w3.org/2000/svg" width="760" height="96" viewBox="0 0 760 96">
      <defs>
        <linearGradient id="chevGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82bd"/>
          <stop offset="55%" stop-color="#1f639b"/>
          <stop offset="100%" stop-color="#144b7a"/>
        </linearGradient>
        <filter id="drop" x="-5%" y="-5%" width="115%" height="120%">
          <feDropShadow dx="1" dy="2" stdDeviation="1.5" flood-color="#000000" flood-opacity="0.28"/>
        </filter>
      </defs>
      {''.join(svg_shapes)}
    </svg></body></html>"""
    if _render_html_to_png(html_doc, out, 760, 96):
        return out
    return None


def _render_dispersion_chart(counts: dict[str, int], out_png: Path) -> bool:
    order = [
        ("CRITICAL", "Critical", "#C00000"),
        ("HIGH",     "High",     "#FF0000"),
        ("MEDIUM",   "Medium",   "#FFC000"),
        ("LOW",      "Low",      "#00B0F0"),
        ("INFO",     "Info",     "#7030A0"),
    ]
    non_zero = [(k, lbl, col, counts.get(k, 0)) for k, lbl, col in order if counts.get(k, 0) > 0]
    total = sum(x[3] for x in non_zero)

    svg_slices: list[str] = []
    legend_items: list[str] = []
    if total == 0:
        svg_slices.append("<circle cx='320' cy='155' r='105' fill='#28a745'/>")
        svg_slices.append("<rect x='255' y='138' width='130' height='32' rx='4' fill='#111827'/><text x='320' y='159' text-anchor='middle' fill='#fff' font-size='13' font-family='Calibri,Arial' font-weight='700'>Clean (0 Issues)</text>")
        legend_items.append("<span style='display:inline-flex;align-items:center;gap:6px;margin:0 10px;'><span style='width:12px;height:12px;background:#28a745;display:inline-block;'></span>Clean (0)</span>")
    else:
        cx, cy, rx, ry = 320.0, 152.0, 145.0, 102.0
        depth = 18.0
        angle = -math.pi / 2.0
        slices_geom = []
        for k, lbl, col, cnt in non_zero:
            frac = cnt / total
            sweep = frac * 2.0 * math.pi
            a1 = angle
            a2 = angle + sweep
            slices_geom.append((lbl, col, cnt, frac, a1, a2))
            angle = a2

        # 3D bottom extrusion skirt for visible front slices
        if len(slices_geom) == 1:
            _, col, _, _, _, _ = slices_geom[0]
            svg_slices.append(f"<ellipse cx='{cx}' cy='{cy+depth}' rx='{rx}' ry='{ry}' fill='{col}' opacity='0.82'/>")
            svg_slices.append(f"<ellipse cx='{cx}' cy='{cy}' rx='{rx}' ry='{ry}' fill='{col}' stroke='#ffffff' stroke-width='1.5'/>")
        else:
            for lbl, col, cnt, frac, a1, a2 in slices_geom:
                x1, y1 = cx + rx * math.cos(a1), cy + ry * math.sin(a1)
                x2, y2 = cx + rx * math.cos(a2), cy + ry * math.sin(a2)
                large = 1 if (a2 - a1) > math.pi else 0
                d_bot = f"M {x1:.1f},{y1:.1f} L {x1:.1f},{y1+depth:.1f} A {rx},{ry} 0 {large},1 {x2:.1f},{y2+depth:.1f} L {x2:.1f},{y2:.1f} A {rx},{ry} 0 {large},0 {x1:.1f},{y1:.1f} Z"
                svg_slices.append(f"<path d='{d_bot}' fill='{col}' opacity='0.78' stroke='#666' stroke-width='0.6'/>")
            for lbl, col, cnt, frac, a1, a2 in slices_geom:
                x1, y1 = cx + rx * math.cos(a1), cy + ry * math.sin(a1)
                x2, y2 = cx + rx * math.cos(a2), cy + ry * math.sin(a2)
                large = 1 if (a2 - a1) > math.pi else 0
                d_top = f"M {cx},{cy} L {x1:.1f},{y1:.1f} A {rx},{ry} 0 {large},1 {x2:.1f},{y2:.1f} Z"
                svg_slices.append(f"<path d='{d_top}' fill='{col}' stroke='#ffffff' stroke-width='1.5'/>")

        # Percentage callout tags
        for idx_s, (lbl, col, cnt, frac, a1, a2) in enumerate(slices_geom):
            mid = (a1 + a2) / 2.0
            dist_r = (0.76 if idx_s % 2 == 0 else 0.62) if frac < 0.16 else 0.56
            if len(slices_geom) == 1:
                dist_r = 0.0
            lx = cx + rx * dist_r * math.cos(mid)
            ly = cy + ry * dist_r * math.sin(mid)
            pct = f"{round(frac * 100)}%"
            svg_slices.append(
                f"<g><rect x='{lx-32:.1f}' y='{ly-17:.1f}' width='64' height='30' rx='3' fill='#111827' opacity='0.9'/>"
                f"<text x='{lx:.1f}' y='{ly-4:.1f}' text-anchor='middle' fill='#ffffff' font-family='Calibri,Arial' font-size='11' font-weight='700'>{html.escape(lbl)}</text>"
                f"<text x='{lx:.1f}' y='{ly+9:.1f}' text-anchor='middle' fill='#ffffff' font-family='Calibri,Arial' font-size='11' font-weight='700'>{pct}</text></g>"
            )
            legend_items.append(
                f"<span style='display:inline-flex;align-items:center;gap:5px;margin:0 10px;font-size:12px;color:#334155;'>"
                f"<span style='width:11px;height:11px;background:{col};display:inline-block;border:1px solid #94a3b8;'></span>{html.escape(lbl)} ({cnt})</span>"
            )

    html_doc = f"""<!DOCTYPE html><html><body style="margin:0;padding:8px;background:#fff;font-family:Calibri,Georgia,Arial,sans-serif;">
    <div style="border:1.5px solid #334155;padding:12px 16px;text-align:center;width:620px;box-sizing:border-box;">
      <div style="font-size:18px;font-family:Georgia,serif;color:#111827;margin-bottom:4px;">Dispersion of Vulnerabilities by Risk Level</div>
      <svg xmlns="http://www.w3.org/2000/svg" width="640" height="290" viewBox="0 0 640 290" style="max-width:100%;height:auto;">
        {''.join(svg_slices)}
      </svg>
      <div style="margin-top:2px;">{''.join(legend_items)}</div>
    </div></body></html>"""
    return _render_html_to_png(html_doc, out_png, 650, 385)


def _render_evidence_card_png(idx: int, u: dict[str, Any], out_png: Path) -> bool:
    sev = str(u.get("severity", "INFO")).upper()
    col = SEV_COLORS.get(sev, SEV_COLORS["INFO"])["hex"]
    loc = html.escape(str(u.get("location", "-")))
    title = html.escape(str(u.get("title", "-")))
    cwe = html.escape(str(u.get("cwe_id", "CWE")))
    cves = ", ".join(u.get("cve_ids") or [])
    cwe_line = f"{cwe} | {html.escape(cves)}" if cves else cwe
    desc = html.escape(str(u.get("description", "-"))[:460])
    tool = html.escape(str(u.get("tool", "TriGuard-Sec")))

    html_doc = f"""<!DOCTYPE html><html><body style="margin:0;padding:6px;background:#fff;font-family:Consolas,'Segoe UI',Arial,sans-serif;">
    <div style="border:1.5px solid #475569;border-radius:4px;overflow:hidden;width:670px;">
      <div style="background:#1e293b;color:#f8fafc;padding:6px 10px;font-size:11.5px;display:flex;justify-content:space-between;align-items:center;">
        <span><strong>TriGuard-Sec Automated Evidence Capture</strong> &nbsp;|&nbsp; Engine: {tool}</span>
        <span style="background:#{col};color:#fff;padding:2px 8px;border-radius:3px;font-weight:700;font-size:10.5px;">{sev}</span>
      </div>
      <div style="background:#f8fafc;padding:9px 11px;font-size:11px;color:#0f172a;line-height:1.45;">
        <div><strong>Target / Vulnerable Asset:</strong> <span style="color:#0369a1;word-break:break-all;">{loc}</span></div>
        <div style="margin-top:3px;"><strong>Observation #{idx}:</strong> {title} &nbsp;(<span style="color:#b45309;font-weight:700;">{cwe_line}</span>)</div>
        <div style="margin-top:6px;border:1.5px solid #dc2626;background:#fff;padding:7px 9px;font-family:Consolas,monospace;font-size:10.5px;color:#1e293b;white-space:pre-wrap;">{desc}</div>
      </div>
    </div></body></html>"""
    return _render_html_to_png(html_doc, out_png, 686, 235)


# ---- Low-level python-docx XML helpers ----

def _set_cell_bg(cell: Any, hex_color: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    tcPr.append(shd)


def _set_table_borders(table: Any, border_val: str = "single", color: str = "000000", sz: str = "4") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:right w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideH w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="{border_val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'</w:tblBorders>'
    )
    tblPr.append(borders)


def _set_cell_margins(cell: Any, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    mar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{top}" w:type="dxa"/>'
        f'<w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/>'
        f'<w:right w:w="{right}" w:type="dxa"/>'
        f'</w:tcMar>'
    )
    tcPr.append(mar)


def _prevent_row_split(row: Any) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(parse_xml(f'<w:cantSplit {nsdecls("w")}/>'))


def _repeat_header_row(row: Any) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(parse_xml(f'<w:tblHeader {nsdecls("w")}/>'))


def _add_internal_hyperlink(paragraph: Any, anchor_name: str, text: str, font_size: int = 9, bold: bool = True, color_hex: str = "0563C1") -> None:
    """Create a clickable internal Word hyperlink jumping to an in-document bookmark."""
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("w:anchor"), anchor_name)
    hyperlink.set(qn("w:history"), "1")
    new_run = OxmlElement("w:r")
    rPr = OxmlElement("w:rPr")
    rPr.append(parse_xml(f'<w:color {nsdecls("w")} w:val="{color_hex}"/>'))
    rPr.append(parse_xml(f'<w:u {nsdecls("w")} w:val="single"/>'))
    rPr.append(parse_xml(f'<w:sz {nsdecls("w")} w:val="{int(font_size * 2)}"/>'))
    if bold:
        rPr.append(parse_xml(f'<w:b {nsdecls("w")}/>'))
    new_run.append(rPr)
    t_el = OxmlElement("w:t")
    t_el.text = text
    new_run.append(t_el)
    hyperlink.append(new_run)
    paragraph._p.append(hyperlink)


def _add_bookmark(paragraph: Any, bookmark_name: str, bm_id: int, text: str, font_size: int = 9.5, bold: bool = True) -> None:
    """Wrap text in a Word bookmarkStart/bookmarkEnd pair for internal navigation."""
    bm_start = OxmlElement("w:bookmarkStart")
    bm_start.set(qn("w:id"), str(bm_id))
    bm_start.set(qn("w:name"), bookmark_name)
    paragraph._p.append(bm_start)

    run = paragraph.add_run(text)
    run.font.size = Pt(font_size)
    run.bold = bold

    bm_end = OxmlElement("w:bookmarkEnd")
    bm_end.set(qn("w:id"), str(bm_id))
    paragraph._p.append(bm_end)


def _add_hyperlink(paragraph: Any, url: str, text: str | None = None, color_hex: str = "0563C1") -> None:
    label = text or url
    if not str(url).lower().startswith(("http://", "https://")):
        run = paragraph.add_run(label)
        run.font.size = Pt(9.5)
        return
    part = paragraph.part
    r_id = part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink", is_external=True)
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)
    new_run = OxmlElement("w:r")
    rPr = OxmlElement("w:rPr")
    rPr.append(parse_xml(f'<w:color {nsdecls("w")} w:val="{color_hex}"/>'))
    rPr.append(parse_xml(f'<w:u {nsdecls("w")} w:val="single"/>'))
    rPr.append(parse_xml(f'<w:sz {nsdecls("w")} w:val="19"/>'))
    new_run.append(rPr)
    t_el = OxmlElement("w:t")
    t_el.text = label
    new_run.append(t_el)
    hyperlink.append(new_run)
    paragraph._p.append(hyperlink)


def _append_field(paragraph: Any, field_name: str, font_size: int = 9) -> None:
    run1 = paragraph.add_run()
    run1.font.size = Pt(font_size)
    fld1 = OxmlElement("w:fldChar")
    fld1.set(qn("w:fldCharType"), "begin")
    run1._r.append(fld1)

    run2 = paragraph.add_run()
    run2.font.size = Pt(font_size)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {field_name} "
    run2._r.append(instr)

    run3 = paragraph.add_run()
    run3.font.size = Pt(font_size)
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "separate")
    run3._r.append(fld2)

    run4 = paragraph.add_run("1")
    run4.font.size = Pt(font_size)

    run5 = paragraph.add_run()
    run5.font.size = Pt(font_size)
    fld3 = OxmlElement("w:fldChar")
    fld3.set(qn("w:fldCharType"), "end")
    run5._r.append(fld3)


def _add_section_heading(doc: Document, text: str, color_rgb: RGBColor = RGBColor(0x2E, 0x74, 0xB5), size_pt: int = 20, centered: bool = False) -> Any:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.keep_with_next = True
    if centered:
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(text)
    r.font.name = "Cambria"
    r.font.size = Pt(size_pt)
    r.font.color.rgb = color_rgb
    return p


def _match_screenshot_for_finding(report_dir: Path, data: dict[str, Any], u: dict[str, Any]) -> Path | None:
    shots = (data.get("web_audit") or {}).get("screenshots") or (data.get("thickclient") or {}).get("screenshots") or (data.get("api_scan") or {}).get("screenshots") or []
    blob = f"{u.get('title', '')} {u.get('cwe_id', '')} {u.get('description', '')} {u.get('tool', '')}".lower()
    preferred: list[str] = []
    if any(k in blob for k in ("cipher", "tls", "ssl", "cwe-327", "cwe-326", "certificate")):
        preferred = ["02_nmap_ssl_ciphers.png", "02b_nmap_raw_console.png"]
    elif any(k in blob for k in ("port", "method", "nmap", "banner", "server leaks", "http")):
        preferred = ["01_nmap_ports_methods.png", "03_web_homepage.png"]
    elif any(k in blob for k in ("directory", "admin", "ffuf", "forced", "cwe-548", ".ds_store", ".git")):
        preferred = ["04_dir_1.png", "04_dir_2.png", "03_web_homepage.png"]
    elif any(k in blob for k in ("header", "csp", "cors", "hsts", "x-frame", "cookie", "cwe-693", "cwe-79", "cwe-942")):
        preferred = ["03_web_homepage.png", "01_nmap_ports_methods.png"]
    elif any(k in blob for k in ("aslr", "dep", "cfg", "authenticode", "binary", "pe")):
        preferred = ["01_thickclient_hardening.png"]

    for fname in preferred:
        p = report_dir / "screenshots" / fname
        min_bytes = 12000 if fname.startswith(("03_", "04_")) else 1000
        if p.exists() and p.stat().st_size > min_bytes:
            return p
    for sc in shots:
        p = report_dir / str(sc.get("file", ""))
        if p.exists() and p.stat().st_size > 12000:
            return p
    return None


def _normalize_locations(raw_loc: str, base_url: str, target_host: str, scan_type: str) -> list[str]:
    """Normalize affected locations into full domain+path URLs when applicable."""
    raw = str(raw_loc or "").strip()
    if not raw or raw == "-":
        fallback = base_url if base_url.startswith(("http://", "https://")) else (f"https://{target_host}/" if "." in target_host and scan_type in ("web", "api") else target_host)
        return [fallback] if fallback else ["-"]

    base = base_url.rstrip("/")
    if not base.startswith(("http://", "https://")) and "." in target_host:
        base = f"https://{target_host}"

    parts = [p.strip() for p in re.split(r"[\r\n,]+", raw) if p.strip()]
    out: list[str] = []
    for part in parts:
        # Strip HTTP method prefixes like "GET /path (None)"
        cleaned = re.sub(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", "", part, flags=re.IGNORECASE).strip()
        cleaned = re.sub(r"\s+\((?:None|none|unknown|null)\)$", "", cleaned).strip()
        if cleaned.startswith(("http://", "https://")):
            norm = cleaned
        elif cleaned.startswith("/") and base.startswith(("http://", "https://")):
            norm = f"{base}{cleaned}"
        elif scan_type in ("web", "api") and cleaned.lower() == target_host.lower() and base.startswith(("http://", "https://")):
            norm = f"{base}/"
        elif scan_type in ("web", "api") and "." in target_host and " " not in cleaned and ":" not in cleaned and not cleaned.endswith((".java", ".kt", ".swift", ".exe", ".dll", ".cs")):
            norm = f"{base}/{cleaned.lstrip('/')}" if not cleaned.startswith(target_host) else f"https://{cleaned}"
        else:
            norm = cleaned
        if norm and norm not in out:
            out.append(norm)
    return out or [raw]


_CANONICAL_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("content security policy", "csp header", "csp is not set"), "Security Misconfiguration", "Content Security Policy (CSP) Header Not Set"),
    (("strict-transport-security", "hsts"), "Cryptographic Failures", "Strict-Transport-Security (HSTS) Header Not Set"),
    (("clickjacking", "x-frame-options", "anti-clickjacking"), "Security Misconfiguration", "Missing X-Frame-Options Header (Clickjacking Protection)"),
    (("mime type confusion", "x-content-type-options", "nosniff"), "Security Misconfiguration", "Missing X-Content-Type-Options Header (MIME Sniffing)"),
    (("server leaks version", "server header", "x-powered-by"), "Security Misconfiguration", "Server Version Disclosed via HTTP Response Header"),
    (("cross origin resource sharing", "cors"), "Security Misconfiguration", "Cross-Origin Resource Sharing (CORS) Misconfiguration"),
    (("weak cipher", "sslv", "tls 1.0", "tls 1.1", "deprecated cipher"), "Cryptographic Failures", "Weak / Deprecated SSL/TLS Ciphers Enabled"),
    (("cleartext", "http://", "usescleartexttraffic", "nsallowsarbitraryloads"), "Cryptographic Failures", "Cleartext HTTP / Insecure Transport Permitted"),
    (("allowbackup", "backup"), "Security Misconfiguration", "Application Backup Enabled (android:allowBackup)"),
    (("debuggable",), "Security Misconfiguration", "Debuggable Mode Enabled in Application"),
    (("exported",), "Broken Access Control", "Exported Mobile Component Without Permission Guard"),
    (("api key", "secret", "hardcoded", "firebase", "token exposed"), "Cryptographic Failures", "Hardcoded Secret / API Key Exposed"),
    (("bola", "idor"), "Broken Access Control", "Broken Object Level Authorization (BOLA / IDOR)"),
    (("sql injection", "sqli"), "Injection", "SQL Injection Vulnerability"),
    (("xss", "cross site scripting", "dalfox"), "Injection", "Cross-Site Scripting (XSS)"),
    (("aslr", "dep", "nx", "cfg", "safeseh"), "Security Misconfiguration", "Missing Binary Memory Protection Flag"),
    (("authenticode", "unsigned", "signature"), "Software and Data Integrity Failures", "Unsigned / Invalid Binary Digital Signature"),
]


def _classify_owasp_and_title(u: dict[str, Any], scan_type: str) -> tuple[str, str, str]:
    """Return (dedupe_key, owasp_category, formatted_title) with OWASP prefix."""
    raw_title = str(u.get("title") or "Security Observation").strip()
    cwe = str(u.get("cwe_id") or "").upper()
    cves = " ".join(u.get("cve_ids") or []).upper()
    desc = str(u.get("description") or "")
    blob = f"{raw_title} {cwe} {cves} {desc}".lower()

    for needles, cat, canon in _CANONICAL_RULES:
        if any(nd in blob for nd in needles) and (
            # Match CSP/HSTS/XFO/Server/MIME specifically by title or exact phrase so generic descriptions don't collapse unrelated findings
            any(nd in raw_title.lower() for nd in needles)
        ):
            clean_cat = cat
            formatted = f"{clean_cat} - {canon}"
            return f"{clean_cat.lower()}::{canon.lower()}", clean_cat, formatted

    # Fallback OWASP category matching from OWASP_TOP10_2025
    u_blob = f"{cwe} {cves} {raw_title} {desc} {u.get('tool', '')}".upper()
    matched_cat = "Security Misconfiguration"
    for _, cname, kws in OWASP_TOP10_2025:
        if any(kw in u_blob for kw in kws):
            matched_cat = cname
            break

    # Strip duplicate leading category if already present
    stripped = re.sub(r"^(?:Security Misconfiguration|Cryptographic Failures?|Injection|Broken Access Control|Insecure Design|Vulnerable and Outdated Components|Software Supply Chain Failures|Identification and Authentication Failures|Software and Data Integrity Failures)\s*[-–:]\s*", "", raw_title, flags=re.IGNORECASE).strip()
    formatted = f"{matched_cat} - {stripped or raw_title}"
    dedupe_key = f"{matched_cat.lower()}::{re.sub(r'[^a-z0-9]+', ' ', stripped.lower()).strip()}"
    return dedupe_key, matched_cat, formatted


def _dedupe_and_enrich_findings(raw_findings: list[dict[str, Any]], base_url: str, target_host: str, scan_type: str) -> list[dict[str, Any]]:
    """Collapse duplicate same-name findings into a single entry aggregating all full affected URLs."""
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    for item in raw_findings:
        key, owasp_cat, full_title = _classify_owasp_and_title(item, scan_type)
        locs = _normalize_locations(str(item.get("location", "")), base_url, target_host, scan_type)
        sev = str(item.get("severity", "INFO")).upper()
        if sev not in sev_rank:
            sev = "INFO"

        if key not in grouped:
            grouped[key] = {
                **item,
                "owasp_category": owasp_cat,
                "title": full_title,
                "severity": sev,
                "locations": list(locs),
                "location": "\n".join(locs),
                "tools": [str(item.get("tool") or item.get("mode") or "TriGuard-Sec")],
                "cve_ids": list(dict.fromkeys(item.get("cve_ids") or [])),
                "references": list(item.get("references") or []),
            }
            order.append(key)
        else:
            cur = grouped[key]
            if sev_rank[sev] < sev_rank[cur["severity"]]:
                cur["severity"] = sev
            for lc in locs:
                if lc not in cur["locations"]:
                    cur["locations"].append(lc)
            cur["location"] = "\n".join(cur["locations"])
            t_name = str(item.get("tool") or item.get("mode") or "")
            if t_name and t_name not in cur["tools"]:
                cur["tools"].append(t_name)
                cur["tool"] = ", ".join(cur["tools"])
            for cid in item.get("cve_ids") or []:
                if cid not in cur["cve_ids"]:
                    cur["cve_ids"].append(cid)
            seen_urls = {r.get("url") for r in cur["references"]}
            for ref in item.get("references") or []:
                if ref.get("url") and ref["url"] not in seen_urls:
                    cur["references"].append(ref)
                    seen_urls.add(ref["url"])
            if len(str(item.get("description", ""))) > len(str(cur.get("description", ""))):
                cur["description"] = item["description"]
            if len(str(item.get("mitigation", ""))) > len(str(cur.get("mitigation", ""))):
                cur["mitigation"] = item["mitigation"]

    result = [grouped[k] for k in order]
    result.sort(key=lambda u: (sev_rank.get(str(u.get("severity", "INFO")).upper(), 5), str(u.get("title", ""))))
    return result


def _compute_owasp_states(unified: list[dict[str, Any]]) -> list[tuple[int, str, bool]]:
    blob_list = [
        f"{u.get('cwe_id', '')} {' '.join(u.get('cve_ids') or [])} {u.get('title', '')} {u.get('description', '')} {u.get('tool', '')}".upper()
        for u in unified
    ]
    rows: list[tuple[int, str, bool]] = []
    for num, name, keywords in OWASP_TOP10_2025:
        is_unsafe = any(any(kw in b for kw in keywords) for b in blob_list)
        rows.append((num, name, is_unsafe))
    return rows


def build_vapt_report(report_dir: Path, data: dict[str, Any]) -> str:
    """Build the full formal CERT-In / VAPT Word report and return the saved filename."""
    meta = data.get("meta") or {}
    scan_type = str(
        data.get("scan_type")
        or meta.get("scan_type")
        or ("api" if data.get("api_scan") else ("mobile" if data.get("mobile") else ("thickclient" if data.get("thickclient") else "web")))
    ).lower()
    target_host = str(data.get("target_host") or meta.get("target_host") or report_dir.name)
    base_url = str(
        (data.get("api_scan") or {}).get("base_url")
        if scan_type == "api"
        else (meta.get("base_url") or (f"https://{target_host}" if "." in target_host else target_host))
    )
    auth_status = str(
        (data.get("api_scan") or {}).get("auth_mode")
        if scan_type == "api"
        else meta.get("auth_status") or "Blackbox"
    )
    box_label = "Grey Box" if ("auth" in auth_status.lower() or "grey" in auth_status.lower() or auth_status.lower() not in {"none", "blackbox", "unauthenticated (blackbox)"}) else "Black Box"

    # Dates
    now = datetime.now()
    release_dot = now.strftime("%d.%m.%Y")
    release_dash = now.strftime("%d-%m-%Y")
    day_num = int(now.strftime("%d"))
    suffix = "th" if 11 <= day_num <= 13 else {1: "st", 2: "nd", 3: "rd"}.get(day_num % 10, "th")
    release_pretty = f"{day_num}{suffix} - {now.strftime('%b - %Y')}"

    m_date = re.match(r"^(\d{4})(\d{2})(\d{2})-", report_dir.name)
    exec_start = f"{m_date.group(3)}.{m_date.group(2)}.{m_date.group(1)}" if m_date else release_dot
    exec_period = f"{exec_start} – {release_dot}"

    mode_titles = {
        "web": "Web Application Security Testing",
        "api": "API / Postman Security Testing",
        "mobile": "Mobile Application Security Testing",
        "thickclient": "Thick-Client Application Security Testing",
    }
    audit_mode_title = mode_titles.get(scan_type, "Security Testing")

    raw_unified = list(data.get("unified_findings") or [])
    unified = _dedupe_and_enrich_findings(raw_unified, base_url, target_host, scan_type)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for u in unified:
        sv = str(u.get("severity", "INFO")).upper()
        counts[sv] = counts.get(sv, 0) + 1

    doc = Document()
    sec = doc.sections[0]
    sec.top_margin = Inches(0.85)
    sec.bottom_margin = Inches(0.8)
    sec.left_margin = Inches(0.75)
    sec.right_margin = Inches(0.75)
    sec.different_first_page_header_footer = True

    normal_st = doc.styles["Normal"]
    normal_st.font.name = "Cambria"
    normal_st.font.size = Pt(10.5)

    # Header & Footer (Pages 2+)
    hdr_p = sec.header.paragraphs[0]
    hdr_p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hdr_r = hdr_p.add_run(f"TriGuard-Sec | {target_host}")
    hdr_r.font.name = "Calibri"
    hdr_r.font.size = Pt(8.5)
    hdr_r.font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)

    ftr_p = sec.footer.paragraphs[0]
    ftr_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    fr1 = ftr_p.add_run("TriGuard-Sec - Restricted\t\tPage ")
    fr1.font.size = Pt(9)
    _append_field(ftr_p, "PAGE", 9)
    fr2 = ftr_p.add_run(" of ")
    fr2.font.size = Pt(9)
    _append_field(ftr_p, "NUMPAGES", 9)

    # First Page Footer
    fp_ftr = sec.first_page_footer.paragraphs[0]
    fp_fr = fp_ftr.add_run("TriGuard-Sec - Restricted\t\tPage ")
    fp_fr.font.size = Pt(9)
    _append_field(fp_ftr, "PAGE", 9)
    fp_fr2 = fp_ftr.add_run(" of ")
    fp_fr2.font.size = Pt(9)
    _append_field(fp_ftr, "NUMPAGES", 9)

    # =========================================================================
    # PAGE 1: COVER PAGE
    # =========================================================================
    for _ in range(3):
        doc.add_paragraph("")
    badge_p = doc.add_paragraph()
    badge_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    br = badge_p.add_run("TRIGUARD-SEC SECURITY ASSESSMENT")
    br.font.name = "Calibri"
    br.font.size = Pt(13)
    br.font.bold = True
    br.font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)

    doc.add_paragraph("")
    cover_p = doc.add_paragraph()
    cover_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cover_p.paragraph_format.space_after = Pt(24)
    cr = cover_p.add_run(f"{audit_mode_title} Report for\n{target_host} ({box_label})")
    cr.font.name = "Cambria"
    cr.font.size = Pt(24)
    cr.font.color.rgb = RGBColor(0x11, 0x18, 0x27)

    cover_tbl = doc.add_table(rows=4, cols=2)
    cover_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(cover_tbl, "single", "000000", "4")
    cover_rows = [
        ("Report Release Date", release_dot),
        ("Type of Audit", f"{target_host} {audit_mode_title}"),
        ("Type of Audit Report", "First Audit Report"),
        ("Execution Period", exec_period),
    ]
    for r_idx, (k, v) in enumerate(cover_rows):
        row = cover_tbl.rows[r_idx]
        _prevent_row_split(row)
        c0, c1 = row.cells[0], row.cells[1]
        c0.width, c1.width = Inches(2.1), Inches(3.8)
        _set_cell_bg(c0, "D9D9D9")
        _set_cell_margins(c0, 90, 90, 120, 120)
        _set_cell_margins(c1, 90, 90, 120, 120)
        p0 = c0.paragraphs[0]
        p0.paragraph_format.space_after = Pt(0)
        rk = p0.add_run(k)
        rk.bold = True
        rk.font.size = Pt(10)
        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p1.paragraph_format.space_after = Pt(0)
        rv = p1.add_run(v)
        rv.bold = True
        rv.font.size = Pt(10)

    doc.add_page_break()

    # =========================================================================
    # PAGE 2: DOCUMENT CONTROL
    # =========================================================================
    _add_section_heading(doc, "Document Control")
    dc_tbl = doc.add_table(rows=5, cols=2)
    dc_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(dc_tbl, "single", "000000", "4")
    dc_rows = [
        ("Document Title", f"{audit_mode_title} Report"),
        ("Document ID", f"TRIGUARD-CERTIN-{report_dir.name}"),
        ("Document Version", "1.0"),
        ("Prepared by", "TriGuard-Sec VAPT Team"),
        ("Reviewed by", "Security Lead / Audit Reviewer"),
    ]
    for r_idx, (k, v) in enumerate(dc_rows):
        row = dc_tbl.rows[r_idx]
        _prevent_row_split(row)
        c0, c1 = row.cells[0], row.cells[1]
        c0.width, c1.width = Inches(2.2), Inches(4.8)
        _set_cell_bg(c0, "D9D9D9")
        _set_cell_margins(c0, 80, 80, 110, 110)
        _set_cell_margins(c1, 80, 80, 110, 110)
        p0 = c0.paragraphs[0]
        p0.paragraph_format.space_after = Pt(0)
        r0 = p0.add_run(k)
        r0.bold = True
        r0.font.size = Pt(10)
        p1 = c1.paragraphs[0]
        p1.paragraph_format.space_after = Pt(0)
        r1 = p1.add_run(v)
        r1.bold = True
        r1.font.size = Pt(10)

    doc.add_paragraph("")
    ch_tbl = doc.add_table(rows=3, cols=3)
    ch_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(ch_tbl, "single", "000000", "4")
    merged = ch_tbl.cell(0, 0).merge(ch_tbl.cell(0, 2))
    _set_cell_margins(merged, 80, 80, 100, 100)
    mp = merged.paragraphs[0]
    mp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    mp.paragraph_format.space_after = Pt(0)
    mr = mp.add_run("Document Change History")
    mr.bold = True
    mr.font.size = Pt(10)

    for idx, hdr_txt in enumerate(("Version", "Date", "Remarks / Reason of change")):
        c = ch_tbl.rows[1].cells[idx]
        c.width = [Inches(1.8), Inches(2.4), Inches(2.8)][idx]
        _set_cell_margins(c, 80, 80, 100, 100)
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        rh = p.add_run(hdr_txt)
        rh.bold = True
        rh.font.size = Pt(10)

    for idx, val_txt in enumerate(("1.0", release_pretty, "First Audit Release")):
        c = ch_tbl.rows[2].cells[idx]
        c.width = [Inches(1.8), Inches(2.4), Inches(2.8)][idx]
        _set_cell_margins(c, 80, 80, 100, 100)
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        rv = p.add_run(val_txt)
        rv.font.size = Pt(10)

    doc.add_page_break()

    # =========================================================================
    # PAGE 3: CONTENTS
    # =========================================================================
    _add_section_heading(doc, "Contents", size_pt=14, centered=True)
    toc_entries = [
        ("Introduction", "Section 1"),
        ("Engagement Scope", "Section 2"),
        ("Audit Methodology and Criteria / Standard referred for audit.", "Section 3"),
        ("Tools/ Software used.", "Section 4"),
        ("Risk Rating", "Section 5"),
        ("OWASP Top 10 Vulnerabilities vs Application State", "Section 6"),
        ("Graphical Representation", "Section 7"),
        ("Executive Summary", "Section 8"),
        ("Detailed Observations", "Section 9"),
        ("Overall Conclusion", "Section 10"),
    ]
    toc_tbl = doc.add_table(rows=len(toc_entries), cols=2)
    toc_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(toc_tbl, "none", "FFFFFF", "0")
    for r_i, (label, ref_lbl) in enumerate(toc_entries):
        row = toc_tbl.rows[r_i]
        c0, c1 = row.cells[0], row.cells[1]
        c0.width, c1.width = Inches(5.8), Inches(1.2)
        _set_cell_margins(c0, 35, 35, 40, 40)
        _set_cell_margins(c1, 35, 35, 40, 40)
        p0 = c0.paragraphs[0]
        p0.paragraph_format.space_after = Pt(0)
        r0 = p0.add_run(label)
        r0.font.size = Pt(10.5)
        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        p1.paragraph_format.space_after = Pt(0)
        r1 = p1.add_run(ref_lbl)
        r1.font.size = Pt(10)
        r1.font.color.rgb = RGBColor(0x47, 0x55, 0x69)

    doc.add_page_break()

    # =========================================================================
    # PAGE 4: INTRODUCTION & ENGAGEMENT SCOPE
    # =========================================================================
    _add_section_heading(doc, "Introduction")
    ip1 = doc.add_paragraph()
    ip1.add_run("The objective of this assessment is to observe potential vulnerabilities that may compromise the security of ")
    ir_b = ip1.add_run(f"{target_host} ({audit_mode_title}).")
    ir_b.bold = True
    ip1.add_run(
        " Security testing is conducted using commercial/open-source automated engines and structured verification "
        "checks to uncover any security loopholes in the application that could jeopardize its intended purpose when exposed to users."
    )

    doc.add_paragraph("The goals of penetration testing are:")
    for n, gtxt in enumerate([
        "To determine whether and how a malicious user can gain unauthorized access to assets that affect the fundamental security of the system, files, logs, and data.",
        "To confirm that applicable controls such as scope, vulnerability management, methodology, and segmentation are in place.",
    ], start=1):
        gp = doc.add_paragraph()
        gp.paragraph_format.left_indent = Inches(0.35)
        gp.paragraph_format.space_after = Pt(4)
        gp.add_run(f"{n}.  {gtxt}")

    _add_section_heading(doc, "Engagement Scope")
    scope_tbl = doc.add_table(rows=2, cols=6)
    scope_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(scope_tbl, "single", "000000", "4")
    scope_widths = [Inches(0.55), Inches(1.45), Inches(0.95), Inches(1.05), Inches(1.55), Inches(1.45)]
    scope_headers = ["S. No.", "Asset Description", "Criticality of Asset", "Testing Environment", "URL / Target", "Scope"]
    for i, htxt in enumerate(scope_headers):
        cell = scope_tbl.rows[0].cells[i]
        cell.width = scope_widths[i]
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_bg(cell, "D9D9D9")
        _set_cell_margins(cell, 70, 70, 80, 80)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(htxt)
        r.bold = True
        r.font.size = Pt(9.5)

    env_guess = "Staging / UAT" if any(k in base_url.lower() for k in ("uat", "stage", "dev", "localhost", "127.0.0.1")) else "Production / Authorized"
    scope_vals = [
        "1",
        f"{target_host} ({scan_type.upper()})",
        "HIGH",
        env_guess,
        base_url,
        "No data was changed, modified, deleted, or altered during the testing activity.",
    ]
    _prevent_row_split(scope_tbl.rows[1])
    for i, val in enumerate(scope_vals):
        cell = scope_tbl.rows[1].cells[i]
        cell.width = scope_widths[i]
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_margins(cell, 80, 80, 80, 80)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        if i == 2:
            r = p.add_run(val)
            r.bold = True
            r.font.color.rgb = RGBColor(0xFF, 0x00, 0x00)
            r.font.size = Pt(10)
        elif i == 4:
            _add_hyperlink(p, val, val)
        else:
            r = p.add_run(val)
            r.font.size = Pt(9.5)

    doc.add_page_break()

    # =========================================================================
    # PAGES 5-7: AUDIT METHODOLOGY & CRITERIA
    # =========================================================================
    _add_section_heading(doc, "Audit Methodology and Criteria / Standard referred for audit.")
    doc.add_paragraph(
        "Applications present a potentially exploitable attack surface if misconfigured or unpatched. TriGuard-Sec applies "
        "a structured security testing methodology aligned with NIST, OWASP Top 10 / API Top 10 / MASVS, and CERT-In VAPT "
        "frameworks to help safeguard confidentiality, integrity, and availability of your systems and data."
    )
    doc.add_paragraph(
        f"Our methodology evaluates target workflows, exposed endpoints, platform configurations, binaries, and host servers "
        f"using {box_label} automated assessment techniques organized into five core phases:"
    )
    for phase in ("Information Gathering", "Planning & Analysis", "Vulnerability Detection", "Penetration Testing", "Reporting"):
        bp = doc.add_paragraph(style="List Bullet")
        bp.paragraph_format.space_after = Pt(2)
        bp.add_run(phase)

    chev_png = _ensure_methodology_diagram()
    if chev_png and chev_png.exists():
        cp_img = doc.add_paragraph()
        cp_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cp_img.paragraph_format.space_before = Pt(6)
        cp_img.paragraph_format.space_after = Pt(10)
        cp_img.add_run().add_picture(str(chev_png), width=Inches(6.6))

    sub_sections = [
        ("1 Information Gathering", [
            "The first phase focuses on collecting architecture and attack-surface details about the target asset: exposed TCP ports, HTTP methods, TLS/SSL ciphers and certificate posture, directory/admin paths, JavaScript endpoints, API routes, or mobile/desktop manifest metadata."
        ]),
        ("2 Planning & Analysis", [
            "Helps plan and prioritize security checks applicable to the target technology stack, endpoint inventory, authentication mode, OpenAPI/Postman specifications, and binary platform before active scanning."
        ]),
        ("3 Vulnerability Detection", [
            "Executes automated detection scenarios one by one to identify security loopholes, known CVEs, misconfigurations, missing security headers, weak ciphers, hardcoded masked secrets, and insecure manifest/PE compiler flags."
        ]),
        ("4 Penetration Testing", [
            "Evaluates application defenses across Configuration & Deployment Management, Identity Management, Authentication & Authorization (BOLA/IDOR), Session Management, Input Validation & XSS/SQLi, Error Trapping, Cryptographic Transmission, and Client-Side Validations."
        ]),
        ("5 Reporting", [
            "Consolidates verified observations after false-positive filtering (e.g., wildcard HTTP 403/soft-404 suppression) into CVSS/CWE-classified findings with Impact, Remediation, References, and visual evidence for closure verification."
        ]),
    ]
    for stitle, pars in sub_sections:
        sh = doc.add_paragraph()
        sh.paragraph_format.space_before = Pt(8)
        sh.paragraph_format.space_after = Pt(3)
        sh.paragraph_format.keep_with_next = True
        sr = sh.add_run(stitle)
        sr.bold = True
        sr.font.size = Pt(11)
        for text in pars:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(4)
            p.add_run(text)

    doc.add_page_break()

    # =========================================================================
    # PAGE 8: TOOLS / SOFTWARE USED
    # =========================================================================
    _add_section_heading(doc, "Tools/ Software used.")
    tool_catalog: list[tuple[str, str, str]] = []
    if scan_type == "api":
        tool_catalog = [
            ("TriGuard-Sec API / Postman Engine", "Built-in", "Open Source"),
            ("OWASP OFFAT & Schemathesis", "Active", "Open Source"),
            ("Nuclei (API / Exposure Templates)", "v3.x", "Open Source"),
        ]
    elif scan_type == "mobile":
        tool_catalog = [
            ("MobSFScan (Static Code SAST)", "Built-in", "Open Source"),
            ("Androguard / Info.plist Analyzer", "Built-in", "Open Source"),
            ("APKLeaks & Secret Scanner", "Built-in", "Open Source"),
            ("JADX Decompiler / Ostorlab (Optional)", "Latest", "Open Source"),
        ]
    elif scan_type == "thickclient":
        tool_catalog = [
            ("Winchecksec / pefile / LIEF", "Latest", "Open Source"),
            ("Authenticode / signify Signature Audit", "Built-in", "Open Source"),
            ("Mandiant capa & FLOSS", "Latest", "Open Source"),
            ("YARA Rules & Secrets Extractor", "Built-in", "Open Source"),
        ]
    else:
        tool_catalog = [
            ("Nmap (-sV, http-methods, ssl-enum-ciphers)", "7.9x", "Open Source"),
            ("ffuf & Katana (Scoped Web Crawler)", "Latest", "Open Source"),
            ("OWASP ZAP (Spider + Active/Passive)", "2.1x", "Open Source"),
            ("Nuclei & Wapiti3", "Latest", "Open Source"),
            ("Dalfox / Arjun / Gitleaks / Semgrep / Trivy", "Latest", "Open Source"),
        ]
        if data.get("burp"):
            tool_catalog.insert(0, ("Burp Suite (Imported / Proxy)", "Pro / Proxy", "Licensed"))

    tools_tbl = doc.add_table(rows=len(tool_catalog) + 1, cols=4)
    tools_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tools_tbl, "single", "000000", "4")
    t_widths = [Inches(0.8), Inches(2.8), Inches(1.8), Inches(1.6)]
    for i, htxt in enumerate(("S. No", "Name of Tool/Software used", "Version of the tool /Software used", "Open Source/Licensed")):
        c = tools_tbl.rows[0].cells[i]
        c.width = t_widths[i]
        _set_cell_margins(c, 80, 80, 90, 90)
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(htxt)
        r.bold = True
        r.font.size = Pt(10)

    for idx, (tname, tver, tlic) in enumerate(tool_catalog, start=1):
        row = tools_tbl.rows[idx]
        _prevent_row_split(row)
        for ci, val in enumerate((str(idx), tname, tver, tlic)):
            c = row.cells[ci]
            c.width = t_widths[ci]
            _set_cell_margins(c, 70, 70, 90, 90)
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(0)
            p.add_run(val).font.size = Pt(10)

    doc.add_page_break()

    # =========================================================================
    # PAGE 9: RISK RATING
    # =========================================================================
    _add_section_heading(doc, "Risk Rating", color_rgb=RGBColor(0xC0, 0x00, 0x00))
    risk_defs = [
        ("CRITICAL", "Critical", "An attacker can directly execute arbitrary code, completely compromise sensitive data or administrative accounts without authentication, leading to full system compromise."),
        ("HIGH",     "High",     "An attacker can fully compromise the confidentiality, integrity, or availability of a target system without specialized access, very likely allowing lateral movement and privilege escalation."),
        ("MEDIUM",   "Medium",   "An attacker can partially compromise the confidentiality, integrity, or availability of a target system. Specialized access, user interaction, or chaining with other weaknesses may be required."),
        ("LOW",      "Low",      "An attacker can limitedly compromise the confidentiality, integrity, or availability of a target system. Defense-in-depth hardening is recommended."),
        ("INFO",     "Info",     "An informational observation or best-practice notice with minimal direct exploitability that can still indicate hardening opportunities."),
    ]
    rr_tbl = doc.add_table(rows=len(risk_defs) + 1, cols=3)
    rr_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(rr_tbl, "none", "FFFFFF", "0")
    rr_widths = [Inches(1.1), Inches(0.95), Inches(4.95)]
    for i, htxt in enumerate(("Severity", "Icon", "Description")):
        c = rr_tbl.rows[0].cells[i]
        c.width = rr_widths[i]
        _set_cell_margins(c, 70, 100, 70, 70)
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        rh = p.add_run(htxt)
        rh.bold = True
        rh.font.size = Pt(12)
        rh.font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)

    for idx, (skey, slbl, sdesc) in enumerate(risk_defs, start=1):
        row = rr_tbl.rows[idx]
        _prevent_row_split(row)
        c0, c1, c2 = row.cells[0], row.cells[1], row.cells[2]
        c0.width, c1.width, c2.width = rr_widths
        c0.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        c1.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        c2.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_margins(c0, 90, 90, 60, 60)
        _set_cell_margins(c1, 60, 60, 60, 60)
        _set_cell_margins(c2, 90, 90, 60, 60)

        p0 = c0.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p0.paragraph_format.space_after = Pt(0)
        r0 = p0.add_run(slbl)
        r0.bold = True
        r0.font.size = Pt(10.5)

        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p1.paragraph_format.space_after = Pt(0)
        icon_p = _ensure_risk_icon(skey)
        if icon_p.exists():
            p1.add_run().add_picture(str(icon_p), width=Inches(0.46))

        p2 = c2.paragraphs[0]
        p2.paragraph_format.space_after = Pt(0)
        p2.add_run(sdesc).font.size = Pt(9.5)

    doc.add_page_break()

    # =========================================================================
    # PAGE 10: OWASP TOP 10 VULNERABILITIES VS APPLICATION STATE
    # =========================================================================
    _add_section_heading(doc, "OWASP Top 10 Vulnerabilities vs Application State", color_rgb=RGBColor(0xC0, 0x00, 0x00), size_pt=16)
    op = doc.add_paragraph()
    op.add_run("Open Web Applications Security Project (OWASP) has categorized the top vulnerabilities observed in modern applications. ")
    op.add_run("The table below summarizes how ")
    ob = op.add_run(target_host)
    ob.bold = True
    op.add_run(" stacks up against the OWASP Top 10 (2025) categories based on automated assessment results.")

    owasp_states = _compute_owasp_states(unified)
    ow_tbl = doc.add_table(rows=len(owasp_states) + 1, cols=3)
    ow_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(ow_tbl, "single", "000000", "4")
    ow_widths = [Inches(0.75), Inches(3.85), Inches(2.0)]
    for i, htxt in enumerate(("#", "OWASP Top 10 2025 Vulnerabilities", "Application Status")):
        c = ow_tbl.rows[0].cells[i]
        c.width = ow_widths[i]
        c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_bg(c, "002060")
        _set_cell_margins(c, 110, 110, 90, 90)
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(htxt)
        r.bold = True
        r.font.size = Pt(10)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    for idx, (num, cname, is_unsafe) in enumerate(owasp_states, start=1):
        row = ow_tbl.rows[idx]
        _prevent_row_split(row)
        c0, c1, c2 = row.cells[0], row.cells[1], row.cells[2]
        c0.width, c1.width, c2.width = ow_widths
        c0.vertical_alignment = c1.vertical_alignment = c2.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_margins(c0, 80, 80, 80, 80)
        _set_cell_margins(c1, 80, 80, 80, 80)
        _set_cell_margins(c2, 80, 80, 80, 80)

        p0 = c0.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p0.paragraph_format.space_after = Pt(0)
        p0.add_run(str(num)).font.size = Pt(10)

        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p1.paragraph_format.space_after = Pt(0)
        p1.add_run(cname).font.size = Pt(10)

        p2 = c2.paragraphs[0]
        p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p2.paragraph_format.space_after = Pt(0)
        rs = p2.add_run("Unsafe" if is_unsafe else "Safe")
        rs.font.size = Pt(10)
        if is_unsafe:
            rs.bold = True
            rs.font.color.rgb = RGBColor(0xFF, 0x00, 0x00)

    doc.add_page_break()

    # =========================================================================
    # PAGE 11: GRAPHICAL REPRESENTATION
    # =========================================================================
    _add_section_heading(doc, "Graphical Representation")
    gp = doc.add_paragraph()
    gp.add_run("The following chart summarizes the dispersion of vulnerabilities identified in ")
    gb = gp.add_run(target_host)
    gb.bold = True
    gp.add_run(" across risk severity levels:")

    temp_files: list[Path] = []
    try:
        chart_png = Path(tempfile.gettempdir()) / f"triguard_chart_{report_dir.name}.png"
        temp_files.append(chart_png)
        if _render_dispersion_chart(counts, chart_png):
            cp = doc.add_paragraph()
            cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            cp.paragraph_format.space_before = Pt(12)
            cp.add_run().add_picture(str(chart_png), width=Inches(6.2))
        else:
            doc.add_paragraph(
                f"Risk Counts — Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, "
                f"Medium: {counts['MEDIUM']}, Low: {counts['LOW']}, Info: {counts['INFO']}"
            )

        doc.add_page_break()

        # =====================================================================
        # PAGES 12-13: EXECUTIVE SUMMARY
        # =====================================================================
        _add_section_heading(doc, "Executive Summary")
        es_widths = [Inches(0.48), Inches(1.32), Inches(1.25), Inches(0.80), Inches(0.82), Inches(1.28), Inches(1.05)]
        es_headers = [
            "S.No",
            "Affected Asset\n(IP/URL/App)",
            "Observation /\nTitle",
            "CVE /\nCWE",
            "Severity",
            "Recommendation",
            "Solution\nReference",
        ]
        es_tbl = doc.add_table(rows=max(len(unified), 1) + 1, cols=7)
        es_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders(es_tbl, "single", "000000", "4")
        _repeat_header_row(es_tbl.rows[0])
        _prevent_row_split(es_tbl.rows[0])

        for i, htxt in enumerate(es_headers):
            c = es_tbl.rows[0].cells[i]
            c.width = es_widths[i]
            c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            _set_cell_bg(c, "D9D9D9")
            _set_cell_margins(c, 70, 70, 60, 60)
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(htxt)
            r.bold = True
            r.font.size = Pt(8.5)

        if not unified:
            row = es_tbl.rows[1]
            c = row.cells[0].merge(row.cells[6])
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.add_run("No vulnerabilities flagged in this scan.").font.size = Pt(9.5)
        else:
            for idx, u in enumerate(unified, start=1):
                row = es_tbl.rows[idx]
                _prevent_row_split(row)
                sv = str(u.get("severity", "INFO")).upper()
                sev_meta = SEV_COLORS.get(sv, SEV_COLORS["INFO"])
                cwe_cve = ", ".join(u["cve_ids"][:2]) if u.get("cve_ids") else str(u.get("cwe_id", "NA"))
                ref_url = (u.get("references") or [{}])[0].get("url", "")
                locs_list = u.get("locations") or [str(u.get("location", target_host))]
                summary_loc = "\n".join(locs_list[:3]) + (f"\n(+{len(locs_list) - 3} more)" if len(locs_list) > 3 else "")
                vals = [
                    str(idx),
                    summary_loc,
                    str(u.get("title", "-"))[:140],
                    cwe_cve,
                    sev_meta["label"],
                    str(u.get("mitigation", "-"))[:180],
                    ref_url,
                ]
                for ci, v in enumerate(vals):
                    c = row.cells[ci]
                    c.width = es_widths[ci]
                    c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                    _set_cell_margins(c, 65, 65, 55, 55)
                    p = c.paragraphs[0]
                    p.paragraph_format.space_after = Pt(0)
                    if ci in (0, 3, 4):
                        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    if ci == 0:
                        _add_internal_hyperlink(p, f"obs_{idx}", v, font_size=9, bold=True)
                    elif ci == 4:
                        _set_cell_bg(c, sev_meta["hex"])
                        rs = p.add_run(v)
                        rs.bold = True
                        rs.font.size = Pt(8.5)
                        if sev_meta["text_hex"] == "FFFFFF":
                            rs.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                    elif ci == 6 and v:
                        _add_hyperlink(p, v, v[:45] + ("..." if len(v) > 45 else ""))
                    else:
                        rv = p.add_run(v or "-")
                        rv.font.size = Pt(8.5)

        doc.add_page_break()

        # =====================================================================
        # PAGES 14-21: DETAILED OBSERVATIONS
        # =====================================================================
        _add_section_heading(doc, "Detailed Observations")
        if not unified:
            doc.add_paragraph("No detailed security observations were triggered during this scan.")

        ev_card_budget = 12  # cap synthetic Chrome renders for speed on massive scans
        for idx, u in enumerate(unified, start=1):
            sv = str(u.get("severity", "INFO")).upper()
            sev_meta = SEV_COLORS.get(sv, SEV_COLORS["INFO"])
            locs_list = u.get("locations") or [str(u.get("location", target_host))]
            loc = "\n".join(locs_list)
            cwe_str = str(u.get("cwe_id", "NA"))
            if u.get("cve_ids"):
                cwe_str = ", ".join(u["cve_ids"])
            ref_url = (u.get("references") or [{}])[0].get("url", "")

            det_tbl = doc.add_table(rows=11, cols=2)
            det_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
            _set_table_borders(det_tbl, "single", "000000", "4")

            rows_spec = [
                ("S.No", str(idx)),
                ("Affected Asset (IP/URL /Application etc.)", loc),
                ("Observation / Vulnerability title", str(u.get("title", "-"))),
                ("Detailed Observation /Vulnerable point", str(u.get("description", "-"))),
                ("Security Impact", str(u.get("impact", "-"))),
                ("CVE/CWE", cwe_str or "NA"),
                ("Severity", sev_meta["label"]),
                ("Recommendation", str(u.get("mitigation", "-"))),
                ("Reference", ref_url or "-"),
                ("New or Repeat Observation", "New"),
                ("References to evidence / Proof of Concept", "__EVIDENCE__"),
            ]

            for ri, (lbl, val) in enumerate(rows_spec):
                row = det_tbl.rows[ri]
                _prevent_row_split(row)
                c0, c1 = row.cells[0], row.cells[1]
                c0.width, c1.width = Inches(1.9), Inches(5.1)
                _set_cell_margins(c0, 65, 65, 85, 85)
                _set_cell_margins(c1, 65, 65, 85, 85)

                p0 = c0.paragraphs[0]
                p0.paragraph_format.space_after = Pt(0)
                r0 = p0.add_run(lbl)
                r0.bold = True
                r0.font.size = Pt(9.5)

                p1 = c1.paragraphs[0]
                p1.paragraph_format.space_after = Pt(0)
                if ri == 0:
                    _add_bookmark(p1, f"obs_{idx}", idx, val, font_size=9.5, bold=True)
                elif ri == 1:
                    for li, single_loc in enumerate(locs_list):
                        lp = p1 if li == 0 else c1.add_paragraph()
                        lp.paragraph_format.space_after = Pt(2)
                        _add_hyperlink(lp, single_loc, single_loc)
                elif ri == 6:
                    r_sv = p1.add_run(val)
                    r_sv.bold = True
                    r_sv.font.size = Pt(9.5)
                    r_sv.font.color.rgb = sev_meta["rgb"]
                elif ri == 8 and val.startswith(("http://", "https://")):
                    _add_hyperlink(p1, val, val)
                elif ri == 10:
                    shot_path = _match_screenshot_for_finding(report_dir, data, u)
                    if not shot_path and ev_card_budget > 0:
                        cand = Path(tempfile.gettempdir()) / f"triguard_ev_{report_dir.name}_{idx}.png"
                        if _render_evidence_card_png(idx, u, cand):
                            temp_files.append(cand)
                            shot_path = cand
                            ev_card_budget -= 1
                    if shot_path and shot_path.exists():
                        p1.add_run().add_picture(str(shot_path), width=Inches(4.7))
                        cap_p = c1.add_paragraph()
                        cap_p.paragraph_format.space_before = Pt(4)
                        cap_p.paragraph_format.space_after = Pt(0)
                        cap_p.add_run(f"Fig {idx}: {u.get('title', 'Observation Evidence')} ({u.get('tool', 'TriGuard-Sec')}).").font.size = Pt(9)
                    else:
                        p1.add_run(f"Fig {idx}: Automated finding detected by {u.get('tool', 'TriGuard-Sec')} on {loc}.").font.size = Pt(9)
                else:
                    p1.add_run(val).font.size = Pt(9.5)

            doc.add_paragraph("")

        doc.add_page_break()

        # =====================================================================
        # PAGE 22: OVERALL CONCLUSION
        # =========================================================================
        _add_section_heading(doc, "Overall Conclusion")

        cp1 = doc.add_paragraph()
        cb1 = cp1.add_run(f"{target_host}")
        cb1.bold = True
        cp1.add_run(f" {audit_mode_title.lower()} assessment was completed on ")
        cb2 = cp1.add_run(release_dash)
        cb2.bold = True
        cp1.add_run(" and during this process the TriGuard-Sec Security Testing Team identified ")

        sev_parts = [
            (f"{counts['CRITICAL']:02d} Critical", SEV_COLORS["CRITICAL"]["rgb"]),
            (f"{counts['HIGH']:02d} High",         SEV_COLORS["HIGH"]["rgb"]),
            (f"{counts['MEDIUM']:02d} Medium",     SEV_COLORS["MEDIUM"]["rgb"]),
            (f"{counts['LOW']:02d} Low",           SEV_COLORS["LOW"]["rgb"]),
            (f"{counts['INFO']:02d} Info",         SEV_COLORS["INFO"]["rgb"]),
        ]
        for s_i, (stxt, srgb) in enumerate(sev_parts):
            if s_i > 0:
                cp1.add_run(", ")
            sr = cp1.add_run(stxt)
            sr.bold = True
            sr.font.color.rgb = srgb
        cp1.add_run(" severity vulnerabilities among the total ")
        ctot = cp1.add_run(f"{len(unified):02d}")
        ctot.bold = True
        cp1.add_run(" vulnerabilities.")

        doc.add_paragraph(
            "This analytical report reflects the application posture, configurations, and known CVEs as of the date of testing. "
            "We recommend implementing all suggested remediations across the reported observations to strengthen overall application security."
        )

        overall_lvl = (
            "Critical" if counts["CRITICAL"] > 0
            else ("High" if counts["HIGH"] > 0
                  else ("Medium" if counts["MEDIUM"] > 0
                        else ("Low" if counts["LOW"] > 0 else "Informational")))
        )
        overall_rgb = SEV_COLORS.get(overall_lvl.upper(), SEV_COLORS["INFO"])["rgb"]
        op2 = doc.add_paragraph()
        op2.add_run("The overall risk rating identified in this assessment is ")
        or_run = op2.add_run(f'"{overall_lvl}"')
        or_run.bold = True
        or_run.font.color.rgb = overall_rgb
        op2.add_run(" based on the observed security controls and findings across the scoped asset.")

        mr_hdr = doc.add_paragraph()
        mr_r = mr_hdr.add_run("To mitigate these risks:")
        mr_r.bold = True

        seen_recs: list[str] = []
        for u in unified:
            rec = str(u.get("mitigation", "")).strip()
            if rec and rec not in seen_recs:
                seen_recs.append(rec)
            if len(seen_recs) >= 6:
                break
        if not seen_recs:
            seen_recs = ["Maintain current secure configurations, regular dependency patching, and periodic re-assessments."]
        for rec in seen_recs:
            bp = doc.add_paragraph(style="List Bullet")
            bp.paragraph_format.space_after = Pt(2)
            bp.add_run(rec).font.size = Pt(10)

        doc.add_paragraph("")
        fp_close = doc.add_paragraph()
        fp_close.add_run("        As a result of the assessment, ")
        fp_close.add_run(f"{target_host}").bold = True
        fp_close.add_run(" falls under an overall ")
        fc_lvl = fp_close.add_run(f'"{overall_lvl}"')
        fc_lvl.bold = True
        fc_lvl.font.color.rgb = overall_rgb
        fp_close.add_run(
            " risk posture. Remediation priority should follow the severity order—Critical and High risks closed first, "
            "followed by Medium, Low, and Informational observations. A confirmatory re-assessment is recommended once "
            "all patches and configuration updates are deployed."
        )

        doc.add_paragraph("")
        end_p = doc.add_paragraph()
        end_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        er = end_p.add_run("----------------------------------------End of Document----------------------------------------")
        er.font.color.rgb = RGBColor(0xC0, 0x00, 0x00)
        er.font.size = Pt(10.5)

        out_path = report_dir / "14_CERT_IN_Security_Audit_Report.docx"
        doc.save(out_path)
        return out_path.name
    finally:
        for tf in temp_files:
            tf.unlink(missing_ok=True)
