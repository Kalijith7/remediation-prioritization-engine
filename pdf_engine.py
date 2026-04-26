"""
pdf_engine.py
Generates professional PDF reports using ReportLab.
"""

import io
import datetime
import html
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.colors import HexColor
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                Table, TableStyle, HRFlowable)
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_CENTER, TA_LEFT


def generate_pdf(cve_id, plain_summary, soc_analysis, patch_guide,
                 priority, cvss, epss, asset_name, os_env,
                 exposure, criticality, reasons) -> bytes:

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            leftMargin=18*mm, rightMargin=18*mm,
                            topMargin=18*mm, bottomMargin=18*mm)

    # Colors
    bg       = HexColor("#080c14")
    surface  = HexColor("#0d1422")
    border   = HexColor("#1a2744")
    blue     = HexColor("#3b82f6")
    light    = HexColor("#e2e8f0")
    muted    = HexColor("#64748b")
    dimmed   = HexColor("#334155")
    red      = HexColor("#f87171")
    orange   = HexColor("#fb923c")
    yellow   = HexColor("#fbbf24")
    green    = HexColor("#4ade80")

    priority_color = {"Critical": red, "High": orange,
                      "Medium": yellow, "Low": green}.get(priority, blue)

    # Styles
    def S(name, **kw):
        base = ParagraphStyle(name, fontName="Helvetica",
                              textColor=light, fontSize=10,
                              leading=15, spaceAfter=4)
        for k, v in kw.items():
            setattr(base, k, v)
        return base

    title_s  = S("t",  fontName="Helvetica-Bold", fontSize=18, textColor=blue, spaceAfter=2)
    sub_s    = S("s",  fontSize=9,  textColor=muted, spaceAfter=10)
    head_s   = S("h",  fontName="Helvetica-Bold", fontSize=11, textColor=blue,
                 spaceBefore=14, spaceAfter=4)
    body_s   = S("b",  fontSize=10, textColor=light, leading=16, spaceAfter=4)
    mono_s   = S("m",  fontName="Courier", fontSize=9, textColor=HexColor("#94a3b8"),
                 leading=13, spaceAfter=2)
    foot_s   = S("f",  fontSize=8,  textColor=dimmed, alignment=TA_CENTER)
    green_s  = S("g",  fontSize=11, textColor=green, leading=18, spaceAfter=6)

    story = []

    # ── Header ──
    story.append(Paragraph("🛡️ ExposureAI — Security Risk Report", title_s))
    story.append(Paragraph(
        html.escape(f"CVE: {cve_id}  |  Asset: {asset_name}  |  "
        f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M UTC')}"),
        sub_s))
    story.append(HRFlowable(width="100%", thickness=1, color=blue))
    story.append(Spacer(1, 8))

    # ── Summary table ──
    table_data = [
        ["CVE ID",    html.escape(cve_id),        "Asset",       html.escape(asset_name)],
        ["CVSS",      str(cvss),                  "OS/Env",      html.escape(os_env)],
        ["EPSS",      f"{epss:.1%}",              "Exposure",    html.escape(exposure)],
        ["Priority",  priority,                   "Criticality", html.escape(criticality)],
    ]
    tbl = Table(table_data, colWidths=[32*mm, 48*mm, 32*mm, 52*mm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,-1), surface),
        ("TEXTCOLOR",     (0,0),(-1,-1), light),
        ("FONTNAME",      (0,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",      (0,0),(-1,-1), 9),
        ("FONTNAME",      (0,0),(0,-1),  "Helvetica-Bold"),
        ("FONTNAME",      (2,0),(2,-1),  "Helvetica-Bold"),
        ("TEXTCOLOR",     (0,0),(0,-1),  blue),
        ("TEXTCOLOR",     (2,0),(2,-1),  blue),
        ("TEXTCOLOR",     (1,3),(1,3),   priority_color),
        ("FONTNAME",      (1,3),(1,3),   "Helvetica-Bold"),
        ("FONTSIZE",      (1,3),(1,3),   11),
        ("GRID",          (0,0),(-1,-1), 0.5, border),
        ("ROWBACKGROUNDS",(0,0),(-1,-1), [surface, HexColor("#0a0f1e")]),
        ("PADDING",       (0,0),(-1,-1), 6),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 6))

    # Priority reasons
    if reasons:
        escaped_reasons = [html.escape(r) for r in reasons]
        story.append(Paragraph("Risk factors: " + " | ".join(escaped_reasons), mono_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=border))

    # ── Plain English ──
    story.append(Paragraph("PLAIN ENGLISH SUMMARY", head_s))
    story.append(Paragraph(html.escape(plain_summary), green_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=border))

    # ── SOC Analysis ──
    story.append(Paragraph("SOC RISK ANALYSIS", head_s))
    for line in soc_analysis.split("\n"):
        line = line.strip()
        if not line:
            story.append(Spacer(1, 4))
        elif line.startswith("##"):
            story.append(Paragraph(html.escape(line.replace("##","").strip()), head_s))
        elif line.startswith("```") or line.startswith("    "):
            story.append(Paragraph(html.escape(line), mono_s))
        else:
            story.append(Paragraph(html.escape(line), body_s))

    story.append(HRFlowable(width="100%", thickness=0.5, color=border))

    # ── Patch Guidance ──
    story.append(Paragraph("PATCH GUIDANCE", head_s))
    for line in patch_guide.split("\n"):
        line = line.strip()
        if not line:
            story.append(Spacer(1, 3))
        elif line.startswith("##"):
            story.append(Paragraph(html.escape(line.replace("##","").strip()), head_s))
        elif line.startswith("```") or line.startswith("    ") or line.startswith("$"):
            story.append(Paragraph(html.escape(line), mono_s))
        else:
            story.append(Paragraph(html.escape(line), body_s))

    story.append(HRFlowable(width="100%", thickness=0.5, color=border))

    # ── Compliance ──
    story.append(Paragraph("COMPLIANCE MAPPING", head_s))
    comp_data = [
        ["RBI CSF",         "Patch Critical (internet-facing): 7 days"],
        ["NIST CSF 2.0",    "ID.RA-1 · RS.MI-3 · DE.CM-8"],
        ["ISO 27001:2022",  "A.12.6.1 · A.16.1.1 · A.12.1.2"],
    ]
    ct = Table(comp_data, colWidths=[40*mm, 124*mm])
    ct.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,-1), surface),
        ("TEXTCOLOR",     (0,0),(0,-1),  blue),
        ("TEXTCOLOR",     (1,0),(-1,-1), light),
        ("FONTNAME",      (0,0),(0,-1),  "Helvetica-Bold"),
        ("FONTNAME",      (1,0),(-1,-1), "Helvetica"),
        ("FONTSIZE",      (0,0),(-1,-1), 9),
        ("GRID",          (0,0),(-1,-1), 0.5, border),
        ("PADDING",       (0,0),(-1,-1), 6),
    ]))
    story.append(ct)

    # ── Footer ──
    story.append(Spacer(1, 12))
    story.append(HRFlowable(width="100%", thickness=0.5, color=border))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "ExposureAI v2 — Open Source Vulnerability Intelligence  "
        "Sources: NVD · EPSS · CISA KEV · OSV.dev · GreyNoise",
        foot_s))

    doc.build(story)
    return buf.getvalue()
