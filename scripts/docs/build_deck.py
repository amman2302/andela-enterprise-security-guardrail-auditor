"""Generate docs/ARCHITECTURE.pptx (11 slides) with python-pptx.

Run: python scripts/docs/build_deck.py   (needs the `docs` extra: python-pptx)
Shapes are native PowerPoint objects, so every box and arrow stays editable.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

OUT = Path(__file__).resolve().parents[2] / "docs" / "ARCHITECTURE.pptx"

# Palette: deep navy dominates, teal = trusted core, amber = risk accent.
NAVY = RGBColor(0x0F, 0x1E, 0x3C)
NAVY_2 = RGBColor(0x1C, 0x2F, 0x57)
TEAL = RGBColor(0x0E, 0x9F, 0x9A)
TEAL_LIGHT = RGBColor(0xD7, 0xF2, 0xF0)
AMBER = RGBColor(0xF2, 0xA9, 0x00)
AMBER_LIGHT = RGBColor(0xFD, 0xF0, 0xCC)
SLATE = RGBColor(0x47, 0x55, 0x69)
MIST = RGBColor(0xEE, 0xF2, 0xF7)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x1E, 0x29, 0x3B)
LAVENDER = RGBColor(0xE6, 0xE1, 0xF5)
SKY = RGBColor(0xDC, 0xE8, 0xFA)

HEAD = "Cambria"
BODY = "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
TOTAL = 12


def _fill(shape, color: RGBColor | None, line: RGBColor | None = None) -> None:
    if color is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = color
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = Pt(1.25)


def text(
    slide,
    s,
    x,
    y,
    w,
    h,
    size=16,
    color=INK,
    bold=False,
    font=BODY,
    align=PP_ALIGN.LEFT,
    anchor=MSO_ANCHOR.TOP,
    italic=False,
):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    lines = s if isinstance(s, list) else [s]
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        r = p.add_run()
        r.text = line
        r.font.size, r.font.bold, r.font.italic = Pt(size), bold, italic
        r.font.name, r.font.color.rgb = font, color
    return tb


def bullets(slide, items, x, y, w, h, size=15, color=INK):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        pPr = p._p.get_or_add_pPr()
        pPr.set("marL", str(Emu(Inches(0.22))))
        pPr.set("indent", str(-Emu(Inches(0.22))))
        bu = pPr.makeelement(qn("a:buChar"), {"char": "•"})
        pPr.append(bu)
        p.space_after = Pt(6)
        r = p.add_run()
        r.text = item
        r.font.size, r.font.name, r.font.color.rgb = Pt(size), BODY, color
    return tb


def card(slide, x, y, w, h, fill=WHITE, line=None, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    _fill(s, fill, line)
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = 0.08
    s.shadow.inherit = False
    return s


def box(
    slide,
    label,
    x,
    y,
    w,
    h,
    fill,
    color=INK,
    size=13,
    bold=False,
    line=None,
    shape=MSO_SHAPE.ROUNDED_RECTANGLE,
):
    s = card(slide, x, y, w, h, fill, line, shape)
    tf = s.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.08)
    for i, line_text in enumerate(label.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = line_text
        r.font.size = Pt(size if i == 0 else size - 2)
        r.font.bold = bold if i == 0 else False
        r.font.name, r.font.color.rgb = BODY, color
    return s


def arrow(slide, x1, y1, x2, y2, color=SLATE, dashed=False):
    c = slide.shapes.add_connector(
        MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2)
    )
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    if dashed:
        ln.append(ln.makeelement(qn("a:prstDash"), {"val": "dash"}))
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"}))
    return c


def badge(slide, n, x, y, fill=TEAL, color=WHITE, d=0.5):
    s = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(d), Inches(d))
    _fill(s, fill)
    tf = s.text_frame
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = str(n)
    r.font.size, r.font.bold, r.font.name, r.font.color.rgb = Pt(14), True, BODY, color
    return s


def content_slide(title, kicker, n, notes):
    slide = prs.slides.add_slide(BLANK)
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = WHITE
    text(slide, kicker.upper(), 0.6, 0.45, 9, 0.3, size=12, color=TEAL, bold=True)
    text(slide, title, 0.6, 0.75, 12.1, 0.8, size=34, color=NAVY, bold=True, font=HEAD)
    text(
        slide,
        f"IaC Security Auditor  |  {n} / {TOTAL}",
        9.2,
        7.0,
        3.55,
        0.3,
        size=10,
        color=SLATE,
        align=PP_ALIGN.RIGHT,
    )
    slide.notes_slide.notes_text_frame.text = notes
    return slide


def dark_slide(notes):
    slide = prs.slides.add_slide(BLANK)
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = NAVY
    slide.notes_slide.notes_text_frame.text = notes
    return slide


# 1. Title ---------------------------------------------------------------
s = dark_slide(
    "Introduce the auditor: offline IaC security analysis, API-first, built on a hexagonal core. "
    "This deck covers the architecture and scaffold only; business logic follows."
)
hexs = s.shapes.add_shape(MSO_SHAPE.HEXAGON, Inches(8.9), Inches(1.6), Inches(3.6), Inches(3.1))
_fill(hexs, NAVY_2, TEAL)
hexs.line.width = Pt(3)
inner = s.shapes.add_shape(MSO_SHAPE.HEXAGON, Inches(9.75), Inches(2.33), Inches(1.9), Inches(1.64))
_fill(inner, TEAL)
text(
    s,
    "core",
    9.75,
    2.33,
    1.9,
    1.64,
    size=20,
    color=WHITE,
    bold=True,
    align=PP_ALIGN.CENTER,
    anchor=MSO_ANCHOR.MIDDLE,
)
text(s, "SOLUTION ARCHITECTURE", 0.8, 1.7, 7.5, 0.4, size=14, color=AMBER, bold=True)
text(s, "IaC Security Auditor", 0.8, 2.15, 8, 1.0, size=48, color=WHITE, bold=True, font=HEAD)
text(
    s,
    "Offline Terraform and CloudFormation scanning against a policy-as-code baseline, "
    "with explainable risk scores, a versioned REST API and a dashboard.",
    0.8,
    3.35,
    7.6,
    1.2,
    size=18,
    color=RGBColor(0xC9, 0xD6, 0xEA),
)
text(
    s,
    "Architecture and hardening v0.9  |  12 December 2026",
    0.8,
    6.4,
    7,
    0.4,
    size=13,
    color=RGBColor(0x9F, 0xB3, 0xD1),
)

# 2. Problem -------------------------------------------------------------
s = content_slide(
    "Misconfigurations ship because checks come too late",
    "The problem",
    2,
    "Three pain points drive the design: late detection, inconsistent checks across clouds, "
    "and risk numbers nobody can explain.",
)
probs = [
    (
        "Found in production",
        "Public buckets and open SSH are caught by audits after deployment, "
        "when fixes are slow and expensive.",
    ),
    (
        "Inconsistent checks",
        "Each team and cloud uses different tools and rules, so the "
        "same control is checked differently, or not at all.",
    ),
    (
        "Opaque risk",
        "Scores without a breakdown do not tell engineers what to fix first, so they get ignored.",
    ),
]
for i, (h, b) in enumerate(probs):
    x = 0.6 + i * 4.1
    card(s, x, 2.0, 3.8, 3.9, MIST)
    badge(s, "!", x + 0.35, 2.35, AMBER, NAVY, 0.6)
    text(s, h, x + 0.35, 3.15, 3.2, 0.5, size=20, color=NAVY, bold=True, font=HEAD)
    text(s, b, x + 0.35, 3.75, 3.15, 1.9, size=15, color=SLATE)
text(
    s,
    "Goal: shift checks left, onto the laptop and into CI, without needing cloud credentials.",
    0.6,
    6.25,
    12,
    0.4,
    size=16,
    color=TEAL,
    bold=True,
    italic=True,
)

# 3. Solution ------------------------------------------------------------
s = content_slide(
    "One pipeline from IaC file to explainable risk",
    "The solution",
    3,
    "Walk through the five stages. Stress that parsing never executes anything and that the "
    "score is fully attributable to individual rules.",
)
steps = [
    ("Parse", "Terraform HCL,\nCFN YAML / JSON"),
    ("Normalise", "cloud-agnostic\nResource model"),
    ("Evaluate", "YAML policy-as-code\nbaseline"),
    ("Score", "transparent 0-100\nwith breakdown"),
    ("Persist and report", "history, API,\nSARIF / CSV / dashboard"),
]
for i, (h, b) in enumerate(steps):
    x = 0.6 + i * 2.48
    shp = s.shapes.add_shape(
        MSO_SHAPE.CHEVRON if i else MSO_SHAPE.PENTAGON,
        Inches(x),
        Inches(2.2),
        Inches(2.55),
        Inches(1.2),
    )
    _fill(shp, TEAL if i % 2 == 0 else NAVY_2)
    tf = shp.text_frame
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = h
    r.font.size, r.font.bold, r.font.name, r.font.color.rgb = Pt(16), True, BODY, WHITE
    text(s, b.split("\n"), x + 0.2, 3.65, 2.2, 0.9, size=14, color=SLATE, align=PP_ALIGN.CENTER)
card(s, 0.6, 4.9, 12.1, 1.6, MIST)
text(s, "Three ways in, one core", 0.95, 5.1, 5, 0.4, size=18, color=NAVY, bold=True, font=HEAD)
text(
    s,
    "CLI local scan (offline, CI gates)   |   CLI push to the API (shared history)   |   "
    "Streamlit dashboard over REST",
    0.95,
    5.6,
    11.4,
    0.6,
    size=15,
    color=INK,
)

# 4. Solution architecture ----------------------------------------------
s = content_slide(
    "Solution architecture",
    "Architecture",
    4,
    "Clients on the left, the FastAPI service in the middle, storage and rules on the right. "
    "The dashboard only talks HTTP; the CLI can also run the core in-process.",
)
box(s, "Engineer / CI", 0.6, 2.0, 2.0, 0.8, MIST, bold=True)
box(s, "Security reviewer", 0.6, 4.6, 2.0, 0.8, MIST, bold=True)
box(s, "CLI\nTyper + Rich", 3.2, 2.0, 2.2, 0.9, SKY, bold=True)
box(s, "Dashboard\nStreamlit + Plotly", 3.2, 4.55, 2.2, 0.9, SKY, bold=True)
grp = card(s, 6.0, 1.7, 4.3, 4.6, None, TEAL)
text(s, "Auditor service (FastAPI)", 6.2, 1.8, 4, 0.35, size=13, color=TEAL, bold=True)
box(s, "REST API /api/v1\nauth, validation, OpenAPI", 6.3, 2.3, 3.7, 0.9, SKY, bold=True)
box(s, "Hexagon core\nuse cases + domain", 6.3, 3.5, 3.7, 0.9, TEAL, WHITE, bold=True)
box(
    s,
    "Driven adapters\nparsers, checks, policy, persistence",
    6.3,
    4.7,
    3.7,
    0.9,
    LAVENDER,
    bold=True,
)
box(s, "SQLite\nPostgreSQL-ready", 10.9, 4.0, 1.9, 0.9, AMBER_LIGHT, bold=True, shape=MSO_SHAPE.CAN)
box(s, "YAML rules\nbaseline.yaml", 10.9, 5.3, 1.9, 0.8, AMBER_LIGHT, bold=True)
box(s, "Future: live cloud\ninventory", 10.9, 2.0, 1.9, 0.9, WHITE, SLATE, line=SLATE)
arrow(s, 2.6, 2.4, 3.2, 2.4)
arrow(s, 2.6, 5.0, 3.2, 5.0)
arrow(s, 5.4, 2.6, 6.3, 2.7)
arrow(s, 5.4, 2.8, 6.3, 3.9, TEAL, dashed=True)
arrow(s, 5.4, 5.0, 6.3, 2.9)
arrow(s, 8.15, 3.2, 8.15, 3.5)
arrow(s, 8.15, 4.4, 8.15, 4.7)
arrow(s, 10.0, 5.0, 10.9, 4.5)
arrow(s, 10.0, 5.3, 10.9, 5.7)
arrow(s, 11.85, 2.9, 10.0, 4.95, SLATE, dashed=True)
text(
    s,
    "Solid: HTTPS + API key   Dashed teal: CLI local mode (in-process)   Dashed grey: future",
    0.6,
    6.55,
    9,
    0.3,
    size=11,
    color=SLATE,
)

# 5. Hexagonal boundaries ----------------------------------------------
s = content_slide(
    "Hexagonal boundaries keep the core framework-free",
    "Ports and adapters",
    5,
    "Dependencies point inwards only. Domain uses the standard library only. This is enforced by "
    "an AST-based pytest suite and import-linter contracts, both passing on the scaffold.",
)
rings = [
    (0.6, 1.8, 6.2, 4.9, LAVENDER, "Adapters: FastAPI, Typer, SQLAlchemy, hcl2, PyYAML, exporters"),
    (1.15, 2.45, 5.1, 3.6, SKY, "Application: use cases"),
    (1.7, 3.1, 4.0, 2.3, AMBER_LIGHT, "Ports: Protocol interfaces"),
    (2.3, 3.75, 2.8, 1.05, TEAL, "Domain"),
]
for x, y, w, h, c, lbl in rings:
    card(s, x, y, w, h, c)
    text(
        s,
        lbl,
        x + 0.2,
        y + 0.1,
        w - 0.4,
        0.35,
        size=13,
        bold=True,
        color=WHITE if c == TEAL else NAVY,
        align=PP_ALIGN.CENTER,
    )
text(
    s,
    "Resource, Scan, Rule, Finding, RiskAssessment",
    2.4,
    4.2,
    2.6,
    0.5,
    size=11,
    color=WHITE,
    align=PP_ALIGN.CENTER,
)
text(s, "Ports", 7.3, 1.85, 5, 0.4, size=20, bold=True, color=NAVY, font=HEAD)
bullets(
    s,
    [
        "Inbound: RunScan, GetScan, ListScans, ListFindings, ListRules, ExportReport",
        "Outbound: ParserPort, PolicyRepository, ScanRepository, "
        "FindingsRepository, RiskScorer, ReportExporter",
    ],
    7.3,
    2.35,
    5.4,
    1.9,
    size=14,
)
text(
    s,
    "Enforced, not just documented",
    7.3,
    4.35,
    5.4,
    0.4,
    size=20,
    bold=True,
    color=NAVY,
    font=HEAD,
)
bullets(
    s,
    [
        "Architecture tests pass (stdlib ast)",
        "3 / 3 import-linter contracts kept",
        "Dashboard may never import the auditor package",
    ],
    7.3,
    4.85,
    5.4,
    1.6,
    size=14,
)

# 6. Multi-cloud --------------------------------------------------------
s = content_slide(
    "One resource model for every format and cloud",
    "Multi-cloud approach",
    6,
    "Each parser normalises straight into the domain Resource using convention data in the domain: "
    "aws_db_instance and AWS::RDS::DBInstance both become aws_rds_instance. Rules target the "
    "normalised type, so one rule covers both formats. A new cloud is convention rows plus YAML "
    "rules; a new format is one ParserPort adapter.",
)
for i, lbl in enumerate(
    ["Terraform HCL", "CloudFormation YAML", "CloudFormation JSON", "Future: Bicep, K8s"]
):
    box(
        s,
        lbl,
        0.6,
        1.9 + i * 0.95,
        2.8,
        0.75,
        SKY if i < 3 else WHITE,
        line=None if i < 3 else SLATE,
    )
box(
    s,
    "Domain conventions\naws_db_instance -> aws_rds_instance\nAWS::RDS::DBInstance -> "
    "aws_rds_instance",
    4.1,
    1.9,
    3.9,
    1.25,
    TEAL_LIGHT,
    bold=True,
)
box(
    s,
    "Resource\nprovider + resource_type\nsource_file + source_line",
    4.6,
    3.75,
    2.9,
    1.3,
    TEAL,
    WHITE,
    bold=True,
)
box(s, "YAML rules\nbaseline.yaml", 8.7, 1.9, 2.0, 1.25, AMBER_LIGHT, bold=True)
box(s, "Policy engine\n+ checks", 8.7, 3.75, 2.0, 1.3, NAVY, WHITE, bold=True)
card(s, 11.1, 1.9, 1.65, 3.15, MIST)
text(
    s,
    ["AWS", "MVP", "", "Azure", "GCP", "extension", "points"],
    11.25,
    2.05,
    1.4,
    2.9,
    size=13,
    color=NAVY,
    align=PP_ALIGN.CENTER,
)
for i in range(4):
    arrow(s, 3.4, 2.27 + i * 0.95, 4.6, 4.4, dashed=(i == 3))
arrow(s, 6.05, 3.15, 6.05, 3.75, TEAL, dashed=True)
arrow(s, 7.5, 4.4, 8.7, 4.4)
arrow(s, 9.7, 3.15, 9.7, 3.75)
card(s, 0.6, 5.55, 12.1, 1.15, MIST)
text(
    s,
    "Add a cloud: convention rows, check adapters and YAML rules. Add a format: one ParserPort "
    "adapter registered in bootstrap. Live inventory (boto3, Azure, GCP SDKs) later yields the "
    "same Resource.",
    0.9,
    5.72,
    11.5,
    0.85,
    size=15,
    color=INK,
    anchor=MSO_ANCHOR.MIDDLE,
)

# 7. Data flow -----------------------------------------------------------
s = content_slide(
    "A scan, end to end",
    "Data flow",
    7,
    "Validation happens before parsing. Secrets are redacted during normalisation, so nothing "
    "sensitive reaches findings, the database or logs.",
)
flow = [
    ("Upload", "multipart or zip,\nX-API-Key"),
    ("Validate", "size, type, count,\nzip traversal"),
    ("Parse", "ParserRegistry picks\nthe format parser"),
    ("Normalise", "aws_rds_instance etc.,\nredact secrets"),
    ("Evaluate", "rules vs\nresources"),
    ("Score", "0-100, grade, gate;\nbreakdowns"),
    ("Persist", "scan + findings,\npolicy version"),
    ("Respond", "201 + summary,\nreports on demand"),
]
for i, (h, b) in enumerate(flow):
    col, row = i % 4, i // 4
    x, y = 0.6 + col * 3.1, 2.0 + row * 2.3
    card(s, x, y, 2.8, 1.85, MIST if row == 0 else TEAL_LIGHT)
    badge(s, i + 1, x + 0.25, y + 0.25, TEAL if row == 0 else NAVY_2)
    text(s, h, x + 0.9, y + 0.3, 1.8, 0.45, size=18, bold=True, color=NAVY, font=HEAD)
    text(s, b.split("\n"), x + 0.25, y + 0.95, 2.4, 0.8, size=14, color=SLATE)
    if col < 3:
        arrow(s, x + 2.8, y + 0.92, x + 3.1, y + 0.92, TEAL)
text(
    s,
    "CLI local mode runs steps 2 to 6 in-process with the same validation and use case.",
    0.6,
    6.65,
    12,
    0.35,
    size=13,
    color=SLATE,
    italic=True,
)

# 8. Policy engine ------------------------------------------------------
s = content_slide(
    "Rules are data, checks are code",
    "Policy-as-code engine",
    8,
    "Security teams tune rules/baseline.yaml without code. Each rule names a registered check; "
    "the engine is provider-agnostic and never applies fixes or writes IaC files. Values that "
    "cannot be known statically are reported as unknown, never guessed.",
)
box(
    s,
    "rules/baseline.yaml\n12 rules, strict schema",
    0.6,
    2.0,
    3.0,
    1.2,
    AMBER_LIGHT,
    bold=True,
    size=15,
)
box(s, "CheckRegistry\n10 registered checks", 0.6, 3.7, 3.0, 1.2, LAVENDER, bold=True, size=15)
box(
    s,
    "PolicyEngine\nvalidate, select targets,\nrun checks",
    4.6,
    2.75,
    3.4,
    1.4,
    NAVY,
    WHITE,
    bold=True,
    size=15,
)
box(
    s,
    "Finding\nrule metadata, frameworks,\nfix guidance, safe evidence",
    9.1,
    1.85,
    3.6,
    1.2,
    TEAL,
    WHITE,
    bold=True,
    size=15,
)
box(s, "Unknown\nvar.x, !Ref, jsonencode()", 9.1, 3.25, 3.6, 0.95, MIST, bold=True, size=15)
box(
    s,
    "Isolated error\none faulty check, scan continues",
    9.1,
    4.4,
    3.6,
    0.95,
    MIST,
    bold=True,
    size=15,
)
arrow(s, 3.6, 2.6, 4.6, 3.2, TEAL)
arrow(s, 3.6, 4.3, 4.6, 3.7, TEAL)
arrow(s, 8.0, 3.2, 9.1, 2.45, TEAL)
arrow(s, 8.0, 3.45, 9.1, 3.7)
arrow(s, 8.0, 3.7, 9.1, 4.85)
text(
    s,
    "S3 public / encryption / versioning  |  SSH, RDP, all-ports ingress  |  RDS public, "
    "RDS and EBS encryption  |  IAM */*  |  CloudTrail  |  hard-coded secrets",
    0.6,
    5.75,
    12.1,
    0.7,
    size=14,
    color=SLATE,
)

# 9. Technology stack ---------------------------------------------------
s = content_slide(
    "A deliberately boring, free stack",
    "Technology",
    9,
    "Every component is open source and runs on a laptop. PostgreSQL is a DATABASE_URL change.",
)
stack = [
    ("API", "FastAPI + Pydantic v2", SKY),
    ("Persistence", "SQLAlchemy 2.x, SQLite / PostgreSQL", AMBER_LIGHT),
    ("Parsing", "python-hcl2, safe PyYAML loader, json", LAVENDER),
    ("Policy", "YAML rules + registered Python checks", AMBER_LIGHT),
    ("Dashboard", "Streamlit + Plotly", SKY),
    ("CLI", "Typer + Rich, httpx push", SKY),
    ("Quality", "pytest, ruff, mypy, import-linter", TEAL_LIGHT),
    ("Runtime", "Python 3.11+ (tested on 3.13)", TEAL_LIGHT),
]
for i, (k, v, c) in enumerate(stack):
    col, row = i % 2, i // 2
    x, y = 0.6 + col * 6.15, 1.9 + row * 1.15
    card(s, x, y, 5.95, 0.95, c)
    text(s, k, x + 0.3, y, 1.8, 0.95, size=16, bold=True, color=NAVY, anchor=MSO_ANCHOR.MIDDLE)
    text(s, v, x + 2.1, y, 3.7, 0.95, size=15, color=INK, anchor=MSO_ANCHOR.MIDDLE)

# 10. Security -----------------------------------------------------------
s = content_slide(
    "Security designed in from the scaffold",
    "Security",
    10,
    "These are design controls for an assessment MVP. No production certification is claimed.",
)
sec = [
    (
        "Input limits",
        "Extension allow-list, per-file and total size caps, max file count, UTF-8 only.",
    ),
    (
        "Zip safety",
        "In-memory extraction; reject .., absolute paths, symlinks, nested archives, bombs.",
    ),
    ("Safe YAML", "SafeLoader subclass with CFN intrinsic tags only; bounded aliases."),
    (
        "No secret leakage",
        "Redaction during parsing; evidence names the attribute, never the value.",
    ),
    ("Secure defaults", "API key required, constant-time compare, strict CORS, validated inputs."),
    (
        "Audit and tenancy",
        "Append-only scan history with policy version; RBAC and tenant isolation designed for.",
    ),
]
for i, (h, b) in enumerate(sec):
    col, row = i % 3, i // 3
    x, y = 0.6 + col * 4.1, 1.9 + row * 2.3
    card(s, x, y, 3.85, 2.05, MIST)
    badge(s, "✓", x + 0.3, y + 0.3, TEAL, WHITE, 0.45)
    text(s, h, x + 0.95, y + 0.3, 2.8, 0.45, size=17, bold=True, color=NAVY, font=HEAD)
    text(s, b, x + 0.3, y + 0.95, 3.3, 1.0, size=14, color=SLATE)
text(
    s,
    "Assessment-grade MVP: follows secure-design practice, makes no certification claim.",
    0.6,
    6.65,
    12,
    0.35,
    size=13,
    color=SLATE,
    italic=True,
)

# 11. Trade-offs --------------------------------------------------------
s = content_slide(
    "Trade-offs we accept, and why",
    "Decisions",
    11,
    "Each row maps to an ADR in docs/ADR. The pattern: favour safety, explainability and speed "
    "to MVP, keep an upgrade path for everything else.",
)
rows = [
    ("Decision", "We gain", "We give up", "ADR"),
    ("Hexagonal core", "Testability, swappable adapters", "More files and mapping code", "0001"),
    ("SQLite default", "Zero setup, one file", "Single writer (PostgreSQL later)", "0002"),
    ("Pure parsing", "Safe, offline, fast", "No variable/module resolution", "0003"),
    (
        "YAML rules + coded checks",
        "Tuning without code; no code in policy",
        "New check types need a release",
        "0004",
    ),
    ("Streamlit over REST", "Fast UI, single enforcement point", "Limited UI control", "0006"),
    (
        "Weighted severity score",
        "Explainable, configurable, monotonic",
        "No asset context; saturates",
        "0007",
    ),
]
tbl = s.shapes.add_table(len(rows), 4, Inches(0.6), Inches(1.9), Inches(12.1), Inches(4.4)).table
for c, wdt in enumerate([3.0, 4.0, 4.0, 1.1]):
    tbl.columns[c].width = Inches(wdt)
for r, row in enumerate(rows):
    for c, val in enumerate(row):
        cell = tbl.cell(r, c)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY if r == 0 else (MIST if r % 2 else WHITE)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame
        tf.paragraphs[0].text = ""
        run = tf.paragraphs[0].add_run()
        run.text = val
        run.font.size, run.font.name = Pt(14), BODY
        run.font.bold = r == 0 or c == 0
        run.font.color.rgb = WHITE if r == 0 else INK

# 12. Roadmap -----------------------------------------------------------
s = dark_slide(
    "Close with the roadmap. MVP is static analysis only; live inventory and continuous monitoring "
    "reuse the same core through new adapters that produce Resource objects."
)
text(s, "ROADMAP", 0.8, 0.6, 6, 0.4, size=14, color=AMBER, bold=True)
text(
    s,
    "From static scans to continuous assurance",
    0.8,
    1.0,
    11.5,
    0.9,
    size=36,
    color=WHITE,
    bold=True,
    font=HEAD,
)
line = s.shapes.add_connector(
    MSO_CONNECTOR.STRAIGHT, Inches(1.0), Inches(2.75), Inches(12.3), Inches(2.75)
)
line.line.color.rgb = TEAL
line.line.width = Pt(3)
phases = [
    (
        "MVP (now)",
        [
            "Terraform + CloudFormation",
            "AWS baseline, YAML rules",
            "API, CLI, dashboard",
            "SQLite history, SARIF export",
        ],
    ),
    (
        "Next",
        [
            "Azure and GCP baselines",
            "Terraform plan JSON",
            "Waivers with expiry",
            "PostgreSQL + Alembic",
        ],
    ),
    (
        "Later",
        [
            "OIDC SSO, RBAC, tenants",
            "PR comments, Jira, SIEM",
            "Async scan workers",
            "Live inventory, drift",
        ],
    ),
]
for i, (h, items) in enumerate(phases):
    x = 0.8 + i * 4.1
    dot = s.shapes.add_shape(
        MSO_SHAPE.OVAL, Inches(x + 0.15), Inches(2.55), Inches(0.4), Inches(0.4)
    )
    _fill(dot, AMBER if i == 0 else TEAL)
    card(s, x, 3.25, 3.8, 2.7, NAVY_2)
    text(
        s,
        h,
        x + 0.3,
        3.45,
        3.2,
        0.5,
        size=20,
        color=AMBER if i == 0 else WHITE,
        bold=True,
        font=HEAD,
    )
    bullets(s, items, x + 0.3, 4.05, 3.3, 2.3, size=15, color=RGBColor(0xDB, 0xE4, 0xF0))

assert len(prs.slides) == TOTAL
prs.save(OUT)
print(OUT)
