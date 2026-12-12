"""Generate docs/FINAL_PRESENTATION.pptx: the 12-slide final reviewer presentation.

Run: python scripts/docs/build_final_deck.py   (needs the `docs` extra: python-pptx)

The talk track and slide text are mirrored in docs/FINAL_PRESENTATION.md; the timed demo is
docs/DEMO_SCRIPT.md. Every number on the slides comes from a run recorded in docs/:
- docs/evidence/demo-run-2026-12-12.txt  (scan results, CLI exit codes, check output)
- docs/quality-run-2026-12-12.txt        (coverage by module)
- prompts.md and the elapsed time reported after each prompt
Screenshots are the real captures in docs/screenshots/. Shapes and the charts are native
PowerPoint objects, so the deck stays editable.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "FINAL_PRESENTATION.pptx"
SHOTS = ROOT / "docs" / "screenshots"

NAVY = RGBColor(0x0F, 0x1E, 0x3C)
NAVY_2 = RGBColor(0x1C, 0x2F, 0x57)
TEAL = RGBColor(0x0E, 0x9F, 0x9A)
TEAL_LIGHT = RGBColor(0xD7, 0xF2, 0xF0)
AMBER = RGBColor(0xF2, 0xA9, 0x00)
AMBER_LIGHT = RGBColor(0xFD, 0xF1, 0xD2)
ORANGE = RGBColor(0xC2, 0x41, 0x0C)
RED = RGBColor(0xB9, 0x1C, 0x1C)
RED_LIGHT = RGBColor(0xFB, 0xE4, 0xE4)
GREEN = RGBColor(0x15, 0x80, 0x3D)
GREEN_LIGHT = RGBColor(0xDF, 0xF3, 0xE6)
SLATE = RGBColor(0x47, 0x55, 0x69)
MIST = RGBColor(0xEE, 0xF2, 0xF7)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x1E, 0x29, 0x3B)
SOFT = RGBColor(0xC9, 0xD6, 0xEA)
MUTED = RGBColor(0x9F, 0xB3, 0xD1)
CODE_BG = RGBColor(0x11, 0x18, 0x27)
CODE_FG = RGBColor(0xE2, 0xE8, 0xF0)
LINE = RGBColor(0xCB, 0xD5, 0xE1)

HEAD, BODY, MONO = "Cambria", "Calibri", "Courier New"
TOTAL = 12
SEV_COLOR = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": RGBColor(0xA1, 0x62, 0x07), "LOW": SLATE}

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]


# --- helpers -------------------------------------------------------------------------------------
def _fill(shape, color):
    if color is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = color
    shape.line.fill.background()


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
):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, line in enumerate(s if isinstance(s, list) else [s]):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        r = p.add_run()
        r.text = line
        r.font.size, r.font.bold, r.font.name, r.font.color.rgb = Pt(size), bold, font, color
    return tb


def bullets(slide, items, x, y, w, h, size=15, color=INK, gap=6):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        ppr = p._p.get_or_add_pPr()
        ppr.set("marL", str(Emu(Inches(0.22))))
        ppr.set("indent", str(-Emu(Inches(0.22))))
        ppr.append(ppr.makeelement(qn("a:buChar"), {"char": "•"}))
        p.space_after = Pt(gap)
        r = p.add_run()
        r.text = item
        r.font.size, r.font.name, r.font.color.rgb = Pt(size), BODY, color
    return tb


def card(slide, x, y, w, h, fill):
    s = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h)
    )
    _fill(s, fill)
    s.adjustments[0] = 0.08
    s.shadow.inherit = False
    return s


def badge(slide, n, x, y, fill=TEAL, d=0.5, size=14):
    s = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(d), Inches(d))
    _fill(s, fill)
    tf = s.text_frame
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = str(n)
    r.font.size, r.font.bold, r.font.name, r.font.color.rgb = Pt(size), True, BODY, WHITE


def code(slide, lines, x, y, w, h, size=12):
    card(slide, x, y, w, h, CODE_BG)
    text(slide, lines, x + 0.25, y + 0.2, w - 0.5, h - 0.4, size=size, color=CODE_FG, font=MONO)


def arrow(slide, x1, y1, x2, y2, color=SLATE):
    c = slide.shapes.add_connector(
        MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2)
    )
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"}))
    return c


def content_slide(title, kicker, n, notes):
    slide = prs.slides.add_slide(BLANK)
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = WHITE
    text(slide, kicker.upper(), 0.6, 0.45, 9, 0.3, size=12, color=TEAL, bold=True)
    text(slide, title, 0.6, 0.75, 12.1, 0.8, size=30, color=NAVY, bold=True, font=HEAD)
    text(
        slide,
        f"Guardrail Auditor  |  {n} / {TOTAL}",
        9.2,
        7.05,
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
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = NAVY
    slide.notes_slide.notes_text_frame.text = notes
    return slide


def picture(slide, name, x, y, w, alt):
    pic = slide.shapes.add_picture(str(SHOTS / name), Inches(x), Inches(y), width=Inches(w))
    pic._element.nvPicPr.cNvPr.set("descr", alt)
    pic.line.color.rgb = LINE
    pic.line.width = Pt(1)
    return pic


def table(slide, rows, x, y, widths, row_h=0.36, size=12, head_fill=NAVY):
    shape = slide.shapes.add_table(
        len(rows),
        len(widths),
        Inches(x),
        Inches(y),
        Inches(sum(widths)),
        Inches(row_h * len(rows)),
    )
    tbl = shape.table
    for c, w in enumerate(widths):
        tbl.columns[c].width = Inches(w)
    for r, row in enumerate(rows):
        tbl.rows[r].height = Inches(row_h)
        for c, val in enumerate(row):
            cell = tbl.cell(r, c)
            cell.margin_left = cell.margin_right = Inches(0.1)
            cell.margin_top = cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.text = val
            run = cell.text_frame.paragraphs[0].runs[0]
            run.font.size, run.font.name = Pt(size), BODY
            cell.fill.solid()
            if r == 0:
                cell.fill.fore_color.rgb = head_fill
                run.font.color.rgb, run.font.bold = WHITE, True
            else:
                cell.fill.fore_color.rgb = WHITE if r % 2 else MIST
                run.font.color.rgb = SEV_COLOR.get(val, INK)
                run.font.bold = val in SEV_COLOR
    return tbl


def style_chart(chart, title, fill, label_size=11, number_format=None):
    chart.has_legend = False
    chart.has_title = True
    chart.chart_title.text_frame.text = title
    run = chart.chart_title.text_frame.paragraphs[0].runs[0]
    run.font.size, run.font.bold, run.font.color.rgb, run.font.name = Pt(13), True, NAVY, BODY
    plot = chart.plots[0]
    plot.gap_width = 55
    plot.has_data_labels = True
    labels = plot.data_labels
    if number_format:
        labels.number_format, labels.number_format_is_linked = number_format, False
    labels.position = XL_LABEL_POSITION.OUTSIDE_END
    labels.font.size, labels.font.color.rgb, labels.font.name = Pt(label_size), INK, BODY
    plot.series[0].format.fill.solid()
    plot.series[0].format.fill.fore_color.rgb = fill
    chart.value_axis.has_major_gridlines = False
    chart.value_axis.visible = False
    cat = chart.category_axis
    cat.tick_labels.font.size, cat.tick_labels.font.color.rgb = Pt(11), SLATE
    cat.tick_labels.font.name = BODY
    cat.format.line.color.rgb = LINE
    return chart


# 1. Title and challenge context ----------------------------------------------------------------
s = dark_slide(
    "20 seconds (0:00). "
    "Introduce the challenge: build a Python, API-first security tool with a free "
    "database and a dashboard, entirely by prompting one AI tool, with every prompt logged and "
    "elapsed time reported. Then say what this tool does in one sentence."
)
text(s, "GRADUATE VIBE CODING CHALLENGE", 0.8, 1.3, 9, 0.4, size=14, color=AMBER, bold=True)
text(
    s,
    "Enterprise Security Guardrail Auditor",
    0.8,
    1.75,
    11.5,
    1.0,
    size=44,
    color=WHITE,
    bold=True,
    font=HEAD,
)
text(
    s,
    "Finds risky Terraform and CloudFormation before it is deployed. It runs offline, explains "
    "every finding and plugs into CI.",
    0.8,
    2.9,
    9.5,
    1.0,
    size=20,
    color=SOFT,
)
brief = [
    ("Brief", "Python, API-first, free database, dashboard"),
    ("Rules", "No manual code edits; every prompt in prompts.md"),
    ("Clock", "MVP target 4-6 h (16 h max); elapsed time reported every turn"),
]
for i, (h, d) in enumerate(brief):
    x = 0.8 + i * 4.0
    card(s, x, 4.4, 3.75, 1.5, NAVY_2)
    text(s, h, x + 0.25, 4.58, 3.3, 0.35, size=14, color=TEAL, bold=True)
    text(s, d, x + 0.25, 4.97, 3.3, 0.8, size=14, color=WHITE)
text(
    s,
    "MVP v0.1.0  |  12 December 2026  |  Built with Claude Code (Anthropic)",
    0.8,
    6.55,
    10,
    0.4,
    size=13,
    color=MUTED,
)

# 2. Problem ------------------------------------------------------------------------------------
s = content_slide(
    "One line of IaC can expose a whole environment",
    "Problem",
    2,
    "30 seconds (0:20). Infrastructure as code means a security mistake is a text change that gets "
    "copied and deployed automatically. Point at the snippet: it is from our insecure sample, "
    "and it opens SSH to the internet. Cloud consoles catch this after deployment; we want it "
    "caught in review, before anything exists.",
)
code(
    s,
    [
        "# samples/terraform/insecure.tf",
        'resource "aws_security_group" "insecure_sg" {',
        "  ingress {",
        '    description = "SSH from anywhere"',
        "    from_port   = 22",
        "    to_port     = 22",
        '    protocol    = "tcp"',
        '    cidr_blocks = ["0.0.0.0/0"]',
        "  }",
        "}",
    ],
    0.6,
    1.8,
    6.0,
    3.3,
    size=14,
)
text(
    s,
    "Flagged as AWS-EC2-001 (HIGH) at line 25: SSH open to the internet",
    0.6,
    5.35,
    6.0,
    0.7,
    size=14,
    color=RED,
    bold=True,
)
why = [
    ("Mistakes travel", "Modules and templates are copied, so one bad default spreads"),
    ("Late is expensive", "After deployment a misconfiguration is already exposed"),
    ("Reviews miss it", "Reviewers read logic; port ranges and ACLs blend in"),
    ("Proof for audit", "Teams need a repeatable, explainable record of each check"),
]
for i, (h, d) in enumerate(why):
    y = 1.8 + i * 1.18
    card(s, 7.0, y, 5.75, 1.0, MIST)
    text(s, h, 7.25, y + 0.13, 5.3, 0.35, size=16, color=NAVY, bold=True)
    text(s, d, 7.25, y + 0.52, 5.3, 0.4, size=13, color=SLATE)

# 3. Solution and MVP boundary ------------------------------------------------------------------
s = content_slide(
    "Scan, explain, score, gate: offline and API-first",
    "Solution and MVP boundary",
    3,
    "30 seconds (0:50). "
    "Walk the pipeline left to right. Then be explicit about the boundary: this is "
    "static analysis of files. It never connects to a cloud account, never runs Terraform and "
    "never changes the files it scans.",
)
flow = ["Upload", "Parse", "Normalise", "Evaluate", "Score", "Store", "Report"]
for i, step in enumerate(flow):
    x = 0.6 + i * 1.77
    card(s, x, 1.85, 1.5, 0.75, TEAL if i in (2, 3, 4) else NAVY_2)
    text(
        s,
        step,
        x,
        1.85,
        1.5,
        0.75,
        size=15,
        color=WHITE,
        bold=True,
        align=PP_ALIGN.CENTER,
        anchor=MSO_ANCHOR.MIDDLE,
    )
    if i < len(flow) - 1:
        arrow(s, x + 1.52, 2.22, x + 1.75, 2.22)
text(
    s,
    ".tf / .yaml / .yml / .json / .zip  >  resources  >  12 rules  >  findings  >  "
    "score, grade, gate  >  SQLite  >  API, dashboard, CLI, JSON, SARIF",
    0.6,
    2.8,
    12.1,
    0.4,
    size=13,
    color=SLATE,
)
card(s, 0.6, 3.45, 5.95, 2.75, GREEN_LIGHT)
text(s, "In the MVP (verified)", 0.85, 3.62, 5.5, 0.4, size=17, color=GREEN, bold=True)
bullets(
    s,
    [
        "Terraform, CloudFormation YAML and JSON parsing",
        "12 AWS baseline rules as YAML policy-as-code",
        "REST API with OpenAPI docs; Streamlit dashboard",
        "guardrail CLI with CI exit codes and SARIF 2.1.0",
        "SQLite history and trends (PostgreSQL by URL)",
    ],
    0.85,
    4.1,
    5.5,
    2.7,
    size=14,
)
card(s, 6.8, 3.45, 5.95, 2.75, MIST)
text(s, "Out of scope (future)", 7.05, 3.62, 5.5, 0.4, size=17, color=SLATE, bold=True)
bullets(
    s,
    [
        "Live cloud inventory or continuous monitoring",
        "Azure and GCP rule packs",
        "Terraform plan or module resolution",
        "Applying fixes automatically (never planned)",
        "SSO, RBAC and multi-tenancy",
    ],
    7.05,
    4.1,
    5.5,
    2.7,
    size=14,
)

# 4. Hexagonal architecture ---------------------------------------------------------------------
s = content_slide(
    "Hexagonal architecture: the core knows no frameworks",
    "Architecture",
    4,
    "35 seconds (1:20). "
    "Driving adapters on the left call use cases. The core calls out through ports "
    "to driven adapters on the right. The domain imports only the standard library. Three "
    "import-linter contracts and an architecture test fail the build if anyone breaks the "
    "direction. The dashboard sits outside the boundary and only talks HTTP to the API. The "
    "editable version of this diagram is docs/diagrams/02-hexagonal-architecture.drawio.",
)
text(s, "DRIVING", 0.6, 1.7, 2.9, 0.3, size=11, color=SLATE, bold=True)
left = [
    ("Streamlit dashboard", "calls the API over HTTP"),
    ("REST API (FastAPI)", "/api/v1, OpenAPI"),
    ("guardrail CLI (Typer)", "local scan or push"),
]
for i, (h, d) in enumerate(left):
    y = 2.05 + i * 1.3
    card(s, 0.6, y, 2.9, 1.0, NAVY_2)
    text(s, h, 0.75, y + 0.13, 2.6, 0.4, size=14, color=WHITE, bold=True)
    text(s, d, 0.75, y + 0.55, 2.6, 0.35, size=12, color=SOFT)
hexa = s.shapes.add_shape(MSO_SHAPE.HEXAGON, Inches(4.2), Inches(1.95), Inches(4.5), Inches(3.8))
_fill(hexa, TEAL_LIGHT)
arrow(s, 2.05, 3.07, 2.05, 3.33)
text(s, "HTTP", 2.2, 3.08, 0.8, 0.25, size=10, color=SLATE, bold=True)
arrow(s, 3.52, 3.85, 4.6, 3.85)
arrow(s, 3.52, 5.15, 4.95, 4.85)
text(s, "Application", 4.7, 2.2, 3.5, 0.35, size=15, color=TEAL, bold=True, align=PP_ALIGN.CENTER)
text(
    s,
    ["Scan, query, report use cases", "Policy engine, check registry"],
    4.7,
    2.55,
    3.5,
    0.7,
    size=12,
    color=INK,
    align=PP_ALIGN.CENTER,
)
card(s, 5.2, 3.35, 2.5, 1.5, NAVY)
text(s, "Domain", 5.2, 3.45, 2.5, 0.35, size=15, color=WHITE, bold=True, align=PP_ALIGN.CENTER)
text(
    s,
    ["Resource, Rule, Finding,", "Scan, RiskAssessment", "(standard library only)"],
    5.25,
    3.82,
    2.4,
    0.95,
    size=11,
    color=SOFT,
    align=PP_ALIGN.CENTER,
)
text(
    s,
    "Ports: ParserPort, PolicyRepository, ScanRepository, FindingsRepository, RiskScorer, "
    "ReportExporter",
    4.2,
    5.85,
    4.5,
    0.6,
    size=11,
    color=SLATE,
    align=PP_ALIGN.CENTER,
)
text(s, "DRIVEN", 9.35, 1.7, 3.4, 0.3, size=11, color=SLATE, bold=True)
right = [
    ("Parsers", "python-hcl2, safe YAML, JSON"),
    ("Policy + checks", "rules/baseline.yaml"),
    ("Risk scorer", "rules/scoring.yaml"),
    ("Persistence", "SQLAlchemy 2, SQLite"),
    ("Reporting", "SARIF, JSON, CSV, Markdown"),
]
for i, (h, d) in enumerate(right):
    y = 2.05 + i * 0.86
    card(s, 9.35, y, 3.4, 0.74, MIST)
    text(s, h, 9.5, y + 0.07, 3.1, 0.3, size=13, color=NAVY, bold=True)
    text(s, d, 9.5, y + 0.38, 3.1, 0.3, size=11, color=SLATE)
    arrow(s, 8.6, 3.85, 9.33, y + 0.37)
text(
    s,
    "Enforced on every run: lint-imports  >  Contracts: 3 kept, 0 broken",
    0.6,
    6.55,
    8.0,
    0.35,
    size=13,
    color=GREEN,
    bold=True,
)

# 5. Multi-cloud --------------------------------------------------------------------------------
s = content_slide(
    "Multi-cloud by extension, not by rewrite",
    "Multi-cloud strategy",
    5,
    "30 seconds (1:55). "
    "Be precise about status. AWS is implemented end to end. For Azure and GCP the "
    "Terraform parser already recognises azurerm_, azuread_ and google_ resources and tags them "
    "with the right provider, but no rules exist for them yet, so they produce no findings. That "
    "is not coverage, and we say so. There is no live cloud connection for any provider.",
)
clouds = [
    (
        "AWS",
        "Implemented",
        GREEN,
        GREEN_LIGHT,
        [
            "Terraform and CloudFormation (YAML, JSON)",
            "12 rules: S3, security groups, RDS, EBS, IAM, CloudTrail, secrets",
            "Verified by the demo and 489 tests",
        ],
    ),
    (
        "Azure",
        "Extension point",
        ORANGE,
        AMBER_LIGHT,
        [
            "azurerm_ and azuread_ resources parsed and tagged 'azure'",
            "No rules yet: 0 findings means 'not checked'",
            "Next: type mappings and an Azure rule pack",
        ],
    ),
    (
        "GCP",
        "Extension point",
        ORANGE,
        AMBER_LIGHT,
        [
            "google_ resources parsed and tagged 'gcp'",
            "No rules yet: 0 findings means 'not checked'",
            "Next: type mappings and a GCP rule pack",
        ],
    ),
]
for i, (name, status, col, fill, items) in enumerate(clouds):
    x = 0.6 + i * 4.1
    card(s, x, 1.8, 3.85, 2.7, fill)
    text(s, name, x + 0.25, 1.95, 2.0, 0.5, size=24, color=NAVY, bold=True, font=HEAD)
    text(s, status, x + 1.85, 2.08, 1.75, 0.35, size=13, color=col, bold=True, align=PP_ALIGN.RIGHT)
    bullets(s, items, x + 0.25, 2.65, 3.4, 2.2, size=13)
text(
    s,
    "Adding a cloud touches only data and adapters",
    0.6,
    4.8,
    8,
    0.4,
    size=16,
    color=NAVY,
    bold=True,
)
add_steps = [
    "Map native types in domain/resource_types.py",
    "Register checks in adapters/checks/",
    "Add rules under rules/<cloud>/",
    "Domain and use cases stay unchanged",
]
for i, st in enumerate(add_steps):
    x = 0.6 + i * 3.08
    badge(s, i + 1, x, 5.3, d=0.42, size=12)
    text(s, st, x + 0.55, 5.28, 2.4, 0.7, size=13, color=INK)
text(
    s,
    "Future scope: live inventory and continuous monitoring through cloud SDK adapters.",
    0.6,
    6.3,
    8.4,
    0.35,
    size=13,
    color=SLATE,
)

# 6. Parser normalisation and policy-as-code ---------------------------------------------------
s = content_slide(
    "Three formats, one resource model, rules as data",
    "Parsers and policy-as-code",
    6,
    "30 seconds (2:25). "
    "Left: the same RDS database written in Terraform and in CloudFormation becomes "
    "one normalised type, so a rule is written once. Right: a real rule from rules/baseline.yaml. "
    "The YAML holds the policy; a registered Python check holds the logic. Values only known at "
    "deploy time, such as var.x or !Ref, are reported as unknown rather than guessed.",
)
card(s, 0.6, 1.8, 2.85, 0.85, MIST)
text(s, ["Terraform", "aws_db_instance"], 0.78, 1.88, 2.55, 0.7, size=13, color=NAVY)
card(s, 0.6, 2.85, 2.85, 0.85, MIST)
text(
    s,
    ["CloudFormation YAML / JSON", "AWS::RDS::DBInstance"],
    0.78,
    2.93,
    2.55,
    0.7,
    size=13,
    color=NAVY,
)
arrow(s, 3.47, 2.22, 4.0, 2.65)
arrow(s, 3.47, 3.27, 4.0, 2.85)
card(s, 4.0, 2.3, 2.4, 0.95, TEAL)
text(
    s,
    ["Resource", "aws_rds_instance"],
    4.0,
    2.33,
    2.4,
    0.9,
    size=14,
    color=WHITE,
    bold=True,
    align=PP_ALIGN.CENTER,
    anchor=MSO_ANCHOR.MIDDLE,
)
bullets(
    s,
    [
        "Stable id, provider, type, name, attributes, file, line (null when unknown)",
        "CloudFormation via SafeLoader with 20 intrinsic tags; unknown tags rejected",
        "Hard-coded secrets redacted while parsing; checks only see metadata",
        "Deploy-time values (var.x, !Ref) become 'unknown', never a guess",
    ],
    0.6,
    4.0,
    5.85,
    2.9,
    size=13,
)
code(
    s,
    [
        "# rules/baseline.yaml",
        "- id: AWS-EC2-001",
        "  title: Security group must not allow",
        "         SSH (22) from the internet",
        "  severity: HIGH",
        "  provider: aws",
        "  resource_type: aws_security_group",
        "  check:",
        "    name: sg_public_ingress",
        "    parameters:",
        "      ports: [22]",
        '      public_cidrs: ["0.0.0.0/0", "::/0"]',
        "  rationale: Internet-exposed SSH is ...",
        "  remediation: Restrict SSH to known ...",
    ],
    6.75,
    1.8,
    6.0,
    4.0,
    size=13,
)
text(
    s,
    "10 registered checks run the 12 rules; SSH, RDP and all-ports share sg_public_ingress",
    6.75,
    5.95,
    6.0,
    0.6,
    size=13,
    color=SLATE,
)

# 7. Rule catalog and scoring -------------------------------------------------------------------
s = content_slide(
    "12 baseline rules and a transparent score",
    "Rule catalog and risk scoring",
    7,
    "30 seconds (2:55). The catalog is small and deliberate: the AWS misconfigurations behind the "
    "challenge's examples, public S3 and public SSH, plus their neighbours. The score saturates, "
    "so it stays between 0 and 100 and never drops when a finding is added. It ranks work; it "
    "is not a compliance percentage.",
)
rules = [
    ("Rule", "Severity", "What it flags"),
    ("AWS-S3-001", "HIGH", "Public bucket ACL or policy"),
    ("AWS-S3-002", "MEDIUM", "No default encryption"),
    ("AWS-S3-003", "MEDIUM", "Versioning disabled"),
    ("AWS-EC2-001", "HIGH", "SSH (22) from the internet"),
    ("AWS-EC2-002", "HIGH", "RDP (3389) from the internet"),
    ("AWS-EC2-003", "CRITICAL", "All ports from the internet"),
    ("AWS-RDS-001", "HIGH", "Publicly accessible RDS"),
    ("AWS-RDS-002", "HIGH", "Unencrypted RDS storage"),
    ("AWS-EBS-001", "MEDIUM", "Unencrypted EBS volume"),
    ("AWS-IAM-001", "CRITICAL", "Action '*' on Resource '*'"),
    ("AWS-CT-001", "HIGH", "CloudTrail missing or off"),
    ("GEN-SEC-001", "HIGH", "Hard-coded credential"),
]
table(s, rules, 0.6, 1.75, [1.7, 1.25, 3.3], row_h=0.38, size=12)
card(s, 7.15, 1.75, 5.6, 1.4, NAVY)
text(s, "Score", 7.4, 1.88, 5, 0.3, size=13, color=AMBER, bold=True)
text(
    s,
    "round(100 x (1 - e^(-W/40)))",
    7.4,
    2.2,
    5.2,
    0.45,
    size=22,
    color=WHITE,
    bold=True,
    font=MONO,
)
text(
    s,
    "W = sum of weights: CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0",
    7.4,
    2.72,
    5.2,
    0.35,
    size=12,
    color=SOFT,
)
grades = [
    ("A", "0-10", GREEN),
    ("B", "11-30", TEAL),
    ("C", "31-50", RGBColor(0xA1, 0x62, 0x07)),
    ("D", "51-70", ORANGE),
    ("F", "71-100", RED),
]
for i, (g, rng, col) in enumerate(grades):
    x = 7.15 + i * 1.145
    card(s, x, 3.35, 1.02, 1.05, col)
    text(s, g, x, 3.4, 1.02, 0.55, size=24, color=WHITE, bold=True, align=PP_ALIGN.CENTER)
    text(s, rng, x, 3.97, 1.02, 0.35, size=12, color=WHITE, align=PP_ALIGN.CENTER)
bullets(
    s,
    [
        "Gate fails if score > 50 or any CRITICAL finding (both configurable)",
        "Insecure sample: W = 81, score 87, grade F",
        "Secure sample: W = 0, score 0, grade A",
        "All settings live in rules/scoring.yaml, calibrated on the samples",
    ],
    7.2,
    4.65,
    5.5,
    2.3,
    size=14,
)

# 8. API and dashboard screenshots ----------------------------------------------------------------
s = content_slide(
    "API and dashboard, captured from the demo run",
    "Screenshots",
    8,
    "Backup slide (0 seconds in the 7-minute talk): show it only if the live demo fails. "
    "All four are real captures from "
    "12 December 2026: Swagger UI from the running API, and three dashboard tabs for the insecure "
    "Terraform scan.",
)
shots = [
    ("07-openapi.png", "Swagger UI at /docs", "OpenAPI documentation for the /api/v1 operations"),
    (
        "02-risk-overview.png",
        "Risk Overview: score 87, grade F, gate failed",
        "Dashboard gauge at 87 of 100, grade F, gate failed",
    ),
    (
        "03-findings.png",
        "Findings with severity, rule and file filters",
        "Findings table for insecure.tf with filters",
    ),
    (
        "04-analysis.png",
        "Analysis by severity, rule and file",
        "Analysis charts: findings by severity, top rules, risk by file",
    ),
]
for i, (name, cap, alt) in enumerate(shots):
    col, row = i % 2, i // 2
    x, y = 0.6 + col * 6.2, 1.65 + row * 2.75
    picture(s, name, x, y, 4.05, alt)
    text(s, cap, x + 4.2, y + 0.8, 1.75, 1.2, size=14, color=NAVY, bold=True)

# 9. Demo story -------------------------------------------------------------------------------
s = content_slide(
    "Demo: from 87 / F to 0 / A",
    "Demo story",
    9,
    "110 seconds (3:25), live if possible (see docs/DEMO_SCRIPT.md). "
    "Upload insecure.tf: 12 findings, "
    "87, F, gate failed. Open AWS-S3-001 and read the remediation and the suggested fix, which "
    "is marked not applied. Upload secure.tf: 0 findings, 0, A, gate passed. Show the CLI exit "
    "codes that a CI job would see. Same results for CloudFormation YAML and JSON.",
)
card(s, 0.6, 1.8, 3.6, 3.0, RED_LIGHT)
text(s, "insecure.tf", 0.85, 1.95, 3.2, 0.35, size=15, color=RED, bold=True)
text(s, "87", 0.85, 2.3, 1.6, 1.0, size=60, color=RED, bold=True, font=HEAD)
text(s, ["grade F", "gate failed"], 2.4, 2.55, 1.7, 0.8, size=16, color=RED, bold=True)
text(
    s,
    ["12 findings:", "2 critical, 7 high, 3 medium", "6 resources, 1 file"],
    0.85,
    3.55,
    3.2,
    1.1,
    size=13,
    color=INK,
)
arrow(s, 4.25, 3.3, 4.85, 3.3, color=TEAL)
card(s, 4.9, 1.8, 3.6, 3.0, MIST)
text(s, "Fix guidance (AWS-S3-001)", 5.15, 1.95, 3.2, 0.35, size=15, color=NAVY, bold=True)
text(
    s,
    "Remove public ACLs, restrict bucket policy principals and enable S3 Block Public Access.",
    5.15,
    2.38,
    3.15,
    1.0,
    size=13,
    color=INK,
)
text(
    s,
    "Suggested fix, not applied: aws_s3_bucket_public_access_block with all four settings true",
    5.15,
    3.5,
    3.15,
    1.2,
    size=12,
    color=SLATE,
)
arrow(s, 8.55, 3.3, 9.15, 3.3, color=TEAL)
card(s, 9.2, 1.8, 3.55, 3.0, GREEN_LIGHT)
text(s, "secure.tf", 9.45, 1.95, 3.1, 0.35, size=15, color=GREEN, bold=True)
text(s, "0", 9.45, 2.3, 1.3, 1.0, size=60, color=GREEN, bold=True, font=HEAD)
text(s, ["grade A", "gate passed"], 10.7, 2.55, 1.9, 0.8, size=16, color=GREEN, bold=True)
text(s, ["0 findings", "11 resources, 1 file"], 9.45, 3.55, 3.1, 0.9, size=13, color=INK)
rows = [
    ("Same story in other formats and in the CLI", "Result"),
    (
        "cloudformation/insecure.yaml  and  cloudformation-json/insecure.json",
        "12 findings, 87, F, fail",
    ),
    ("cloudformation/secure.yaml  and  cloudformation-json/secure.json", "0 findings, 0, A, pass"),
    ("guardrail scan samples/terraform/insecure.tf  /  secure.tf", "exit code 1  /  0"),
]
table(s, rows, 0.6, 5.05, [8.0, 4.15], row_h=0.42, size=13, head_fill=NAVY_2)

# 10. Testing and quality ------------------------------------------------------------------------
s = content_slide(
    "489 tests, 92% coverage, and the limits we state",
    "Testing, quality gates, limitations",
    10,
    "30 seconds (5:15). "
    "Coverage is branch coverage across the whole package, and CI fails below 80%. "
    "The per-area figures come from the prompt 10 quality run (docs/quality-run-2026-12-12.txt). "
    "Then read the limitations aloud: they are the honest edges of a static scanner.",
)
stats = [
    ("489", "tests passed"),
    ("92.36%", "branch coverage"),
    ("3 / 3", "import contracts"),
    ("0", "bandit issues"),
]
for i, (big, label) in enumerate(stats):
    x = 0.6 + i * 2.0
    card(s, x, 1.8, 1.85, 1.3, MIST)
    text(
        s, big, x, 1.9, 1.85, 0.7, size=28, color=TEAL, bold=True, font=HEAD, align=PP_ALIGN.CENTER
    )
    text(s, label, x, 2.6, 1.85, 0.4, size=12, color=SLATE, align=PP_ALIGN.CENTER)
areas = [
    ("Domain", 93.1),
    ("Use cases", 94.4),
    ("Parsers", 91.0),
    ("Checks", 86.1),
    ("Scoring", 96.2),
    ("Repositories", 97.2),
    ("API", 96.0),
    ("CLI", 93.6),
    ("Dashboard", 87.9),
]
cov = CategoryChartData()
cov.categories = [a for a, _ in areas]
cov.add_series("Coverage %", [v for _, v in areas])
chart = s.shapes.add_chart(
    XL_CHART_TYPE.BAR_CLUSTERED, Inches(0.6), Inches(3.3), Inches(7.85), Inches(3.6), cov
).chart
style_chart(chart, "Coverage by area (%); CI minimum is 80", TEAL, number_format="0.0")
chart.value_axis.minimum_scale, chart.value_axis.maximum_scale = 0, 105
chart.category_axis.reverse_order = True
card(s, 8.8, 1.8, 3.95, 2.5, MIST)
text(s, "Gates in CI and pre-commit", 9.05, 1.95, 3.5, 0.35, size=15, color=NAVY, bold=True)
bullets(
    s,
    [
        "ruff format and lint, mypy --strict",
        "import-linter, architecture tests",
        "bandit, pip-audit, detect-secrets",
        "pytest with coverage >= 80%",
        "guardrail gate on the secure samples",
    ],
    9.05,
    2.4,
    3.55,
    1.9,
    size=12,
    gap=3,
)
card(s, 8.8, 4.45, 3.95, 2.45, AMBER_LIGHT)
text(s, "Known limitations", 9.05, 4.6, 3.5, 0.35, size=15, color=NAVY, bold=True)
bullets(
    s,
    [
        "Static only: no plan values, modules or live state",
        "AWS rules only; secret detection is pattern-based",
        "One optional API key; no RBAC",
        "Score ranks risk; it is not compliance",
    ],
    9.05,
    5.05,
    3.55,
    1.85,
    size=12,
    gap=3,
)

# 11. Vibe-coding workflow ------------------------------------------------------------------------
s = content_slide(
    "13 prompts, one AI tool, no hand-written code",
    "Vibe-coding workflow",
    11,
    "40 seconds (5:45). "
    "Tool: Claude Code (Anthropic), one session on the developer's PC through Remote "
    "Control, with prompts typed into a Claude project. prompts.md has all 13 prompts verbatim; "
    "prompt 13 produced this deck. The chart is the elapsed time the agent reported when each "
    "build prompt finished. Then give two or three of the fixes the agent found itself. Be "
    "honest: there is no git history, so 'no manual edits' is a process record, not a proof.",
)
elapsed = [3, 17, 34, 50, 58, 67, 78, 90, 99, 111, 128, 141]
ed = CategoryChartData()
ed.categories = [f"P{i}" for i in range(1, 13)]
ed.add_series("Elapsed minutes", elapsed)
chart = s.shapes.add_chart(
    XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.6), Inches(1.75), Inches(6.3), Inches(3.3), ed
).chart
style_chart(chart, "Elapsed minutes when prompts 1-12 finished", NAVY_2, label_size=10)
chart.value_axis.minimum_scale, chart.value_axis.maximum_scale = 0, 165
facts = [
    ("Tool", "Claude Code (Anthropic) via Remote Control"),
    ("Prompts", "13, verbatim and timestamped in prompts.md"),
    ("Clock", "MVP built by 1 h 51 m (P10); audited at 2 h 21 m"),
]
for i, (h, d) in enumerate(facts):
    y = 5.3 + i * 0.52
    text(s, h, 0.6, y, 1.2, 0.4, size=14, color=TEAL, bold=True)
    text(s, d, 1.8, y, 5.1, 0.4, size=14, color=INK)
card(s, 7.2, 1.75, 5.55, 5.15, NAVY)
text(s, "Fixes the agent found and made", 7.45, 1.92, 5.1, 0.4, size=16, color=AMBER, bold=True)
fixes = [
    "Chunked uploads skipped the 5 MB check; now counted while streaming (P10)",
    "The API key could appear in a config printout; now hidden (P10)",
    "A safety check used assert, which python -O strips; now a real error (P10)",
    "The dashboard crashed on its first upload, caught in its own browser check (P8)",
    "A tool log holding environment tokens landed in the repo; deleted, logs ignored (P11)",
    "No CloudFormation JSON sample to demo; added with a parity test (P12)",
]
bullets(s, fixes, 7.45, 2.5, 5.1, 4.3, size=14, color=WHITE, gap=9)

# 12. Roadmap and conclusion -----------------------------------------------------------------------
s = dark_slide(
    "25 seconds (6:25), ending by 6:50. "
    "Close on what was proven, what comes next, and what still needs the owner's "
    "decision. Invite questions."
)
text(s, "ROADMAP AND CONCLUSION", 0.8, 0.6, 9, 0.4, size=14, color=AMBER, bold=True)
text(
    s,
    "A working, tested assessment MVP, not a certified product",
    0.8,
    1.05,
    11.8,
    0.8,
    size=32,
    color=WHITE,
    bold=True,
    font=HEAD,
)
cols = [
    (
        "Proven today",
        TEAL,
        [
            "Terraform, CloudFormation YAML and JSON scanned",
            "Public S3 and public SSH flagged",
            "87 / F to 0 / A; CLI gate exits 1 / 0",
            "API, dashboard, SARIF; 489 tests, 92%",
        ],
    ),
    (
        "Next",
        TEAL,
        [
            "Azure and GCP rule packs",
            "Terraform plan JSON input; waivers with expiry",
            "SSO, RBAC and audit log; PostgreSQL migrations",
            "PR comments and Code Scanning by default",
        ],
    ),
    (
        "Pending decisions",
        AMBER,
        [
            "Licence: MIT or evaluation-only",
            "Publish the public GitHub repository",
            "Run Docker Compose once Docker Desktop starts",
        ],
    ),
]
for i, (h, col, items) in enumerate(cols):
    x = 0.8 + i * 4.0
    card(s, x, 2.3, 3.75, 3.6, NAVY_2)
    text(s, h, x + 0.25, 2.48, 3.3, 0.4, size=18, color=col, bold=True)
    bullets(s, items, x + 0.25, 3.0, 3.3, 2.8, size=16, color=SOFT, gap=8)
text(
    s,
    "Thank you. Questions?     Evidence: docs/REQUIREMENTS_TRACEABILITY.md",
    0.8,
    6.55,
    11.5,
    0.4,
    size=15,
    color=MUTED,
)

if len(prs.slides) != TOTAL:
    raise SystemExit(f"expected {TOTAL} slides, built {len(prs.slides)}")
prs.save(OUT)
print(OUT)
