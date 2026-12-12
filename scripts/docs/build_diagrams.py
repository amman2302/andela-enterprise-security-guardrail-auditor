"""Generate the editable Draw.io diagrams under docs/diagrams/.

Run: python scripts/docs/build_diagrams.py
Output files are plain (uncompressed) mxGraph XML, so they open and edit in
diagrams.net / draw.io desktop / the VS Code Draw.io extension and diff in git.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parents[2] / "docs" / "diagrams"

# Palette (fill, stroke) per role
C = {
    "actor": ("#F5F5F5", "#666666"),
    "driving": ("#DAE8FC", "#6C8EBF"),
    "core": ("#D5E8D4", "#82B366"),
    "domain": ("#B9E0A5", "#4D7F3A"),
    "port": ("#FFF2CC", "#D6B656"),
    "driven": ("#E1D5E7", "#9673A6"),
    "data": ("#F8CECC", "#B85450"),
    "future": ("#FFFFFF", "#999999"),
    "group": ("#FAFAFA", "#B3B3B3"),
}


def _label(text: str) -> str:
    """Escape for an XML attribute; newlines become HTML line breaks (labels use html=1)."""
    return escape(text, {'"': "&quot;"}).replace("\n", "&lt;br&gt;")


class Diagram:
    def __init__(self, name: str, width: int = 1600, height: int = 1000) -> None:
        self.name, self.width, self.height = name, width, height
        self.cells: list[str] = []
        self._n = 0

    def _id(self) -> str:
        self._n += 1
        return f"c{self._n}"

    def box(
        self,
        label: str,
        x: int,
        y: int,
        w: int = 180,
        h: int = 60,
        role: str = "core",
        shape: str = "rounded=1",
        extra: str = "",
        parent: str = "1",
    ) -> str:
        fill, stroke = C[role]
        dashed = "dashed=1;" if role == "future" else ""
        style = (
            f"{shape};whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
            f"fontSize=12;{dashed}{extra}"
        )
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value="{_label(label)}" style="{style}" '
            f'vertex="1" parent="{parent}"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" '
            f'as="geometry"/></mxCell>'
        )
        return cid

    def group(self, label: str, x: int, y: int, w: int, h: int, role: str = "group") -> str:
        return self.box(
            label,
            x,
            y,
            w,
            h,
            role,
            shape="rounded=1;arcSize=3",
            extra="verticalAlign=top;align=left;spacingLeft=10;fontStyle=1;fontSize=13;",
        )

    def actor(self, label: str, x: int, y: int) -> str:
        return self.box(
            label,
            x,
            y,
            40,
            70,
            "actor",
            shape="shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top",
        )

    def db(self, label: str, x: int, y: int, w: int = 140, h: int = 80, role: str = "data") -> str:
        return self.box(label, x, y, w, h, role, shape="shape=cylinder3;boundedLbl=1;size=12")

    def text(self, label: str, x: int, y: int, w: int = 400, h: int = 30, size: int = 18) -> str:
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value="{_label(label)}" style="text;html=1;fontSize={size};'
            f'fontStyle=1;align=left;verticalAlign=middle;" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )
        return cid

    def edge(
        self, src: str, tgt: str, label: str = "", dashed: bool = False, extra: str = ""
    ) -> str:
        cid = self._id()
        style = (
            "edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;"
            f"fontSize=11;{'dashed=1;' if dashed else ''}{extra}"
        )
        self.cells.append(
            f'<mxCell id="{cid}" value="{_label(label)}" style="{style}" edge="1" parent="1" '
            f'source="{src}" target="{tgt}"><mxGeometry relative="1" as="geometry"/></mxCell>'
        )
        return cid

    def arrow(
        self, x1: int, y1: int, x2: int, y2: int, label: str = "", dashed: bool = False
    ) -> str:
        cid = self._id()
        style = (
            f"html=1;endArrow=block;endFill=1;fontSize=11;labelBackgroundColor=#FFFFFF;"
            f"{'dashed=1;' if dashed else ''}"
        )
        self.cells.append(
            f'<mxCell id="{cid}" value="{_label(label)}" style="{style}" edge="1" parent="1">'
            f'<mxGeometry relative="1" as="geometry"><mxPoint x="{x1}" y="{y1}" as="sourcePoint"/>'
            f'<mxPoint x="{x2}" y="{y2}" as="targetPoint"/></mxGeometry></mxCell>'
        )
        return cid

    def write(self, filename: str) -> Path:
        body = "".join(self.cells)
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<mxfile host="app.diagrams.net" agent="iac-auditor-docs" version="24.0.0">'
            f'<diagram id="{filename}" name="{escape(self.name)}">'
            f'<mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" '
            f'connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.width}" '
            f'pageHeight="{self.height}" math="0" shadow="0"><root><mxCell id="0"/>'
            f'<mxCell id="1" parent="0"/>{body}</root></mxGraphModel></diagram></mxfile>\n'
        )
        path = OUT / filename
        path.write_text(xml, encoding="utf-8")
        return path


def solution_architecture() -> Path:
    d = Diagram("Solution architecture")
    d.text("IaC Security Auditor: solution architecture (MVP)", 40, 20, 700)
    eng, ci, sec = (
        d.actor("Engineer", 60, 120),
        d.actor("CI pipeline", 60, 300),
        d.actor("Security reviewer", 60, 520),
    )
    repo = d.db("IaC repository\n.tf / .yaml / .json", 200, 200, 160, 90, "actor")
    cli = d.box("CLI (Typer + Rich)\nguardrail scan | push", 420, 200, 200, 70, "driving")
    dash = d.box("Streamlit + Plotly dashboard\n(REST client only)", 420, 520, 200, 70, "driving")
    g = d.group("Auditor service (FastAPI process)", 700, 120, 560, 520)
    api = d.box("REST API /api/v1\nauth, validation, OpenAPI", 740, 170, 220, 70, "driving")
    core = d.box(
        "Hexagon core\nuse cases + domain\n(PolicyEngine, RiskScorer port)",
        740,
        300,
        220,
        90,
        "core",
    )
    adp = d.box(
        "Driven adapters\nparsers, checks, policy,\npersistence, scoring, reporting",
        1000,
        300,
        220,
        90,
        "driven",
    )
    db = d.db("SQLite (default)\nPostgreSQL-ready", 1010, 480, 170, 90)
    rules = d.box(
        "YAML rule baseline\nrules/baseline.yaml",
        740,
        490,
        220,
        70,
        "port",
        shape="shape=document;boundedLbl=1",
    )
    fut = d.box(
        "Future: live cloud inventory\nAWS / Azure / GCP SDK adapters", 1320, 300, 230, 80, "future"
    )
    d.edge(eng, cli, "runs")
    d.edge(ci, cli, "--fail-on high")
    d.edge(repo, cli, "reads files")
    d.edge(sec, dash, "browser")
    d.edge(cli, api, "push: HTTPS + X-API-Key")
    d.edge(cli, core, "local mode (in-process)", dashed=True)
    d.edge(dash, api, "HTTPS + X-API-Key")
    d.edge(api, core, "inbound ports")
    d.edge(core, adp, "outbound ports")
    d.edge(adp, db, "SQLAlchemy 2.x")
    d.edge(adp, rules, "yaml.safe_load")
    d.edge(fut, adp, "Resource (future)", dashed=True)
    _ = g
    return d.write("01-solution-architecture.drawio")


def hexagonal() -> Path:
    d = Diagram("Hexagonal architecture", 1700, 1000)
    d.text("Hexagonal architecture: ports and adapters", 40, 20, 700)
    hexa = d.box(
        "",
        560,
        140,
        560,
        640,
        "core",
        shape="shape=hexagon;perimeter=hexagonPerimeter2;size=0.18",
        extra="opacity=60;",
    )
    d.box(
        "Application hexagon (framework-free)",
        690,
        160,
        300,
        30,
        "core",
        shape="text",
        extra="fontStyle=1;fontSize=14;align=center;",
    )
    inb = d.box(
        "Inbound ports\nRunScan, GetScan, ListScans,\nListFindings, ListRules, ExportReport",
        640,
        260,
        220,
        100,
        "port",
    )
    app = d.box(
        "Application use cases\nscan_service, query_service,\nreport_service",
        730,
        400,
        220,
        80,
        "core",
    )
    dom = d.box(
        "Domain\nResource, Scan, Finding, Rule,\n"
        "RiskAssessment, resource_types,\nevaluation, redaction",
        730,
        520,
        220,
        100,
        "domain",
    )
    outb = d.box(
        "Outbound ports\nParserPort (+ ParserRegistry),\nPolicyRepository, ScanRepository,\n"
        "FindingsRepository, RiskScorer,\nReportExporter, Clock, IdGenerator",
        860,
        640,
        230,
        120,
        "port",
    )
    left = [
        ("FastAPI REST adapter\nauditor/api", 160),
        ("Typer CLI adapter\nauditor/cli", 300),
        ("Future: GitHub App / webhook", 440),
    ]
    for label, y in left:
        b = d.box(label, 260, y, 220, 70, "future" if "Future" in label else "driving")
        d.edge(b, inb, "", dashed="Future" in label)
    right = [
        ("Parsers: Terraform (hcl2),\nCloudFormation YAML", 140),
        ("Parser: CloudFormation JSON", 250),
        ("Policy: YamlPolicyRepository", 360),
        ("Persistence: SQLAlchemy\nScan/Findings repositories", 470),
        ("Scoring: WeightedSeverityScorer", 580),
        ("Reporting: JSON, CSV,\nSARIF, Markdown", 690),
    ]
    for label, y in right:
        b = d.box(label, 1250, y, 240, 70, "driven")
        d.edge(b, outb, "implements", dashed=True)
    boot = d.box(
        "Composition root\nauditor/bootstrap (settings, container)", 680, 840, 320, 60, "actor"
    )
    d.edge(inb, app)
    d.edge(app, dom)
    d.edge(app, outb)
    d.edge(boot, hexa, "wires adapters into use cases", dashed=True)
    d.box(
        "Rule: dependencies point inwards only.\nEnforced by tests/architecture + import-linter.",
        40,
        860,
        420,
        60,
        "port",
        shape="shape=note;size=14",
    )
    return d.write("02-hexagonal-architecture.drawio")


def multicloud() -> Path:
    d = Diagram("Multi-cloud adapters", 1700, 900)
    d.text("Multi-cloud model: one normalised Resource for every format and cloud", 40, 20, 900)
    d.group("ParserPort adapters (one per format)", 40, 90, 300, 520)
    tf = d.box(
        "Terraform HCL\n(python-hcl2)\naws_* / azurerm_* / google_*", 80, 140, 220, 70, "driven"
    )
    cy = d.box("CloudFormation YAML\n(CfnSafeLoader, !Ref/!Sub...)", 80, 250, 220, 70, "driven")
    cj = d.box("CloudFormation JSON\n(json)", 80, 360, 220, 60, "driven")
    fut = d.box("Future: Bicep, ARM,\nKubernetes, Pulumi", 80, 460, 220, 60, "future")
    conv = d.box(
        "Domain conventions (data)\nresource_types.py\n"
        "aws_db_instance -> aws_rds_instance\nAWS::RDS::DBInstance -> aws_rds_instance\n"
        "+ secret redaction",
        460,
        90,
        330,
        120,
        "domain",
    )
    res = d.db(
        "Resource\nprovider + resource_type\n(aws_rds_instance, ...)\n+ source_file / source_line",
        520,
        300,
        230,
        130,
        "domain",
    )
    ev = d.box("PolicyEngine + registered\nchecks (provider-agnostic)", 900, 320, 220, 80, "core")
    rules = d.box(
        "rules/baseline.yaml\n(rules = data, checks = code)",
        900,
        480,
        220,
        70,
        "port",
        shape="shape=document;boundedLbl=1",
    )
    clouds = d.box(
        "Providers today: AWS (MVP)\nExtension points: Azure, GCP\n(convention rows + rules)",
        1220,
        90,
        300,
        80,
        "port",
        shape="shape=note;size=14",
    )
    live = d.box(
        "Future: live inventory\nboto3 / azure-sdk / google-cloud", 460, 520, 260, 70, "future"
    )
    for p in (tf, cy, cj):
        d.edge(p, res)
        d.edge(conv, p, "uses", dashed=True)
    d.edge(fut, res, dashed=True)
    d.edge(live, res, "same Resource contract", dashed=True)
    d.edge(res, ev)
    d.edge(rules, ev, "target normalised types")
    _ = clouds
    d.box(
        "Add a format: new ParserPort adapter + register in bootstrap.\n"
        "Add a cloud: convention rows + check adapters + YAML rules. Engine unchanged.",
        900,
        640,
        620,
        60,
        "port",
        shape="shape=note;size=14",
    )
    return d.write("03-multi-cloud-adapters.drawio")


def data_flow() -> Path:
    parts = [
        "User / CI",
        "CLI or Dashboard",
        "FastAPI /api/v1",
        "Input validation",
        "RunScan use case",
        "ParserRegistry / ParserPort",
        "PolicyRepository",
        "PolicyEngine + checks",
        "RiskScorer",
        "Repositories",
    ]
    d = Diagram("Data flow (scan sequence)", 1750, 1050)
    d.text("Data flow: POST /api/v1/scans", 40, 20, 600)
    step, top, bottom = 165, 80, 1040
    xs = [60 + i * step for i in range(len(parts))]
    for x, name in zip(xs, parts, strict=True):
        d.box(
            name,
            x,
            top,
            140,
            bottom - top,
            "driving" if x < xs[3] else ("core" if x in (xs[4], xs[7]) else "driven"),
            shape="shape=umlLifeline;perimeter=lifelinePerimeter;container=0;collapsible=0;size=50",
            extra="participant=label;",
        )
    msgs = [
        (0, 1, "scan files / upload zip"),
        (1, 2, "POST /scans multipart + X-API-Key"),
        (2, 3, "size, type, count, zip traversal, UTF-8"),
        (3, 2, "validated paths (private temp dir)"),
        (2, 4, "ScanCommand"),
        (4, 5, "parse(path) per file"),
        (5, 4, "Resource[] (normalised, redacted) | ParseError"),
        (4, 6, "load_policy()"),
        (6, 4, "Policy (version hash)"),
        (4, 7, "evaluate(policy, resources)"),
        (7, 4, "findings, unknowns"),
        (4, 8, "assess(findings)"),
        (8, 4, "score, grade, gate, breakdowns"),
        (4, 9, "save(scan), add_many(findings)"),
        (4, 2, "Scan"),
        (2, 1, "201 ScanResponse"),
        (1, 2, "GET /scans/{id}/findings"),
        (2, 1, "findings + remediation"),
    ]
    y = 170
    for i, (a, b, label) in enumerate(msgs, start=1):
        d.arrow(xs[a] + 70, y, xs[b] + 70, y, f"{i}. {label}", dashed=b < a)
        y += 42
    return d.write("04-data-flow-sequence.drawio")


def deployment() -> Path:
    d = Diagram("Deployment", 1700, 950)
    d.text("Deployment views", 40, 20, 600)
    d.group("Developer laptop / CI runner", 40, 90, 300, 220)
    cli = d.box("auditor CLI\nlocal scan (offline)", 80, 150, 220, 60, "driving")
    d.box("pip install -e .  |  ./tasks.ps1", 80, 230, 220, 40, "actor")
    d.group("MVP: single host (two processes or docker compose)", 420, 90, 620, 420)
    dash = d.box("streamlit\ndashboard :8501", 460, 150, 200, 70, "driving")
    api = d.box("uvicorn\nFastAPI app :8000", 780, 150, 200, 70, "driving")
    db = d.db("SQLite file\n./auditor.db", 800, 300, 170, 90)
    rules = d.box(
        "./rules\n(read-only)", 470, 310, 180, 60, "port", shape="shape=document;boundedLbl=1"
    )
    d.edge(cli, api, "guardrail push (HTTPS)")
    d.edge(dash, api, "REST /api/v1")
    d.edge(api, db, "SQLAlchemy")
    d.edge(api, rules, "load baseline")
    d.group("Future: production-style", 1100, 90, 560, 600, "future")
    lb = d.box("Reverse proxy / TLS\nOIDC SSO", 1260, 140, 220, 60, "future")
    api2 = d.box("API replicas\n(stateless)", 1140, 260, 200, 60, "future")
    dash2 = d.box("Dashboard replicas", 1400, 260, 200, 60, "future")
    pg = d.db("Managed PostgreSQL\n(RLS per tenant)", 1150, 400, 180, 90, "future")
    q = d.box("Job queue +\nscan workers", 1410, 410, 180, 60, "future")
    sec = d.box("Secrets manager\n(API keys, DB creds)", 1280, 560, 200, 60, "future")
    d.edge(lb, api2, dashed=True)
    d.edge(lb, dash2, dashed=True)
    d.edge(dash2, api2, dashed=True)
    d.edge(api2, pg, dashed=True)
    d.edge(api2, q, dashed=True)
    d.edge(sec, api2, dashed=True)
    d.box(
        "Moving SQLite -> PostgreSQL is a DATABASE_URL change (Alembic before schema changes).",
        420,
        560,
        620,
        50,
        "port",
        shape="shape=note;size=14",
    )
    return d.write("05-deployment.drawio")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for fn in (solution_architecture, hexagonal, multicloud, data_flow, deployment):
        print(fn())
