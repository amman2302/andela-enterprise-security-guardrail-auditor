"""Plotly figures for the dashboard. Inputs are helper outputs (plain dicts)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import plotly.graph_objects as go

from dashboard.helpers import GAUGE_BANDS, GRADE_COLORS

_LAYOUT: dict[str, Any] = {
    "margin": {"l": 10, "r": 10, "t": 40, "b": 10},
    "font": {"size": 13},
    "height": 320,
}


def risk_gauge(score: int, grade: str) -> go.Figure:
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 40}},
            title={"text": f"Risk score · grade {grade}", "font": {"size": 16}},
            gauge={
                "axis": {"range": [0, 100], "tickvals": [0, 10, 30, 50, 70, 100]},
                "bar": {"color": GRADE_COLORS.get(grade, "#334155"), "thickness": 0.3},
                "steps": [{"range": [lo, hi], "color": c} for lo, hi, c in GAUGE_BANDS],
                "threshold": {"line": {"color": "#111827", "width": 3}, "value": score},
            },
        )
    )
    fig.update_layout(**{**_LAYOUT, "height": 280, "margin": {"l": 40, "r": 40, "t": 50, "b": 10}})
    return fig


def severity_bar(rows: Sequence[dict[str, Any]]) -> go.Figure:
    fig = go.Figure(
        go.Bar(
            x=[r["severity"].title() for r in rows],
            y=[r["count"] for r in rows],
            marker_color=[r["color"] for r in rows],
            text=[r["count"] for r in rows],
            textposition="outside",
            hovertemplate="%{x}: %{y} findings<extra></extra>",
        )
    )
    fig.update_layout(title="Findings by severity", yaxis_title="Findings", **_LAYOUT)
    return fig


def top_rules_bar(rows: Sequence[dict[str, Any]]) -> go.Figure:
    rows = list(reversed(rows))  # largest on top
    fig = go.Figure(
        go.Bar(
            x=[r["weighted"] for r in rows],
            y=[r["rule_id"] for r in rows],
            orientation="h",
            marker_color=[r["color"] for r in rows],
            customdata=[[r["severity"], r["count"]] for r in rows],
            hovertemplate="%{y}<br>%{customdata[0]} · %{customdata[1]} finding(s)"
            "<br>weighted %{x}<extra></extra>",
        )
    )
    fig.update_layout(
        title="Top failing rules",
        xaxis_title="Weighted severity",
        **_LAYOUT,
    )
    return fig


def file_risk_bar(rows: Sequence[dict[str, Any]]) -> go.Figure:
    rows = list(reversed(rows))
    fig = go.Figure(
        go.Bar(
            x=[r["weighted"] for r in rows],
            y=[r["file"] for r in rows],
            orientation="h",
            marker_color="#475569",
            customdata=[r["count"] for r in rows],
            hovertemplate="%{y}<br>%{customdata} finding(s) · weighted %{x}<extra></extra>",
        )
    )
    fig.update_layout(
        title="Risk by file",
        xaxis_title="Weighted severity",
        **{**_LAYOUT, "height": 140 + 36 * max(len(rows), 1)},
    )
    return fig


def trend_line(rows: Sequence[dict[str, Any]]) -> go.Figure:
    fig = go.Figure()
    for source in sorted({r["source"] for r in rows}):
        pts = [r for r in rows if r["source"] == source]
        fig.add_trace(
            go.Scatter(
                x=[p["created_at"] for p in pts],
                y=[p["score"] for p in pts],
                name=source,
                mode="lines+markers",
                customdata=[[p["grade"], p["findings"], p["gate"]] for p in pts],
                hovertemplate=(
                    f"{source}<br>%{{x}}<br>score %{{y}} · grade %{{customdata[0]}}"
                    "<br>%{customdata[1]} findings · gate %{customdata[2]}<extra></extra>"
                ),
            )
        )
    for lo, hi, color in [(50, 100, "#FEE2E2")]:
        fig.add_hrect(
            y0=lo,
            y1=hi,
            fillcolor=color,
            opacity=0.4,
            line_width=0,
            annotation_text="above default gate threshold (50)",
            annotation_position="bottom right",
        )
    fig.update_layout(
        title="Risk score across saved scans",
        yaxis={"range": [0, 100], "title": "Risk score"},
        xaxis_title="Scan time (UTC)",
        legend={"orientation": "h", "y": -0.25},
        **{**_LAYOUT, "height": 380},
    )
    return fig
