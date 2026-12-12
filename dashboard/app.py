"""Streamlit dashboard entry point (``streamlit run dashboard/app.py``).

Boundary: the dashboard is a pure REST client. It reads ``AUDITOR_API_BASE_URL`` and
``AUDITOR_API_KEY`` and calls ``/api/v1`` only (via ``DashboardApiClient``); it never imports
the ``auditor`` package or touches the database, so it gets the same validation, limits and
authentication as any other client.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # `streamlit run dashboard/app.py` runs this file as a script
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

from dashboard import charts
from dashboard.api_client import DashboardApiClient, DashboardApiError
from dashboard.helpers import (
    ALLOWED_UPLOAD_TYPES,
    RECOMMENDATION_NOTE,
    SCORE_NOTE,
    SEVERITIES,
    SEVERITY_TEXT,
    check_upload,
    describe_error,
    filter_options,
    finding_heading,
    finding_rows,
    gate_label,
    md_escape,
    risk_by_file,
    scan_option_label,
    severity_breakdown,
    severity_label,
    severity_tiles,
    top_rules,
    trend_rows,
)

st.set_page_config(page_title="IaC Security Auditor", page_icon="🛡️", layout="wide")


@st.cache_resource
def api() -> DashboardApiClient:
    return DashboardApiClient()


@st.cache_data(ttl=15, show_spinner=False)
def cached(method: str, *args: Any, **kwargs: Any) -> Any:
    return getattr(api(), method)(*args, **kwargs)


def show_error(err: DashboardApiError) -> None:
    kind, message = describe_error(err)
    {"down": st.error, "validation": st.warning, "auth": st.error, "not_found": st.info}.get(
        kind, st.error
    )(message, icon="⚠️")


def fetch(method: str, *args: Any, **kwargs: Any) -> Any:
    try:
        return cached(method, *args, **kwargs)
    except DashboardApiError as err:
        show_error(err)
        return None


# --- sidebar: API status and scan selection --------------------------------------------------

st.sidebar.title("🛡️ IaC Security Auditor")
health = api().health()
if health.get("status") == "ok":
    st.sidebar.success(f"API connected · v{health.get('version')}", icon="🟢")
elif health.get("status") == "unreachable":
    st.sidebar.error("API unreachable", icon="🔴")
    st.title("IaC Security Auditor")
    st.error(describe_error(DashboardApiError(0, "connection_error", ""))[1], icon="🔌")
    st.caption(f"Expected at `{api().base_url}`.")
    if st.button("Retry"):
        st.rerun()
    st.stop()
else:
    st.sidebar.warning(f"API degraded (database: {health.get('database')})", icon="🟠")

scans_page = fetch("list_scans", limit=100) or {"items": [], "total": 0}
scans: list[dict[str, Any]] = scans_page["items"]
ids = [s["id"] for s in scans]
# A new upload asks for its scan to be selected; apply it before the selectbox is created.
if "pending_scan" in st.session_state:
    st.session_state["selected_scan"] = st.session_state.pop("pending_scan")
if st.session_state.get("selected_scan") not in ids:
    st.session_state["selected_scan"] = ids[0] if ids else None
if scans:
    st.sidebar.selectbox(
        "Scan",
        ids,
        key="selected_scan",
        format_func=lambda i: scan_option_label(next(s for s in scans if s["id"] == i)),
        help="Newest first. Uploading a file selects its scan automatically.",
    )
    st.sidebar.caption(f"{scans_page['total']} saved scan(s)")
st.sidebar.divider()
st.sidebar.caption(SCORE_NOTE)
st.sidebar.caption(RECOMMENDATION_NOTE)

selected_id: str | None = st.session_state.get("selected_scan")
scan: dict[str, Any] | None = fetch("get_scan", selected_id) if selected_id else None

st.title("IaC Security Auditor")
tabs = st.tabs(["⬆️ Upload & Scan", "🎯 Risk Overview", "📋 Findings", "📊 Analysis", "📈 Trend"])


def no_scan_yet() -> None:
    st.info(
        "No scans yet. Upload Terraform or CloudFormation files in **Upload & Scan** "
        "(or run `.\\tasks.ps1 seed` for demo data).",
        icon="ℹ️",
    )


# --- 1. Upload & Scan ------------------------------------------------------------------------

with tabs[0]:
    st.subheader("Upload & Scan")
    st.caption(
        "Supported: Terraform `.tf`, CloudFormation `.yaml` / `.yml` / `.json`, or a `.zip` "
        "of those. Up to 5 MB per scan. Files are scanned offline and never changed."
    )
    with st.form("upload", clear_on_submit=False):
        files = st.file_uploader(
            "IaC files", type=list(ALLOWED_UPLOAD_TYPES), accept_multiple_files=True
        )
        source = st.text_input(
            "Source name",
            value="my-app",
            help="Groups scans of the same repository or app in the trend.",
        )
        submitted = st.form_submit_button("Run scan", type="primary")
    if submitted:
        check = check_upload([(f.name, f.size) for f in files or []], source)
        if not check.ok:
            for problem in check.errors:
                st.warning(problem, icon="⚠️")
        else:
            try:
                with st.spinner("Uploading and scanning..."):
                    result = api().upload(
                        [(f.name, f.getvalue()) for f in files or []], source.strip()
                    )
            except DashboardApiError as err:
                show_error(err)
            else:
                cached.clear()
                st.session_state["pending_scan"] = result["id"]
                st.session_state["last_upload"] = result
                st.rerun()
    last = st.session_state.get("last_upload")
    if last and last["id"] == selected_id:
        gate_ok = last["gate_status"] == "pass"
        (st.success if gate_ok else st.error)(
            f"Scan complete: **{last['finding_count']} finding(s)**, risk score "
            f"**{last['risk_score']}/100**, grade **{last['grade']}**, "
            f"{gate_label(last['gate_status']).lower()}.",
            icon="✅" if gate_ok else "⛔",
        )
        if last["finding_count"] == 0:
            st.caption(
                "No rule in the active baseline was violated by these files. This is not "
                "proof of security; see the limitations in the docs."
            )
        for problem in last.get("errors") or []:
            st.warning(f"Not scanned: {md_escape(problem)}", icon="📄")
        st.caption("Open **Risk Overview**, **Findings** and **Analysis** for details.")

# --- 2. Risk Overview ------------------------------------------------------------------------

with tabs[1]:
    if not scan:
        no_scan_yet()
    elif scan["risk_score"] is None:
        st.warning(f"Scan status: {scan['status']}. No risk score is available.", icon="⚠️")
        for problem in scan.get("errors") or []:
            st.caption(problem)
    else:
        st.subheader(f"Risk Overview · {md_escape(scan['source_name'])}")
        left, right = st.columns([3, 2], gap="large")
        with left:
            st.plotly_chart(charts.risk_gauge(scan["risk_score"], scan["grade"]))
        with right:
            m1, m2 = st.columns(2)
            m1.metric("Grade", scan["grade"])
            m2.metric("Total findings", scan["finding_count"])
            m3, m4 = st.columns(2)
            m3.metric("Files scanned", scan["file_count"])
            m4.metric("Resources", scan["resource_count"])
            gate = (scan.get("risk") or {}).get("gate") or {}
            (st.success if gate.get("status") == "pass" else st.error)(
                gate_label(gate.get("status"))
            )
            for reason in gate.get("reasons") or []:
                st.caption(f"• {md_escape(reason)}")
        cols = st.columns(len(SEVERITIES))
        for col, (sev, count, color) in zip(cols, severity_tiles(scan), strict=True):
            col.markdown(
                f"<div style='border-radius:10px;padding:10px 12px;background:{color};"
                f"color:{SEVERITY_TEXT[sev]};text-align:center'>"
                f"<div style='font-size:0.85rem'>{sev.title()}"
                f"</div><div style='font-size:1.8rem;font-weight:700'>{count}</div></div>",
                unsafe_allow_html=True,
            )  # static colours and integers only
        if scan.get("unknown_count"):
            st.caption(
                f"{scan['unknown_count']} check(s) could not be decided statically "
                "(for example values from variables) and are not counted."
            )
        for problem in scan.get("errors") or []:
            st.warning(f"Not scanned: {md_escape(problem)}", icon="📄")
        st.caption(f"Policy {scan['policy_version']} · {SCORE_NOTE}")

# --- 3. Findings -----------------------------------------------------------------------------

with tabs[2]:
    if not scan:
        no_scan_yet()
    elif scan["finding_count"] == 0:
        st.success("No findings in this scan.", icon="✅")
    else:
        st.subheader("Findings")
        rules, files_ = filter_options(scan)
        f1, f2, f3 = st.columns([2, 2, 3])
        sev_sel = f1.multiselect("Severity", list(SEVERITIES), format_func=severity_label)
        rule_sel = f2.multiselect("Rule", rules)
        file_sel = f3.selectbox("File", ["All files", *files_])
        with st.spinner("Loading findings..."):
            page = fetch(
                "findings",
                scan["id"],
                severity=sev_sel or None,
                rule_id=rule_sel or None,
                file=None if file_sel == "All files" else file_sel,
            )
        if page is not None:
            items = page["items"]
            st.caption(f"{page['total']} of {scan['finding_count']} finding(s) match.")
            if not items:
                st.info("No findings match these filters.", icon="🔎")
            else:
                st.dataframe(
                    finding_rows(items),
                    hide_index=True,
                    column_config={
                        "Severity": st.column_config.TextColumn(width="small"),
                        "Line": st.column_config.NumberColumn(format="%d", width="small"),
                    },
                )
                st.markdown("##### Details")
                st.caption(RECOMMENDATION_NOTE)
                for f in items[:100]:
                    with st.expander(finding_heading(f)):
                        st.markdown(f"**{md_escape(f['title'])}**")
                        st.markdown(md_escape(f["message"]))
                        st.markdown("**Why it matters**")
                        st.markdown(md_escape(f["rationale"]))
                        st.markdown("**Recommended remediation**")
                        st.markdown(md_escape(f["remediation"]))
                        if f.get("fix_guidance"):
                            st.markdown("**Suggested fix (not applied)**")
                            st.markdown(md_escape(f["fix_guidance"]))
                        if f.get("fix_snippet"):
                            lang = "hcl" if f["file"].endswith(".tf") else "yaml"
                            st.code(f["fix_snippet"], language=lang)
                            st.caption("Example only. Review and adapt before changing your code.")
                        if f.get("frameworks"):
                            st.caption(
                                "Maps to: "
                                + ", ".join(
                                    f"{m['framework']} {m['control']}" for m in f["frameworks"]
                                )
                            )
                        if f.get("evidence"):
                            st.caption(
                                "Evidence (safe metadata): "
                                + ", ".join(f"{k}={v}" for k, v in f["evidence"].items())
                            )
                if len(items) > 100:
                    st.caption("Showing details for the first 100; narrow the filters to see more.")

# --- 4. Analysis -----------------------------------------------------------------------------

with tabs[3]:
    if not scan:
        no_scan_yet()
    elif scan["finding_count"] == 0:
        st.success("Nothing to analyse: this scan has no findings.", icon="✅")
    else:
        st.subheader("Analysis")
        a1, a2 = st.columns(2, gap="large")
        a1.plotly_chart(charts.severity_bar(severity_breakdown(scan)))
        a2.plotly_chart(charts.top_rules_bar(top_rules(scan)))
        st.plotly_chart(charts.file_risk_bar(risk_by_file(scan)))
        st.caption(
            "Weighted contribution = findings x severity weight from rules/scoring.yaml; "
            "it shows where fixing first lowers the score most."
        )

# --- 5. Trend --------------------------------------------------------------------------------

with tabs[4]:
    st.subheader("Trend")
    sources = sorted({s["source_name"] for s in scans})
    choice = st.selectbox("Source", ["All sources", *sources])
    with st.spinner("Loading trend..."):
        trend = fetch("trend", source_name=None if choice == "All sources" else choice, limit=60)
    rows = trend_rows(trend) if trend else []
    if not rows:
        st.info("No completed scans yet. The trend appears after the first scan.", icon="📈")
    else:
        st.plotly_chart(charts.trend_line(rows))
        st.dataframe(list(reversed(rows)), hide_index=True)
