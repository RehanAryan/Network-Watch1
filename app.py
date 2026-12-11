from __future__ import annotations
import json
import time
from datetime import datetime, timezone, timedelta
from html import escape
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from network_watch import storage
from network_watch.analyzer import analyze
from network_watch.config import (BACKUP_DESTINATION, BACKUP_END_HOUR, BACKUP_MAX_MIB,
                                  BACKUP_MIN_MIB, BACKUP_PORT, BACKUP_SOURCE,
                                  BACKUP_START_HOUR, LARGE_OUTBOUND_MIB,
                                  PORT_SWEEP_MIN_DISTINCT)
from network_watch.ingest import ingest_csv_bytes, ingest_file
from network_watch.reports import build_handoff

ROOT = Path(__file__).resolve().parent
CORE_PAGES = [
    "Overview", "Shift Brief", "Calendar (UTC)", "Network Analytics", "Live Tracking",
    "Traffic Analytics", "Port Activity", "Outbound Traffic", "Threat Intelligence",
    "Security Alerts", "Alert Investigation", "Triage Summary", "Host Explorer",
    "Data Quality", "Historical Trends", "Detection Rules", "Handoff",
    "Full Report (All)", "Settings"
]
ADVANCED_PAGES = ["Threat Intelligence", "Historical Trends", "Detection Rules", "Full Report (All)", "Settings"]
NAV_PAGES = CORE_PAGES
STATUSES = ["Open", "Investigating", "Escalated", "Dismissed - routine",
            "Dismissed - false positive", "Resolved"]

st.set_page_config(page_title="Network Watch | PS-05", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

# The original dashboard's left navigation remains available. This selector
# changes presentation only; it never changes detections or stored records.
if "nw_theme" not in st.session_state:
    st.session_state["nw_theme"] = "Midnight"

def apply_theme(theme: str) -> None:
    if theme == "Light":
        bg, panel, panel2, text_color, muted = "#eef3f9", "#ffffff", "#f6f9fd", "#142238", "#62748b"
        sidebar = "#f7f9fc"
        edge = "rgba(35,64,100,.14)"
        header_bg = "rgba(255,255,255,.92)"
    else:
        bg, panel, panel2, text_color, muted = "#090f1c", "#121d30", "#17243a", "#edf4ff", "#91a6c3"
        sidebar = "#0d1728"
        edge = "rgba(137,169,211,.16)"
        header_bg = "rgba(9,15,28,.90)"
    st.markdown(f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');
    :root{{--nw-bg:{bg};--nw-panel:{panel};--nw-panel2:{panel2};--nw-text:{text_color};--nw-muted:{muted};--nw-edge:{edge};--nw-sidebar:{sidebar};--nw-header:{header_bg};}}
    html,body,[class*="css"]{{font-family:'DM Sans',sans-serif;}}
    .stApp{{background:radial-gradient(ellipse at 76% -10%,rgba(49,108,190,.14),transparent 36%),var(--nw-bg);color:var(--nw-text);}}
    [data-testid="stHeader"]{{background:var(--nw-header);backdrop-filter:blur(14px);}}
    .block-container{{max-width:1580px;padding-top:1rem;padding-bottom:2.5rem;}}
    [data-testid="stSidebar"]{{background:var(--nw-sidebar);border-right:1px solid var(--nw-edge);}}
    [data-testid="stSidebar"]>div:first-child{{padding-top:1rem;}}
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p{{color:var(--nw-muted);}}
    [data-testid="stSidebar"] [data-testid="stRadio"] label{{padding:7px 10px;border-radius:10px;transition:all .16s ease;}}
    [data-testid="stSidebar"] [data-testid="stRadio"] label:hover{{background:rgba(53,213,255,.09);}}
    [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked){{background:linear-gradient(90deg,rgba(53,213,255,.18),rgba(83,112,205,.10));border:1px solid rgba(53,213,255,.25);}}
    h1,h2,h3{{font-family:'Space Grotesk',sans-serif !important;letter-spacing:-.035em;color:var(--nw-text) !important;}}
    h1{{font-size:1.9rem !important;font-weight:700 !important;}} h2{{font-size:1.32rem !important;}} h3{{font-size:1.03rem !important;}}
    .nw-brand{{display:flex;align-items:center;gap:11px;padding:13px 12px;margin:0 0 12px;border:1px solid rgba(53,213,255,.24);border-radius:15px;background:linear-gradient(135deg,rgba(25,54,82,.92),rgba(14,27,47,.96));box-shadow:0 10px 30px rgba(0,0,0,.18);}}
    .nw-brand-mark{{width:40px;height:40px;display:grid;place-items:center;border-radius:12px;background:linear-gradient(135deg,#1b9fce,#6c71ff);color:white;font-size:21px;}}
    .nw-brand-title{{color:#f5f9ff;font:700 16px 'Space Grotesk',sans-serif;}} .nw-brand-sub{{color:#8fa9c9;font-size:10px;margin-top:2px;letter-spacing:.05em;}}
    .nw-menu-btn{{margin-left:auto;border:1px solid rgba(125,163,211,.22);border-radius:9px;padding:5px 9px;color:#c9d8eb;background:rgba(255,255,255,.04);font-size:13px;}}
    .nw-section{{margin:14px 0 5px;color:var(--nw-muted);font-size:10px;font-weight:800;text-transform:uppercase;letter-spacing:.15em;}}
    .nw-topbar{{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 16px;margin:0 0 17px;border:1px solid var(--nw-edge);border-radius:15px;background:linear-gradient(100deg,var(--nw-panel),var(--nw-panel2));box-shadow:0 9px 26px rgba(0,0,0,.12);}}
    .nw-top-left{{display:flex;align-items:center;gap:11px;min-width:220px;}} .nw-top-icon{{width:36px;height:36px;display:grid;place-items:center;border-radius:11px;background:rgba(53,213,255,.11);border:1px solid rgba(53,213,255,.22);font-size:18px;}}
    .nw-top-title{{color:var(--nw-text);font:700 16px 'Space Grotesk',sans-serif;}} .nw-top-sub{{color:var(--nw-muted);font-size:10px;margin-top:2px;}}
    .nw-top-chips{{display:flex;align-items:center;justify-content:flex-end;gap:7px;flex-wrap:wrap;}}
    .nw-chip{{display:inline-flex;align-items:center;gap:6px;padding:6px 9px;border-radius:30px;border:1px solid var(--nw-edge);background:rgba(120,150,190,.07);color:var(--nw-muted);font-size:10px;font-weight:600;white-space:nowrap;}}
    .nw-chip-green{{color:#54dfae;background:rgba(53,214,160,.08);border-color:rgba(53,214,160,.20);}} .nw-dot{{width:7px;height:7px;border-radius:50%;background:#35d6a0;box-shadow:0 0 9px #35d6a0;}}
    .nw-kpi{{height:126px;position:relative;overflow:hidden;padding:15px 17px;border-radius:15px;border:1px solid var(--nw-edge);border-top:2px solid var(--accent);background:linear-gradient(145deg,var(--nw-panel2),var(--nw-panel));box-shadow:0 9px 22px rgba(0,0,0,.12);transition:transform .16s,border-color .16s;}}
    .nw-kpi:hover{{transform:translateY(-2px);border-color:var(--accent);}} .nw-kpi-head{{display:flex;align-items:center;justify-content:space-between;color:var(--nw-muted);font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;}}
    .nw-kpi-icon{{display:grid;place-items:center;width:27px;height:27px;border-radius:9px;background:rgba(120,150,190,.12);color:var(--accent);font-size:15px;}}
    .nw-kpi-value{{margin-top:12px;color:var(--nw-text);font:700 27px 'Space Grotesk',sans-serif;letter-spacing:-.04em;line-height:1.1;}} .nw-kpi-sub{{margin-top:8px;color:var(--nw-muted);font-size:10px;line-height:1.4;}}
    .nw-kpi-foot{{position:absolute;right:14px;bottom:12px;color:var(--nw-muted);font-size:9px;opacity:.65;}} .nw-mini-bar{{height:6px;margin-top:10px;display:flex;overflow:hidden;border-radius:99px;background:rgba(130,150,180,.14);}}
    .nw-mini-bar span{{height:100%;}}
    .nw-finding{{min-height:116px;padding:12px 15px;border:1px solid var(--nw-edge);border-left:3px solid #f05262;border-radius:13px;background:linear-gradient(145deg,var(--nw-panel2),var(--nw-panel));box-shadow:0 8px 18px rgba(0,0,0,.10);}}
    .nw-finding-top{{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;}} .nw-severity{{font-size:9px;font-weight:800;letter-spacing:.08em;padding:4px 8px;border-radius:99px;color:#ff7d89;border:1px solid rgba(240,82,98,.42);background:rgba(240,82,98,.10);}}
    .nw-finding-time{{color:var(--nw-muted);font-size:10px;}} .nw-finding-title{{color:var(--nw-text);font:600 12px 'Space Grotesk',sans-serif;line-height:1.5;overflow-wrap:anywhere;}} .nw-finding-copy{{color:var(--nw-muted);font-size:10px;line-height:1.45;margin-top:5px;}}
    .nw-panel{{padding:15px 17px;border:1px solid var(--nw-edge);border-radius:15px;background:linear-gradient(145deg,var(--nw-panel),var(--nw-panel2));box-shadow:0 8px 20px rgba(0,0,0,.10);}}
    .nw-panel-title{{font:700 14px 'Space Grotesk',sans-serif;color:var(--nw-text);margin-bottom:3px;}} .nw-panel-sub{{font-size:10px;color:var(--nw-muted);margin-bottom:10px;}}
    .nw-good{{color:#54dfae;font-weight:700;}} .nw-high{{color:#ff7885;font-weight:700;}} .nw-medium{{color:#ffc36b;font-weight:700;}}
    div[data-testid="stExpander"]{{background:var(--nw-panel);border:1px solid var(--nw-edge);border-radius:12px;}}
    .stButton>button,.stDownloadButton>button{{border-radius:9px;border:1px solid rgba(75,177,230,.3);background:linear-gradient(110deg,#167eae,#5868ce);color:white;font-weight:700;transition:all .16s;}}
    .stButton>button:hover,.stDownloadButton>button:hover{{border-color:#58d9ff;box-shadow:0 5px 16px rgba(40,172,226,.2);transform:translateY(-1px);color:white;}}
    [data-baseweb="select"]>div,[data-testid="stTextInput"] input,[data-testid="stTextArea"] textarea{{background:var(--nw-panel);border-color:#2a3d58;border-radius:9px;}}
    [data-testid="stFileUploader"]{{background:rgba(17,31,51,.55);border:1px dashed rgba(83,173,226,.35);border-radius:12px;padding:8px;}}
    [data-testid="stDataFrame"]{{border:1px solid var(--nw-edge);border-radius:12px;overflow:hidden;}} hr{{border-color:var(--nw-edge);}}
    @media(max-width:950px){{.nw-topbar{{align-items:flex-start;flex-direction:column}}.nw-kpi{{height:116px}}}}
    </style>
    """, unsafe_allow_html=True)

apply_theme(st.session_state["nw_theme"])


def ensure_default_dataset() -> None:
    storage.init_db()
    if storage.list_datasets():
        return
    official = ROOT / "data" / "flows.csv"
    demo = ROOT / "data" / "demo_flows.csv"
    target = official if official.exists() else demo
    if not target.exists():
        from generate_demo_data import generate
        generate(target)
    result = ingest_file(target)
    analysis = analyze(result)
    storage.save_dataset(result, analysis, "Official PS-05 CSV" if target.name == "flows.csv" else "Synthetic demo data")


def fmt_bytes(value: int | float | None) -> str:
    value = float(value or 0)
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    unit = 0
    while value >= 1024 and unit < len(units) - 1:
        value /= 1024
        unit += 1
    return f"{value:,.2f} {units[unit]}"



def kpi_card(label: str, value: str, sub: str, accent: str = "#35d5ff", icon: str = "◈", foot: str = "") -> None:
    safe = lambda x: escape(str(x))
    st.markdown(f"""
    <div class="nw-kpi" style="--accent:{safe(accent)}">
      <div class="nw-kpi-head"><span>{safe(label)}</span><span class="nw-kpi-icon">{safe(icon)}</span></div>
      <div class="nw-kpi-value">{safe(value)}</div>
      <div class="nw-kpi-sub">{safe(sub)}</div>
      {f'<div class="nw-kpi-foot">{safe(foot)}</div>' if foot else ''}
    </div>
    """, unsafe_allow_html=True)


def finding_tile(finding: dict) -> None:
    start = str(finding.get("start_utc", ""))
    try:
        stamp = pd.to_datetime(start, utc=True).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        stamp = start
    title = f"{finding.get('rule_name','Finding')}: {finding.get('source_ip','')} → {finding.get('destination_ip','')}"
    st.markdown(f"""
    <div class="nw-finding">
      <div class="nw-finding-top"><span class="nw-severity">{escape(str(finding.get('severity','HIGH')).upper())}</span>
      <span class="nw-finding-time">{escape(stamp)}</span></div>
      <div class="nw-finding-title">{escape(title)}</div>
      <div class="nw-finding-copy">{escape(str(finding.get('summary','')))}</div>
    </div>
    """, unsafe_allow_html=True)


def chart_layout(fig, height: int = 340) -> None:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#9fb2cc", family="DM Sans, sans-serif", size=11),
        margin=dict(l=8, r=12, t=22, b=8), height=height,
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        hoverlabel=dict(bgcolor="#142238", bordercolor="#344965", font_color="#edf5ff"),
    )
    fig.update_xaxes(showgrid=False, linecolor="rgba(140,165,200,.15)", tickfont=dict(size=10))
    fig.update_yaxes(gridcolor="rgba(140,165,200,.12)", zerolinecolor="rgba(140,165,200,.12)", tickfont=dict(size=10))

def records_frame(records: list[dict]) -> pd.DataFrame:
    if not records:
        return pd.DataFrame()
    df = pd.DataFrame(records)
    if "bytes" in df:
        df["size"] = df["bytes"].apply(fmt_bytes)
    if "event_time" in df:
        df["event_time"] = pd.to_datetime(df["event_time"], utc=True).dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    return df


def show_finding_card(finding: dict, expanded: bool = False) -> None:
    icon = "🔴" if finding["severity"] == "High" else "🟠" if finding["severity"] == "Medium" else "🟢"
    title = f"{icon} {finding['severity']} | {finding['rule_name']} | {finding['source_ip']} → {finding['destination_ip']} | {finding['status']}"
    with st.expander(title, expanded=expanded):
        st.markdown(f"**{finding['summary']}**")
        st.write("**Why it matters:**", finding["why"])
        st.write("**Recommended next step:**", finding["next_step"])
        evidence = storage.get_evidence(finding["finding_id"])
        if evidence:
            st.caption("Original CSV evidence (line numbers refer to the uploaded file, including its header).")
            st.dataframe(pd.DataFrame([{"CSV line": e["csv_line"], "Event time (UTC)": e["event_time"],
                                       "Original CSV row": e["raw_row"]} for e in evidence]),
                         hide_index=True, use_container_width=True)
        try:
            metadata = json.loads(finding["metadata_json"])
            if metadata.get("checks"):
                st.write("**Backup verification checklist**")
                checks_df = pd.DataFrame([{"Check": c["name"], "Result": "PASS" if c["passed"] else "FAIL",
                                           "Actual": c["actual"], "Expected": c["expected"]}
                                          for c in metadata["checks"]])
                st.dataframe(checks_df, hide_index=True, use_container_width=True)
        except (TypeError, json.JSONDecodeError):
            pass
        st.caption(f"CSV evidence rows: {len(evidence)} | Last updated: {finding['updated_at']}")


def page_shift_brief(dataset_id: int, analyst: str) -> None:
    st.title("Shift Brief")
    st.caption("A prioritized handover view: what to investigate, what was verified as routine, and what the next shift needs to know.")
    findings = storage.get_findings(dataset_id)
    open_items = [f for f in findings if f["status"] in {"Open", "Investigating", "Escalated"}]
    routines = storage.get_routine_checks(dataset_id)
    c1, c2, c3 = st.columns(3)
    c1.metric("Requires review", len(open_items))
    c2.metric("Verified routine", sum(1 for x in routines if x["verified"]))
    c3.metric("Data quality warnings", storage.get_dataset(dataset_id)["invalid_rows"])
    st.subheader("Investigate first")
    if not open_items:
        st.success("No open findings in this dataset.")
    for finding in open_items:
        show_finding_card(finding, expanded=finding["severity"] == "High")
    st.subheader("Checked against the desk schedule")
    if not routines:
        st.info("No backup-like traffic was found to verify.")
    for routine in routines:
        verified = routine["verified"]
        st.markdown(("🟢 **Verified routine**" if verified else "🔴 **Verification failed - investigate**") +
                    f" — CSV line {routine['csv_line']} — {routine['source_ip']} → {routine['destination_ip']}")
        with st.expander(f"View 5-point checklist | line {routine['csv_line']}"):
            st.dataframe(pd.DataFrame([{"Check": c["name"], "Result": "PASS" if c["passed"] else "FAIL",
                                       "Actual": c["actual"], "Expected": c["expected"]}
                                      for c in routine["checks"]]), hide_index=True, use_container_width=True)
    st.divider()
    st.download_button("Download current shift handoff (.md)", build_handoff(dataset_id, analyst),
                        file_name=f"network_watch_handoff_dataset_{dataset_id}.md", mime="text/markdown")


def page_overview(dataset_id: int) -> None:
    ds = storage.get_dataset(dataset_id)
    metrics = storage.get_dashboard_metrics(dataset_id)
    findings = storage.get_findings(dataset_id)
    routines = storage.get_routine_checks(dataset_id)
    device_count = storage.get_unique_device_count(dataset_id)
    port_findings = [f for f in findings if "port" in f["rule_name"].lower()]
    large_findings = [f for f in findings if "outbound" in f["rule_name"].lower()]
    total_findings = int(metrics["finding_count"] or 0)
    high = int(metrics["high"] or 0)
    medium = int(metrics["medium"] or 0)
    low = int(metrics["low"] or 0)
    outbound = fmt_bytes(metrics["outbound_bytes"])

    # Row one: the same eight-metric hierarchy and four-column visual rhythm as the reference.
    first = st.columns(4, gap="medium")
    with first[0]: kpi_card("Flows loaded", f"{metrics['flow_count']:,}", f"of {ds['rows_read']:,} raw records", "#35d5ff", "⌁")
    with first[1]: kpi_card("Unique devices", f"{device_count:,}", f"{metrics['src']:,} observed source IPs", "#8b7cff", "▣")
    with first[2]: kpi_card("Total outbound", outbound, f"{int(metrics['outbound_flows'] or 0):,} outbound flow records", "#f4a72c", "⇧")
    with first[3]: kpi_card("Data quality", f"{ds['rows_loaded']:,} valid", f"Invalid: {ds['invalid_rows']:,} · Dupes: {ds['duplicate_rows']:,}", "#35d6a0", "♢")

    open_count = int(metrics["open"] or 0)
    second = st.columns(4, gap="medium")
    with second[0]: kpi_card("Open alerts", f"{open_count:,}", f"High: {high} · Medium: {medium} · Low: {low}", "#ed5366", "⚠")
    with second[1]:
        total = max(1, high + medium + low)
        st.markdown(f"""
        <div class="nw-kpi" style="--accent:#ed5366">
          <div class="nw-kpi-head"><span>Alerts by severity</span><span class="nw-kpi-icon">⚑</span></div>
          <div class="nw-kpi-value">{total_findings:,}</div>
          <div class="nw-mini-bar"><span style="width:{high/total*100:.2f}%;background:#ed5366"></span><span style="width:{medium/total*100:.2f}%;background:#f4a72c"></span><span style="width:{low/total*100:.2f}%;background:#35d6a0"></span></div>
          <div class="nw-kpi-sub"><span style="color:#ff7885">High: {high}</span> &nbsp; Med: {medium} &nbsp; Low: {low}</div>
        </div>
        """, unsafe_allow_html=True)
    with second[2]: kpi_card("Port activity", f"{len(port_findings):,}", "Slow / rapid port sweep findings", "#f4a72c", "◎")
    with second[3]: kpi_card("Large outbound flow", f"{len(large_findings):,}", f"Verified backups: {sum(1 for r in routines if r['verified'])}", "#ed5366", "⇧")

    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
    st.markdown("<div class='nw-panel-title'>Priority findings</div><div class='nw-panel-sub'>Evidence-backed events that need an analyst decision.</div>", unsafe_allow_html=True)
    high_priority = [f for f in findings if f["severity"] in {"High", "Medium"}][:4]
    if high_priority:
        alert_cols = st.columns(2, gap="medium")
        for i, finding in enumerate(high_priority):
            with alert_cols[i % 2]:
                finding_tile(finding)
    else:
        st.success("No high or medium priority findings for this dataset.")

    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
    hourly = storage.get_hourly_traffic(dataset_id)
    if hourly:
        hdf = pd.DataFrame(hourly)
        hdf["hour"] = hdf["hour"].astype(int)
        hdf = hdf.set_index("hour").reindex(range(24), fill_value=0).rename_axis("hour").reset_index()
        hdf["Hour UTC"] = hdf["hour"].map(lambda h: f"{h:02d}:00")
        hdf["Outbound MiB"] = hdf["outbound_bytes"].fillna(0) / (1024 * 1024)
        hdf["Internal MiB"] = hdf["internal_bytes"].fillna(0) / (1024 * 1024)
        hdf["Inbound / other MiB"] = hdf["inbound_bytes"].fillna(0) / (1024 * 1024)
        fig = go.Figure()
        for col, color in [("Internal MiB", "#6878ee"), ("Outbound MiB", "#f4a72c"), ("Inbound / other MiB", "#35d5ff")]:
            fig.add_trace(go.Scatter(x=hdf["Hour UTC"], y=hdf[col], name=col, mode="lines+markers",
                                     line=dict(width=2.5, color=color, shape="spline"), marker=dict(size=4),
                                     hovertemplate="%{x}<br>%{y:.2f} MiB<extra>" + col + "</extra>"))
        for finding in high_priority:
            try:
                hour = pd.to_datetime(finding["start_utc"], utc=True).hour
                fig.add_vline(x=f"{hour:02d}:00", line_width=1, line_dash="dot", line_color="#ed5366", opacity=.7)
            except Exception:
                pass
        chart_layout(fig, 360)
        fig.update_layout(yaxis_title="Traffic volume (MiB)", xaxis_title="Event hour (UTC)")
        with st.container(border=True):
            st.markdown("<div class='nw-panel-title'>⌁ &nbsp; Network Traffic Trend (Hourly)</div><div class='nw-panel-sub'>Outbound, inbound and internal volume across the selected export. Alert markers show hours containing priority findings.</div>", unsafe_allow_html=True)
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

        bottom_left, bottom_right = st.columns([1.15, 1], gap="large")
        with bottom_left:
            totals = pd.DataFrame({"Direction": ["Outbound", "Internal", "Inbound / other"],
                                   "MiB": [hdf["Outbound MiB"].sum(), hdf["Internal MiB"].sum(), hdf["Inbound / other MiB"].sum()]})
            fig2 = px.bar(totals, x="Direction", y="MiB", color="Direction",
                          color_discrete_map={"Outbound":"#f4a72c","Internal":"#6878ee","Inbound / other":"#35d5ff"},
                          labels={"MiB":"Volume (MiB)"})
            chart_layout(fig2, 270)
            fig2.update_layout(showlegend=False)
            st.markdown("<div class='nw-panel-title'>Traffic by direction</div><div class='nw-panel-sub'>Volume calculated from the imported flow records.</div>", unsafe_allow_html=True)
            st.plotly_chart(fig2, use_container_width=True, config={"displayModeBar": False})
        with bottom_right:
            hosts = storage.get_host_summary(dataset_id)[:6]
            if hosts:
                host_df = pd.DataFrame([{"Source IP": h["source_ip"], "Flows": h["flow_count"],
                                         "TCP ports": h["distinct_tcp_ports"], "Outbound": fmt_bytes(h["outbound_bytes"])} for h in hosts])
                st.markdown("<div class='nw-panel-title'>Most active source devices</div><div class='nw-panel-sub'>Top source devices by observed outbound volume.</div>", unsafe_allow_html=True)
                st.dataframe(host_df, hide_index=True, use_container_width=True, height=270)
    else:
        st.info("No hourly traffic data is available for this dataset.")

    st.caption(f"Source: {ds['filename']} · Imported {ds['imported_at']} UTC · Local database · All times shown in UTC")


def page_alerts(dataset_id: int) -> None:
    st.title("Security Alerts")
    c1, c2 = st.columns(2)
    severity = c1.selectbox("Severity", ["All", "High", "Medium", "Low"])
    status = c2.selectbox("Status", ["All"] + STATUSES)
    findings = storage.get_findings(dataset_id, severity, status)
    st.caption(f"Showing {len(findings)} finding(s). Each entry includes a next step and original CSV evidence.")
    if findings:
        st.dataframe(pd.DataFrame([{ "Severity": f["severity"], "Rule": f["rule_name"],
                                    "Source IP": f["source_ip"], "Destination IP": f["destination_ip"],
                                    "Summary": f["summary"], "Status": f["status"]} for f in findings]),
                     hide_index=True, use_container_width=True)
        for f in findings:
            show_finding_card(f)
    else:
        st.info("No findings match the selected filters.")


def page_investigation(dataset_id: int, analyst: str) -> None:
    st.title("Alert Investigation")
    findings = storage.get_findings(dataset_id)
    if not findings:
        st.info("Import a dataset with findings to investigate.")
        return
    choices = {f"{f['severity']} | {f['rule_name']} | {f['source_ip']} → {f['destination_ip']} | #{f['finding_id']}": f for f in findings}
    chosen_label = st.selectbox("Select a finding", list(choices))
    finding = choices[chosen_label]
    show_finding_card(finding, expanded=True)
    st.subheader("Record analyst decision")
    with st.form(f"triage_{finding['finding_id']}"):
        status_index = STATUSES.index(finding["status"]) if finding["status"] in STATUSES else 0
        new_status = st.selectbox("Decision", STATUSES, index=status_index)
        note = st.text_area("Investigation note / handoff context", value=finding["analyst_note"],
                            placeholder="Record what was checked and why this decision was made.")
        analyst_name = st.text_input("Analyst", value=analyst or finding["analyst"])
        submitted = st.form_submit_button("Save decision to SQLite", type="primary")
    if submitted:
        storage.save_triage(finding["finding_id"], new_status, analyst_name, note)
        st.success("Decision and audit-history entry saved in the local database.")
        st.rerun()
    history = storage.get_triage_history(finding["finding_id"])
    if history:
        st.subheader("Decision history")
        st.dataframe(pd.DataFrame(history), hide_index=True, use_container_width=True)


def page_hosts(dataset_id: int) -> None:
    st.title("Host Explorer")
    hosts = storage.get_host_summary(dataset_id)
    if not hosts:
        st.info("No host records available.")
        return
    host_names = [h["source_ip"] for h in hosts]
    host = st.selectbox("Source host", host_names)
    selected = next(h for h in hosts if h["source_ip"] == host)
    c = st.columns(4)
    c[0].metric("Observed flows", f"{selected['flow_count']:,}")
    c[1].metric("Distinct TCP ports", int(selected["distinct_tcp_ports"] or 0))
    c[2].metric("Outbound flows", int(selected["outbound_flows"] or 0))
    c[3].metric("Outbound bytes", fmt_bytes(selected["outbound_bytes"]))
    rows = storage.get_flows(dataset_id, host)
    df = pd.DataFrame(rows)
    if not df.empty:
        df["time"] = pd.to_datetime(df["event_time"], utc=True)
        st.subheader("Host activity timeline")
        fig = px.scatter(df, x="time", y="destination_port", color="direction", size="bytes",
                         hover_data=["destination_ip", "protocol", "csv_line"],
                         labels={"time": "Event time (UTC)", "destination_port": "Destination port"})
        fig.update_layout(paper_bgcolor="#111d30", plot_bgcolor="#111d30", font_color="#dceaff")
        st.plotly_chart(fig, use_container_width=True)
        st.subheader("Raw flow records")
        st.dataframe(df[["csv_line", "event_time", "destination_ip", "destination_port", "protocol", "bytes", "direction"]],
                     hide_index=True, use_container_width=True)


def page_ports(dataset_id: int) -> None:
    st.title("Port Activity")
    findings = [f for f in storage.get_findings(dataset_id) if "port sweep" in f["rule_name"].lower()]
    if findings:
        for f in findings:
            show_finding_card(f, expanded=True)
    else:
        st.success("No port sweeps met the configured threshold in this dataset.")
    rows = storage.get_flows(dataset_id)
    df = pd.DataFrame(rows)
    if not df.empty:
        top = df[df["protocol"] == "TCP"].groupby("destination_port").size().reset_index(name="flows")
        top = top.sort_values("flows", ascending=False).head(12)
        st.subheader("Most frequently observed TCP destination ports")
        fig = px.bar(top, x="destination_port", y="flows", labels={"destination_port": "Port", "flows": "Flow count"})
        fig.update_layout(paper_bgcolor="#111d30", plot_bgcolor="#111d30", font_color="#dceaff")
        st.plotly_chart(fig, use_container_width=True)


def page_outbound(dataset_id: int) -> None:
    st.title("Outbound Traffic")
    rows = storage.get_flows(dataset_id)
    df = pd.DataFrame(rows)
    if df.empty:
        st.info("No flow records available.")
        return
    out = df[df["direction"] == "Outbound"].copy()
    out["MiB"] = out["bytes"] / (1024 * 1024)
    c1, c2 = st.columns(2)
    c1.metric("Outbound flow records", f"{len(out):,}")
    c2.metric("Total outbound volume", f"{out['MiB'].sum() / 1024:.2f} GiB")
    st.subheader("Large outbound transfers")
    large = out[out["MiB"] >= LARGE_OUTBOUND_MIB]
    if large.empty:
        st.success("No outbound flow reached the configured large-transfer threshold.")
    else:
        st.dataframe(large[["csv_line", "event_time", "source_ip", "destination_ip", "destination_port", "protocol", "MiB"]],
                     hide_index=True, use_container_width=True)
    st.subheader("Routine backup verification")
    routines = storage.get_routine_checks(dataset_id)
    if routines:
        for routine in routines:
            st.markdown(("🟢 Verified" if routine["verified"] else "🔴 Failed verification") +
                        f" — line {routine['csv_line']} — {routine['event_time']}")
            st.dataframe(pd.DataFrame([{"Check": c["name"], "Pass": c["passed"],
                                       "Actual": c["actual"], "Expected": c["expected"]}
                                      for c in routine["checks"]]), hide_index=True)
    else:
        st.info("No backup-like records to check.")


def page_quality(dataset_id: int) -> None:
    st.title("Data Quality")
    ds = storage.get_dataset(dataset_id)
    formats = json.loads(ds["timestamp_formats_json"])
    c = st.columns(4)
    c[0].metric("Rows read", f"{ds['rows_read']:,}")
    c[1].metric("Rows loaded", f"{ds['rows_loaded']:,}")
    c[2].metric("Invalid / duplicate warnings", f"{ds['invalid_rows']:,} / {ds['duplicate_rows']:,}")
    c[3].metric("Timestamp formats", len([v for v in formats.values() if v]))
    st.subheader("Timestamp formats recognized")
    st.json(formats)
    st.subheader("Import details")
    st.write(f"SHA-256: `{ds['source_sha256']}`")
    st.write(f"Imported at: {ds['imported_at']} UTC")
    issues = storage.get_dataset_issues(dataset_id)
    if issues:
        st.warning("Rows with warnings are not included in the normalized flow table.")
        st.dataframe(pd.DataFrame(issues), hide_index=True, use_container_width=True)
    else:
        st.success("No invalid or duplicate rows were recorded. No rows were silently dropped.")


def page_replay(dataset_id: int) -> None:
    st.title("Live Replay")
    st.warning("SIMULATED REPLAY — this replays stored CSV timestamps. It is not real packet capture or a live campus firewall connection.")
    rows = storage.get_flows(dataset_id)
    if not rows:
        st.info("No flow data available.")
        return
    df = pd.DataFrame(rows)
    df["event_time"] = pd.to_datetime(df["event_time"], utc=True)
    grouped = df.groupby(df["event_time"].dt.floor("h")).size().reset_index(name="flows")
    findings = storage.get_findings(dataset_id)
    if st.button("▶ Start replay from beginning", type="primary"):
        progress = st.progress(0)
        clock = st.empty()
        stats = st.empty()
        feed = st.container()
        fired: set[int] = set()
        for i, bucket in enumerate(grouped.itertuples(index=False), start=1):
            hour = bucket.event_time
            flows_seen = int(df[df["event_time"] < hour + pd.Timedelta(hours=1)].shape[0])
            clock.metric("Simulated event time (UTC)", hour.strftime("%Y-%m-%d %H:00 UTC"))
            stats.write(f"**{flows_seen:,} / {len(df):,} flow rows replayed**")
            for finding in findings:
                fid = finding["finding_id"]
                try:
                    trigger_at = pd.to_datetime(finding["end_utc"], utc=True)
                except (TypeError, ValueError):
                    trigger_at = pd.to_datetime(finding["start_utc"], utc=True)
                if fid not in fired and trigger_at <= hour + pd.Timedelta(hours=1):
                    fired.add(fid)
                    feed.write(f"{'🔴' if finding['severity']=='High' else '🟠'} **{hour:%H:%M} UTC** — {finding['rule_name']} — {finding['source_ip']} → {finding['destination_ip']}")
            progress.progress(i / len(grouped))
            time.sleep(0.04)
        st.success(f"Replay complete. {len(df):,} flow rows processed; {len(fired)} findings displayed when their evidence time was reached.")


def page_handoff(dataset_id: int, analyst: str) -> None:
    st.title("Shift Handoff")
    handoff = build_handoff(dataset_id, analyst)
    st.markdown(handoff)
    st.download_button("Download handoff markdown", handoff,
                       file_name=f"network_watch_handoff_{dataset_id}.md", mime="text/markdown")




def page_calendar(dataset_id: int) -> None:
    st.title("Calendar (UTC)")
    st.caption("Explore the selected export by UTC day. Dates shown here come from actual records, not your computer's local timezone.")
    rows = storage.get_flows(dataset_id)
    if not rows:
        st.info("No flow records are available.")
        return
    df = pd.DataFrame(rows)
    df["event_time"] = pd.to_datetime(df["event_time"], utc=True)
    df["UTC date"] = df["event_time"].dt.strftime("%Y-%m-%d")
    daily = df.groupby("UTC date").agg(Flows=("flow_id", "count"), Outbound=("direction", lambda s: int((s == "Outbound").sum()))).reset_index()
    selected_date = st.selectbox("Select UTC date", daily["UTC date"].tolist())
    subset = df[df["UTC date"] == selected_date]
    a, b, c = st.columns(3)
    a.metric("Flows on selected day", f"{len(subset):,}")
    b.metric("Outbound flows", f"{int((subset['direction'] == 'Outbound').sum()):,}")
    c.metric("Unique source IPs", f"{subset['source_ip'].nunique():,}")
    st.subheader("Daily event volume")
    st.dataframe(daily, hide_index=True, use_container_width=True)
    st.subheader("Priority events on this date")
    matches = [f for f in storage.get_findings(dataset_id) if str(f["start_utc"]).startswith(selected_date)]
    if matches:
        for finding in matches:
            show_finding_card(finding)
    else:
        st.success("No findings are timestamped on this UTC date.")


def page_network_analytics(dataset_id: int) -> None:
    st.title("Network Analytics")
    st.caption("Explore source devices, destination services, transfer direction and hourly flow volume.")
    rows = storage.get_flows(dataset_id)
    if not rows:
        st.info("No flow records are available.")
        return
    df = pd.DataFrame(rows)
    df["MiB"] = df["bytes"] / (1024 * 1024)
    a, b, c = st.columns(3)
    a.metric("Observed flows", f"{len(df):,}")
    b.metric("Source devices", f"{df['source_ip'].nunique():,}")
    c.metric("Destination IPs", f"{df['destination_ip'].nunique():,}")
    left, right = st.columns(2)
    with left:
        direction = df.groupby("direction", as_index=False).agg(Flows=("flow_id", "count"), MiB=("MiB", "sum"))
        fig = px.pie(direction, names="direction", values="Flows", hole=.62,
                     color="direction", color_discrete_map={"Outbound":"#f4a72c","Internal":"#6878ee","Inbound/Other":"#35d5ff"})
        chart_layout(fig, 300)
        st.subheader("Flow direction mix")
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
    with right:
        top = df.groupby("destination_ip", as_index=False)["MiB"].sum().nlargest(8, "MiB")
        fig = px.bar(top, x="MiB", y="destination_ip", orientation="h", color="MiB", color_continuous_scale=["#24436c", "#35d5ff"])
        chart_layout(fig, 300)
        fig.update_layout(yaxis_title="Destination IP", coloraxis_showscale=False)
        st.subheader("Top destinations by volume")
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
    st.subheader("Filtered flow explorer")
    directions = ["All"] + sorted(df["direction"].dropna().unique().tolist())
    chosen = st.selectbox("Traffic direction", directions)
    shown = df if chosen == "All" else df[df["direction"] == chosen]
    st.dataframe(shown[["csv_line", "event_time", "source_ip", "destination_ip", "destination_port", "protocol", "bytes", "direction"]].head(500),
                 hide_index=True, use_container_width=True)
    st.caption("The table is capped at 500 visible records for responsiveness; analysis and SQLite storage retain the full imported dataset.")


def page_threat_intelligence(dataset_id: int) -> None:
    st.title("Threat Intelligence")
    st.warning("External reputation providers are not connected in this build. No IP reputation checks have been performed.")
    rows = storage.get_flows(dataset_id)
    if not rows:
        st.info("No flow records are available.")
        return
    df = pd.DataFrame(rows)
    outbound = df[df["direction"] == "Outbound"]
    hosts = outbound.groupby("destination_ip", as_index=False).agg(Flows=("flow_id", "count"), Bytes=("bytes", "sum"))
    hosts["MiB"] = hosts["Bytes"] / (1024 * 1024)
    st.caption("These are external destinations observed in the selected export, not confirmed malicious indicators.")
    st.dataframe(hosts.sort_values("MiB", ascending=False)[["destination_ip", "Flows", "MiB"]], hide_index=True, use_container_width=True)
    st.info("Future integration: connect a trusted threat-intelligence service, store provider, lookup time and response, and preserve the distinction between unknown and malicious.")


def page_triage_summary(dataset_id: int) -> None:
    st.title("Triage Summary")
    findings = storage.get_findings(dataset_id)
    if not findings:
        st.success("There are no findings in this dataset.")
        return
    df = pd.DataFrame(findings)
    summary = df.groupby(["status", "severity"], as_index=False).size().rename(columns={"size":"Findings"})
    a, b, c = st.columns(3)
    a.metric("Open", int(df["status"].isin(["Open", "Investigating", "Escalated"]).sum()))
    b.metric("Escalated", int((df["status"] == "Escalated").sum()))
    c.metric("Resolved / dismissed", int(df["status"].isin(["Resolved", "Dismissed - routine", "Dismissed - false positive"]).sum()))
    st.subheader("Findings by status and severity")
    st.dataframe(summary, hide_index=True, use_container_width=True)
    st.subheader("Decision history")
    history_rows = []
    for finding in findings:
        for item in storage.get_triage_history(finding["finding_id"]):
            history_rows.append({"Finding": finding["rule_name"], "Source": finding["source_ip"],
                                 "Changed at": item["changed_at"], "Analyst": item["analyst"],
                                 "Previous": item["old_status"], "New status": item["new_status"], "Note": item["note"]})
    if history_rows:
        st.dataframe(pd.DataFrame(history_rows), hide_index=True, use_container_width=True)
    else:
        st.info("No analyst decisions have been recorded yet. Open Alert Investigation to save one.")


def page_full_report(dataset_id: int, analyst: str) -> None:
    st.title("Full Report (All)")
    ds = storage.get_dataset(dataset_id)
    metrics = storage.get_dashboard_metrics(dataset_id)
    findings = storage.get_findings(dataset_id)
    routines = storage.get_routine_checks(dataset_id)
    st.caption(f"Full analysis export for dataset #{dataset_id} · {ds['filename']}")
    st.subheader("Dataset summary")
    st.json({"filename": ds["filename"], "rows_read": ds["rows_read"], "rows_loaded": ds["rows_loaded"],
             "invalid_rows": ds["invalid_rows"], "duplicate_rows": ds["duplicate_rows"],
             "findings": len(findings), "verified_routines": sum(1 for r in routines if r["verified"])})
    st.subheader("All detected findings")
    if findings:
        table = pd.DataFrame([{ "ID": f["finding_id"], "Severity": f["severity"], "Rule": f["rule_name"],
                                "Source": f["source_ip"], "Destination": f["destination_ip"],
                                "Time UTC": f["start_utc"], "Status": f["status"], "Summary": f["summary"]} for f in findings])
        st.dataframe(table, hide_index=True, use_container_width=True)
        st.download_button("Download findings CSV", table.to_csv(index=False),
                           file_name=f"network_watch_findings_{dataset_id}.csv", mime="text/csv")
    else:
        st.info("No findings were detected.")
    st.subheader("Handoff report")
    report = build_handoff(dataset_id, analyst)
    st.download_button("Download complete handoff (.md)", report,
                       file_name=f"network_watch_full_report_{dataset_id}.md", mime="text/markdown")

def page_history() -> None:
    st.title("Historical Analytics")
    datasets = storage.list_datasets()
    if len(datasets) < 2:
        st.info("Import at least two CSV exports to compare separate analysis runs. This page compares imported datasets; it does not invent daily trends from a single-day export.")
    rows = []
    for ds in datasets:
        metrics = storage.get_dashboard_metrics(int(ds["dataset_id"]))
        rows.append({"Dataset ID": ds["dataset_id"], "File": ds["filename"], "Imported UTC": ds["imported_at"],
                     "Flows": metrics["flow_count"], "High": metrics["high"] or 0,
                     "Medium": metrics["medium"] or 0, "Low": metrics["low"] or 0,
                     "Warnings": ds["invalid_rows"] + ds["duplicate_rows"]})
    history = pd.DataFrame(rows)
    st.subheader("Imported analysis runs")
    st.dataframe(history, hide_index=True, use_container_width=True)
    if not history.empty:
        st.subheader("Findings by imported dataset")
        chart_data = history.melt(id_vars=["File"], value_vars=["High", "Medium", "Low"],
                                  var_name="Severity", value_name="Findings")
        fig = px.bar(chart_data, x="File", y="Findings", color="Severity", barmode="group")
        fig.update_layout(paper_bgcolor="#111d30", plot_bgcolor="#111d30", font_color="#dceaff")
        st.plotly_chart(fig, use_container_width=True)
        st.caption("Dataset IDs and import times identify the analysis runs. Compare like-for-like exports before interpreting differences as a network trend.")


def page_rules() -> None:
    st.title("Detection Rules")
    st.caption("Transparent deterministic rules used by this build. Thresholds are visible so the analyst can explain why a finding was raised.")
    rules = [
        ("Slow / rapid port sweep", f"At least {PORT_SWEEP_MIN_DISTINCT} distinct TCP destination ports from one campus source to one destination across the export; with sufficient hosts, the trigger also adapts to 3x the campus median.", "Uses distinct ports and the full time span; it does not require all contacts to fit in a 15-minute window."),
        ("Large outbound transfer", f"Outbound flow at or above {LARGE_OUTBOUND_MIB:.0f} MiB.", "Severity considers transfer size and whether the host has other off-campus flows in this export."),
        ("Scheduled backup verification", f"{BACKUP_SOURCE} → {BACKUP_DESTINATION}, TCP/{BACKUP_PORT}, {BACKUP_START_HOUR:02d}:00-{BACKUP_END_HOUR:02d}:00 UTC, {BACKUP_MIN_MIB:.0f}-{BACKUP_MAX_MIB:.0f} MiB.", "Every condition is checked and displayed. A mismatch becomes a finding instead of being silently suppressed."),
    ]
    for name, trigger, logic in rules:
        with st.expander(name, expanded=True):
            st.write("**Trigger:**", trigger)
            st.write("**Explanation:**", logic)
    st.info("This is a deterministic, rule-based analyst aid. It does not claim to use machine learning or external threat-intelligence feeds.")


def page_settings() -> None:
    st.title("Settings")
    st.write("**Application:** Network Watch PS-05 | Version 1.0.0")
    st.write(f"**Local SQLite database:** `{storage.db_path()}`")
    st.write("**Campus network:** `10.42.0.0/16`")
    st.write("**Time convention:** UTC")
    st.write("**Data mode:** Offline CSV analysis and simulated replay")
    st.info("The database is local to this computer. Back up the database file before moving or reinstalling the project.")


# Startup and global navigation
try:
    ensure_default_dataset()
except Exception as exc:
    st.error(f"Startup could not prepare a dataset: {exc}")
    st.stop()

datasets = storage.list_datasets()
if not datasets:
    st.error("No datasets are available. Add data/demo_flows.csv or import a CSV.")
    st.stop()

# Sidebar: retain the original site's source controls and broad navigation, with grouped options.
st.sidebar.markdown("""<div class="nw-brand"><div class="nw-brand-mark">⬡</div><div><div class="nw-brand-title">Network Watch</div><div class="nw-brand-sub">PS-05 SOC REPORT</div></div><div class="nw-menu-btn">☰</div></div>""", unsafe_allow_html=True)
st.sidebar.markdown("<div class='nw-section'>Analyst profile</div>", unsafe_allow_html=True)
analyst = st.sidebar.text_input("Analyst on shift", value="Shift Analyst", key="analyst_name", label_visibility="collapsed")

st.sidebar.markdown("<div class='nw-section'>Data source</div>", unsafe_allow_html=True)
upload = st.sidebar.file_uploader("Upload network flow CSV", type=["csv"], help="Import a firewall-flow export. Existing datasets remain stored in SQLite.")
if upload is not None and st.sidebar.button("⬆ Import and analyze", type="primary", use_container_width=True):
    try:
        imported = ingest_csv_bytes(upload.getvalue(), upload.name)
        if not imported.flows:
            st.sidebar.error("No valid flow rows were found. Check the CSV columns and timestamp formats.")
        else:
            result = analyze(imported)
            new_id = storage.save_dataset(imported, result, "User uploaded CSV")
            st.session_state["active_dataset_id"] = new_id
            st.sidebar.success(f"Imported {len(imported.flows):,} valid rows. Dataset #{new_id} saved.")
            st.rerun()
    except Exception as exc:
        st.sidebar.error(f"Import failed: {exc}")

sample_files = {
    "Built-in demo export": ROOT / "data" / "demo_flows.csv",
    "Unfamiliar export test": ROOT / "data" / "test_unfamiliar_export.csv",
    "Original PS-05 export (if added)": ROOT / "data" / "flows.csv",
}
st.sidebar.selectbox("Sample Export", ["Choose a sample…", *sample_files.keys()], key="sample_export_choice")
if st.sidebar.button("Load selected sample", use_container_width=True):
    choice = st.session_state.get("sample_export_choice", "Choose a sample…")
    path = sample_files.get(choice)
    if not path or not path.exists():
        st.sidebar.warning("Select an available sample file first. Add the official flows.csv to data/ to use the organisers' export.")
    else:
        try:
            imported = ingest_file(path)
            result = analyze(imported)
            new_id = storage.save_dataset(imported, result, f"Sample: {choice}")
            st.session_state["active_dataset_id"] = new_id
            st.sidebar.success(f"Sample imported: {len(imported.flows):,} flows.")
            st.rerun()
        except Exception as exc:
            st.sidebar.error(f"Sample import failed: {exc}")

def dataset_label(ds: dict) -> str:
    return f"#{ds['dataset_id']} · {ds['filename']} · {ds['rows_loaded']:,} rows"

ids = [int(d["dataset_id"]) for d in datasets]
current = st.session_state.get("active_dataset_id", ids[0])
if current not in ids:
    current = ids[0]
selected_id = st.sidebar.selectbox("Active dataset", ids, index=ids.index(current),
                                  format_func=lambda v: dataset_label(next(d for d in datasets if d["dataset_id"] == v)))
st.session_state["active_dataset_id"] = selected_id

st.sidebar.divider()
st.sidebar.markdown("<div class='nw-section'>Operations</div>", unsafe_allow_html=True)
OPS = ["Overview", "Shift Brief", "Calendar (UTC)", "Network Analytics", "Live Tracking", "Traffic Analytics", "Port Activity", "Outbound Traffic"]
st.sidebar.markdown("<div class='nw-section'>Security & investigation</div>", unsafe_allow_html=True)
SECURITY = ["Threat Intelligence", "Security Alerts", "Alert Investigation", "Triage Summary", "Host Explorer"]
st.sidebar.markdown("<div class='nw-section'>Reports & configuration</div>", unsafe_allow_html=True)
REPORTS = ["Data Quality", "Historical Analytics", "Historical Trends", "Detection Rules", "Handoff", "Full Report (All)", "Settings"]
# One radio keeps a single active page, while the headings above retain the grouped menu feel.
all_nav = OPS + SECURITY + REPORTS
nav_default = st.session_state.get("active_page", "Overview")
if nav_default not in all_nav:
    nav_default = "Overview"
page = st.sidebar.radio("Navigation", all_nav, index=all_nav.index(nav_default), key="nw_navigation", label_visibility="collapsed")
st.session_state["active_page"] = page

st.sidebar.divider()
st.sidebar.markdown("<div class='nw-section'>Appearance</div>", unsafe_allow_html=True)
theme_choice = st.sidebar.selectbox("Theme", ["Midnight", "Light"], index=0 if st.session_state["nw_theme"] == "Midnight" else 1, label_visibility="collapsed")
if theme_choice != st.session_state["nw_theme"]:
    st.session_state["nw_theme"] = theme_choice
    st.rerun()

st.sidebar.markdown("<div class='nw-section'>System status</div>", unsafe_allow_html=True)
st.sidebar.markdown("<span class='nw-good'>●</span> <span style='font-size:12px'>Offline analysis engine ready</span>", unsafe_allow_html=True)
st.sidebar.caption("SQLite storage · UTC timestamps")
st.sidebar.caption("Live Tracking is simulated CSV replay.")

page_alias = {
    "Live Tracking": "Live Replay",
    "Traffic Analytics": "Network Analytics",
    "Historical Trends": "Historical Analytics",
}
page = page_alias.get(page, page)
page_meta = {
    "Shift Brief": ("⌂", "Shift Brief", "Prioritized incidents and verified routine activity."),
    "Overview": ("⌁", "Overview", "Flows, devices, outbound traffic, data quality and priority findings."),
    "Calendar (UTC)": ("▦", "Calendar (UTC)", "Explore imported network events by UTC date."),
    "Network Analytics": ("⌁", "Network Analytics", "Traffic direction, destinations and source-device behavior."),
    "Traffic Analytics": ("⌁", "Traffic Analytics", "Traffic direction, destinations and source-device behavior."),
    "Live Replay": ("◉", "Live Tracking", "Timestamp-ordered simulated flow replay; no packet capture is active."),
    "Port Activity": ("◎", "Port Activity", "Slow and rapid port-sweep evidence."),
    "Outbound Traffic": ("↗", "Outbound Traffic", "Large outbound transfers and scheduled backup verification."),
    "Threat Intelligence": ("⚑", "Threat Intelligence", "External reputation providers are not connected in this build."),
    "Security Alerts": ("⚠", "Detected Alerts", "Evidence-backed detections from the active export."),
    "Alert Investigation": ("◎", "Alert Investigation", "Record analyst decisions and traceable notes."),
    "Triage Summary": ("☷", "Triage Summary", "Current alert statuses and analyst decision history."),
    "Host Explorer": ("▣", "Host Explorer", "Source-device timelines, ports and outbound behavior."),
    "Data Quality": ("▤", "Data Quality", "Accepted rows, timestamp formats, warnings and file integrity."),
    "Historical Analytics": ("◷", "Historical Trends", "Compare separately imported datasets."),
    "Detection Rules": ("⚙", "Detection Rules", "Transparent deterministic rules and thresholds."),
    "Handoff": ("⇢", "Shift Handoff", "Prepare an evidence-backed summary for the next analyst."),
    "Full Report (All)": ("▤", "Full Report (All)", "Export findings, dataset quality and shift handoff."),
    "Settings": ("☷", "Settings", "Local database and application configuration."),
}
icon, heading, subheading = page_meta.get(page, ("⌁", page, "Network Watch PS-05 analyst workspace."))
active_ds = storage.get_dataset(selected_id)
period = storage.get_dataset_time_range(selected_id)
period_label = "Event period unavailable"
if period and period.get("first_event") and period.get("last_event"):
    try:
        first = pd.to_datetime(period["first_event"], utc=True).strftime("%Y-%m-%d %H:%M:%S")
        last = pd.to_datetime(period["last_event"], utc=True).strftime("%Y-%m-%d %H:%M:%S")
        period_label = f"{first} to {last} UTC"
    except Exception:
        pass
generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
file_chip = escape(str(active_ds["filename"]))
period_chip = escape(period_label)
status_chip = "OFFLINE SELF-CONTAINED"
st.markdown(f"""
<div class="nw-topbar">
  <div class="nw-top-left"><div class="nw-top-icon">{escape(icon)}</div><div><div class="nw-top-title">Network Watch — {escape(heading)}</div><div class="nw-top-sub">PS-05 SECURITY OPERATIONS REPORT</div></div></div>
  <div class="nw-top-chips"><span class="nw-chip nw-chip-green"><span class="nw-dot"></span>{status_chip}</span><span class="nw-chip">{file_chip}</span><span class="nw-chip">{period_chip}</span><span class="nw-chip">Generated {generated}</span><span class="nw-chip">{escape(st.session_state['nw_theme'])} Theme</span></div>
</div>
""", unsafe_allow_html=True)

# Page routing. Aliases retain the feature names used in the first dashboard.
if page == "Shift Brief":
    page_shift_brief(selected_id, analyst)
elif page == "Overview":
    page_overview(selected_id)
elif page == "Calendar (UTC)":
    page_calendar(selected_id)
elif page in {"Network Analytics", "Traffic Analytics"}:
    page_network_analytics(selected_id)
elif page == "Live Replay":
    page_replay(selected_id)
elif page == "Port Activity":
    page_ports(selected_id)
elif page == "Outbound Traffic":
    page_outbound(selected_id)
elif page == "Threat Intelligence":
    page_threat_intelligence(selected_id)
elif page == "Security Alerts":
    page_alerts(selected_id)
elif page == "Alert Investigation":
    page_investigation(selected_id, analyst)
elif page == "Triage Summary":
    page_triage_summary(selected_id)
elif page == "Host Explorer":
    page_hosts(selected_id)
elif page == "Data Quality":
    page_quality(selected_id)
elif page == "Historical Analytics":
    page_history()
elif page == "Detection Rules":
    page_rules()
elif page == "Handoff":
    page_handoff(selected_id, analyst)
elif page == "Full Report (All)":
    page_full_report(selected_id, analyst)
elif page == "Settings":
    page_settings()
