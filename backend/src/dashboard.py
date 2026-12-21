import json
import os
import sys
from datetime import datetime

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from src.database import Database


st.set_page_config(
    page_title="NETRAXIS — Command Center",
    page_icon="Shield",
    layout="wide",
    initial_sidebar_state="expanded",
)

RISK_COLORS = {
    "LOW": "#16a34a",
    "MEDIUM": "#f59e0b",
    "HIGH": "#ef4444",
    "CRITICAL": "#991b1b",
}

RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

DEFAULT_ALERT_LIMIT = 250
DEFAULT_MIN_SCORE = 0
DEFAULT_GRAPH_EDGES = 500

PLOTLY_TEMPLATE = dict(
    layout=go.Layout(
        font=dict(family="Inter, Segoe UI, sans-serif", color="#dbeafe"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.52)",
        colorway=["#38bdf8", "#f97316", "#22c55e", "#e11d48", "#a855f7"],
        margin=dict(l=24, r=18, t=44, b=24),
        xaxis=dict(
            gridcolor="rgba(148,163,184,0.16)",
            linecolor="rgba(148,163,184,0.24)",
            zerolinecolor="rgba(148,163,184,0.2)",
        ),
        yaxis=dict(
            gridcolor="rgba(148,163,184,0.16)",
            linecolor="rgba(148,163,184,0.24)",
            zerolinecolor="rgba(148,163,184,0.2)",
        ),
        legend=dict(
            bgcolor="rgba(15,23,42,0)",
            font=dict(color="#cbd5e1"),
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
        ),
    )
)


def apply_theme():
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

        :root {
            --bg: #070b12;
            --panel: rgba(15, 23, 42, 0.72);
            --line: rgba(148, 163, 184, 0.18);
            --text: #e5edf8;
            --muted: #94a3b8;
        }

        html, body, [class*="css"] {
            font-family: 'Inter', 'Segoe UI', sans-serif;
        }

        .stApp {
            background:
                radial-gradient(circle at 18% 0%, rgba(56, 189, 248, 0.12), transparent 30%),
                radial-gradient(circle at 92% 4%, rgba(249, 115, 22, 0.10), transparent 28%),
                linear-gradient(180deg, #070b12 0%, #0b1120 58%, #070b12 100%);
            color: var(--text);
        }

        [data-testid="stSidebar"] {
            background: rgba(2, 6, 23, 0.92);
            border-right: 1px solid var(--line);
        }

        [data-testid="stSidebar"] * {
            color: #dbeafe;
        }

        .block-container {
            padding-top: 1.4rem;
            padding-bottom: 3rem;
            max-width: 1480px;
        }

        h1, h2, h3 {
            letter-spacing: 0;
        }

        h1 {
            font-weight: 800;
            font-size: clamp(2rem, 4vw, 3.35rem);
            line-height: 1.02;
            margin-bottom: 0.35rem;
        }

        .hero {
            border: 1px solid var(--line);
            background:
                linear-gradient(135deg, rgba(15,23,42,0.88), rgba(30,41,59,0.58)),
                repeating-linear-gradient(90deg, rgba(56,189,248,0.08) 0 1px, transparent 1px 72px);
            border-radius: 8px;
            padding: 1.25rem 1.35rem;
            box-shadow: 0 20px 60px rgba(0,0,0,0.25);
        }

        .hero-meta {
            color: var(--muted);
            font-size: 0.95rem;
            max-width: 900px;
            margin-top: 0.35rem;
        }

        .status-row {
            display: flex;
            gap: 0.6rem;
            flex-wrap: wrap;
            margin-top: 1rem;
        }

        .pill {
            border: 1px solid rgba(148,163,184,0.2);
            background: rgba(15,23,42,0.76);
            border-radius: 999px;
            padding: 0.35rem 0.7rem;
            color: #cbd5e1;
            font-size: 0.8rem;
            font-weight: 700;
        }

        .kpi-card {
            min-height: 132px;
            border: 1px solid var(--line);
            background: linear-gradient(180deg, rgba(15,23,42,0.88), rgba(15,23,42,0.62));
            border-radius: 8px;
            padding: 1rem;
            box-shadow: 0 16px 48px rgba(0,0,0,0.18);
        }

        .kpi-label {
            color: var(--muted);
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            font-weight: 800;
        }

        .kpi-value {
            color: #f8fafc;
            font-size: clamp(1.65rem, 3vw, 2.45rem);
            font-weight: 800;
            line-height: 1.05;
            margin: 0.65rem 0 0.35rem;
        }

        .kpi-note {
            color: #a6b4c8;
            font-size: 0.84rem;
        }

        .section-title {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
            margin: 1.4rem 0 0.55rem;
        }

        .section-title h2 {
            font-size: 1.08rem;
            margin: 0;
            font-weight: 800;
        }

        div[data-testid="stMetric"] {
            border: 1px solid var(--line);
            background: rgba(15,23,42,0.7);
            border-radius: 8px;
            padding: 0.8rem;
        }

        div[data-testid="stDataFrame"] {
            border: 1px solid var(--line);
            border-radius: 8px;
            overflow: hidden;
        }

        .alert-detail {
            border: 1px solid rgba(239, 68, 68, 0.28);
            background: linear-gradient(180deg, rgba(127,29,29,0.3), rgba(15,23,42,0.7));
            border-radius: 8px;
            padding: 1rem;
        }

        .detail-grid {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 0.65rem;
            margin: 0.85rem 0;
        }

        .detail-cell {
            border: 1px solid rgba(148,163,184,0.16);
            background: rgba(2,6,23,0.42);
            border-radius: 8px;
            padding: 0.7rem;
        }

        .detail-cell small {
            display: block;
            color: var(--muted);
            margin-bottom: 0.2rem;
            font-weight: 700;
            text-transform: uppercase;
            font-size: 0.68rem;
        }

        .empty-state {
            border: 1px dashed rgba(148,163,184,0.28);
            background: rgba(15,23,42,0.44);
            border-radius: 8px;
            padding: 1.2rem;
            color: #cbd5e1;
            text-align: center;
        }

        .stTabs [data-baseweb="tab-list"] {
            gap: 0.3rem;
        }

        .stTabs [data-baseweb="tab"] {
            border-radius: 8px;
            background: rgba(15,23,42,0.62);
            border: 1px solid rgba(148,163,184,0.14);
            padding: 0.55rem 0.9rem;
        }

        button[kind="primary"], .stButton button {
            border-radius: 8px;
            font-weight: 800;
        }

        [data-testid="stSidebar"] .stButton button {
            width: 100%;
            min-height: 2.25rem;
            border: 1px solid rgba(148,163,184,0.18);
            background: rgba(15,23,42,0.72);
        }

        [data-testid="stSidebar"] div[data-testid="stMetric"] {
            background: rgba(15,23,42,0.42);
            padding: 0.55rem 0.65rem;
        }

        [data-testid="stSidebar"] [data-testid="stExpander"] {
            border: 1px solid rgba(148,163,184,0.16);
            border-radius: 8px;
            background: rgba(15,23,42,0.28);
        }

        .sidebar-panel {
            border: 1px solid rgba(148,163,184,0.16);
            background: rgba(15,23,42,0.46);
            border-radius: 8px;
            padding: 0.75rem;
            margin: 0.55rem 0 0.75rem;
        }

        .sidebar-panel strong {
            display: block;
            color: #f8fafc;
            font-size: 0.82rem;
            margin-bottom: 0.25rem;
        }

        .sidebar-panel span {
            color: #94a3b8;
            font-size: 0.78rem;
        }

        @media (max-width: 900px) {
            .detail-grid {
                grid-template-columns: 1fr;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def load_json(path):
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


@st.cache_resource
def get_db():
    return Database()


@st.cache_data(ttl=60)
def get_dashboard_data(alert_limit):
    database = get_db()
    return {
        "total_events": database.get_total_events_count(),
        "total_alerts": database.get_alerts_count(),
        "high_critical_alerts": database.get_alerts_count({"Risk_Level": {"$in": ["HIGH", "CRITICAL"]}}),
        "critical_alerts": database.get_alerts_count({"Risk_Level": "CRITICAL"}),
        "lm_alerts": database.get_alerts_count({"Alert_Type": "Potential Lateral Movement"}),
        "top_ips": database.get_top_suspicious_ips(limit=15),
        "risk_dist": database.get_risk_distribution(),
        "events_sample": database.get_events_sample(5000),
        "alerts": database.get_alerts(limit=alert_limit),
    }


def format_number(value):
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


def format_pct(value):
    if value is None:
        return "0.0%"
    return f"{float(value) * 100:.1f}%"


def card(label, value, note, color="#38bdf8"):
    st.markdown(
        f"""
        <div class="kpi-card" style="border-top: 3px solid {color};">
            <div class="kpi-label">{label}</div>
            <div class="kpi-value">{value}</div>
            <div class="kpi-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def section(title, meta=""):
    st.markdown(
        f"""
        <div class="section-title">
            <h2>{title}</h2>
            <span class="pill">{meta}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def empty_state(message):
    st.markdown(f'<div class="empty-state">{message}</div>', unsafe_allow_html=True)


def prepare_alerts(alerts):
    if not alerts:
        return pd.DataFrame()
    df_alerts = pd.DataFrame(alerts)
    if "Event_Timestamp" in df_alerts.columns:
        df_alerts["Event_Timestamp"] = pd.to_datetime(df_alerts["Event_Timestamp"], errors="coerce")
    if "Risk_Score" in df_alerts.columns:
        df_alerts["Risk_Score"] = pd.to_numeric(df_alerts["Risk_Score"], errors="coerce").fillna(0)
    return df_alerts


def risk_distribution_chart(risk_dist):
    if not risk_dist:
        empty_state("No risk alerts are available yet.")
        return

    df_risk = pd.DataFrame(risk_dist).rename(columns={"_id": "Risk_Level", "count": "Count"})
    df_risk["Risk_Level"] = df_risk["Risk_Level"].fillna("UNKNOWN")
    df_risk["order"] = df_risk["Risk_Level"].map(RISK_ORDER).fillna(9)
    df_risk = df_risk.sort_values("order")

    fig = px.bar(
        df_risk,
        x="Risk_Level",
        y="Count",
        color="Risk_Level",
        color_discrete_map=RISK_COLORS,
        text="Count",
        title="Risk Level Distribution",
        template=PLOTLY_TEMPLATE,
    )
    fig.update_traces(textposition="outside", marker_line_width=0)
    fig.update_layout(height=340, showlegend=False, yaxis_title=None, xaxis_title=None)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def suspicious_hosts_chart(top_ips):
    if not top_ips:
        empty_state("No suspicious hosts are available yet.")
        return

    df_ips = pd.DataFrame(top_ips).rename(
        columns={"_id": "Source_IP", "Alert_Count": "Alert_Count", "Max_Risk": "Max_Risk"}
    )
    df_ips["Max_Risk"] = pd.to_numeric(df_ips["Max_Risk"], errors="coerce").fillna(0)
    df_ips = df_ips.sort_values(["Max_Risk", "Alert_Count"], ascending=True)

    fig = px.bar(
        df_ips,
        x="Alert_Count",
        y="Source_IP",
        orientation="h",
        color="Max_Risk",
        color_continuous_scale=["#22c55e", "#f59e0b", "#ef4444", "#7f1d1d"],
        text="Alert_Count",
        title="Top Suspicious Source Hosts",
        template=PLOTLY_TEMPLATE,
    )
    fig.update_traces(textposition="outside", marker_line_width=0)
    fig.update_layout(height=340, xaxis_title="Alerts", yaxis_title=None)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def alert_timeline_chart(df_alerts):
    if df_alerts.empty or "Event_Timestamp" not in df_alerts.columns:
        empty_state("Alert timestamps are not available for trend analysis.")
        return

    timeline = (
        df_alerts.dropna(subset=["Event_Timestamp"])
        .assign(Hour=lambda df: df["Event_Timestamp"].dt.floor("h"))
        .groupby(["Hour", "Risk_Level"])
        .size()
        .reset_index(name="Alerts")
    )

    if timeline.empty:
        empty_state("No alert trend is available for the selected feed.")
        return

    fig = px.area(
        timeline,
        x="Hour",
        y="Alerts",
        color="Risk_Level",
        color_discrete_map=RISK_COLORS,
        title="Alert Volume Over Time",
        template=PLOTLY_TEMPLATE,
    )
    fig.update_layout(height=330, xaxis_title=None, yaxis_title="Alerts")
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def alert_type_chart(df_alerts):
    if df_alerts.empty or "Alert_Type" not in df_alerts.columns:
        empty_state("Alert type breakdown is not available.")
        return

    type_counts = df_alerts["Alert_Type"].fillna("Unknown").value_counts().reset_index()
    type_counts.columns = ["Alert_Type", "Count"]

    fig = px.pie(
        type_counts,
        values="Count",
        names="Alert_Type",
        hole=0.58,
        title="Alert Type Mix",
        template=PLOTLY_TEMPLATE,
    )
    fig.update_traces(textinfo="percent+label", marker=dict(line=dict(color="rgba(15,23,42,0.9)", width=2)))
    fig.update_layout(height=330, showlegend=False)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def network_graph(events_sample, max_edges, highlight_ip=""):
    if not events_sample:
        empty_state("No network events are available to draw the communication graph.")
        return

    df_sample = pd.DataFrame(events_sample).head(max_edges)
    if df_sample.empty or not {"Source_IP", "Destination_IP"}.issubset(df_sample.columns):
        empty_state("Network event records are missing source or destination fields.")
        return

    edge_counts = (
        df_sample.groupby(["Source_IP", "Destination_IP"])
        .size()
        .reset_index(name="Weight")
        .sort_values("Weight", ascending=False)
    )
    graph = nx.from_pandas_edgelist(
        edge_counts,
        source="Source_IP",
        target="Destination_IP",
        edge_attr="Weight",
        create_using=nx.Graph(),
    )

    if graph.number_of_nodes() == 0:
        empty_state("No connected hosts were found in the sampled events.")
        return

    positions = nx.spring_layout(graph, seed=42, k=0.55, iterations=45)

    edge_x, edge_y = [], []
    for source, target in graph.edges():
        x0, y0 = positions[source]
        x1, y1 = positions[target]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    degrees = dict(graph.degree())
    node_x, node_y, node_size, node_color, node_text = [], [], [], [], []
    for node in graph.nodes():
        x, y = positions[node]
        is_highlighted = bool(highlight_ip and highlight_ip.strip() == node)
        degree = degrees.get(node, 1)
        node_x.append(x)
        node_y.append(y)
        node_size.append(min(34, 9 + degree * 2.4))
        node_color.append("#f97316" if is_highlighted else "#38bdf8")
        node_text.append(f"{node}<br>Connections: {degree}")

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=0.8, color="rgba(148,163,184,0.32)"),
        hoverinfo="none",
        mode="lines",
    )
    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers",
        hoverinfo="text",
        text=node_text,
        marker=dict(
            color=node_color,
            size=node_size,
            line=dict(width=1.4, color="rgba(226,232,240,0.95)"),
        ),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        template=PLOTLY_TEMPLATE,
        height=530,
        showlegend=False,
        hovermode="closest",
        margin=dict(b=8, l=8, r=8, t=24),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
    )
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def filter_alerts(df_alerts, source_ip, risk_levels, alert_types, min_score):
    if df_alerts.empty:
        return df_alerts

    filtered = df_alerts.copy()
    if source_ip:
        filtered = filtered[
            filtered["Source_IP"].astype(str).str.contains(source_ip.strip(), case=False, na=False)
        ]
    if risk_levels:
        filtered = filtered[filtered["Risk_Level"].isin(risk_levels)]
    if alert_types:
        filtered = filtered[filtered["Alert_Type"].isin(alert_types)]
    if "Risk_Score" in filtered.columns:
        filtered = filtered[filtered["Risk_Score"] >= min_score]
    return filtered


def sync_sidebar_defaults(available_levels, available_types):
    defaults = {
        "alert_limit": DEFAULT_ALERT_LIMIT,
        "min_score": DEFAULT_MIN_SCORE,
        "graph_edges": DEFAULT_GRAPH_EDGES,
        "score_band": "All",
        "source_ip": "",
        "highlight_ip": "",
        "picked_source_ip": "",
        "picked_highlight_ip": "",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

    if "risk_levels" not in st.session_state:
        st.session_state.risk_levels = available_levels
    else:
        st.session_state.risk_levels = [
            level for level in st.session_state.risk_levels if level in available_levels
        ] or available_levels

    if "alert_types" not in st.session_state:
        st.session_state.alert_types = available_types
    else:
        st.session_state.alert_types = [
            alert_type for alert_type in st.session_state.alert_types if alert_type in available_types
        ] or available_types


def apply_sidebar_preset(name, available_levels, available_types):
    if name == "reset":
        st.session_state.alert_limit = DEFAULT_ALERT_LIMIT
        st.session_state.min_score = DEFAULT_MIN_SCORE
        st.session_state.graph_edges = DEFAULT_GRAPH_EDGES
        st.session_state.score_band = "All"
        st.session_state.risk_levels = available_levels
        st.session_state.alert_types = available_types
        st.session_state.source_ip = ""
        st.session_state.highlight_ip = ""
        st.session_state.picked_source_ip = ""
        st.session_state.picked_highlight_ip = ""
    elif name == "high_plus":
        st.session_state.risk_levels = [
            level for level in available_levels if level in {"HIGH", "CRITICAL"}
        ]
        st.session_state.min_score = max(st.session_state.min_score, 50)
    elif name == "critical":
        st.session_state.risk_levels = [
            level for level in available_levels if level == "CRITICAL"
        ]
        st.session_state.min_score = max(st.session_state.min_score, 75)
    elif name == "lateral":
        st.session_state.alert_types = [
            alert_type for alert_type in available_types if "Lateral Movement" in alert_type
        ] or available_types


def render_alert_detail(df_alerts):
    if df_alerts.empty or "Alert_ID" not in df_alerts.columns:
        empty_state("Select filters that return at least one alert to investigate.")
        return

    alert_options = df_alerts["Alert_ID"].astype(str).tolist()
    selected_alert_id = st.selectbox("Select alert", alert_options)
    alert_detail = df_alerts[df_alerts["Alert_ID"].astype(str) == selected_alert_id].iloc[0]
    risk_level = str(alert_detail.get("Risk_Level", "UNKNOWN"))
    risk_color = RISK_COLORS.get(risk_level, "#38bdf8")

    timestamp = alert_detail.get("Event_Timestamp", "Unknown")
    if isinstance(timestamp, pd.Timestamp):
        timestamp = timestamp.strftime("%Y-%m-%d %H:%M:%S")

    reasons = alert_detail.get("Reasons", [])
    if not isinstance(reasons, list):
        reasons = [str(reasons)]

    st.markdown(
        f"""
        <div class="alert-detail" style="border-left: 4px solid {risk_color};">
            <div class="kpi-label">{risk_level} Risk Investigation</div>
            <div class="kpi-value" style="font-size: 1.45rem;">{alert_detail.get("Alert_Type", "Unknown Alert")}</div>
            <div class="detail-grid">
                <div class="detail-cell"><small>Source</small>{alert_detail.get("Source_IP", "Unknown")}</div>
                <div class="detail-cell"><small>Destination</small>{alert_detail.get("Destination_IP", "Unknown")}</div>
                <div class="detail-cell"><small>Risk Score</small>{alert_detail.get("Risk_Score", 0):.1f} / 100</div>
                <div class="detail-cell"><small>Status</small>{alert_detail.get("Status", "Unknown")}</div>
                <div class="detail-cell"><small>Timestamp</small>{timestamp}</div>
                <div class="detail-cell"><small>Alert ID</small>{selected_alert_id}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("#### Detection Reasons")
    if reasons:
        for reason in reasons:
            st.write(f"- {reason}")
    else:
        st.write("- No reasons were attached to this alert.")


def render_sidebar(df_alerts, data):
    st.sidebar.markdown("## Control Center")
    st.sidebar.caption("Tune the feed and graph without touching the detection pipeline.")
    st.sidebar.divider()

    available_levels = []
    available_types = []
    if not df_alerts.empty:
        available_levels = sorted(df_alerts["Risk_Level"].dropna().unique(), key=lambda item: RISK_ORDER.get(item, 9))
        available_types = sorted(df_alerts["Alert_Type"].dropna().unique())

    sync_sidebar_defaults(available_levels, available_types)

    st.sidebar.markdown(
        f"""
        <div class="sidebar-panel">
            <strong>{format_number(data.get("total_alerts", 0))} alerts available</strong>
            <span>{len(df_alerts):,} loaded in the current feed window</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    preset_cols = st.sidebar.columns(2)
    with preset_cols[0]:
        if st.button("High+", key="preset_high_plus", help="Show HIGH and CRITICAL alerts."):
            apply_sidebar_preset("high_plus", available_levels, available_types)
        if st.button("LM only", key="preset_lateral", help="Focus on lateral movement alert types."):
            apply_sidebar_preset("lateral", available_levels, available_types)
    with preset_cols[1]:
        if st.button("Critical", key="preset_critical", help="Show only CRITICAL alerts."):
            apply_sidebar_preset("critical", available_levels, available_types)
        if st.button("Reset", key="preset_reset", help="Restore default controls."):
            apply_sidebar_preset("reset", available_levels, available_types)

    if st.sidebar.button("Refresh live data", use_container_width=True):
        get_dashboard_data.clear()
        st.rerun()

    with st.sidebar.expander("Feed & score", expanded=True):
        alert_limit = st.slider("Alert feed size", 50, 1000, step=50, key="alert_limit")
        score_band = st.radio(
            "Score band",
            ["All", "Medium+", "High+", "Critical"],
            horizontal=True,
            key="score_band",
        )
        band_minimums = {"All": 0, "Medium+": 25, "High+": 50, "Critical": 75}
        if st.session_state.min_score < band_minimums[score_band]:
            st.session_state.min_score = band_minimums[score_band]
        min_score = st.slider("Minimum risk score", 0, 100, step=5, key="min_score")

    with st.sidebar.expander("Risk filters", expanded=True):
        selected_levels = st.multiselect("Risk levels", available_levels, key="risk_levels")
        selected_types = st.multiselect("Alert types", available_types, key="alert_types")

    source_options = []
    if not df_alerts.empty and "Source_IP" in df_alerts.columns:
        source_options = sorted(df_alerts["Source_IP"].dropna().astype(str).unique())

    top_ip_options = [item.get("_id") for item in data.get("top_ips", []) if item.get("_id")]
    graph_ip_options = []
    if data.get("events_sample"):
        df_events = pd.DataFrame(data["events_sample"])
        for column in ["Source_IP", "Destination_IP"]:
            if column in df_events.columns:
                graph_ip_options.extend(df_events[column].dropna().astype(str).tolist())
    graph_ip_options = sorted(set(graph_ip_options))

    with st.sidebar.expander("Host focus", expanded=True):
        picked_source = st.selectbox(
            "Pick source IP",
            [""] + source_options,
            format_func=lambda value: "Any source" if value == "" else value,
            key="picked_source_ip",
        )
        source_search = st.text_input("Source IP contains", placeholder="192.168.1.11", key="source_ip")
        source_ip = picked_source or source_search

        picked_highlight = st.selectbox(
            "Highlight host",
            [""] + (top_ip_options or graph_ip_options),
            format_func=lambda value: "No highlight" if value == "" else value,
            key="picked_highlight_ip",
        )
        highlight_search = st.text_input("Exact host highlight", placeholder="Exact IP address", key="highlight_ip")
        highlight_ip = picked_highlight or highlight_search

    with st.sidebar.expander("Network graph", expanded=False):
        graph_edges = st.slider("Graph event sample", 100, 1500, step=100, key="graph_edges")

    active_filters = sum(
        [
            min_score > 0,
            bool(source_ip),
            bool(highlight_ip),
            set(selected_levels) != set(available_levels),
            set(selected_types) != set(available_types),
        ]
    )
    c1, c2 = st.sidebar.columns(2)
    c1.metric("Filters", active_filters)
    c2.metric("Graph", f"{graph_edges:,}")

    st.sidebar.divider()
    st.sidebar.caption(f"Last UI refresh: {datetime.now().strftime('%H:%M:%S')}")

    return alert_limit, min_score, graph_edges, selected_levels, selected_types, source_ip, highlight_ip


def main():
    apply_theme()

    initial_data = get_dashboard_data(alert_limit=DEFAULT_ALERT_LIMIT)
    df_alerts = prepare_alerts(initial_data["alerts"])
    alert_limit, min_score, graph_edges, selected_levels, selected_types, source_ip, highlight_ip = render_sidebar(df_alerts, initial_data)

    if alert_limit != DEFAULT_ALERT_LIMIT:
        data = get_dashboard_data(alert_limit=alert_limit)
        df_alerts = prepare_alerts(data["alerts"])
    else:
        data = initial_data

    filtered_alerts = filter_alerts(df_alerts, source_ip, selected_levels, selected_types, min_score)
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    preprocessing_stats = load_json(os.path.join(backend_dir, "data", "processed", "preprocessing_stats.json"))
    ml_metrics = load_json(os.path.join(backend_dir, "data", "processed", "ml_metrics.json"))

    st.markdown(
        """
        <div class="hero">
            <h1>NETRAXIS Command Center</h1>
            <div class="hero-meta">
                SEE BEYOND THE NETWORK. Detect. Analyze. Investigate.
                Advanced Behavioral Intrusion Detection &amp; Lateral Movement Intelligence.
            </div>
            <div class="status-row">
                <span class="pill">MongoDB live feed</span>
                <span class="pill">Isolation Forest telemetry</span>
                <span class="pill">Lateral movement heuristics</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    total_alerts = data["total_alerts"]
    high_critical_alerts = data["high_critical_alerts"]
    critical_alerts = data["critical_alerts"]
    lm_alerts = data["lm_alerts"]
    suspicious_hosts = len(data["top_ips"])
    alert_rate = (total_alerts / data["total_events"]) if data["total_events"] else 0

    section("Operational Snapshot", "live counters")
    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        card("Total Events", format_number(data["total_events"]), "Network flows indexed", "#38bdf8")
    with k2:
        card("Total Alerts", format_number(total_alerts), f"{format_pct(alert_rate)} of events", "#f97316")
    with k3:
        card("Lateral Movement", format_number(lm_alerts), "Pivot-like behavior", "#a855f7")
    with k4:
        card("High / Critical", format_number(high_critical_alerts), f"{critical_alerts:,} critical", "#ef4444")
    with k5:
        card("Suspicious Hosts", format_number(suspicious_hosts), "Ranked by risk", "#22c55e")

    section("Threat Intelligence", "interactive charts")
    chart_col1, chart_col2 = st.columns([1, 1])
    with chart_col1:
        risk_distribution_chart(data["risk_dist"])
    with chart_col2:
        suspicious_hosts_chart(data["top_ips"])

    trend_col, mix_col = st.columns([1.35, 0.85])
    with trend_col:
        alert_timeline_chart(filtered_alerts)
    with mix_col:
        alert_type_chart(filtered_alerts)

    tabs = st.tabs(["Network Map", "Alert Feed", "Model Health"])

    with tabs[0]:
        section("Host Communication Graph", f"{graph_edges:,} sampled events")
        network_graph(data["events_sample"], graph_edges, highlight_ip)

    with tabs[1]:
        section("Live Alert Feed", f"{len(filtered_alerts):,} matching alerts")
        display_cols = [
            "Event_Timestamp",
            "Source_IP",
            "Destination_IP",
            "Alert_Type",
            "Risk_Score",
            "Risk_Level",
            "Status",
        ]
        available_cols = [col for col in display_cols if col in filtered_alerts.columns]

        table_col, detail_col = st.columns([1.35, 0.9])
        with table_col:
            if filtered_alerts.empty:
                empty_state("No alerts match the current filters.")
            else:
                styled_alerts = filtered_alerts[available_cols].copy()
                if "Event_Timestamp" in styled_alerts.columns:
                    styled_alerts["Event_Timestamp"] = styled_alerts["Event_Timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
                st.dataframe(
                    styled_alerts,
                    use_container_width=True,
                    hide_index=True,
                    height=470,
                )
        with detail_col:
            render_alert_detail(filtered_alerts)

    with tabs[2]:
        section("Pipeline Quality", "offline artifacts")
        q1, q2, q3, q4 = st.columns(4)
        with q1:
            st.metric("Precision", format_pct(ml_metrics.get("precision")))
        with q2:
            st.metric("Recall", format_pct(ml_metrics.get("recall")))
        with q3:
            st.metric("Accuracy", format_pct(ml_metrics.get("accuracy")))
        with q4:
            st.metric("False Positive Rate", format_pct(ml_metrics.get("false_positive_rate")))

        labels = preprocessing_stats.get("label_distribution", {})
        if labels:
            label_df = pd.DataFrame(labels.items(), columns=["Label", "Records"])
            fig = px.bar(
                label_df,
                x="Label",
                y="Records",
                color="Label",
                text="Records",
                title="Processed Dataset Composition",
                template=PLOTLY_TEMPLATE,
            )
            fig.update_traces(texttemplate="%{text:,}", textposition="outside", marker_line_width=0)
            fig.update_layout(height=350, showlegend=False, xaxis_title=None, yaxis_title="Records")
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

        cm = ml_metrics.get("confusion_matrix", {})
        if cm:
            cm_df = pd.DataFrame(
                [[cm.get("TN", 0), cm.get("FP", 0)], [cm.get("FN", 0), cm.get("TP", 0)]],
                index=["Actual Normal", "Actual Threat"],
                columns=["Predicted Normal", "Predicted Threat"],
            )
            fig_cm = px.imshow(
                cm_df,
                text_auto=True,
                color_continuous_scale=["#0f172a", "#38bdf8", "#ef4444"],
                title="Model Confusion Matrix",
                template=PLOTLY_TEMPLATE,
            )
            fig_cm.update_layout(height=360)
            st.plotly_chart(fig_cm, use_container_width=True, config={"displayModeBar": False})


if __name__ == "__main__":
    main()
