"""Visual theme: custom CSS, HTML building blocks and Plotly styling."""

from __future__ import annotations

from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

COLORS = {
    "bg": "#0a1020",
    "panel": "#111a2e",
    "panel_alt": "#16213a",
    "border": "#22304d",
    "text": "#e2e8f0",
    "muted": "#8a9bb8",
    "green": "#22c55e",
    "red": "#ef4444",
    "orange": "#f59e0b",
    "yellow": "#eab308",
    "blue": "#38bdf8",
    "purple": "#a78bfa",
}

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ef4444",
    "MEDIUM": "#f59e0b",
    "LOW": "#38bdf8",
}
STATUS_COLORS = {
    "SUCCESS": COLORS["green"],
    "FAILED": COLORS["red"],
}
ALERT_STATUS_COLORS = {
    "NEW": "#ef4444",
    "INVESTIGATING": "#f59e0b",
    "RESOLVED": "#22c55e",
    "FALSE_POSITIVE": "#8a9bb8",
}
RISK_COLORS = {"LOW": "#22c55e", "MEDIUM": "#f59e0b", "HIGH": "#ef4444", "CRITICAL": "#dc2626"}

LOGO_SVG = """
<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs>
    <linearGradient id="sg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#22c55e"/><stop offset="1" stop-color="#0ea5e9"/>
    </linearGradient>
  </defs>
  <path d="M32 4 8 13v17c0 15 10.4 26.6 24 30 13.6-3.4 24-15 24-30V13L32 4z"
        fill="#0f1a2f" stroke="url(#sg)" stroke-width="3"/>
  <circle cx="32" cy="31" r="11" fill="none" stroke="url(#sg)" stroke-width="2.5"/>
  <circle cx="32" cy="31" r="4" fill="#22c55e"/>
  <path d="M32 16v5M32 41v5M17 31h5M42 31h5" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/>
</svg>
"""

_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap');

:root {
  --bg: #0a1020; --panel: #111a2e; --panel-alt: #16213a; --border: #22304d;
  --text: #e2e8f0; --muted: #8a9bb8; --green: #22c55e; --red: #ef4444;
  --orange: #f59e0b; --blue: #38bdf8;
}

html, body, [class*="css"], .stApp { font-family: 'Inter', system-ui, sans-serif; }
.stApp {
  background:
    radial-gradient(1200px 500px at 85% -10%, rgba(14,165,233,0.08), transparent 60%),
    radial-gradient(900px 400px at -10% 110%, rgba(34,197,94,0.06), transparent 60%),
    var(--bg);
}
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1500px; }

/* Sidebar */
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0c1428 0%, #0a1020 100%);
  border-right: 1px solid var(--border);
}
[data-testid="stSidebarNav"] a { border-radius: 8px; }
[data-testid="stSidebarNav"] a[aria-current="page"] {
  background: rgba(34,197,94,0.12);
  border-left: 3px solid var(--green);
}
.sb-brand { display:flex; align-items:center; gap:.7rem; padding:.2rem 0 1rem 0; }
.sb-brand svg { width:38px; height:38px; }
.sb-brand .name { font-weight:800; letter-spacing:.22em; font-size:1.05rem; color:var(--text); }
.sb-brand .tag { font-size:.68rem; color:var(--muted); letter-spacing:.04em; }
.sb-user {
  background: var(--panel); border:1px solid var(--border); border-radius:10px;
  padding:.7rem .8rem; margin:.4rem 0 .8rem 0;
}
.sb-user .who { font-weight:600; color:var(--text); font-size:.92rem; }
.sb-user .meta { color:var(--muted); font-size:.75rem; }

/* Page header */
.page-header { display:flex; justify-content:space-between; align-items:flex-end;
  border-bottom:1px solid var(--border); padding-bottom:.8rem; margin-bottom:1.2rem; }
.page-header h1 { font-size:1.55rem; font-weight:700; margin:0; color:var(--text); letter-spacing:.01em; }
.page-header p { color:var(--muted); margin:.2rem 0 0 0; font-size:.9rem; }
.live-dot { display:inline-flex; align-items:center; gap:.45rem; color:var(--muted); font-size:.78rem;
  font-family:'JetBrains Mono', monospace; }
.live-dot::before { content:""; width:8px; height:8px; border-radius:50%; background:var(--green);
  box-shadow:0 0 0 3px rgba(34,197,94,.2); animation:pulse 2s infinite; }
@keyframes pulse { 0%{box-shadow:0 0 0 0 rgba(34,197,94,.5)} 70%{box-shadow:0 0 0 8px rgba(34,197,94,0)} 100%{box-shadow:0 0 0 0 rgba(34,197,94,0)} }

/* Metric cards */
.metric-grid { display:grid; grid-template-columns: repeat(var(--cols, 4), minmax(0, 1fr)); gap: .9rem; margin-bottom: 1.2rem; }
.metric-card {
  background: linear-gradient(180deg, var(--panel-alt), var(--panel));
  border:1px solid var(--border); border-radius:12px; padding:1rem 1.1rem;
  position:relative; overflow:hidden;
}
.metric-card::before { content:""; position:absolute; left:0; top:0; bottom:0; width:3px; background:var(--accent, var(--blue)); }
.metric-card .label { color:var(--muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.09em; font-weight:600; }
.metric-card .value { color:var(--text); font-size:1.85rem; font-weight:700; margin-top:.25rem;
  font-family:'JetBrains Mono', monospace; }
.metric-card .sub { color:var(--muted); font-size:.75rem; margin-top:.15rem; }

/* Panels / section titles */
.section-title { color:var(--text); font-weight:600; font-size:1rem; margin:1.2rem 0 .5rem 0;
  display:flex; align-items:center; gap:.5rem; }
.section-title::before { content:""; width:4px; height:16px; border-radius:2px; background:var(--green); }
.panel { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:1rem 1.2rem; }

/* Badges */
.badge { display:inline-block; padding:.12rem .55rem; border-radius:999px; font-size:.72rem; font-weight:700;
  letter-spacing:.05em; border:1px solid currentColor; background:rgba(255,255,255,0.03); }
.sim-banner { background:rgba(245,158,11,.08); border:1px solid rgba(245,158,11,.35); color:#fbbf24;
  border-radius:10px; padding:.55rem .9rem; font-size:.83rem; margin-bottom:1rem; }

/* Detail grid in alert view */
.kv { display:grid; grid-template-columns: 160px 1fr; gap:.35rem 1rem; font-size:.88rem; }
.kv .k { color:var(--muted); }
.kv .v { color:var(--text); font-family:'JetBrains Mono', monospace; word-break:break-word; }

/* Login screen */
.login-brand { text-align:center; margin: 2.5rem 0 1.4rem 0; }
.login-brand svg { width:74px; height:74px; filter: drop-shadow(0 0 18px rgba(34,197,94,.25)); }
.login-brand h1 { font-size:2.1rem; font-weight:800; letter-spacing:.35em; margin:.6rem 0 0 .35em; color:var(--text); }
.login-brand p { color:var(--muted); margin:.3rem 0 0 0; font-size:.9rem; letter-spacing:.03em; }
.login-foot { text-align:center; color:var(--muted); font-size:.75rem; margin-top:1.2rem; }
.dev-box { background:rgba(56,189,248,.07); border:1px dashed rgba(56,189,248,.5); border-radius:10px;
  padding:.8rem 1rem; font-size:.82rem; color:#bae6fd; word-break:break-all; }
.dev-box b { color:#e0f2fe; }

/* Widgets */
[data-testid="stForm"] { background: var(--panel); border:1px solid var(--border); border-radius:14px; padding: 1.2rem 1.3rem; }
.stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {
  border-radius:8px; font-weight:600; }
[data-testid="stDataFrame"] { border:1px solid var(--border); border-radius:10px; }
[data-testid="stExpander"] { border:1px solid var(--border); border-radius:10px; background: var(--panel); }
.stTabs [data-baseweb="tab-list"] { gap: .3rem; }
.stTabs [data-baseweb="tab"] { background: var(--panel); border-radius: 8px 8px 0 0; padding: .4rem 1rem; }
footer, #MainMenu { visibility: hidden; }

@media (max-width: 1100px) { .metric-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 768px) {
  .metric-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .metric-card .value { font-size:1.4rem; }
  .page-header { flex-direction:column; align-items:flex-start; gap:.4rem; }
  .kv { grid-template-columns: 1fr; }
}
</style>
"""


def inject_css() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def page_header(title: str, subtitle: str = "") -> None:
    st.markdown(
        f"""<div class="page-header"><div><h1>{escape(title)}</h1>
        <p>{escape(subtitle)}</p></div><span class="live-dot">MONITORING</span></div>""",
        unsafe_allow_html=True,
    )


def section_title(text: str) -> None:
    st.markdown(f'<div class="section-title">{escape(text)}</div>', unsafe_allow_html=True)


def metric_cards(cards: list[dict]) -> None:
    """cards: [{"label", "value", "sub", "accent"}]"""
    html = [f'<div class="metric-grid" style="--cols:{len(cards)}">']
    for card in cards:
        accent = card.get("accent", COLORS["blue"])
        html.append(
            f'<div class="metric-card" style="--accent:{escape(accent)}">'
            f'<div class="label">{escape(str(card["label"]))}</div>'
            f'<div class="value">{escape(str(card["value"]))}</div>'
            f'<div class="sub">{escape(str(card.get("sub", "")))}</div></div>'
        )
    html.append("</div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def badge(text: str, color: str) -> str:
    return f'<span class="badge" style="color:{escape(color)}">{escape(text)}</span>'


def severity_badge(severity: str) -> str:
    return badge(severity, SEVERITY_COLORS.get(severity, COLORS["muted"]))


def alert_status_badge(status: str) -> str:
    return badge(status.replace("_", " "), ALERT_STATUS_COLORS.get(status, COLORS["muted"]))


def simulated_banner(count: int) -> None:
    if count:
        st.markdown(
            f'<div class="sim-banner">This view includes <b>{count:,}</b> simulated demonstration '
            "event(s). They are marked <b>SIMULATED</b> and are not real monitored traffic. "
            "Use the sidebar toggle to hide them.</div>",
            unsafe_allow_html=True,
        )


def style_figure(fig: go.Figure, height: int = 330) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["text"], size=12),
        margin=dict(l=10, r=10, t=40, b=10),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, bgcolor="rgba(0,0,0,0)"),
        title=dict(font=dict(size=14, color=COLORS["text"]), x=0.01),
        hoverlabel=dict(bgcolor=COLORS["panel_alt"], bordercolor=COLORS["border"]),
    )
    fig.update_xaxes(gridcolor="rgba(138,155,184,0.12)", zeroline=False, linecolor=COLORS["border"])
    fig.update_yaxes(gridcolor="rgba(138,155,184,0.12)", zeroline=False, linecolor=COLORS["border"])
    return fig


def _color_map(mapping: dict[str, str]):
    def apply(value):
        color = mapping.get(str(value))
        return f"color: {color}; font-weight: 600" if color else ""
    return apply


def style_table(df: pd.DataFrame):
    """Colour status, risk and severity columns in a dataframe."""
    styler = df.style
    column_maps = {
        "status": {**STATUS_COLORS, **ALERT_STATUS_COLORS},
        "Status": {**STATUS_COLORS, **ALERT_STATUS_COLORS},
        "risk_level": RISK_COLORS,
        "Risk": RISK_COLORS,
        "severity": SEVERITY_COLORS,
        "Severity": SEVERITY_COLORS,
        "Source": {"SIMULATED": COLORS["orange"], "LIVE": COLORS["green"]},
        "Detection": {"FLAGGED": COLORS["red"], "CLEAN": COLORS["green"], "PENDING": COLORS["muted"]},
        "Assessment": {"Active alert": COLORS["red"], "Previously alerted": COLORS["orange"],
                       "Needs review": COLORS["yellow"], "Normal": COLORS["green"]},
    }
    for column, mapping in column_maps.items():
        if column in df.columns:
            styler = styler.map(_color_map(mapping), subset=[column])
    return styler
