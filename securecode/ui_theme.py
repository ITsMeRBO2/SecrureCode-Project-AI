"""Design system, HTML components, side-by-side diff, and dark Altair charts.

Aesthetic: True-black SIEM / SAST workstation.
  - Background: #000000 (true black)
  - Surfaces:   #0a0a0c / #121216 / #18181e
  - Borders:    #222228 / #32323c
  - Accent:     #38bdf8 (single crisp primary accent)
  - Severity:   #ef4444 (HIGH), #f59e0b (MEDIUM), #22c55e (LOW / CLEAN)
  - Fonts:      Inter (UI) + JetBrains Mono (code & tabular numbers)
"""
from __future__ import annotations

import difflib
import html
from typing import Iterable, Sequence

import altair as alt
import pandas as pd


TOKENS = {
    "bg": "#000000",
    "surface": "#0a0a0c",
    "surface_2": "#121216",
    "surface_hover": "#18181e",
    "border": "#222228",
    "border_strong": "#32323c",
    "text": "#f4f4f6",
    "text_muted": "#a1a1aa",
    "text_dim": "#8b8b96",
    "accent": "#38bdf8",
    "accent_hover": "#7dd3fc",
    "accent_soft": "rgba(56, 189, 248, 0.10)",
    "sev_high": "#ef4444",
    "sev_high_soft": "rgba(239, 68, 68, 0.12)",
    "sev_med": "#f59e0b",
    "sev_med_soft": "rgba(245, 158, 11, 0.12)",
    "sev_low": "#22c55e",
    "sev_low_soft": "rgba(34, 197, 94, 0.12)",
    "cwe_89": "#ef4444",
    "cwe_79": "#f59e0b",
    "cwe_78": "#38bdf8",
    "clean": "#22c55e",
    "font_ui": "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
    "font_mono": "'JetBrains Mono', ui-monospace, 'Cascadia Code', Consolas, monospace",
}

CWE_COLOR_MAP = {
    "CWE-89": TOKENS["cwe_89"],
    "CWE-79": TOKENS["cwe_79"],
    "CWE-78": TOKENS["cwe_78"],
    "CLEAN": TOKENS["clean"],
}

SEV_COLOR_MAP = {
    "HIGH": TOKENS["sev_high"],
    "MEDIUM": TOKENS["sev_med"],
    "LOW": TOKENS["sev_low"],
}



def get_global_css() -> str:
    return """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
  --bg: #000000;
  --surface: #0a0a0c;
  --surface-2: #121216;
  --surface-hover: #18181e;
  --border: #222228;
  --border-strong: #32323c;
  --text: #f4f4f6;
  --text-muted: #a1a1aa;
  --text-dim: #8b8b96;
  --accent: #38bdf8;
  --accent-hover: #7dd3fc;
  --accent-soft: rgba(56, 189, 248, 0.10);
  --sev-high: #ef4444;
  --sev-high-soft: rgba(239, 68, 68, 0.12);
  --sev-med: #f59e0b;
  --sev-med-soft: rgba(245, 158, 11, 0.12);
  --sev-low: #22c55e;
  --sev-low-soft: rgba(34, 197, 94, 0.12);

  --font-ui: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, 'Cascadia Code', Consolas, monospace;

  --fs-xs: 11px;
  --fs-sm: 12px;
  --fs-base: 13.5px;
  --fs-md: 15px;
  --fs-lg: 18px;
  --fs-xl: 24px;
  --fs-2xl: 28px;

  --sp-1: 4px;
  --sp-2: 8px;
  --sp-3: 12px;
  --sp-4: 16px;
  --sp-5: 20px;
  --sp-6: 24px;

  --radius-sm: 2px;
  --radius: 4px;
  --radius-lg: 6px;
  --shadow-none: none;
  --ease-out: cubic-bezier(0.22, 1, 0.36, 1);
  --dur-fast: 150ms;
  --dur-base: 220ms;
}

/* Base app shell */
html, body, [class*="css"], .stApp {
  background-color: var(--bg) !important;
  color: var(--text) !important;
  font-family: var(--font-ui) !important;
  font-size: var(--fs-base);
  -webkit-font-smoothing: antialiased;
}

header[data-testid="stHeader"] {
  background-color: #000000 !important;
  border-bottom: 1px solid var(--border);
  height: 3rem !important;
}

/* Hide Streamlit footer & deploy clutter */
#MainMenu, footer,
[data-testid="stToolbarActions"],
[data-testid="stAppDeployButton"],
.stDeployButton { display: none !important; visibility: hidden !important; height: 0 !important; }

.block-container {
  max-width: 1440px !important;
  padding-top: 4.0rem !important;
  padding-bottom: 3rem !important;
  padding-left: 2rem !important;
  padding-right: 2rem !important;
}

/* Sidebar */
section[data-testid="stSidebar"] {
  background-color: var(--surface) !important;
  border-right: 1px solid var(--border) !important;
}
section[data-testid="stSidebar"] .block-container {
  padding-top: 1.25rem !important;
  padding-left: 1.15rem !important;
  padding-right: 1.15rem !important;
}

/* Typography */
h1, h2, h3, h4 {
  font-family: var(--font-ui) !important;
  color: var(--text) !important;
  letter-spacing: -0.02em;
  font-weight: 600;
}
h1 { font-size: var(--fs-xl) !important; line-height: 1.2 !important; }
h2 { font-size: var(--fs-lg) !important; line-height: 1.25 !important; }
h3 { font-size: var(--fs-md) !important; line-height: 1.3 !important; }
p, label, span, li {
  font-family: var(--font-ui);
}
code, pre, .stCode, .stCode code, textarea[aria-label] {
  font-family: var(--font-mono) !important;
}

/* Tabs (support both baseweb and Streamlit 1.67+ selectors) */
div[data-testid="stTabs"] [role="tablist"],
div[data-baseweb="tab-list"] {
  gap: 4px !important;
  border-bottom: 1px solid var(--border) !important;
  background: transparent !important;
  margin-bottom: var(--sp-5) !important;
}
div[data-testid="stTabs"] [role="tab"],
button[data-baseweb="tab"] {
  background: transparent !important;
  color: var(--text-muted) !important;
  border: none !important;
  border-bottom: 2px solid transparent !important;
  border-radius: 0 !important;
  padding: 10px 18px !important;
  font-size: var(--fs-base) !important;
  font-weight: 500 !important;
  letter-spacing: -0.01em;
  transition: color var(--dur-fast) var(--ease-out),
              border-color var(--dur-fast) var(--ease-out),
              background-color var(--dur-fast) var(--ease-out);
}
div[data-testid="stTabs"] [role="tab"]:hover,
button[data-baseweb="tab"]:hover {
  color: var(--text) !important;
  background: var(--surface) !important;
}
div[data-testid="stTabs"] [role="tab"][aria-selected="true"],
button[data-baseweb="tab"][aria-selected="true"] {
  color: var(--text) !important;
  border-bottom: 2px solid var(--accent) !important;
}
div[data-baseweb="tab-highlight"],
div[data-baseweb="tab-border"] {
  background-color: var(--accent) !important;
  display: none !important;
}

/* Inputs & Textareas */
div[data-baseweb="textarea"] textarea,
div[data-baseweb="input"] input {
  background-color: var(--surface) !important;
  color: var(--text) !important;
  border: 1px solid var(--border) !important;
  border-radius: var(--radius) !important;
  font-family: var(--font-mono) !important;
  font-size: var(--fs-sm) !important;
  line-height: 1.55 !important;
  transition: border-color var(--dur-fast) var(--ease-out);
}
div[data-baseweb="textarea"] textarea:focus,
div[data-baseweb="input"] input:focus {
  border-color: var(--accent) !important;
  outline: none !important;
  box-shadow: 0 0 0 1px var(--accent) !important;
}
div[data-testid="stFileUploader"] section {
  background-color: var(--surface) !important;
  border: 1px dashed var(--border-strong) !important;
  border-radius: var(--radius) !important;
}

/* Buttons */
.stButton > button, .stDownloadButton > button {
  background-color: var(--surface-2) !important;
  color: var(--text) !important;
  border: 1px solid var(--border-strong) !important;
  border-radius: var(--radius) !important;
  font-family: var(--font-ui) !important;
  font-size: var(--fs-sm) !important;
  font-weight: 500 !important;
  padding: 0.48rem 0.95rem !important;
  transition: background-color var(--dur-fast) var(--ease-out),
              border-color var(--dur-fast) var(--ease-out),
              color var(--dur-fast) var(--ease-out),
              transform var(--dur-fast) var(--ease-out);
}
.stButton > button:hover, .stDownloadButton > button:hover {
  background-color: var(--surface-hover) !important;
  border-color: var(--accent) !important;
  color: var(--text) !important;
}
.stButton > button:focus-visible, .stDownloadButton > button:focus-visible {
  outline: 2px solid var(--accent) !important;
  outline-offset: 2px !important;
}
.stButton > button:active {
  transform: translateY(1px);
}
.stButton > button[kind="primary"] {
  background-color: var(--accent) !important;
  color: #000000 !important;
  border-color: var(--accent) !important;
  font-weight: 600 !important;
}
.stButton > button[kind="primary"]:hover {
  background-color: var(--accent-hover) !important;
  border-color: var(--accent-hover) !important;
  color: #000000 !important;
}

/* Expanders */
div[data-testid="stExpander"] {
  background-color: var(--surface) !important;
  border: 1px solid var(--border) !important;
  border-radius: var(--radius) !important;
  margin-bottom: var(--sp-2) !important;
}
div[data-testid="stExpander"] details summary {
  color: var(--text) !important;
  font-size: var(--fs-sm) !important;
  font-weight: 500 !important;
  padding: 10px 14px !important;
  transition: background-color var(--dur-fast) var(--ease-out);
}
div[data-testid="stExpander"] details summary:hover {
  background-color: var(--surface-2) !important;
}

/* Dataframes & tables */
div[data-testid="stDataFrame"] {
  border: 1px solid var(--border) !important;
  border-radius: var(--radius) !important;
  overflow: hidden;
}

/* Radio & checkboxes */
div[role="radiogroup"] {
  gap: 6px !important;
}
div[role="radiogroup"] label {
  background: var(--surface) !important;
  border: 1px solid var(--border) !important;
  border-radius: var(--radius) !important;
  padding: 7px 12px !important;
  margin: 0 !important;
  width: 100% !important;
  transition: border-color var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out);
}
div[role="radiogroup"] label:hover {
  border-color: var(--border-strong) !important;
  background: var(--surface-2) !important;
}

/* Dividers */
hr {
  border-color: var(--border) !important;
  margin: var(--sp-5) 0 !important;
}

/* Custom components */
.sc-fade-in {
  animation: scFadeSlideIn var(--dur-base) var(--ease-out) both;
}

@keyframes scFadeSlideIn {
  from { opacity: 0; transform: translateY(6px); }
  to   { opacity: 1; transform: translateY(0); }
}

@keyframes scPulseDot {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.35; }
}

/* Progress bar */
div[data-testid="stProgress"] > div > div > div > div {
  background-color: var(--accent) !important;
  transition: width 220ms var(--ease-out) !important;
}
div[data-testid="stProgress"] > div > div {
  background-color: var(--surface-2) !important;
  height: 4px !important;
  border-radius: 2px !important;
}

/* Page header */
.sc-page-hdr {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--sp-4);
  padding-bottom: var(--sp-4);
  margin-bottom: var(--sp-5);
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.sc-eyebrow {
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--accent);
  margin-bottom: 4px;
}
.sc-title {
  font-size: var(--fs-xl);
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.025em;
  line-height: 1.15;
  margin: 0;
}
.sc-subtitle {
  font-size: var(--fs-base);
  color: var(--text-muted);
  margin-top: 4px;
}
.sc-meta-pill {
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  color: var(--text-muted);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 5px 10px;
  white-space: nowrap;
}

/* Sidebar brand & status rows */
.sc-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding-bottom: var(--sp-4);
  border-bottom: 1px solid var(--border);
  margin-bottom: var(--sp-4);
}
.sc-brand-mark {
  width: 26px;
  height: 26px;
  border: 1px solid var(--accent);
  border-radius: var(--radius-sm);
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--accent-soft);
  color: var(--accent);
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  flex-shrink: 0;
}
.sc-brand-name {
  font-size: var(--fs-md);
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.02em;
  line-height: 1.1;
}
.sc-brand-sub {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  margin-top: 2px;
}
.sc-sb-label {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--text-dim);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  margin: var(--sp-4) 0 var(--sp-2) 0;
}
.sc-status-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 0;
  border-bottom: 1px solid var(--border);
  font-size: var(--fs-sm);
}
.sc-status-row:last-child { border-bottom: none; }
.sc-status-key { color: var(--text-muted); }
.sc-status-val {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  color: var(--text);
}
.sc-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}
.sc-dot-ok { background: var(--sev-low); }
.sc-dot-warn { background: var(--sev-med); }
.sc-dot-err { background: var(--sev-high); }
.sc-dot-live { background: var(--accent); animation: scPulseDot 1.4s ease-in-out infinite; }

/* KPI strip */
.sc-kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 1px;
  background: var(--border);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  margin-bottom: var(--sp-5);
}
.sc-kpi {
  background: var(--surface);
  padding: 14px 16px;
  transition: background-color var(--dur-fast) var(--ease-out);
}
.sc-kpi:hover { background: var(--surface-2); }
.sc-kpi-label {
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  margin-bottom: 6px;
}
.sc-kpi-value {
  font-family: var(--font-mono);
  font-size: var(--fs-xl);
  font-weight: 600;
  color: var(--text);
  font-variant-numeric: tabular-nums;
  line-height: 1.1;
}
.sc-kpi-value.accent { color: var(--accent); }
.sc-kpi-value.danger { color: var(--sev-high); }
.sc-kpi-value.warn { color: var(--sev-med); }
.sc-kpi-value.ok { color: var(--sev-low); }
.sc-kpi-sub {
  font-size: var(--fs-xs);
  color: var(--text-dim);
  margin-top: 5px;
  font-family: var(--font-mono);
}

/* Badges */
.sc-badge {
  display: inline-block;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.03em;
  padding: 2px 7px;
  border-radius: var(--radius-sm);
  border: 1px solid transparent;
  line-height: 1.35;
  white-space: nowrap;
}
.sc-badge-89 { color: var(--sev-high); background: var(--sev-high-soft); border-color: rgba(239, 68, 68, 0.35); }
.sc-badge-79 { color: var(--sev-med); background: var(--sev-med-soft); border-color: rgba(245, 158, 11, 0.35); }
.sc-badge-78 { color: var(--accent); background: var(--accent-soft); border-color: rgba(56, 189, 248, 0.35); }
.sc-badge-CLEAN { color: var(--sev-low); background: var(--sev-low-soft); border-color: rgba(34, 197, 94, 0.35); }
.sc-badge-HIGH { color: var(--sev-high); background: var(--sev-high-soft); border-color: rgba(239, 68, 68, 0.35); }
.sc-badge-MEDIUM { color: var(--sev-med); background: var(--sev-med-soft); border-color: rgba(245, 158, 11, 0.35); }
.sc-badge-LOW { color: var(--sev-low); background: var(--sev-low-soft); border-color: rgba(34, 197, 94, 0.35); }

/* Verdict bar */
.sc-verdict {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-left-width: 3px;
  border-radius: var(--radius);
  background: var(--surface);
  margin: var(--sp-2) 0 var(--sp-4) 0;
  font-size: var(--fs-sm);
}
.sc-verdict.vulnerable { border-left-color: var(--sev-high); }
.sc-verdict.inconclusive { border-left-color: var(--sev-med); }
.sc-verdict.clean { border-left-color: var(--sev-low); }
.sc-verdict-tag {
  font-family: var(--font-mono);
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  font-size: var(--fs-xs);
}
.sc-verdict.vulnerable .sc-verdict-tag { color: var(--sev-high); }
.sc-verdict.inconclusive .sc-verdict-tag { color: var(--sev-med); }
.sc-verdict.clean .sc-verdict-tag { color: var(--sev-low); }

/* Section header */
.sc-section-hdr {
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  padding-bottom: 6px;
  margin: var(--sp-5) 0 var(--sp-3) 0;
  border-bottom: 1px solid var(--border);
}

/* Finding row card */
.sc-finding-hdr {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 9px 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-top: 8px;
  font-size: var(--fs-sm);
  transition: border-color var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out);
}
.sc-finding-hdr:hover {
  border-color: var(--border-strong);
  background: var(--surface-2);
}
.sc-mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}
.sc-muted { color: var(--text-muted); }

/* Empty state */
.sc-empty {
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius);
  background: var(--surface);
  padding: 36px 24px;
  text-align: center;
  margin: var(--sp-4) 0;
}
.sc-empty-title {
  font-size: var(--fs-md);
  font-weight: 500;
  color: var(--text);
  margin-bottom: 6px;
}
.sc-empty-desc {
  font-size: var(--fs-sm);
  color: var(--text-muted);
  max-width: 480px;
  margin: 0 auto;
}

/* Side-by-side diff */
.sc-diff-wrap {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  margin-top: var(--sp-2);
}
.sc-diff-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
  min-width: 720px;
}
.sc-diff-table th {
  background: var(--surface-2);
  color: var(--text-muted);
  font-weight: 500;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  text-align: left;
  padding: 7px 10px;
  border-bottom: 1px solid var(--border);
}
.sc-diff-table th.col-ln { width: 44px; text-align: right; color: var(--text-dim); }
.sc-diff-table th.col-mid { border-left: 1px solid var(--border); }
.sc-diff-table td {
  padding: 2px 10px;
  vertical-align: top;
  white-space: pre-wrap;
  word-break: break-word;
  border-bottom: 1px solid rgba(34, 34, 40, 0.45);
}
.sc-diff-table td.ln {
  width: 44px;
  text-align: right;
  color: var(--text-dim);
  user-select: none;
  padding-right: 8px;
  background: rgba(18, 18, 22, 0.55);
}
.sc-diff-table td.mid { border-left: 1px solid var(--border); }
.sc-diff-table tr td.del { background: rgba(239, 68, 68, 0.14); color: #fca5a5; }
.sc-diff-table tr td.add { background: rgba(34, 197, 94, 0.14); color: #86efac; }
.sc-diff-table tr td.empty { background: #050506; color: transparent; }
.sc-diff-table tr td.ctx { color: #d4d4d8; }
.sc-diff-table tr:hover td.ctx { background: var(--surface-2); }

/* Code block */
.sc-code {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 14px;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.55;
  color: var(--text);
  overflow-x: auto;
  white-space: pre;
}

/* Status banner during analysis */
.sc-running {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  color: var(--accent);
  background: var(--accent-soft);
  border: 1px solid rgba(56, 189, 248, 0.30);
  border-radius: var(--radius);
  padding: 5px 10px;
  margin-bottom: var(--sp-2);
}

/* Reduced motion */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}

/* Responsive adjustments */
@media (max-width: 900px) {
  .block-container {
    padding-left: 1rem !important;
    padding-right: 1rem !important;
  }
  .sc-kpi-strip {
    grid-template-columns: repeat(2, 1fr);
  }
  .sc-title { font-size: var(--fs-lg); }
}
</style>
"""



def page_header(eyebrow: str, title: str, subtitle: str = "", right_meta: str = "") -> str:
    meta_html = f'<div class="sc-meta-pill">{html.escape(right_meta)}</div>' if right_meta else ""
    sub_html = f'<div class="sc-subtitle">{html.escape(subtitle)}</div>' if subtitle else ""
    return (
        '<div class="sc-page-hdr sc-fade-in">'
        '<div>'
        f'<div class="sc-eyebrow">{html.escape(eyebrow)}</div>'
        f'<div class="sc-title">{html.escape(title)}</div>'
        f'{sub_html}'
        '</div>'
        f'{meta_html}'
        '</div>'
    )


def section_header(label: str) -> str:
    return f'<div class="sc-section-hdr">{html.escape(label)}</div>'


def cwe_badge(cwe: str) -> str:
    key = cwe.replace("CWE-", "")
    cls = key if key in ("89", "79", "78", "CLEAN") else "78"
    return f'<span class="sc-badge sc-badge-{cls}">{html.escape(cwe)}</span>'


def severity_badge(sev: str) -> str:
    s = sev.upper()
    cls = s if s in ("HIGH", "MEDIUM", "LOW") else "MEDIUM"
    return f'<span class="sc-badge sc-badge-{cls}">{html.escape(s)}</span>'


def status_row(key: str, value: str, state: str = "ok") -> str:
    dot_cls = {"ok": "sc-dot-ok", "warn": "sc-dot-warn", "err": "sc-dot-err", "live": "sc-dot-live"}.get(state, "sc-dot-ok")
    return (
        '<div class="sc-status-row">'
        f'<span class="sc-status-key">{html.escape(key)}</span>'
        f'<span class="sc-status-val"><span class="sc-dot {dot_cls}"></span>{html.escape(value)}</span>'
        '</div>'
    )


def kpi_strip(items: Sequence[dict]) -> str:
    """items: [{label, value, sub?, tone?: 'accent'|'danger'|'warn'|'ok'|'', count_target?: float, suffix?: str, decimals?: int}]"""
    cells = []
    for it in items:
        tone = it.get("tone", "")
        cls = f"sc-kpi-value {tone}".strip()
        sub = f'<div class="sc-kpi-sub">{html.escape(str(it["sub"]))}</div>' if it.get("sub") else ""
        cells.append(
            '<div class="sc-kpi">'
            f'<div class="sc-kpi-label">{html.escape(str(it["label"]))}</div>'
            f'<div class="{cls}">{html.escape(str(it["value"]))}</div>'
            f'{sub}'
            '</div>'
        )
    return f'<div class="sc-kpi-strip sc-fade-in">{"".join(cells)}</div>'


def animated_kpi_html(items: Sequence[dict], height_px: int = 92) -> str:
    """Standalone lightweight KPI strip with JS number count-up (respects prefers-reduced-motion)."""
    cards = []
    for idx, it in enumerate(items):
        tone_color = {
            "accent": TOKENS["accent"],
            "danger": TOKENS["sev_high"],
            "warn": TOKENS["sev_med"],
            "ok": TOKENS["sev_low"],
        }.get(it.get("tone", ""), TOKENS["text"])
        label = html.escape(str(it["label"]))
        sub = html.escape(str(it.get("sub", "")))
        display = html.escape(str(it["value"]))
        target = it.get("num")
        decimals = int(it.get("decimals", 0))
        suffix = html.escape(str(it.get("suffix", "")))
        data_attr = (
            f'data-target="{target}" data-decimals="{decimals}" data-suffix="{suffix}"'
            if target is not None else ""
        )
        sub_html = f'<div class="sub">{sub}</div>' if sub else ""
        cards.append(
            f'<div class="kpi">'
            f'<div class="lbl">{label}</div>'
            f'<div class="val" style="color:{tone_color}" {data_attr}>{display}</div>'
            f'{sub_html}'
            f'</div>'
        )
    return f"""
<!doctype html>
<html>
<head>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@500;600&display=swap');
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: transparent; font-family: 'Inter', sans-serif; color: #f4f4f6; overflow: hidden; }}
  .strip {{
    display: grid;
    grid-template-columns: repeat({max(1, len(items))}, minmax(0, 1fr));
    gap: 1px;
    background: #222228;
    border: 1px solid #222228;
    border-radius: 4px;
    overflow: hidden;
  }}
  .kpi {{
    background: #0a0a0c;
    padding: 13px 16px;
    transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
  }}
  .kpi:hover {{ background: #121216; }}
  .lbl {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #a1a1aa;
    margin-bottom: 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .val {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 22px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    line-height: 1.1;
  }}
  .sub {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 10.5px;
    color: #8b8b96;
    margin-top: 5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  @media (max-width: 720px) {{
    .strip {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  }}
</style>
</head>
<body>
  <div class="strip">{"".join(cards)}</div>
  <script>
    const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!reduced) {{
      const els = document.querySelectorAll('.val[data-target]');
      const dur = 280;
      els.forEach(el => {{
        const target = parseFloat(el.dataset.target);
        const dec = parseInt(el.dataset.decimals || '0', 10);
        const suf = el.dataset.suffix || '';
        const t0 = performance.now();
        function fmt(v) {{
          return dec > 0 ? v.toFixed(dec) + suf : Math.round(v).toLocaleString('en-US') + suf;
        }}
        function step(now) {{
          const p = Math.min(1, (now - t0) / dur);
          const ease = 1 - Math.pow(1 - p, 3);
          el.textContent = fmt(target * ease);
          if (p < 1) requestAnimationFrame(step);
          else el.textContent = fmt(target);
        }}
        requestAnimationFrame(step);
      }});
    }}
  </script>
</body>
</html>
"""


def empty_state(title: str, description: str) -> str:
    return (
        '<div class="sc-empty sc-fade-in">'
        f'<div class="sc-empty-title">{html.escape(title)}</div>'
        f'<div class="sc-empty-desc">{html.escape(description)}</div>'
        '</div>'
    )


def verdict_bar(verdict: str, summary: str) -> str:
    v = verdict if verdict in ("vulnerable", "inconclusive", "clean") else "inconclusive"
    label = {"vulnerable": "VULNÉRABLE", "inconclusive": "INCONCLUANT", "clean": "SAIN"}[v]
    return (
        f'<div class="sc-verdict {v} sc-fade-in">'
        f'<span class="sc-verdict-tag">{label}</span>'
        f'<span class="sc-muted sc-mono">{html.escape(summary)}</span>'
        '</div>'
    )



def render_side_by_side_diff(orig_code: str, fixed_code: str, max_lines: int = 400) -> str:
    """Render a crisp, dark side-by-side diff table (original vs corrected)."""
    a = orig_code.splitlines()
    b = fixed_code.splitlines()
    if a == b:
        return empty_state("Aucun changement", "Le code corrigé est identique à l'original.")

    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    rows: list[str] = []
    shown = 0
    truncated = False

    def _emit_row(ln_l: str, txt_l: str, cls_l: str, ln_r: str, txt_r: str, cls_r: str) -> None:
        nonlocal shown, truncated
        if shown >= max_lines:
            truncated = True
            return
        rows.append(
            "<tr>"
            f'<td class="ln">{ln_l}</td>'
            f'<td class="{cls_l}">{html.escape(txt_l)}</td>'
            f'<td class="ln mid">{ln_r}</td>'
            f'<td class="{cls_r}">{html.escape(txt_r)}</td>'
            "</tr>"
        )
        shown += 1

    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            length = i2 - i1
            if length > 8 and len(rows) > 0:
                for k in range(2):
                    _emit_row(str(i1 + k + 1), a[i1 + k], "ctx", str(j1 + k + 1), b[j1 + k], "ctx")
                _emit_row("…", f"({length - 4} lignes inchangées)", "empty", "…", f"({length - 4} lignes inchangées)", "empty")
                for k in range(length - 2, length):
                    _emit_row(str(i1 + k + 1), a[i1 + k], "ctx", str(j1 + k + 1), b[j1 + k], "ctx")
            else:
                for k in range(length):
                    _emit_row(str(i1 + k + 1), a[i1 + k], "ctx", str(j1 + k + 1), b[j1 + k], "ctx")
        elif tag == "replace":
            n_max = max(i2 - i1, j2 - j1)
            for k in range(n_max):
                has_l = i1 + k < i2
                has_r = j1 + k < j2
                _emit_row(
                    str(i1 + k + 1) if has_l else "", a[i1 + k] if has_l else "", "del" if has_l else "empty",
                    str(j1 + k + 1) if has_r else "", b[j1 + k] if has_r else "", "add" if has_r else "empty",
                )
        elif tag == "delete":
            for k in range(i2 - i1):
                _emit_row(str(i1 + k + 1), a[i1 + k], "del", "", "", "empty")
        elif tag == "insert":
            for k in range(j2 - j1):
                _emit_row("", "", "empty", str(j1 + k + 1), b[j1 + k], "add")

    note = ""
    if truncated:
        note = f'<div style="padding:6px 10px;color:#8b8b96;font-size:11px;">Diff tronqué à {max_lines} lignes. Utilisez le bouton de téléchargement pour voir le fichier complet.</div>'
    return (
        '<div class="sc-diff-wrap sc-fade-in">'
        '<table class="sc-diff-table">'
        '<thead><tr>'
        '<th class="col-ln">#</th><th>Original</th>'
        '<th class="col-ln col-mid">#</th><th>Corrigé</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        '</table>'
        f'{note}'
        '</div>'
    )



def _dark_chart(chart: alt.Chart, height: int = 260) -> alt.Chart:
    """Apply consistent true-black transparent SIEM styling to any Altair chart."""
    return (
        chart.properties(height=height, width="container")
        .configure(background="transparent", font="Inter, sans-serif")
        .configure_view(strokeWidth=0, fill="transparent")
        .configure_axis(
            labelColor=TOKENS["text_muted"],
            titleColor=TOKENS["text_muted"],
            gridColor="#1c1c22",
            domainColor=TOKENS["border_strong"],
            tickColor=TOKENS["border_strong"],
            labelFont="JetBrains Mono, monospace",
            labelFontSize=11,
            titleFont="Inter, sans-serif",
            titleFontSize=11,
            titleFontWeight=500,
        )
        .configure_legend(
            labelColor=TOKENS["text_muted"],
            titleColor=TOKENS["text"],
            labelFont="JetBrains Mono, monospace",
            labelFontSize=11,
            titleFont="Inter, sans-serif",
            titleFontSize=11,
            orient="top",
            direction="horizontal",
        )
        .configure_title(
            color=TOKENS["text"],
            font="Inter, sans-serif",
            fontSize=13,
            fontWeight=600,
            anchor="start",
            offset=12,
        )
    )


def chart_findings_by_cwe(counts: dict[str, int]) -> alt.Chart:
    rows = [{"CWE": c, "Findings": int(counts.get(c, 0))} for c in ("CWE-89", "CWE-79", "CWE-78")]
    df = pd.DataFrame(rows)
    base = alt.Chart(df, title="Findings par CWE").encode(
        x=alt.X("CWE:N", sort=["CWE-89", "CWE-79", "CWE-78"], title=None, axis=alt.Axis(labelAngle=0)),
        y=alt.Y("Findings:Q", title="Nombre", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color(
            "CWE:N",
            scale=alt.Scale(domain=["CWE-89", "CWE-79", "CWE-78"], range=[TOKENS["cwe_89"], TOKENS["cwe_79"], TOKENS["cwe_78"]]),
            legend=None,
        ),
        tooltip=[alt.Tooltip("CWE:N"), alt.Tooltip("Findings:Q")],
    )
    bars = base.mark_bar(cornerRadiusTopLeft=2, cornerRadiusTopRight=2, size=42)
    labels = base.mark_text(dy=-8, color=TOKENS["text"], font="JetBrains Mono, monospace", fontSize=11).encode(text="Findings:Q")
    return _dark_chart(bars + labels, height=230)


def chart_severity_distribution(counts: dict[str, int]) -> alt.Chart:
    rows = [{"Severity": s, "Count": int(counts.get(s, 0))} for s in ("HIGH", "MEDIUM", "LOW")]
    df = pd.DataFrame(rows)
    base = alt.Chart(df, title="Distribution par sévérité").encode(
        y=alt.Y("Severity:N", sort=["HIGH", "MEDIUM", "LOW"], title=None),
        x=alt.X("Count:Q", title="Findings", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color(
            "Severity:N",
            scale=alt.Scale(domain=["HIGH", "MEDIUM", "LOW"], range=[TOKENS["sev_high"], TOKENS["sev_med"], TOKENS["sev_low"]]),
            legend=None,
        ),
        tooltip=[alt.Tooltip("Severity:N", title="Sévérité"), alt.Tooltip("Count:Q", title="Nombre")],
    )
    bars = base.mark_bar(cornerRadiusTopRight=2, cornerRadiusBottomRight=2, size=24)
    labels = base.mark_text(align="left", dx=6, color=TOKENS["text"], font="JetBrains Mono, monospace", fontSize=11).encode(text="Count:Q")
    return _dark_chart(bars + labels, height=230)


def chart_prf_by_cwe(per_class: dict, title: str = "Precision / Recall / F1 par CWE") -> alt.Chart:
    rows = []
    for cls_name, m in per_class.items():
        for metric_key, metric_label in (("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")):
            val = m.get(metric_key, m.get({"precision": "P", "recall": "R", "f1": "F1"}[metric_key], 0.0))
            rows.append({"Classe": cls_name, "Métrique": metric_label, "Score": round(float(val), 4)})
    df = pd.DataFrame(rows)
    order = [c for c in ("CWE-89", "CWE-79", "CWE-78", "CLEAN") if c in per_class]
    ch = alt.Chart(df, title=title).mark_bar(cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X("Classe:N", sort=order, title=None, axis=alt.Axis(labelAngle=0)),
        xOffset="Métrique:N",
        y=alt.Y("Score:Q", scale=alt.Scale(domain=[0, 1.05]), title="Score"),
        color=alt.Color(
            "Métrique:N",
            scale=alt.Scale(domain=["Precision", "Recall", "F1"], range=[TOKENS["accent"], TOKENS["sev_med"], TOKENS["sev_low"]]),
            title=None,
        ),
        tooltip=[alt.Tooltip("Classe:N"), alt.Tooltip("Métrique:N"), alt.Tooltip("Score:Q", format=".4f")],
    )
    return _dark_chart(ch, height=280)


def chart_confusion_matrix(cm: Sequence[Sequence[int]], labels: Sequence[str]) -> alt.Chart:
    rows = []
    for i, actual in enumerate(labels):
        for j, pred in enumerate(labels):
            rows.append({"Réel": actual, "Prédit": pred, "Nombre": int(cm[i][j])})
    df = pd.DataFrame(rows)
    max_val = max(df["Nombre"].max(), 1)
    base = alt.Chart(df, title="Matrice de confusion (ML held-out)").encode(
        x=alt.X("Prédit:N", sort=list(labels), axis=alt.Axis(labelAngle=0)),
        y=alt.Y("Réel:N", sort=list(labels)),
        tooltip=[alt.Tooltip("Réel:N"), alt.Tooltip("Prédit:N"), alt.Tooltip("Nombre:Q", format=",d")],
    )
    heat = base.mark_rect(stroke="#000000", strokeWidth=2).encode(
        color=alt.Color(
            "Nombre:Q",
            scale=alt.Scale(range=["#0d1117", "#0c4a6e", "#38bdf8"]),
            legend=None,
        )
    )
    text = base.mark_text(font="JetBrains Mono, monospace", fontSize=11, fontWeight=600).encode(
        text=alt.Text("Nombre:Q", format=",d"),
        color=alt.condition(alt.datum.Nombre > max_val * 0.45, alt.value("#000000"), alt.value("#e4e4e7")),
    )
    return _dark_chart(heat + text, height=280)


def chart_layer_comparison(rows: Iterable[dict]) -> alt.Chart:
    """Compare SAST, ML, Pipeline, and LLM macro-F1 / per-CWE F1."""
    df = pd.DataFrame(list(rows))
    ch = alt.Chart(df, title="Comparaison SAST vs ML vs Pipeline vs LLM (F1)").mark_bar(
        cornerRadiusTopLeft=2, cornerRadiusTopRight=2
    ).encode(
        x=alt.X("CWE:N", sort=["CWE-89", "CWE-79", "CWE-78", "Macro-F1"], title=None, axis=alt.Axis(labelAngle=0)),
        xOffset="Couche:N",
        y=alt.Y("F1:Q", scale=alt.Scale(domain=[0, 1.05]), title="F1-score"),
        color=alt.Color(
            "Couche:N",
            scale=alt.Scale(
                domain=["SAST (2400)", "ML (44k)", "Pipeline (240)", "LLM (3)"],
                range=[TOKENS["sev_low"], TOKENS["accent"], TOKENS["sev_med"], "#a1a1aa"],
            ),
            title=None,
        ),
        tooltip=[alt.Tooltip("Couche:N"), alt.Tooltip("CWE:N"), alt.Tooltip("F1:Q", format=".4f")],
    )
    return _dark_chart(ch, height=280)
