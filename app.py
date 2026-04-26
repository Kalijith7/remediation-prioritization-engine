"""
app.py — ExposureAI v2
Smart KEV Watcher with AI prioritisation, plain-English summaries, patch guidance.
Run: streamlit run app.py
"""

import streamlit as st
import json
import datetime
import io
import time

from intel_engine import (
    fetch_nvd, fetch_epss, fetch_kev_feed, is_in_kev,
    fetch_osv, fetch_greynoise, check_exploit_availability,
    match_assets_to_kev, compute_priority
)
from ai_engine import (
    ai_smart_priority, ai_plain_english_summary,
    ai_patch_guidance, ai_rank_kev_matches
)
from pdf_engine import generate_pdf

# ─────────────────────────────────────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="ExposureAI v2",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────────────────────────────────────────────────────────
# CSS — dark terminal aesthetic, sharp and utilitarian
# ─────────────────────────────────────────────────────────────────────────────

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=DM+Sans:wght@300;400;600&display=swap');

html, body, .stApp { background: #080c14 !important; }
.main .block-container { padding-top: 1.5rem; max-width: 1200px; }

h1,h2,h3,h4 { font-family: 'DM Sans', sans-serif; color: #e2e8f0; }
p, li, .stMarkdown { font-family: 'DM Sans', sans-serif; color: #94a3b8; }

code, pre, .stCode { font-family: 'JetBrains Mono', monospace !important; }

.metric-tile {
    background: #0d1422;
    border: 1px solid #1a2744;
    border-radius: 8px;
    padding: 18px 16px 14px;
    text-align: center;
}
.metric-value {
    font-family: 'JetBrains Mono', monospace;
    font-size: 2rem;
    font-weight: 700;
    line-height: 1.1;
}
.metric-label {
    font-size: 10px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: #475569;
    margin-bottom: 6px;
}
.metric-sub {
    font-size: 11px;
    color: #334155;
    margin-top: 4px;
}

.red    { color: #f87171; border-color: #7f1d1d !important; }
.orange { color: #fb923c; border-color: #7c2d12 !important; }
.yellow { color: #fbbf24; border-color: #78350f !important; }
.green  { color: #4ade80; border-color: #14532d !important; }
.blue   { color: #60a5fa; }

.kev-row {
    background: #0d1422;
    border-left: 3px solid #1e40af;
    border-radius: 4px;
    padding: 12px 16px;
    margin: 6px 0;
    font-family: 'DM Sans', sans-serif;
}
.kev-row.match { border-left-color: #dc2626; background: #130a0a; }
.kev-row.ransomware { border-left-color: #7c3aed; }

.badge {
    display: inline-block;
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    padding: 1px 8px;
    border-radius: 3px;
    margin: 0 3px;
    font-weight: 700;
    letter-spacing: 0.05em;
}
.badge-red    { background: #450a0a; color: #f87171; }
.badge-orange { background: #431407; color: #fb923c; }
.badge-blue   { background: #0c1a3d; color: #60a5fa; }
.badge-gray   { background: #1e293b; color: #64748b; }
.badge-purple { background: #2e1065; color: #c084fc; }

.source-tag {
    display: inline-block;
    font-size: 10px;
    color: #334155;
    border: 1px solid #1e293b;
    border-radius: 3px;
    padding: 1px 6px;
    margin: 2px;
    font-family: 'JetBrains Mono', monospace;
}

.ai-block {
    background: #0a0f1e;
    border: 1px solid #1e3a5f;
    border-left: 3px solid #3b82f6;
    border-radius: 6px;
    padding: 16px 20px;
    font-family: 'DM Sans', sans-serif;
    font-size: 14px;
    line-height: 1.7;
    color: #cbd5e1;
}

.plain-english-box {
    background: #0f1a0f;
    border: 1px solid #14532d;
    border-left: 3px solid #4ade80;
    border-radius: 6px;
    padding: 16px 20px;
    font-family: 'DM Sans', sans-serif;
    font-size: 15px;
    line-height: 1.8;
    color: #86efac;
}

.patch-box {
    background: #0a0e1a;
    border: 1px solid #1e3a5f;
    border-radius: 6px;
    padding: 16px 20px;
}

.section-header {
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    color: #3b82f6;
    border-bottom: 1px solid #1e293b;
    padding-bottom: 6px;
    margin: 20px 0 12px;
}

.stTabs [data-baseweb="tab-list"] { background: #080c14; gap: 4px; }
.stTabs [data-baseweb="tab"] {
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    letter-spacing: 0.05em;
    color: #475569;
    background: #0d1422;
    border: 1px solid #1a2744;
    border-radius: 4px;
}
.stTabs [aria-selected="true"] {
    background: #1e3a5f !important;
    color: #60a5fa !important;
    border-color: #2563eb !important;
}

.stButton > button {
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    letter-spacing: 0.08em;
    background: #1e3a5f;
    color: #60a5fa;
    border: 1px solid #2563eb;
    border-radius: 4px;
}
.stButton > button:hover {
    background: #2563eb;
    color: white;
}

.stTextInput > div > div > input,
.stSelectbox > div > div,
.stMultiSelect > div > div {
    background: #0d1422 !important;
    color: #e2e8f0 !important;
    border-color: #1a2744 !important;
    font-family: 'DM Sans', sans-serif !important;
}

div[data-testid="stExpander"] {
    background: #0d1422;
    border: 1px solid #1a2744;
    border-radius: 6px;
}
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# SESSION STATE INITIALIZATION
# ─────────────────────────────────────────────────────────────────────────────

if 'assets' not in st.session_state:
    st.session_state['assets'] = [
        {"name": "Payment Gateway",   "software": "Apache ActiveMQ", "os": "Ubuntu 22.04",
         "exposure": "internet-facing", "criticality": "high", "data_type": "financial",
         "controls": "WAF, EDR", "patch_available": "yes", "count": 3, "critical": True},
        {"name": "HR Portal",         "software": "WordPress 6.1",   "os": "Ubuntu 20.04",
         "exposure": "internet-facing", "criticality": "medium", "data_type": "PII",
         "controls": "WAF", "patch_available": "yes", "count": 1, "critical": False},
        {"name": "VPN Gateway",       "software": "FortiClient EMS", "os": "Windows Server 2019",
         "exposure": "internet-facing", "criticality": "high", "data_type": "internal",
         "controls": "EDR", "patch_available": "no", "count": 2, "critical": True},
        {"name": "Dev Laptops",       "software": "Chrome browser",  "os": "macOS",
         "exposure": "internal", "criticality": "low", "data_type": "internal",
         "controls": "EDR", "patch_available": "yes", "count": 12, "critical": False},
        {"name": "Auth Server",       "software": "Oracle Identity Manager", "os": "RHEL 8",
         "exposure": "internal", "criticality": "high", "data_type": "PII",
         "controls": "MFA, EDR", "patch_available": "yes", "count": 1, "critical": True},
    ]

# ─────────────────────────────────────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("""<div style='font-family:JetBrains Mono,monospace;
        font-size:13px;color:#3b82f6;letter-spacing:0.1em;
        padding:8px 0 4px'>🛡️ EXPOSUREAI v2</div>""",
        unsafe_allow_html=True)
    st.caption("Open source · Local AI · India compliance")

    st.markdown("---")
    st.markdown("**⚙️ AI Model**")
    ollama_model = st.selectbox("Ollama model",
        ["llama3.2:3b", "llama3", "llama3.2", "mistral", "gemma2", "phi3", "llama2"],
        label_visibility="collapsed")

    st.markdown("---")
    st.markdown("**🏦 Compliance**")
    show_rbi  = st.checkbox("RBI CSF",       value=True)
    show_nist = st.checkbox("NIST CSF 2.0",  value=True)
    show_iso  = st.checkbox("ISO 27001:2022", value=True)


# ─────────────────────────────────────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────────────────────────────────────

st.markdown("""
<div style='padding:16px 0 8px'>
<span style='font-family:JetBrains Mono,monospace;font-size:1.8rem;
    font-weight:700;color:#3b82f6;letter-spacing:-0.02em'>🛡️ ExposureAI</span>
<span style='font-family:JetBrains Mono,monospace;font-size:11px;
    color:#1e40af;margin-left:12px;letter-spacing:0.1em'>v2.0 · SCAN → VALIDATE → REMEDIATE</span>
<div style='font-family:DM Sans,sans-serif;font-size:13px;color:#334155;
    margin-top:4px'>Open source · Runs locally · India compliance-aware ·
    Sources: NVD · EPSS · CISA KEV · OSV.dev · GreyNoise</div>
</div>
""", unsafe_allow_html=True)

tab1, tab2, tab3, tab4 = st.tabs([
    "🔍  CVE DEEP ANALYSER",
    "🚨  LIVE KEV WATCHER",
    "📊  RISK DASHBOARD",
    "🗂️  ASSET REGISTRY"
])


# ─────────────────────────────────────────────────────────────────────────────
# TAB 1 — CVE DEEP ANALYSER
# ─────────────────────────────────────────────────────────────────────────────

with tab1:
    st.markdown('<div class="section-header">VULNERABILITY INPUT</div>',
                unsafe_allow_html=True)

    col1, col2 = st.columns([1, 1], gap="large")
    with col1:
        cve_id      = st.text_input("CVE ID",
            "CVE-2026-34197", help="Latest Apache ActiveMQ KEV entry")
        asset_name  = st.text_input("Affected Asset", "Apache ActiveMQ Server")
        os_env      = st.text_input("OS / Environment",
            "Ubuntu 22.04", help="e.g. Ubuntu 22.04, Windows Server 2019, macOS, Docker")
        asset_count = st.number_input("Number of affected instances", 1, 1000, 3)

    with col2:
        exposure    = st.selectbox("Asset Exposure", ["internet-facing", "internal"])
        criticality = st.selectbox("Business Criticality", ["high", "medium", "low"])
        data_type   = st.selectbox("Data Classification",
                                   ["PII", "financial", "internal", "public"])
        controls    = st.multiselect("Existing Controls",
                                     ["WAF", "EDR", "IDS", "MFA", "SIEM", "none"],
                                     default=["EDR"])
        patch_avail = st.selectbox("Patch Available", ["yes", "no"])

    run_btn = st.button("⚡  ANALYSE RISK", type="primary", use_container_width=True)

    if run_btn:
        asset_ctx = {
            "name":            asset_name,
            "os":              os_env,
            "count":           asset_count,
            "exposure":        exposure,
            "criticality":     criticality,
            "data_type":       data_type,
            "controls":        ", ".join(controls),
            "patch_available": patch_avail,
        }

        enrichment = {}
        progress   = st.progress(0, "Initialising...")

        # ── Fetch NVD ──
        progress.progress(10, "📡 NVD: fetching CVE data...")
        try:
            nvd = fetch_nvd(cve_id)
            enrichment.update(nvd)
            st.toast("✅ NVD data fetched", icon="📡")
        except Exception as e:
            st.error(f"NVD fetch failed: {e}")
            st.stop()

        # ── Fetch EPSS ──
        progress.progress(25, "📊 FIRST.org: fetching EPSS score...")
        try:
            epss_data = fetch_epss(cve_id)
            enrichment["epss"]       = epss_data["epss"]
            enrichment["percentile"] = epss_data["percentile"]
            st.toast("✅ EPSS score fetched", icon="📊")
        except Exception:
            enrichment["epss"]       = 0.0
            enrichment["percentile"] = 0.0

        # ── Check KEV ──
        progress.progress(40, "🔴 CISA KEV: checking catalog...")
        try:
            kev_entry = is_in_kev(cve_id)
            enrichment["in_kev"]  = kev_entry is not None
            enrichment["kev_data"] = kev_entry or {}
            if enrichment["in_kev"]:
                st.toast("🔴 IN CISA KEV — actively exploited!", icon="🚨")
        except Exception:
            enrichment["in_kev"]  = False
            enrichment["kev_data"] = {}

        # ── OSV.dev ──
        progress.progress(55, "📦 OSV.dev: checking package advisories...")
        try:
            osv_data = fetch_osv(cve_id)
            enrichment["osv_data"] = osv_data
            st.toast("✅ OSV.dev checked", icon="📦")
        except Exception:
            enrichment["osv_data"] = {}

        # ── GreyNoise ──
        progress.progress(65, "🌐 GreyNoise: checking active scanning...")
        try:
            gn = fetch_greynoise(cve_id)
            enrichment["greynoise"] = gn
        except Exception:
            enrichment["greynoise"] = {"available": False}

        # ── Exploit check ──
        progress.progress(75, "💣 Checking public exploit availability...")
        try:
            exploit_data = check_exploit_availability(cve_id)
            enrichment["public_exploit"] = exploit_data["public_exploit"]
            enrichment["exploit_links"]  = exploit_data["exploit_links"]
        except Exception:
            enrichment["public_exploit"] = False
            enrichment["exploit_links"]  = []

        # ── Compute priority (deterministic) ──
        kev_ransomware = enrichment["kev_data"].get(
            "knownRansomwareCampaignUse", "Unknown")
        priority, reasons = compute_priority(
            enrichment["epss"], exposure, criticality, data_type,
            enrichment["cvss"], patch_avail,
            enrichment["in_kev"], enrichment["public_exploit"],
            kev_ransomware
        )
        enrichment["computed_priority"] = priority
        enrichment["priority_reasons"]  = reasons

        progress.progress(80, "🤖 Ollama: running AI analysis...")

        # ─────────────────────────────────────────────────────────────
        # DISPLAY — Intelligence Metrics
        # ─────────────────────────────────────────────────────────────

        st.markdown('<div class="section-header">THREAT INTELLIGENCE — 6 SOURCES</div>',
                    unsafe_allow_html=True)

        src_tags = """
        <span class="source-tag">NVD</span>
        <span class="source-tag">EPSS/FIRST.org</span>
        <span class="source-tag">CISA KEV</span>
        <span class="source-tag">OSV.dev</span>
        <span class="source-tag">GreyNoise</span>
        <span class="source-tag">Exploit-DB refs</span>
        """
        st.markdown(src_tags, unsafe_allow_html=True)

        priority_colors = {
            "Critical": ("red", "#7f1d1d"),
            "High":     ("orange", "#7c2d12"),
            "Medium":   ("yellow", "#78350f"),
            "Low":      ("green",  "#14532d"),
        }
        pc, _ = priority_colors.get(priority, ("blue", "#1e3a5f"))

        m1, m2, m3, m4, m5 = st.columns(5)
        cols = [m1, m2, m3, m4, m5]
        metrics = [
            ("CVSS SCORE", str(enrichment["cvss"]), enrichment.get("severity",""), "blue"),
            ("EPSS (30-day)", f"{enrichment['epss']*100:.1f}%",
             f"top {100-enrichment['percentile']*100:.0f}% riskiest", "orange"),
            ("PRIORITY", priority, f"{len(reasons)} risk factors", pc),
            ("CISA KEV", "YES ⚠️" if enrichment["in_kev"] else "NO",
             "actively exploited" if enrichment["in_kev"] else "not in KEV", "red" if enrichment["in_kev"] else "gray"),
            ("PUBLIC EXPLOIT", "YES 💣" if enrichment["public_exploit"] else "NO",
             "exploit code exists" if enrichment["public_exploit"] else "none found", "red" if enrichment["public_exploit"] else "green"),
        ]
        for col, (label, val, sub, color) in zip(cols, metrics):
            with col:
                st.markdown(f"""<div class="metric-tile {'red' if color=='red' and val not in ['NO','N/A'] else color}">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value {color}">{val}</div>
                    <div class="metric-sub">{sub}</div>
                </div>""", unsafe_allow_html=True)

        # Priority reasons
        if reasons:
            reasons_html = " ".join([
                f'<span class="badge badge-red">{r}</span>' for r in reasons
            ])
            st.markdown(f"<div style='margin:10px 0'>{reasons_html}</div>",
                        unsafe_allow_html=True)

        # OSV + GreyNoise supplementary
        if enrichment["osv_data"].get("affected") or enrichment["greynoise"].get("available"):
            with st.expander("📦 Package & Scanning Intelligence (OSV + GreyNoise)"):
                if enrichment["osv_data"].get("affected"):
                    st.markdown("**Affected packages (OSV.dev):**")
                    for pkg in enrichment["osv_data"]["affected"][:4]:
                        st.markdown(f"- `{pkg['name']}` ({pkg['ecosystem']}) — "
                                   f"{', '.join(pkg['versions'])}")
                if enrichment["greynoise"].get("available"):
                    gn = enrichment["greynoise"]
                    st.markdown(f"**GreyNoise activity:** {gn.get('activity','unknown')} "
                               f"| Scanners seen: {gn.get('scanner_count',0)} "
                               f"| Last seen: {gn.get('last_seen','unknown')}")

        with st.expander("📄 CVE Description (NVD)"):
            st.write(enrichment["description"])
            if enrichment.get("cwes"):
                st.write("**CWE:**", ", ".join(enrichment["cwes"]))
            if enrichment.get("cpes"):
                st.write("**Affected products (CPEs):**")
                for cpe in enrichment["cpes"][:5]:
                    st.code(cpe, language=None)

        # ─────────────────────────────────────────────────────────────
        # AI JOB 2 — Plain English Summary (shown first — most visible)
        # ─────────────────────────────────────────────────────────────

        st.markdown('<div class="section-header">PLAIN ENGLISH SUMMARY</div>',
                    unsafe_allow_html=True)
        st.caption("Written for non-technical stakeholders — CFO, CTO, Board")

        with st.spinner("🤖 Translating to plain English..."):
            plain_summary = ai_plain_english_summary(
                cve_id, enrichment["description"],
                asset_name, asset_count, exposure, data_type,
                ollama_model
            )

        st.markdown(f'<div class="plain-english-box">{plain_summary}</div>',
                    unsafe_allow_html=True)

        progress.progress(88, "🤖 Ollama: SOC analysis...")

        # ─────────────────────────────────────────────────────────────
        # AI JOB 1 — Smart Priority Analysis
        # ─────────────────────────────────────────────────────────────

        st.markdown('<div class="section-header">SOC RISK ANALYSIS</div>',
                    unsafe_allow_html=True)

        with st.spinner(f"🧠 {ollama_model} running SOC analysis..."):
            soc_analysis = ai_smart_priority(enrichment, asset_ctx, ollama_model)

        st.markdown(f'<div class="ai-block">{soc_analysis}</div>',
                    unsafe_allow_html=True)

        progress.progress(95, "🔧 Generating patch guidance...")

        # ─────────────────────────────────────────────────────────────
        # AI JOB 3 — Patch Guidance
        # ─────────────────────────────────────────────────────────────

        st.markdown('<div class="section-header">PATCH GUIDANCE</div>',
                    unsafe_allow_html=True)
        st.caption(f"Tailored for: {os_env}")

        with st.spinner("🔧 Generating environment-specific patch commands..."):
            patch_guide = ai_patch_guidance(
                cve_id, enrichment["description"], enrichment["cvss"],
                asset_name, os_env, patch_avail, ", ".join(controls),
                enrichment["osv_data"].get("affected", []),
                enrichment["kev_data"], ollama_model
            )

        st.markdown(f'<div class="patch-box">', unsafe_allow_html=True)
        st.markdown(patch_guide)
        st.markdown('</div>', unsafe_allow_html=True)

        # ─────────────────────────────────────────────────────────────
        # Compliance mapping
        # ─────────────────────────────────────────────────────────────

        if show_rbi or show_nist or show_iso:
            st.markdown('<div class="section-header">COMPLIANCE MAPPING</div>',
                        unsafe_allow_html=True)
            ccols = []
            if show_rbi:  ccols.append("RBI")
            if show_nist: ccols.append("NIST")
            if show_iso:  ccols.append("ISO")
            compliance_cols = st.columns(len(ccols))

            idx = 0
            if show_rbi:
                with compliance_cols[idx]:
                    st.info("""**RBI Cyber Security Framework**
- Patch Critical (internet-facing): 7 days
- Patch High: 30 days
- Report PII/financial incidents: 6 hours
- Control ref: Vulnerability & Patch Mgmt""")
                idx += 1
            if show_nist:
                with compliance_cols[idx]:
                    st.info("""**NIST CSF 2.0**
- ID.RA-1: Vulnerabilities identified
- RS.MI-3: Newly identified vulns mitigated
- PR.IP-12: Vuln management plan
- DE.CM-8: Vulnerability scans performed""")
                idx += 1
            if show_iso:
                with compliance_cols[idx]:
                    st.info("""**ISO 27001:2022**
- A.12.6.1: Technical vulnerability mgmt
- A.16.1.1: Incident management
- A.12.1.2: Change management
- A.18.2.3: Technical compliance review""")

        # ─────────────────────────────────────────────────────────────
        # PDF Download
        # ─────────────────────────────────────────────────────────────

        progress.progress(100, "✅ Analysis complete")
        time.sleep(0.3)
        progress.empty()

        st.markdown("---")
        pdf_bytes = generate_pdf(
            cve_id, plain_summary, soc_analysis, patch_guide,
            priority, enrichment["cvss"], enrichment["epss"],
            asset_name, os_env, exposure, criticality, reasons
        )
        st.download_button(
            label="📥 Download Full PDF Report",
            data=pdf_bytes,
            file_name=f"ExposureAI_{cve_id}_{datetime.date.today()}.pdf",
            mime="application/pdf",
            use_container_width=True
        )


# ─────────────────────────────────────────────────────────────────────────────
# TAB 2 — LIVE KEV WATCHER
# ─────────────────────────────────────────────────────────────────────────────

with tab2:
    st.markdown('<div class="section-header">CISA KEV LIVE FEED — SMART MATCHING</div>',
                unsafe_allow_html=True)

    col_a, col_b = st.columns([3, 1])
    with col_a:
        st.caption("Auto-matched against your asset registry. AI-ranked by real risk.")
    with col_b:
        refresh = st.button("🔄 Refresh Feed", use_container_width=True)

    with st.spinner("Pulling CISA KEV feed..."):
        try:
            kev_list = fetch_kev_feed(30)
            st.toast(f"✅ {len(kev_list)} latest KEV entries loaded", icon="📡")
        except Exception as e:
            st.error(f"KEV feed error: {e}")
            kev_list = []

    if kev_list and st.session_state.get('assets'):
        matches = match_assets_to_kev(st.session_state['assets'], kev_list)

        # ── Asset matches (the important bit) ──
        if matches:
            st.markdown(f"""<div style='background:#130a0a;border:1px solid #7f1d1d;
                border-radius:6px;padding:12px 16px;margin:8px 0'>
                <span style='color:#f87171;font-family:JetBrains Mono,monospace;
                font-size:13px;font-weight:700'>
                🔴 {len(matches)} ASSET MATCH(ES) — YOUR ENVIRONMENT IS EXPOSED
                </span>
                </div>""", unsafe_allow_html=True)

            # AI rank the matches
            with st.spinner(f"🤖 {ollama_model} ranking matches by real risk..."):
                ranking = ai_rank_kev_matches(matches, ollama_model)

            st.markdown('<div class="section-header">AI RISK RANKING</div>',
                        unsafe_allow_html=True)
            st.markdown(f'<div class="ai-block">{ranking}</div>',
                        unsafe_allow_html=True)

            st.markdown('<div class="section-header">MATCHED ASSETS</div>',
                        unsafe_allow_html=True)

            for m in matches:
                ransomware_badge = ""
                if "Active" in m.get("ransomware", ""):
                    ransomware_badge = '<span class="badge badge-purple">RANSOMWARE</span>'
                exposure_badge_class = "badge-red" if m["exposure"] == "internet-facing" else "badge-gray"
                critical_badge = '<span class="badge badge-orange">CRITICAL ASSET</span>' if m.get("critical") else ""

                st.markdown(f"""<div class="kev-row match">
                    <strong style='color:#f87171;font-family:JetBrains Mono,
                    monospace'>{m['cve']}</strong>
                    <span class="badge {exposure_badge_class}">{m['exposure']}</span>
                    {critical_badge}{ransomware_badge}
                    <span class="badge badge-blue">{m['asset']}</span><br/>
                    <span style='color:#64748b;font-size:12px'>{m['vendor']} {m['product']} —
                    {m['desc'][:100]}...</span><br/>
                    <span style='color:#334155;font-size:11px;font-family:JetBrains Mono,monospace'>
                    KEV added: {m['added']} | Patch due: {m['due']}
                    </span>
                </div>""", unsafe_allow_html=True)

            # AI plain-English summary for each match
            st.markdown('<div class="section-header">PLAIN ENGLISH — MATCHED CVEs</div>',
                        unsafe_allow_html=True)

            for m in matches[:3]:  # limit to 3 to avoid rate limiting
                with st.spinner(f"🤖 Summarising {m['cve']} for {m['asset']}..."):
                    try:
                        nvd_m = fetch_nvd(m["cve"])
                        plain = ai_plain_english_summary(
                            m["cve"], nvd_m["description"],
                            m["asset"], 1, m["exposure"], "internal",
                            ollama_model
                        )
                        st.markdown(f"""<div style='margin:6px 0'>
                            <span style='font-family:JetBrains Mono,monospace;
                            font-size:11px;color:#3b82f6'>{m['cve']} → {m['asset']}</span>
                            <div class="plain-english-box" style='margin-top:4px'>{plain}</div>
                        </div>""", unsafe_allow_html=True)
                    except Exception:
                        pass
        else:
            st.success("✅ No KEV entries matched your registered assets")

        # ── Exploit window stats ──
        st.markdown('<div class="section-header">THE EXPLOIT WINDOW COLLAPSE</div>',
                    unsafe_allow_html=True)

        e1, e2, e3, e4 = st.columns(4)
        stats = [
            ("TIME TO EXPLOIT", "HOURS", "was 771 days in 2018", "red"),
            ("DISCLOSURE → KEV", "5 days", "down from 8.5 days", "orange"),
            ("LANGFLOW 2026-33017", "20 hrs", "disclosure to exploitation", "orange"),
            ("AVG ENTERPRISE PATCH", "30–60d", "you are already behind", "yellow"),
        ]
        for col, (label, val, sub, color) in zip([e1, e2, e3, e4], stats):
            with col:
                st.markdown(f"""<div class="metric-tile">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value {color}">{val}</div>
                    <div class="metric-sub">{sub}</div>
                </div>""", unsafe_allow_html=True)

        # ── Full KEV table ──
        st.markdown('<div class="section-header">LATEST 30 KEV ENTRIES</div>',
                    unsafe_allow_html=True)

        for kev in kev_list:
            ransomware = kev.get("knownRansomwareCampaignUse", "Unknown")
            row_class  = "ransomware" if "Active" in ransomware else "kev-row"
            rans_badge = '<span class="badge badge-purple">RANSOMWARE</span>' if "Active" in ransomware else ""

            st.markdown(f"""<div class="kev-row {row_class}">
                <strong style='color:#60a5fa;font-family:JetBrains Mono,
                monospace;font-size:12px'>{kev['cveID']}</strong>
                <span class="badge badge-blue">{kev.get('vendorProject','')}</span>
                <span class="badge badge-gray">{kev.get('product','')}</span>
                {rans_badge}<br/>
                <span style='color:#64748b;font-size:12px'>
                {kev.get('shortDescription','')[:110]}...</span><br/>
                <span style='color:#334155;font-size:11px;font-family:JetBrains Mono,monospace'>
                Added: {kev.get('dateAdded','')} | Due: {kev.get('dueDate','N/A')}
                </span>
            </div>""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# TAB 3 — RISK DASHBOARD
# ─────────────────────────────────────────────────────────────────────────────

with tab3:
    st.markdown('<div class="section-header">ASSET RISK DASHBOARD</div>',
                unsafe_allow_html=True)

    if st.session_state.get('assets'):
        st.markdown("**Registered assets and their risk posture:**")
        for a in st.session_state['assets']:
            exposure_color = "#f87171" if a.get("exposure") == "internet-facing" else "#4ade80"
            crit_color     = "#fb923c" if a.get("criticality") == "high" else "#64748b"
            patch_color    = "#4ade80" if a.get("patch_available") == "yes" else "#f87171"

            st.markdown(f"""<div class="kev-row" style='margin:4px 0'>
                <strong style='color:#e2e8f0;font-family:DM Sans,sans-serif'>
                {a['name']}</strong>
                <span class="badge badge-gray">{a.get('software','')}</span>
                <span class="badge badge-gray">{a.get('os','')}</span><br/>
                <span style='color:{exposure_color};font-size:12px'>● {a.get('exposure','')}</span>
                <span style='color:{crit_color};font-size:12px;margin-left:16px'>
                ◆ {a.get('criticality','')} criticality</span>
                <span style='color:{patch_color};font-size:12px;margin-left:16px'>
                ■ patch: {a.get('patch_available','')}</span>
                <span style='color:#475569;font-size:12px;margin-left:16px'>
                {a.get('count',1)} instance(s)</span>
            </div>""", unsafe_allow_html=True)

    st.markdown('<div class="section-header">DATA SOURCES USED</div>',
                unsafe_allow_html=True)

    sources = [
        ("NVD / NIST", "nvd.nist.gov", "CVE descriptions, CVSS scores, CWEs, affected CPEs", "Free, no key"),
        ("EPSS", "api.first.org", "Exploitation probability in next 30 days (ML model)", "Free, no key"),
        ("CISA KEV", "cisa.gov", "Known Exploited Vulnerabilities — actively exploited CVEs", "Free, public JSON"),
        ("OSV.dev", "api.osv.dev", "Open source package vulnerability data (Google)", "Free, no key"),
        ("GreyNoise", "api.greynoise.io", "Active scanner/attacker targeting this CVE right now", "Free community tier"),
        ("Exploit-DB refs", "via NVD references", "Checks if public exploit code exists in the wild", "Free, via NVD"),
    ]
    for name, url, desc, cost in sources:
        st.markdown(f"""<div class="kev-row" style='margin:4px 0'>
            <strong style='color:#60a5fa;font-family:JetBrains Mono,monospace;font-size:12px'>
            {name}</strong>
            <span class="badge badge-gray">{cost}</span><br/>
            <span style='color:#334155;font-size:11px;font-family:JetBrains Mono,monospace'>
            {url}</span>
            <span style='color:#64748b;font-size:12px;margin-left:12px'>{desc}</span>
        </div>""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# TAB 4 — ASSET REGISTRY
# ─────────────────────────────────────────────────────────────────────────────

with tab4:
    st.markdown('<div class="section-header">MANAGE ASSET REGISTRY</div>',
                unsafe_allow_html=True)
    st.caption("Add, edit, or remove assets below using the interactive table. Changes are saved automatically.")

    edited_assets = st.data_editor(
        st.session_state['assets'],
        num_rows="dynamic",
        use_container_width=True,
        column_config={
            "name": st.column_config.TextColumn("Asset Name", required=True, help="A unique name for the asset group."),
            "software": st.column_config.TextColumn("Software/Product", help="Primary software running on the asset, e.g., 'Apache ActiveMQ'."),
            "os": st.column_config.TextColumn("OS/Environment", help="e.g., 'Ubuntu 22.04', 'Windows Server 2019', 'macOS'"),
            "exposure": st.column_config.SelectboxColumn("Exposure", options=["internet-facing", "internal"], required=True),
            "criticality": st.column_config.SelectboxColumn("Criticality", options=["high", "medium", "low"], required=True),
            "data_type": st.column_config.SelectboxColumn("Data Type", options=["financial", "PII", "internal", "public"]),
            "controls": st.column_config.TextColumn("Controls", help="Comma-separated list of security controls, e.g., 'WAF, EDR'"),
            "patch_available": st.column_config.SelectboxColumn("Patch Available?", options=["yes", "no"]),
            "count": st.column_config.NumberColumn("Count", min_value=1, required=True),
            "critical": st.column_config.CheckboxColumn("Is Critical?", default=False, help="Is this a critical business asset?"),
        },
        hide_index=True,
    )

    if edited_assets != st.session_state['assets']:
        st.session_state['assets'] = edited_assets
        st.toast("✅ Asset registry updated!")

    st.success(f"✅ {len(st.session_state['assets'])} assets registered")
