# 🛡️ ExposureAI v2

**Smart KEV Watcher — AI Prioritisation · Plain English Summaries · Patch Guidance**

---

## What's new in v2

| Feature | What it does |
|---|---|
| Smart prioritisation | AI checks exposure, exploits, KEV status — ranks by REAL risk |
| Plain English summary | Turns CISA's technical writeup into 3 sentences a CFO understands |
| Patch guidance | Exact commands for Ubuntu / macOS / Windows / Docker |
| 6 intel sources | NVD, EPSS, CISA KEV, OSV.dev, GreyNoise, Exploit-DB refs |
| AI risk ranking | Multiple KEV matches ranked by which to fix first |

---

## File structure

```
exposureai_v2/
├── app.py            ← Streamlit UI (run this)
├── intel_engine.py   ← All data fetching (NVD, EPSS, KEV, OSV, GreyNoise)
├── ai_engine.py      ← All Ollama AI calls (3 distinct AI jobs)
├── pdf_engine.py     ← PDF report generation
├── requirements.txt  ← Python dependencies
└── README.md
```

---

## Setup — run once

### Step 1: Install Ollama

Download from https://ollama.com (one-click Mac installer)

```bash
# Pull the model (llama3 recommended — good balance of speed/quality)
ollama pull llama3

# Optional: faster but less accurate
ollama pull mistral

# Optional: slower but most accurate
ollama pull llama3.2
```

### Step 2: Python environment

```bash
cd exposureai_v2

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

---

## Run — every time

Open TWO terminal tabs.

**Tab 1:**
```bash
ollama serve
```

**Tab 2:**
```bash
cd exposureai_v2
source venv/bin/activate
streamlit run app.py
```

Browser opens at: **http://localhost:8501**

---

## Demo walkthrough (for LinkedIn video)

1. Go to **CVE DEEP ANALYSER** tab
2. Enter: `CVE-2026-34197`
3. Asset: `Apache ActiveMQ Server`
4. OS: `Ubuntu 22.04`
5. Instances: `3`
6. Exposure: `internet-facing`
7. Criticality: `high`
8. Data: `financial`
9. Click **ANALYSE RISK**

Watch it:
- Pull live data from 6 sources
- Auto-compute Critical priority
- Generate plain English: *"This Apache bug lets attackers run code on your server..."*
- Show exact Ubuntu patch commands
- Download PDF

Then switch to **LIVE KEV WATCHER** tab — watch it match against the sample assets.

---

## Other good CVEs to demo

| CVE | What | Impact |
|---|---|---|
| CVE-2021-44228 | Log4Shell | EPSS 0.97 — instant Critical |
| CVE-2021-34527 | PrintNightmare | Windows RCE |
| CVE-2026-35616 | FortiClient EMS | Active exploitation |
| CVE-2026-21992 | Oracle Identity Manager | Auth bypass RCE |

---

## Data sources (all free)

| Source | URL | What you get |
|---|---|---|
| NVD | services.nvd.nist.gov | CVE desc, CVSS, CWE, CPE |
| EPSS | api.first.org | 30-day exploitation probability |
| CISA KEV | cisa.gov/feeds | Actively exploited CVEs |
| OSV.dev | api.osv.dev | Package version data |
| GreyNoise | api.greynoise.io | Live scanning activity |
| Exploit refs | via NVD | Public exploit code detection |

---

## Architecture

```
MacBook
├── Streamlit     (port 8501)  ← browser UI
├── Ollama        (port 11434) ← local LLM, no internet
│   └── llama3 model          ← stays on your machine
└── intel_engine.py            ← outbound reads only

Internet (read-only, no auth needed)
├── NVD API
├── FIRST.org EPSS
├── CISA KEV JSON feed
├── OSV.dev API
└── GreyNoise community API
```

AI analysis never leaves your machine.

---

Built for Indian cybersecurity professionals.
RBI CSF · NIST CSF 2.0 · ISO 27001:2022
