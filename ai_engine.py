"""
ai_engine.py
All AI prompts and Ollama calls.
Three distinct AI jobs:
  1. Smart prioritisation — contextual risk reasoning
  2. Plain-English impact summary — for non-technical stakeholders
  3. Patch guidance — environment-aware remediation commands
"""

import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"


def call_ollama(prompt: str, model: str = "llama3.2:3b",
                temperature: float = 0.1) -> str:
    """
    temperature=0.1 keeps responses factual and consistent.
    Higher temperature = more creative but less reliable for security advice.
    """
    payload = {
        "model":   model,
        "prompt":  prompt,
        "stream":  False,
        "options": {"temperature": temperature, "num_predict": 800},
    }
    try:
        resp = requests.post(OLLAMA_URL, json=payload, timeout=120)

        # Ollama uses 404 for missing models. We can provide a better error message.
        if resp.status_code == 404:
            try:
                error_msg = resp.json().get("error", "")
                if "model" in error_msg and "not found" in error_msg:
                    raise requests.exceptions.HTTPError(
                        f"Ollama model '{model}' not found. Please run `ollama pull {model}`.",
                        response=resp
                    )
            except json.JSONDecodeError:
                # Not a JSON response, fall through to the generic error.
                pass

        resp.raise_for_status()
        return resp.json()["response"].strip()
    except requests.exceptions.ConnectionError as e:
        raise ConnectionError(
            f"Could not connect to Ollama at {OLLAMA_URL}. Is the Ollama server running? Try running `ollama serve` in your terminal."
        ) from e


# ─────────────────────────────────────────────────────────────────────────────
# AI JOB 1 — SMART PRIORITISATION
# Inputs: full enrichment context
# Output: decisive risk analysis structured for SOC use
# ─────────────────────────────────────────────────────────────────────────────

def ai_smart_priority(enrichment: dict, asset: dict, model: str) -> str:
    cve_id      = enrichment.get("cve_id", "")
    description = enrichment.get("description", "")
    cvss        = enrichment.get("cvss", "N/A")
    epss        = enrichment.get("epss", 0.0)
    in_kev      = enrichment.get("in_kev", False)
    kev_data    = enrichment.get("kev_data", {})
    osv_data    = enrichment.get("osv_data", {})
    exploit     = enrichment.get("public_exploit", False)
    greynoise   = enrichment.get("greynoise", {})
    priority    = enrichment.get("computed_priority", "Unknown")
    reasons     = enrichment.get("priority_reasons", [])

    asset_name   = asset.get("name", "Unknown asset")
    exposure     = asset.get("exposure", "internal")
    criticality  = asset.get("criticality", "medium")
    data_type    = asset.get("data_type", "internal")
    controls     = asset.get("controls", "none")
    patch_avail  = asset.get("patch_available", "yes")
    os_env       = asset.get("os", "Unknown OS")
    count        = asset.get("count", 1)

    kev_context = ""
    if in_kev and kev_data:
        kev_context = f"""
- IN CISA KEV: Yes — added {kev_data.get('dateAdded', 'unknown')}
- Ransomware use: {kev_data.get('knownRansomwareCampaignUse', 'Unknown')}
- Required fix date: {kev_data.get('dueDate', 'N/A')}"""

    greynoise_context = ""
    if greynoise.get("available"):
        greynoise_context = f"""
- Active scanning activity: {greynoise.get('activity', 'unknown')}
- Scanners seen: {greynoise.get('scanner_count', 0)}
- Last seen: {greynoise.get('last_seen', 'unknown')}"""

    osv_context = ""
    if osv_data.get("affected"):
        pkgs = osv_data["affected"]
        osv_context = f"\n- Affected packages: {', '.join([p['name'] for p in pkgs])}"

    prompt = f"""You are a senior cybersecurity analyst in an enterprise SOC.
You make DECISIVE risk decisions. No hedging. No "it depends". No textbook theory.

VULNERABILITY INTELLIGENCE:
- CVE ID: {cve_id}
- CVSS Score: {cvss}
- EPSS Score: {epss:.4f} ({epss*100:.1f}% chance of exploitation in next 30 days)
- Public exploit code exists: {exploit}
- Pre-computed priority: {priority}
- Priority reasons: {'; '.join(reasons)}{kev_context}{greynoise_context}{osv_context}

AFFECTED ASSET:
- Asset: {asset_name}
- OS/Environment: {os_env}
- Count: {count} instance(s)
- Exposure: {exposure}
- Business criticality: {criticality}
- Data handled: {data_type}
- Existing controls: {controls}
- Patch available: {patch_avail}

YOUR OUTPUT — follow this exact structure:

## EXECUTIVE SUMMARY
[2 lines max. Business language. Explain the risk to a CFO, not a developer.]

## PRIORITY: {priority}
[One sentence justification combining the most important risk factors above.]

## ATTACK CHAIN
[How would a real attacker exploit this step by step? Max 5 steps. Be specific to THIS CVE.]
Step 1 →
Step 2 →
Step 3 →

## BUSINESS IMPACT (48 hours unpatched)
[What is the worst realistic outcome? Data breach? Ransomware? Downtime? Be specific.]

## DETECTION
[What exact log source and what specific indicator should the SOC monitor?]
Monitor: [LOG SOURCE] for [SPECIFIC INDICATOR / PATTERN]

## TICKET
"[TEAM NAME] must [SPECIFIC ACTION] on [{asset_name}] by [DEADLINE based on {priority}: Critical=24h, High=72h, Medium=7d, Low=30d]"

STRICT RULES:
- Do NOT repeat the CVE description
- Every line must be immediately actionable
- Be specific to THIS asset and THIS CVE — no generic advice"""

    return call_ollama(prompt, model)


# ─────────────────────────────────────────────────────────────────────────────
# AI JOB 2 — PLAIN ENGLISH IMPACT SUMMARY
# Inputs: CVE description + asset context
# Output: 3-4 sentences a non-technical manager can act on
# ─────────────────────────────────────────────────────────────────────────────

def ai_plain_english_summary(cve_id: str, description: str,
                              asset_name: str, asset_count: int,
                              exposure: str, data_type: str,
                              model: str) -> str:
    prompt = f"""You are translating a cybersecurity vulnerability into plain English for a business manager.
The manager is NOT technical. They understand business risk, money, and customers.

CVE ID: {cve_id}
Technical description: {description}
Affected system: {asset_name}
Number of affected instances: {asset_count}
Exposure: {exposure}
Data handled: {data_type}

Write EXACTLY 3 sentences:
Sentence 1: What the vulnerability IS in plain English (no jargon, use an analogy if helpful)
Sentence 2: What an attacker CAN DO if they exploit it (real consequence — data theft, ransomware, outage)
Sentence 3: Specific impact to THIS organisation given the asset name, count, and data type

Example style:
"This Chrome bug lets attackers run code on your computer if you visit a malicious website. An attacker who exploits this can install spyware or ransomware silently without the user noticing. You have {asset_count} {asset_name} machines potentially exposed — if any employee visits a bad link, your {data_type} data could be compromised."

Do NOT:
- Use words like "vulnerability", "CVE", "exploit", "vector", "attack surface"
- Use any technical jargon
- Write more than 3 sentences
- Add headings or bullet points

Just write 3 plain sentences."""

    return call_ollama(prompt, model, temperature=0.2)


# ─────────────────────────────────────────────────────────────────────────────
# AI JOB 3 — PATCH GUIDANCE
# Inputs: CVE + OS environment + asset details
# Output: exact commands for different OS/environments
# ─────────────────────────────────────────────────────────────────────────────

def ai_patch_guidance(cve_id: str, description: str, cvss: str,
                      asset_name: str, os_env: str,
                      patch_available: str, controls: str,
                      osv_affected: list, kev_data: dict,
                      model: str) -> str:

    osv_context = ""
    if osv_affected:
        pkgs = [f"{p['name']} ({p['ecosystem']}) — {'; '.join(p['versions'])}"
                for p in osv_affected[:3]]
        osv_context = "\nAffected packages from OSV.dev:\n" + "\n".join(pkgs)

    kev_context = ""
    if kev_data:
        kev_context = f"\nCISA required action: {kev_data.get('requiredAction', 'Apply patches')}"

    prompt = f"""You are a senior systems engineer providing EXACT remediation commands.
No theory. No generic advice. Real commands that work.

CVE: {cve_id}
CVSS: {cvss}
Vulnerability summary: {description[:300]}
Affected asset: {asset_name}
Operating system/environment: {os_env}
Patch available: {patch_available}
Existing controls: {controls}{osv_context}{kev_context}

Provide patch guidance in this EXACT format:

## IMMEDIATE ACTIONS (0–24 hours)
[If patch available: exact update commands for the detected OS]
[If no patch: specific compensating controls — block port X, disable feature Y, add WAF rule Z]

### Linux/Ubuntu:
```bash
[exact commands]
```

### macOS:
```bash
[exact commands]
```

### Windows:
```powershell
[exact commands]
```

### Docker/Container environments:
```bash
[exact commands]
```

## SHORT-TERM (1–7 days)
[Configuration hardening specific to this CVE — not generic hardening]

## VERIFICATION
[Exact command to verify the patch was applied successfully]
```bash
[verification command]
```

## IF PATCHING IS IMPOSSIBLE
[Specific compensating controls — WAF rules, network ACLs, feature disablement]
[Not generic advice — specific to this CVE's attack vector]

RULES:
- Every command must be real and runnable
- Tailor commands to the detected OS: {os_env}
- If you don't know the exact command, say "check vendor advisory: [URL pattern]"
- Do NOT say "consult your administrator" — you ARE the administrator's guide"""

    return call_ollama(prompt, model)


# ─────────────────────────────────────────────────────────────────────────────
# BATCH ANALYSIS — rank multiple KEV matches by risk
# ─────────────────────────────────────────────────────────────────────────────

def ai_rank_kev_matches(matches: list, model: str) -> str:
    """
    Given multiple KEV matches across assets, rank them by real-world risk.
    This is the 'smart prioritization' feature.
    """
    if not matches:
        return "No matches to rank."

    match_summary = "\n".join([
        f"- {m['cve']} on {m['asset']} "
        f"(exposure: {m['exposure']}, critical: {m['critical']}, "
        f"ransomware: {m['ransomware']}, due: {m['due']})"
        for m in matches
    ])

    prompt = f"""You are a SOC lead. You have {len(matches)} active CVE matches in your environment.
You must decide the ORDER in which your team fixes them.

MATCHED CVEs IN YOUR ENVIRONMENT:
{match_summary}

Rank these from HIGHEST to LOWEST priority.
For each, give ONE sentence explaining why it ranks where it does.

Format:
1. [CVE ID] on [ASSET] — [one sentence reason]
2. [CVE ID] on [ASSET] — [one sentence reason]
...

Consider:
- Internet-facing assets are higher risk than internal
- Ransomware-linked CVEs are highest priority
- Critical business assets rank above non-critical
- Earlier due dates indicate CISA urgency assessment

Be decisive. No ties. Clear ranking."""

    return call_ollama(prompt, model)
