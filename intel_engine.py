"""
intel_engine.py
Pulls enrichment data from multiple FREE open-source threat intel sources:
  - NVD (NIST)         : CVE descriptions + CVSS
  - FIRST.org EPSS     : exploitation probability
  - CISA KEV           : known exploited vulnerabilities
  - OSV.dev            : open source vulnerability DB (Google)
  - GitHub Advisory DB : via OSV API
  - VulnCheck / Shodan  : (free tiers where available)
"""

import requests
import json
import time
from datetime import datetime, timedelta
from typing import Optional

HEADERS = {"User-Agent": "ExposureAI/2.0 (open-source security tool)"}
TIMEOUT = 15


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 1 — NVD (National Vulnerability Database)
# ─────────────────────────────────────────────────────────────────────────────

def fetch_nvd(cve_id: str) -> dict:
    """Fetch CVE data from NVD NIST API v2 (free, no key needed)"""
    url  = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    resp.raise_for_status()
    data = resp.json()

    vuln     = data["vulnerabilities"][0]["cve"]
    desc     = vuln["descriptions"][0]["value"]
    metrics  = vuln.get("metrics", {})
    refs     = [r["url"] for r in vuln.get("references", [])[:5]]
    cwes     = []
    for w in vuln.get("weaknesses", []):
        for d in w.get("description", []):
            if d["lang"] == "en":
                cwes.append(d["value"])

    cvss_score  = "N/A"
    cvss_vector = ""
    severity    = "UNKNOWN"

    if "cvssMetricV31" in metrics:
        m           = metrics["cvssMetricV31"][0]
        cvss_score  = m["cvssData"]["baseScore"]
        cvss_vector = m["cvssData"]["vectorString"]
        severity    = m["cvssData"]["baseSeverity"]
    elif "cvssMetricV30" in metrics:
        m           = metrics["cvssMetricV30"][0]
        cvss_score  = m["cvssData"]["baseScore"]
        cvss_vector = m["cvssData"]["vectorString"]
        severity    = m["cvssData"]["baseSeverity"]
    elif "cvssMetricV2" in metrics:
        m           = metrics["cvssMetricV2"][0]
        cvss_score  = m["cvssData"]["baseScore"]
        cvss_vector = m["cvssData"]["vectorString"]
        severity    = m.get("baseSeverity", "UNKNOWN")

    # Extract affected products/CPEs
    cpes = []
    for cfg in vuln.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                cpes.append(match.get("criteria", ""))

    published = vuln.get("published", "")
    modified  = vuln.get("lastModified", "")

    return {
        "cve_id":      cve_id,
        "description": desc,
        "cvss":        cvss_score,
        "cvss_vector": cvss_vector,
        "severity":    severity,
        "cwes":        cwes,
        "references":  refs,
        "cpes":        cpes[:10],
        "published":   published,
        "modified":    modified,
    }


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 2 — EPSS (Exploit Prediction Scoring System) by FIRST.org
# ─────────────────────────────────────────────────────────────────────────────

def fetch_epss(cve_id: str) -> dict:
    """
    EPSS = probability this CVE will be exploited in the wild in next 30 days.
    Percentile = how this compares to all other CVEs (95th = top 5% riskiest)
    """
    url  = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    resp.raise_for_status()
    data = resp.json()

    if data.get("data"):
        d = data["data"][0]
        return {
            "epss":       float(d.get("epss", 0)),
            "percentile": float(d.get("percentile", 0)),
            "date":       d.get("date", ""),
        }
    return {"epss": 0.0, "percentile": 0.0, "date": ""}


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 3 — CISA KEV Feed
# ─────────────────────────────────────────────────────────────────────────────

def fetch_kev_feed(limit: int = 30) -> list:
    """Pull latest CISA Known Exploited Vulnerabilities — free JSON feed"""
    url  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
    except requests.exceptions.RequestException as e:
        raise ConnectionError("Failed to connect to CISA KEV feed. Please check your internet connection or DNS settings.") from e

    data  = resp.json()
    vulns = sorted(data["vulnerabilities"],
                   key=lambda x: x.get("dateAdded", ""), reverse=True)
    return vulns[:limit]


def is_in_kev(cve_id: str) -> Optional[dict]:
    """Check if a specific CVE is in the KEV catalog"""
    url  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
    except requests.exceptions.RequestException as e:
        raise ConnectionError("Failed to connect to CISA KEV feed. Please check your internet connection or DNS settings.") from e

    data = resp.json()
    for v in data["vulnerabilities"]:
        if v["cveID"] == cve_id:
            return v
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 4 — OSV.dev (Google Open Source Vulnerability DB)
# ─────────────────────────────────────────────────────────────────────────────

def fetch_osv(cve_id: str) -> dict:
    """
    OSV aggregates vulns from GitHub Advisory DB, PyPI, npm, Maven, Go, etc.
    Great for finding which package versions are affected.
    """
    url     = "https://api.osv.dev/v1/vulns/" + cve_id
    resp    = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    if resp.status_code == 404:
        return {}
    resp.raise_for_status()
    data = resp.json()

    affected_packages = []
    for aff in data.get("affected", []):
        pkg = aff.get("package", {})
        versions = []
        for r in aff.get("ranges", []):
            for ev in r.get("events", []):
                if "fixed" in ev:
                    versions.append(f"fixed in {ev['fixed']}")
                if "introduced" in ev and ev["introduced"] != "0":
                    versions.append(f"introduced {ev['introduced']}")
        affected_packages.append({
            "name":      pkg.get("name", ""),
            "ecosystem": pkg.get("ecosystem", ""),
            "versions":  versions[:3],
        })

    return {
        "osv_id":   data.get("id", ""),
        "aliases":  data.get("aliases", []),
        "affected": affected_packages[:5],
        "summary":  data.get("summary", ""),
        "severity": data.get("severity", []),
    }


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 5 — GreyNoise (free community API — tells you if CVE is being scanned)
# ─────────────────────────────────────────────────────────────────────────────

def fetch_greynoise(cve_id: str) -> dict:
    """
    GreyNoise community API — tells you if scanners/attackers are actively
    targeting this CVE in the wild RIGHT NOW. Free tier, no key needed.
    """
    url  = f"https://api.greynoise.io/v3/community/cve/{cve_id}"
    resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    if resp.status_code in [404, 429, 500]:
        return {"available": False}
    try:
        data = resp.json()
        return {
            "available":     True,
            "activity":      data.get("activity", "unknown"),
            "last_seen":     data.get("last_seen", ""),
            "scanner_count": data.get("scanner_count", 0),
            "trend":         data.get("trend", ""),
        }
    except Exception:
        return {"available": False}


# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 6 — Vulners.com (free search API for exploit availability)
# ─────────────────────────────────────────────────────────────────────────────

def check_exploit_availability(cve_id: str) -> dict:
    """
    Check if public exploit code exists via multiple free sources:
    - Exploit-DB search (via web scrape hint)
    - PacketStorm
    We use the CVE references from NVD to detect exploit-db/github PoC links
    """
    known_exploit_domains = [
        "exploit-db.com",
        "packetstormsecurity.com",
        "github.com/exploit",
        "github.com/PoC",
        "github.com/poc",
        "metasploit",
        "rapid7.com/db",
    ]

    # Fetch NVD references and scan for exploit links
    try:
        nvd = fetch_nvd(cve_id)
        refs = nvd.get("references", [])
        exploit_refs = []
        for ref in refs:
            for domain in known_exploit_domains:
                if domain in ref.lower():
                    exploit_refs.append(ref)
                    break
        return {
            "public_exploit": len(exploit_refs) > 0,
            "exploit_links":  exploit_refs[:3],
        }
    except Exception:
        return {"public_exploit": False, "exploit_links": []}


# ─────────────────────────────────────────────────────────────────────────────
# ASSET MATCHING ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def match_assets_to_kev(assets: list, kev_list: list) -> list:
    """
    Match your asset registry against KEV entries.
    Uses fuzzy keyword matching on vendor + product names.
    """
    matches = []
    for kev in kev_list:
        vendor  = kev.get("vendorProject", "").lower()
        product = kev.get("product", "").lower()
        for asset in assets:
            sw = asset.get("software", "").lower()
            os_ = asset.get("os", "").lower()
            combined = sw + " " + os_
            # Match if vendor or product keyword appears in asset software string
            if (any(word in combined for word in vendor.split() if len(word) > 3) or
                any(word in combined for word in product.split() if len(word) > 3)):
                matches.append({
                    "asset":    asset["name"],
                    "exposure": asset.get("exposure", "internal"),
                    "critical": asset.get("critical", False),
                    "cve":      kev["cveID"],
                    "vendor":   kev["vendorProject"],
                    "product":  kev["product"],
                    "added":    kev["dateAdded"],
                    "due":      kev.get("dueDate", "N/A"),
                    "desc":     kev["shortDescription"],
                    "ransomware": kev.get("knownRansomwareCampaignUse", "Unknown"),
                })
    return matches


# ─────────────────────────────────────────────────────────────────────────────
# PRIORITY ENGINE  (deterministic — no AI involved)
# ─────────────────────────────────────────────────────────────────────────────

def compute_priority(epss: float, exposure: str, criticality: str,
                     data_type: str, cvss, patch: str,
                     in_kev: bool, public_exploit: bool,
                     ransomware: str = "Unknown") -> tuple[str, list]:
    """
    Returns (priority_string, list_of_reasons)
    Rules are explicit and deterministic — AI is not involved in this decision.
    """
    cvss_f   = float(cvss) if cvss != "N/A" else 0.0
    reasons  = []
    score    = 0  # internal scoring for tie-breaking

    if in_kev:
        score  += 40
        reasons.append("✦ In CISA KEV — actively exploited in the wild")
    if epss > 0.7:
        score  += 30
        reasons.append(f"✦ EPSS {epss:.0%} — extremely high exploitation probability")
    elif epss > 0.4:
        score  += 20
        reasons.append(f"✦ EPSS {epss:.0%} — elevated exploitation probability")
    if public_exploit:
        score  += 20
        reasons.append("✦ Public exploit code exists")
    if exposure == "internet-facing":
        score  += 15
        reasons.append("✦ Internet-facing asset")
    if criticality == "high":
        score  += 15
        reasons.append("✦ High business criticality")
    if data_type in ["PII", "financial"]:
        score  += 10
        reasons.append(f"✦ {data_type} data — regulatory exposure")
    if patch == "no":
        score  += 10
        reasons.append("✦ No patch available")
    if "Active" in ransomware:
        score  += 25
        reasons.append("✦ Used in active ransomware campaigns")
    if cvss_f >= 9.0:
        score  += 10
        reasons.append(f"✦ CVSS {cvss_f} — Critical severity")
    elif cvss_f >= 7.0:
        score  += 5
        reasons.append(f"✦ CVSS {cvss_f} — High severity")

    if score >= 60:
        priority = "Critical"
    elif score >= 35:
        priority = "High"
    elif score >= 15:
        priority = "Medium"
    else:
        priority = "Low"

    return priority, reasons
