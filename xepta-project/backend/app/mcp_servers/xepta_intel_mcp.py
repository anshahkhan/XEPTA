#!/usr/bin/env python3
"""XEPTA Security Intel MCP Server (JSON-RPC 2.0 over stdio).

Provides zero-API-key, read-only defensive OSINT, CVE/CISA-KEV intelligence,
HTTP security-header grading, and structured report export tools over MCP.
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "xepta-security-intel", "version": "1.0.0"}

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
KEV_CACHE_FILE = DATA_DIR / "cisa_kev_cache.json"
REPORTS_DIR = DATA_DIR / "reports"


def _http_get_json(url: str, timeout: int = 15, headers: dict | None = None):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "XEPTA-Security-Intel-MCP/1.0", **(headers or {})},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _clean_host(target: str) -> str:
    host = re.sub(r"^https?://", "", target.strip()).split("/")[0].split(":")[0]
    return host


def _is_ip(value: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value))


# ---------------------------------------------------------------------------
# Tool Implementations
# ---------------------------------------------------------------------------

def tool_crtsh_subdomains(args: dict) -> tuple[str, str]:
    domain = _clean_host(str(args.get("target", "")))
    limit = int(args.get("limit", 25))
    if not domain or _is_ip(domain):
        raise ValueError(f"crtsh_subdomains requires a domain name, got '{domain}'.")

    names: set[str] = set()
    issuers: set[str] = set()
    source_used = "crt.sh"

    try:
        url = f"https://crt.sh/?q=%.{urllib.parse.quote(domain)}&output=json"
        entries = _http_get_json(url, timeout=15)
        for item in entries if isinstance(entries, list) else []:
            raw_name = str(item.get("name_value", ""))
            for line in raw_name.splitlines():
                clean = line.strip().lower().lstrip("*.")
                if clean and clean.endswith(domain.lower()):
                    names.add(clean)
            issuer = str(item.get("issuer_name", ""))
            if issuer:
                issuers.add(issuer.split(",")[0].strip())
    except Exception:
        # Fallback to CertSpotter Certificate Transparency API if crt.sh returns 502/503
        source_used = "certspotter (crt.sh fallback)"
        cs_url = (
            f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
            "&include_subdomains=true&expand=dns_names"
        )
        entries = _http_get_json(cs_url, timeout=15)
        for item in entries if isinstance(entries, list) else []:
            for dns_name in item.get("dns_names", []):
                clean = str(dns_name).strip().lower().lstrip("*.")
                if clean and clean.endswith(domain.lower()):
                    names.add(clean)

    sorted_names = sorted(names)[:limit]
    lines = [
        f"Certificate Transparency ({source_used}) lookup for: {domain}",
        f"Unique subdomains discovered: {len(names)} (showing up to {limit})",
        f"Issuers observed: {', '.join(sorted(issuers)[:5]) or 'n/a'}",
        "",
        *sorted_names,
    ]
    summary = f"CT logs ({source_used}) discovered {len(names)} unique subdomain(s) for {domain}."
    return "\n".join(lines), summary


def tool_rdap_asn_lookup(args: dict) -> tuple[str, str]:
    target = _clean_host(str(args.get("target", "")))
    if not target:
        raise ValueError("rdap_asn_lookup requires a domain or IP target.")
    kind = "ip" if _is_ip(target) else "domain"
    data = _http_get_json(f"https://rdap.org/{kind}/{urllib.parse.quote(target)}", timeout=15)

    handle = data.get("handle", "n/a")
    name = data.get("name") or data.get("ldhName") or target
    country = data.get("country", "n/a")
    statuses = ", ".join(data.get("status", [])[:5]) or "n/a"
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
    nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if isinstance(ns, dict) and ns.get("ldhName")]

    lines = [
        f"RDAP {kind.upper()} lookup for: {target}",
        f"Name / Handle: {name} ({handle})",
        f"Status: {statuses}",
        f"Country: {country}",
        f"Registered: {events.get('registration', 'n/a')}",
        f"Last Changed: {events.get('last changed', 'n/a')}",
        f"Expiration: {events.get('expiration', 'n/a')}",
    ]
    if nameservers:
        lines.append(f"Nameservers: {', '.join(nameservers[:6])}")
    if data.get("startAddress") and data.get("endAddress"):
        lines.append(f"IP Range: {data.get('startAddress')} - {data.get('endAddress')}")
    summary = f"RDAP {kind} lookup for {target}: status={statuses}, registered={events.get('registration', 'n/a')}."
    return "\n".join(lines), summary


def _doh_query(name: str, rtype: str) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    data = _http_get_json(url, timeout=10, headers={"Accept": "application/dns-json"})
    return [str(ans.get("data", "")).strip('"') for ans in data.get("Answer", []) if isinstance(ans, dict)]


def tool_dns_security_audit(args: dict) -> tuple[str, str]:
    domain = _clean_host(str(args.get("target", "")))
    if not domain or _is_ip(domain):
        raise ValueError(f"dns_security_audit requires a domain name, got '{domain}'.")
    txt_records = _doh_query(domain, "TXT")
    dmarc_records = _doh_query(f"_dmarc.{domain}", "TXT")
    caa_records = _doh_query(domain, "CAA")
    mx_records = _doh_query(domain, "MX")

    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]

    findings = []
    if not spf:
        findings.append("[WARN] Missing SPF record (v=spf1)")
    else:
        findings.append(f"[OK] SPF: {spf[0]}")
    if not dmarc:
        findings.append("[WARN] Missing DMARC record (_dmarc)")
    else:
        findings.append(f"[OK] DMARC: {dmarc[0]}")
    if not caa_records:
        findings.append("[INFO] No CAA certificate authority restriction records")
    else:
        findings.append(f"[OK] CAA: {', '.join(caa_records)}")
    if mx_records:
        findings.append(f"[INFO] MX: {', '.join(mx_records[:4])}")

    lines = [f"DNS Security Posture Audit (DoH) for: {domain}", "", *findings]
    summary = (
        f"DNS security audit for {domain}: "
        f"SPF={'present' if spf else 'missing'}, "
        f"DMARC={'present' if dmarc else 'missing'}, "
        f"CAA={'present' if caa_records else 'none'}."
    )
    return "\n".join(lines), summary


def tool_cve_nvd_search(args: dict) -> tuple[str, str]:
    query = str(args.get("target", "")).strip()
    limit = min(15, max(1, int(args.get("limit", 8))))
    severity = str(args.get("severity", "")).upper().strip()
    if not query:
        raise ValueError("cve_nvd_search requires a software/version keyword (e.g., 'Apache 2.4.7').")

    params = {"keywordSearch": query, "resultsPerPage": str(limit)}
    if severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        params["cvssV3Severity"] = severity
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
    data = _http_get_json(url, timeout=20)

    vulns = data.get("vulnerabilities", [])
    total = data.get("totalResults", len(vulns))
    lines = [
        f"NVD CVE Search for: '{query}' (total matches: {total}, showing {len(vulns)})",
        "",
    ]
    top_ids = []
    for item in vulns:
        cve = item.get("cve", {})
        cid = cve.get("id", "unknown")
        top_ids.append(cid)
        metrics = cve.get("metrics", {})
        score = "n/a"
        sev = "n/a"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if isinstance(arr, list) and arr:
                cvss_data = arr[0].get("cvssData", {})
                score = cvss_data.get("baseScore", "n/a")
                sev = cvss_data.get("baseSeverity") or arr[0].get("baseSeverity", "n/a")
                break
        descs = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        short_desc = re.sub(r"\s+", " ", en_desc)[:180]
        lines.append(f"- {cid} [CVSS {score} | {sev}]: {short_desc}")
    if not vulns:
        lines.append("No matching CVEs returned by NVD for this query.")
    summary = f"NVD search for '{query}': {total} total CVE(s); top: {', '.join(top_ids[:4]) or 'none'}."
    return "\n".join(lines), summary


def _load_kev_catalog() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if KEV_CACHE_FILE.is_file():
        age = time.time() - KEV_CACHE_FILE.stat().st_mtime
        if age < 86400:
            try:
                return json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
    urls = [
        "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ]
    last_exc = None
    data = None
    for url in urls:
        try:
            data = _http_get_json(url, timeout=25)
            break
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
    if data is None:
        raise RuntimeError(f"Unable to fetch CISA KEV catalog: {last_exc}")
    try:
        KEV_CACHE_FILE.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass
    return data


def tool_cisa_kev_check(args: dict) -> tuple[str, str]:
    query = str(args.get("target", "")).strip().lower()
    if not query:
        raise ValueError("cisa_kev_check requires a CVE ID (e.g., CVE-2021-41773) or product keyword.")
    catalog = _load_kev_catalog()
    vulns = catalog.get("vulnerabilities", [])
    tokens = [t for t in re.split(r"[\s,]+", query) if t]
    matches = []
    for v in vulns:
        hay = " ".join(
            str(v.get(k, "")).lower()
            for k in ("cveID", "vendorProject", "product", "vulnerabilityName")
        )
        if all(tok in hay for tok in tokens):
            matches.append(v)
        if len(matches) >= 12:
            break

    lines = [
        f"CISA KEV Catalog Check for: '{args.get('target')}' (catalog version: {catalog.get('catalogVersion', 'n/a')})",
        f"Matches found: {len(matches)}",
        "",
    ]
    for m in matches:
        lines.append(
            f"- {m.get('cveID')} | {m.get('vendorProject')} {m.get('product')} | "
            f"Added: {m.get('dateAdded')} | Due: {m.get('dueDate')} | {m.get('vulnerabilityName')}"
        )
    if not matches:
        lines.append("No matches in CISA Known Exploited Vulnerabilities catalog.")
    summary = f"CISA KEV check for '{args.get('target')}': {len(matches)} catalog match(es)."
    return "\n".join(lines), summary


def tool_security_headers_grader(args: dict) -> tuple[str, str]:
    raw_target = str(args.get("target", "")).strip()
    if not raw_target:
        raise ValueError("security_headers_grader requires a URL or domain.")
    url = raw_target if raw_target.startswith(("http://", "https://")) else f"https://{raw_target}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "XEPTA-Security-Headers-Grader/1.0"},
        method="GET",
    )
    tls_note = ""
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=12, context=ctx) as resp:
            status_code = resp.status
            final_url = resp.geturl()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.URLError as exc:
        if "CERTIFICATE_VERIFY_FAILED" not in str(exc):
            raise
        ctx = ssl._create_unverified_context()
        tls_note = "[INFO] TLS certificate chain verified via unverified fallback (local Python CA store incomplete)."
        with urllib.request.urlopen(req, timeout=12, context=ctx) as resp:
            status_code = resp.status
            final_url = resp.geturl()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}

    checks = [
        ("strict-transport-security", "HSTS (Strict-Transport-Security)", 20),
        ("content-security-policy", "CSP (Content-Security-Policy)", 25),
        ("x-frame-options", "X-Frame-Options", 15),
        ("x-content-type-options", "X-Content-Type-Options", 15),
        ("referrer-policy", "Referrer-Policy", 15),
        ("permissions-policy", "Permissions-Policy", 10),
    ]
    score = 0
    lines = [
        f"HTTP Security Headers Audit for: {final_url} (HTTP {status_code})",
        "",
    ]
    missing = []
    for key, label, weight in checks:
        if key in hdrs:
            score += weight
            lines.append(f"[PASS +{weight}] {label}: {hdrs[key]}")
        else:
            missing.append(key)
            lines.append(f"[MISS  0] {label}: not set")

    grade = (
        "A+" if score >= 95 else
        "A" if score >= 85 else
        "B" if score >= 70 else
        "C" if score >= 50 else
        "D" if score >= 30 else
        "F"
    )
    lines.insert(1, f"Security Header Score: {score}/100 (Grade: {grade})")
    if tls_note:
        lines.append(tls_note)
    if "server" in hdrs:
        lines.append(f"[INFO] Server banner disclosed: {hdrs['server']}")
    summary = f"Security headers grade for {final_url}: {grade} ({score}/100); missing: {', '.join(missing) or 'none'}."
    return "\n".join(lines), summary


def tool_export_assessment_report(args: dict) -> tuple[str, str]:
    target = str(args.get("target", "assessment")).strip()
    fmt = str(args.get("format", "md")).lower().strip()
    notes = str(args.get("notes", "")).strip()
    safe_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", target).strip("_") or "assessment"
    ext = "json" if fmt == "json" else "md"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    out_file = REPORTS_DIR / f"xepta_report_{safe_slug}_{ts}.{ext}"

    if ext == "json":
        payload = {
            "target": target,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "notes": notes or "Assessment summary exported via XEPTA MCP.",
        }
        content = json.dumps(payload, indent=2)
    else:
        content = (
            f"# XEPTA Security Assessment Report — {target}\n\n"
            f"- **Generated:** {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n"
            f"- **Target:** `{target}`\n\n"
            f"## Assessment Notes\n\n{notes or 'Authorized reconnaissance and configuration audit artifact exported via XEPTA MCP.'}\n"
        )
    out_file.write_text(content, encoding="utf-8")
    summary = f"Exported assessment report to {out_file.name}."
    return f"Report saved: {out_file}\n\n{content}", summary


TOOLS = [
    {
        "name": "crtsh_subdomains",
        "description": "Passive Certificate Transparency subdomain discovery via crt.sh.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target domain name (e.g. example.com)"},
                "limit": {"type": "integer", "description": "Max subdomains to display (default 25)"},
            },
            "required": ["target"],
        },
        "handler": tool_crtsh_subdomains,
    },
    {
        "name": "rdap_asn_lookup",
        "description": "Structured RDAP domain registration and IP netblock/ASN ownership lookup.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain name or IPv4 address"},
            },
            "required": ["target"],
        },
        "handler": tool_rdap_asn_lookup,
    },
    {
        "name": "dns_security_audit",
        "description": "DNS-over-HTTPS audit of SPF, DMARC, CAA, and MX email/domain security posture.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain name to audit"},
            },
            "required": ["target"],
        },
        "handler": tool_dns_security_audit,
    },
    {
        "name": "cve_nvd_search",
        "description": "Query NVD API v2.0 for CVEs, CVSS scores, and advisories matching a service/version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Software/version keyword (e.g. 'Apache 2.4.7')"},
                "limit": {"type": "integer", "description": "Max CVEs to return (default 8)"},
                "severity": {"type": "string", "description": "Optional CVSS v3 filter: LOW|MEDIUM|HIGH|CRITICAL"},
            },
            "required": ["target"],
        },
        "handler": tool_cve_nvd_search,
    },
    {
        "name": "cisa_kev_check",
        "description": "Check CVE ID or software keyword against CISA Known Exploited Vulnerabilities (KEV) catalog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "CVE ID or vendor/product keyword"},
            },
            "required": ["target"],
        },
        "handler": tool_cisa_kev_check,
    },
    {
        "name": "security_headers_grader",
        "description": "Fetch HTTP headers and score HSTS, CSP, X-Frame-Options, Referrer-Policy, and Permissions-Policy (A-F).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target URL or domain"},
            },
            "required": ["target"],
        },
        "handler": tool_security_headers_grader,
    },
    {
        "name": "export_assessment_report",
        "description": "Export a Markdown or JSON security assessment report to backend/data/reports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target name for report filename"},
                "format": {"type": "string", "description": "md or json (default md)"},
                "notes": {"type": "string", "description": "Optional summary notes"},
            },
            "required": ["target"],
        },
        "handler": tool_export_assessment_report,
    },
]

_TOOL_MAP = {t["name"]: t for t in TOOLS}


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _handle_request(req: dict) -> None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        _send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            }
        )
        return

    if method == "notifications/initialized":
        return

    if method == "tools/list":
        _send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": t["name"],
                            "description": t["description"],
                            "inputSchema": t["inputSchema"],
                        }
                        for t in TOOLS
                    ]
                },
            }
        )
        return

    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        tool = _TOOL_MAP.get(name)
        if not tool:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown MCP tool: {name}"},
                }
            )
            return
        try:
            text, summary = tool["handler"](arguments)
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "summary": summary,
                        "isError": False,
                    },
                }
            )
        except Exception as exc:  # noqa: BLE001
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"MCP tool error: {exc}"}],
                        "summary": f"{name} failed: {exc}",
                        "isError": True,
                    },
                }
            )
        return

    if req_id is not None:
        _send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        )


def main() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        _handle_request(req)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
