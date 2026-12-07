"""Safe, deterministic URL Deconstructor & Quishing Payload Analyzer (with SSRF-guarded optional DNS/TLS check)."""

from __future__ import annotations

import base64
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from mitre_mapper import generate_playbook, map_findings_to_mitre
from schema_builder import build_five_layer_result
from watchlist import check_brand_impersonation


SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "info", "online", "site", "website", "buzz", "click",
    "link", "work", "live", "rest", "icu", "cfd", "sbs", "cyou", "tk", "ml",
    "ga", "cf", "gq", "pw", "cc", "ru", "su", "vip", "pro", "support",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "lnkd.in",
}

CREDENTIAL_PATH_KEYWORDS = (
    "login", "signin", "sign-in", "oauth", "authorize", "auth", "verify",
    "verification", "password", "reset", "secure", "security", "update",
    "banking", "wallet", "webmail", "otp", "confirm", "kyc", "birbank", "asan",
)


def _is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def _looks_base64_or_obfuscated(value: str) -> bool:
    if len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        try:
            padded = value + "=" * (-len(value) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            printable = sum(32 <= b <= 126 for b in decoded)
            return len(decoded) >= 6 and (printable / len(decoded)) >= 0.75
        except Exception:
            return False
    return False


def _perform_live_dns_tls_check(hostname: str, port: int) -> dict[str, Any]:
    """
    Safely resolve DNS and inspect TLS certificate without executing HTTP requests.
    Blocks private/loopback/link-local IPs to prevent SSRF probing.
    """
    telemetry: dict[str, Any] = {
        "performed": True,
        "dns_resolved": False,
        "resolved_ips": [],
        "ssrf_blocked": False,
        "tls_inspected": False,
        "tls_issuer": None,
        "tls_subject": None,
        "tls_not_after": None,
        "error": None,
    }
    if not hostname:
        telemetry["error"] = "Empty hostname."
        return telemetry

    try:
        socket.setdefaulttimeout(2.0)
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        telemetry["resolved_ips"] = ips
        telemetry["dns_resolved"] = len(ips) > 0
    except Exception as exc:
        telemetry["error"] = f"Offline or DNS resolution unavailable ({type(exc).__name__})."
        return telemetry

    # SSRF guard: refuse TLS connection to internal/loopback/private IPs
    if any(_is_non_public_ip(ip) for ip in telemetry["resolved_ips"]):
        telemetry["ssrf_blocked"] = True
        telemetry["error"] = "Resolved IP falls in private/loopback/reserved range; TLS probe blocked by SSRF policy."
        return telemetry

    if telemetry["resolved_ips"]:
        target_ip = telemetry["resolved_ips"][0]
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((target_ip, port), timeout=2.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    telemetry["tls_inspected"] = True
                    if cert:
                        subject = dict(x[0] for x in cert.get("subject", ()))
                        issuer = dict(x[0] for x in cert.get("issuer", ()))
                        telemetry["tls_subject"] = subject.get("commonName")
                        telemetry["tls_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                        telemetry["tls_not_after"] = cert.get("notAfter")
        except Exception as exc:
            telemetry["error"] = f"TLS handshake not completed ({type(exc).__name__})."

    return telemetry


def analyze_url(raw_url: str, live_check: bool = False, source: str = "url") -> dict[str, Any]:
    """
    Deconstruct and score a URL without fetching or executing page content.
    """
    url_str = (raw_url or "").strip()
    if not url_str:
        return {
            "url": "",
            "source": source,
            "risk_score": 0,
            "verdict": "CLEAN",
            "components": {},
            "findings": [],
            "brand_check": {},
            "live_telemetry": {"performed": False},
            "mitre_techniques": [],
            "playbook": generate_playbook("url", [], {}),
        }

    # Prepend scheme for parsing if missing
    parse_target = url_str if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url_str) else f"https://{url_str}"
    parsed = urlparse(parse_target)

    scheme = (parsed.scheme or "https").lower()
    raw_netloc = parsed.netloc or ""
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    path = parsed.path or "/"
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    has_userinfo = parsed.username is not None or parsed.password is not None or "@" in raw_netloc

    findings: list[dict[str, Any]] = []
    finding_codes: list[str] = []
    score = 0

    # Source bonus for QR/Quishing delivery (hides raw URL from visual inspection before scan)
    if source == "quishing_qr":
        finding_codes.append("QUISHING_QR")
        findings.append({
            "code": "QUISHING_QR",
            "category": "QUISHING",
            "severity": "MEDIUM",
            "title": "QR-Encoded Link Delivery (Quishing Vector)",
            "detail": "URL was extracted from a QR code image, a common technique to bypass email link filters and mobile visibility.",
            "score_contribution": 12,
        })
        score += 12

    # 1. Dangerous non-HTTP schemes (javascript:, data:, vbscript:)
    if scheme in {"javascript", "data", "vbscript", "file"}:
        finding_codes.append("URL_OBFUSCATED")
        findings.append({
            "code": "URL_OBFUSCATED",
            "category": "URL_STRUCTURE",
            "severity": "CRITICAL",
            "title": f"Executable or Local URI Scheme ({scheme}:)",
            "detail": f"URI uses '{scheme}:' scheme capable of script execution or local resource smuggling.",
            "score_contribution": 65,
        })
        score += 65

    # 2. @ Userinfo deception
    if has_userinfo:
        finding_codes.append("URL_OBFUSCATED")
        findings.append({
            "code": "URL_OBFUSCATED",
            "category": "URL_STRUCTURE",
            "severity": "HIGH",
            "title": "URL Authority Userinfo (@) Obfuscation",
            "detail": f"Netloc '{raw_netloc}' contains '@' credentials syntax designed to disguise the true destination host '{hostname}'.",
            "score_contribution": 30,
        })
        score += 30

    # 3. IP-literal hostname
    is_ip = _is_ip_literal(hostname)
    if is_ip:
        finding_codes.append("URL_IP_LITERAL")
        findings.append({
            "code": "URL_IP_LITERAL",
            "category": "URL_STRUCTURE",
            "severity": "HIGH",
            "title": "Direct IP-Literal Hostname",
            "detail": f"URL connects directly to IP '{hostname}' instead of an accountable domain name.",
            "score_contribution": 28,
        })
        score += 28

    # 4. Brand impersonation, Punycode/IDN homograph, subdomain spoofing, Levenshtein typosquatting
    brand_check = check_brand_impersonation(hostname) if hostname and not is_ip else {
        "domain": hostname,
        "decoded_domain": hostname,
        "registrable_domain": hostname,
        "is_punycode": False,
        "has_non_ascii": False,
        "is_legitimate_brand": False,
        "matched_brand_name": None,
        "matches": [],
    }

    if brand_check.get("is_punycode") or brand_check.get("has_non_ascii"):
        finding_codes.append("URL_HOMOGRAPH")
        findings.append({
            "code": "URL_HOMOGRAPH",
            "category": "IMPERSONATION",
            "severity": "CRITICAL",
            "title": "IDN / Punycode Homograph Domain",
            "detail": (
                f"Hostname '{hostname}' uses internationalized / non-ASCII glyphs "
                f"(decoded: '{brand_check.get('decoded_domain')}'), a classic homograph vector."
            ),
            "score_contribution": 38,
        })
        score += 38

    for m in brand_check.get("matches", []):
        m_type = m["type"]
        if m_type == "HOMOGRAPH_IMPERSONATION":
            code = "URL_HOMOGRAPH"
            pts = 40
        elif m_type == "BRAND_IN_SUBDOMAIN":
            code = "URL_BRAND_SUBDOMAIN"
            pts = 42
        elif m_type == "BRAND_COMPOUND_DOMAIN":
            code = "URL_TYPOSQUAT"
            pts = 34
        else:
            code = "URL_TYPOSQUAT"
            pts = 32 if m.get("distance", 2) == 1 else 24

        finding_codes.append(code)
        findings.append({
            "code": code,
            "category": "IMPERSONATION",
            "severity": m["severity"],
            "title": f"{m['brand_name']} Impersonation ({m_type.replace('_', ' ').title()})",
            "detail": m["detail"],
            "score_contribution": pts,
        })
        score += pts

    # 5. Suspicious TLD & excessive subdomains
    if hostname and not is_ip and "." in hostname:
        tld = hostname.rsplit(".", 1)[-1]
        labels = [lbl for lbl in hostname.split(".") if lbl]
        if tld in SUSPICIOUS_TLDS and not brand_check.get("is_legitimate_brand"):
            finding_codes.append("URL_SUSPICIOUS_TLD")
            findings.append({
                "code": "URL_SUSPICIOUS_TLD",
                "category": "INFRASTRUCTURE",
                "severity": "MEDIUM",
                "title": f"High-Abuse Top-Level Domain (.{tld})",
                "detail": f"Domain '{hostname}' uses '.{tld}', heavily overrepresented in disposable phishing infrastructure.",
                "score_contribution": 18,
            })
            score += 18

        if len(labels) >= 4 and not brand_check.get("is_legitimate_brand"):
            finding_codes.append("URL_BRAND_SUBDOMAIN")
            findings.append({
                "code": "URL_BRAND_SUBDOMAIN",
                "category": "URL_STRUCTURE",
                "severity": "MEDIUM",
                "title": f"Excessive Subdomain Nesting ({len(labels)} labels)",
                "detail": f"Deeply nested hostname '{hostname}' obscures the true registrable domain '{brand_check.get('registrable_domain')}'.",
                "score_contribution": 14,
            })
            score += 14

    # 6. URL shortener
    reg_domain = brand_check.get("registrable_domain", "")
    if hostname in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
        finding_codes.append("URL_SHORTENER")
        findings.append({
            "code": "URL_SHORTENER",
            "category": "URL_STRUCTURE",
            "severity": "MEDIUM",
            "title": "Opaque URL Shortener",
            "detail": f"URL relies on shortener '{reg_domain}', concealing the final landing domain.",
            "score_contribution": 18,
        })
        score += 18

    # 7. Credential / OAuth / banking keywords in path (when NOT a verified canonical brand)
    path_lower = unquote(path).lower()
    cred_hits = [kw for kw in CREDENTIAL_PATH_KEYWORDS if kw in path_lower]
    if cred_hits and not brand_check.get("is_legitimate_brand"):
        finding_codes.append("URL_CREDENTIAL_PATH")
        findings.append({
            "code": "URL_CREDENTIAL_PATH",
            "category": "CREDENTIAL_HARVESTING",
            "severity": "HIGH" if len(cred_hits) >= 2 else "MEDIUM",
            "title": "Credential / Authentication Path Keywords",
            "detail": f"URL path contains authentication/verification tokens ({', '.join(cred_hits[:4])}) on an unverified domain.",
            "score_contribution": 16 if len(cred_hits) >= 2 else 10,
        })
        score += 16 if len(cred_hits) >= 2 else 10

    # 8. Unencrypted HTTP with credential keywords or IP
    if scheme == "http" and (cred_hits or is_ip):
        finding_codes.append("URL_CREDENTIAL_PATH")
        findings.append({
            "code": "URL_CREDENTIAL_PATH",
            "category": "TRANSPORT_SECURITY",
            "severity": "HIGH",
            "title": "Unencrypted HTTP Transport on Sensitive Path",
            "detail": "URL uses cleartext http:// while targeting credential or IP-based endpoints.",
            "score_contribution": 15,
        })
        score += 15

    # 9. Non-standard port
    if port and port not in {80, 443}:
        finding_codes.append("URL_OBFUSCATED")
        findings.append({
            "code": "URL_OBFUSCATED",
            "category": "URL_STRUCTURE",
            "severity": "MEDIUM",
            "title": f"Non-Standard Web Port (:{port})",
            "detail": f"URL specifies non-standard port {port}, uncommon for legitimate corporate portals.",
            "score_contribution": 12,
        })
        score += 12

    # 10. Obfuscated / Base64 / percent-encoded query payloads
    qs = parse_qs(query, keep_blank_values=True)
    b64_params = [k for k, vals in qs.items() if any(_looks_base64_or_obfuscated(v) for v in vals)]
    pct_count = url_str.count("%")
    if b64_params or pct_count >= 6:
        finding_codes.append("URL_OBFUSCATED")
        findings.append({
            "code": "URL_OBFUSCATED",
            "category": "URL_STRUCTURE",
            "severity": "MEDIUM",
            "title": "Obfuscated / Base64 Query Parameters",
            "detail": (
                f"Query parameters contain Base64-like or heavily percent-encoded tokens "
                f"({', '.join(b64_params[:3]) or f'{pct_count} escapes'}), often used to pass victim email/session tracking."
            ),
            "score_contribution": 12,
        })
        score += 12

    # Optional SSRF-guarded live DNS/TLS inspection
    live_telemetry: dict[str, Any] = {"performed": False}
    if live_check and hostname:
        tls_port = port or 443
        live_telemetry = _perform_live_dns_tls_check(hostname, tls_port)

    risk_score = min(100, score)
    if risk_score >= 75:
        verdict = "CRITICAL"
    elif risk_score >= 50:
        verdict = "HIGH RISK"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    mitre_techniques = map_findings_to_mitre(finding_codes)
    iocs = {
        "urls": [url_str],
        "domains": [hostname] if hostname and not is_ip else [],
        "ips": ([hostname] if is_ip else []) + live_telemetry.get("resolved_ips", []),
        "hashes": [],
    }
    playbook = generate_playbook("url", finding_codes, iocs, mitre_techniques)
    layers = build_five_layer_result(
        module="quishing" if source == "quishing_qr" else "url",
        summary=url_str,
        language="EN",
        risk_score=risk_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre_techniques,
        principle_scores={
            "authority": 70 if brand_check.get("matches") else 0,
            "urgency": 35 if cred_hits else 0,
        },
        highlights=[],
        technical_indicators={
            "scheme": scheme,
            "hostname": hostname,
            "registrable_domain": reg_domain,
            "is_punycode": brand_check.get("is_punycode", False),
            "is_ip_literal": is_ip,
        },
        playbook_legacy=playbook,
        has_technical_signal=True,
    )

    return {
        "url": url_str,
        "source": source,
        "risk_score": risk_score,
        "verdict": verdict,
        "components": {
            "scheme": scheme,
            "hostname": hostname,
            "decoded_hostname": brand_check.get("decoded_domain", hostname),
            "registrable_domain": reg_domain,
            "port": port,
            "path": path,
            "query_keys": list(qs.keys()),
            "has_fragment": bool(fragment),
            "is_ip_literal": is_ip,
            "is_punycode": brand_check.get("is_punycode", False),
            "is_legitimate_brand": brand_check.get("is_legitimate_brand", False),
            "matched_brand_name": brand_check.get("matched_brand_name"),
        },
        "findings": findings,
        "brand_check": brand_check,
        "live_telemetry": live_telemetry,
        "iocs": iocs,
        "mitre_techniques": mitre_techniques,
        "playbook": playbook,
        "layers": layers,
    }
