"""Email & Header Forensics Engine (.eml / raw MIME parsing, SPF/DKIM/DMARC alignment, Received hop chain)."""

from __future__ import annotations

import email
import email.parser
import email.policy
import html
import re
from email.header import decode_header
from email.utils import parseaddr
from typing import Any

from attachment_triage import analyze_attachment
from mitre_mapper import generate_playbook, map_findings_to_mitre
from privacy import extract_sensitive_iocs
from schema_builder import build_five_layer_result
from social_eng_engine import analyze_pretext
from url_analyzer import analyze_url
from watchlist import check_brand_impersonation, extract_registrable_domain


URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
HREF_REGEX = re.compile(r'href\s*=\s*["\'](https?://[^"\']+)["\']', re.IGNORECASE)
IP_IN_BRACKETS_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{4,})\]")


def _decode_mime_header(value: str | None) -> str:
    if not value:
        return ""
    try:
        parts = decode_header(str(value))
        decoded: list[str] = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
            else:
                decoded.append(chunk)
        return "".join(decoded).strip()
    except Exception:
        return str(value).strip()


def _parse_address_field(raw_val: str | None) -> dict[str, str]:
    decoded = _decode_mime_header(raw_val)
    display_name, addr = parseaddr(decoded)
    addr = (addr or "").strip().lower()
    domain = addr.split("@", 1)[1] if "@" in addr else ""
    return {
        "raw": decoded,
        "display_name": display_name.strip(),
        "address": addr,
        "domain": domain,
        "registrable_domain": extract_registrable_domain(domain) if domain else "",
    }


def _strip_html(raw_html: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw_html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|li|tr|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _parse_received_hops(received_headers: list[str]) -> list[dict[str, Any]]:
    """
    Received headers appear top-down (newest MTA first). Reverse them so hop 1 is earliest origin.
    """
    hops: list[dict[str, Any]] = []
    ordered = list(reversed(received_headers))
    for idx, raw in enumerate(ordered, start=1):
        clean = re.sub(r"\s+", " ", raw).strip()
        from_match = re.search(r"\bfrom\s+([^\s\(\);]+)", clean, re.IGNORECASE)
        by_match = re.search(r"\bby\s+([^\s\(\);]+)", clean, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", clean, re.IGNORECASE)
        ip_match = IP_IN_BRACKETS_RE.search(clean)
        ts = clean.rsplit(";", 1)[-1].strip() if ";" in clean else ""
        hops.append({
            "hop": idx,
            "from_host": from_match.group(1) if from_match else "unknown",
            "by_host": by_match.group(1) if by_match else "unknown",
            "ip": ip_match.group(1) if ip_match else None,
            "protocol": with_match.group(1).upper() if with_match else "SMTP",
            "timestamp": ts,
            "raw": clean,
        })
    return hops


def _evaluate_auth_headers(
    msg: email.message.Message,
    from_reg_domain: str,
    return_path_reg: str,
) -> dict[str, Any]:
    auth_results_all = [str(v) for v in msg.get_all("Authentication-Results", [])]
    auth_blob = " ; ".join(auth_results_all)
    received_spf = str(msg.get("Received-SPF", "") or "")
    dkim_sig = str(msg.get("DKIM-Signature", "") or "")

    def extract_status(proto: str) -> str:
        m = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b", auth_blob, re.IGNORECASE)
        if m:
            return m.group(1).lower()
        return "none"

    spf_status = extract_status("spf")
    if spf_status == "none" and received_spf:
        m_spf = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)", received_spf, re.IGNORECASE)
        if m_spf:
            spf_status = m_spf.group(1).lower()

    dkim_status = extract_status("dkim")
    dmarc_status = extract_status("dmarc")

    dkim_domain = ""
    m_dkim_d = re.search(r"\bd\s*=\s*([A-Za-z0-9.-]+)", dkim_sig, re.IGNORECASE)
    if not m_dkim_d:
        m_dkim_d = re.search(r"\bheader\.d\s*=\s*([A-Za-z0-9.-]+)", auth_blob, re.IGNORECASE)
    if m_dkim_d:
        dkim_domain = extract_registrable_domain(m_dkim_d.group(1).lower())

    spf_aligned = bool(from_reg_domain and return_path_reg and from_reg_domain == return_path_reg)
    dkim_aligned = bool(from_reg_domain and dkim_domain and from_reg_domain == dkim_domain)

    return {
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "dkim_domain": dkim_domain or None,
        "spf_aligned": spf_aligned,
        "dkim_aligned": dkim_aligned,
        "has_authentication_results": bool(auth_results_all or received_spf),
        "raw_authentication_results": auth_results_all,
    }


def analyze_email(raw_bytes: bytes | None = None, raw_text: str | None = None) -> dict[str, Any]:
    """
    Parse and forensically evaluate an .eml buffer or raw RFC-5322 email text.
    """
    if raw_bytes is None and raw_text is not None:
        raw_bytes = raw_text.encode("utf-8", errors="replace")
    if not raw_bytes:
        raise ValueError("No email content provided.")

    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)

    from_info = _parse_address_field(msg.get("From"))
    to_info = _parse_address_field(msg.get("To"))
    reply_to_info = _parse_address_field(msg.get("Reply-To"))
    return_path_info = _parse_address_field(msg.get("Return-Path"))

    subject = _decode_mime_header(msg.get("Subject"))
    message_id = _decode_mime_header(msg.get("Message-ID"))
    date_hdr = _decode_mime_header(msg.get("Date"))
    x_orig_ip = _decode_mime_header(msg.get("X-Originating-IP")).strip("[]")

    received_raw = [str(h) for h in msg.get_all("Received", [])]
    hops = _parse_received_hops(received_raw)
    auth = _evaluate_auth_headers(msg, from_info["registrable_domain"], return_path_info["registrable_domain"])

    # Extract text/plain, text/html, and attachments
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments_raw: list[tuple[str, bytes]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            ctype = (part.get_content_type() or "").lower()
            fname = part.get_filename()
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            if disp == "attachment" or (fname and ctype not in {"text/plain", "text/html"}):
                attachments_raw.append((_decode_mime_header(fname) or "attachment.bin", payload))
            elif ctype == "text/plain":
                charset = part.get_content_charset() or "utf-8"
                plain_parts.append(payload.decode(charset, errors="replace"))
            elif ctype == "text/html":
                charset = part.get_content_charset() or "utf-8"
                html_parts.append(payload.decode(charset, errors="replace"))
    else:
        payload = msg.get_payload(decode=True) or b""
        ctype = (msg.get_content_type() or "text/plain").lower()
        charset = msg.get_content_charset() or "utf-8"
        text_val = payload.decode(charset, errors="replace")
        if ctype == "text/html":
            html_parts.append(text_val)
        else:
            plain_parts.append(text_val)

    html_combined = "\n".join(html_parts)
    body_text = "\n\n".join(plain_parts).strip()
    if not body_text and html_combined:
        body_text = _strip_html(html_combined)

    # Extract unique URLs from body_text + html hrefs
    raw_urls: list[str] = []
    for u in HREF_REGEX.findall(html_combined) + URL_REGEX.findall(body_text):
        cleaned = u.rstrip(".,;)>\"'")
        if cleaned and cleaned not in raw_urls:
            raw_urls.append(cleaned)
    raw_urls = raw_urls[:15]

    url_analyses = [analyze_url(u, live_check=False, source="email_body") for u in raw_urls]
    attachment_analyses = [analyze_attachment(name, data) for name, data in attachments_raw[:10]]

    analyzed_text = f"Subject: {subject}\n\n{body_text}".strip()
    pretext_analysis = analyze_pretext(analyzed_text, channel="email")

    # Header & Auth Findings
    findings: list[dict[str, Any]] = []
    finding_codes: list[str] = []
    header_score = 0

    if auth["spf"] in {"fail", "softfail"}:
        finding_codes.append("SPF_FAIL")
        pts = 22 if auth["spf"] == "fail" else 14
        findings.append({
            "code": "SPF_FAIL",
            "category": "EMAIL_AUTH",
            "severity": "HIGH",
            "title": f"SPF Authentication {auth['spf'].upper()}",
            "detail": f"Sender IP is not authorized by '{from_info['domain']}' SPF policy ({auth['spf']}).",
            "score_contribution": pts,
        })
        header_score += pts

    if auth["dkim"] == "fail":
        finding_codes.append("DKIM_FAIL")
        findings.append({
            "code": "DKIM_FAIL",
            "category": "EMAIL_AUTH",
            "severity": "HIGH",
            "title": "DKIM Signature Verification Failed",
            "detail": "Cryptographic DKIM signature failed verification or body/header was altered in transit.",
            "score_contribution": 20,
        })
        header_score += 20

    if auth["dmarc"] == "fail":
        finding_codes.append("DMARC_FAIL")
        findings.append({
            "code": "DMARC_FAIL",
            "category": "EMAIL_AUTH",
            "severity": "CRITICAL",
            "title": "DMARC Policy Alignment Failed",
            "detail": f"Message failed DMARC alignment for header From domain '{from_info['domain']}'.",
            "score_contribution": 25,
        })
        header_score += 25

    if auth["spf"] == "none" and auth["dkim"] == "none" and auth["dmarc"] == "none":
        finding_codes.append("AUTH_MISSING")
        findings.append({
            "code": "AUTH_MISSING",
            "category": "EMAIL_AUTH",
            "severity": "MEDIUM",
            "title": "Missing SPF / DKIM / DMARC Authentication Telemetry",
            "detail": "Message lacks verifiable Authentication-Results passing SPF, DKIM, or DMARC.",
            "score_contribution": 12,
        })
        header_score += 12

    # From vs Reply-To / Return-Path mismatch
    if reply_to_info["registrable_domain"] and from_info["registrable_domain"]:
        if reply_to_info["registrable_domain"] != from_info["registrable_domain"]:
            finding_codes.append("REPLY_TO_MISMATCH")
            findings.append({
                "code": "REPLY_TO_MISMATCH",
                "category": "HEADER_SPOOFING",
                "severity": "HIGH",
                "title": "From vs. Reply-To Domain Mismatch",
                "detail": (
                    f"From domain '{from_info['domain']}' differs from Reply-To domain "
                    f"'{reply_to_info['domain']}' (replies route to '{reply_to_info['address']}')."
                ),
                "score_contribution": 22,
            })
            header_score += 22

    if return_path_info["registrable_domain"] and from_info["registrable_domain"]:
        if return_path_info["registrable_domain"] != from_info["registrable_domain"]:
            finding_codes.append("RETURN_PATH_MISMATCH")
            findings.append({
                "code": "RETURN_PATH_MISMATCH",
                "category": "HEADER_SPOOFING",
                "severity": "HIGH" if auth["spf"] != "pass" else "MEDIUM",
                "title": "From vs. Return-Path Envelope Mismatch",
                "detail": (
                    f"RFC5322.From ('{from_info['domain']}') does not align with RFC5321.MailFrom "
                    f"Return-Path ('{return_path_info['domain']}')."
                ),
                "score_contribution": 18 if auth["spf"] != "pass" else 10,
            })
            header_score += 18 if auth["spf"] != "pass" else 10

    # Brand impersonation, Display-Name spoofing, IDN/Typosquatting on From / Reply-To domains
    from_brand_check = check_brand_impersonation(from_info["domain"], from_info["display_name"])
    for m in from_brand_check.get("matches", []):
        m_type = m["type"]
        if m_type == "DISPLAY_NAME_SPOOFING":
            code = "DISPLAY_NAME_SPOOFING"
            pts = 32
        elif m_type == "HOMOGRAPH_IMPERSONATION":
            code = "URL_HOMOGRAPH"
            pts = 35
        else:
            code = "URL_TYPOSQUAT"
            pts = 28
        finding_codes.append(code)
        findings.append({
            "code": code,
            "category": "IMPERSONATION",
            "severity": m["severity"],
            "title": f"Sender {m_type.replace('_', ' ').title()}",
            "detail": m["detail"],
            "score_contribution": pts,
        })
        header_score += pts

    # Clone-phishing check: Re:/Fwd: thread hijack from unauthenticated/mismatched external sender
    if re.match(r"^\s*(?:re|fwd|fw)\s*:", subject, re.IGNORECASE) and (
        auth["spf"] in {"fail", "softfail", "none"} or auth["dmarc"] == "fail" or reply_to_info["registrable_domain"] != from_info["registrable_domain"]
    ):
        finding_codes.append("HEADER_ANOMALY")
        findings.append({
            "code": "CLONE_PHISHING_SIGNAL",
            "category": "HEADER_SPOOFING",
            "severity": "HIGH",
            "title": "Clone-Phishing Thread-Hijack Indicator",
            "detail": "Subject mimics an existing reply/forward thread ('Re:/Fwd:') while lacking aligned SPF/DMARC authentication.",
            "score_contribution": 16,
        })
        header_score += 16

    # Merge findings from pretext, URLs, and attachments
    for pf in pretext_analysis.get("findings", []):
        finding_codes.append(pf["code"])
        findings.append(pf)

    max_url_score = 0
    for ua in url_analyses:
        max_url_score = max(max_url_score, ua["risk_score"])
        for uf in ua.get("findings", []):
            finding_codes.append(uf["code"])
            findings.append({
                **uf,
                "title": f"[URL] {uf['title']}",
            })

    max_att_score = 0
    for aa in attachment_analyses:
        max_att_score = max(max_att_score, aa["risk_score"])
        for af in aa.get("findings", []):
            finding_codes.append(af["code"])
            findings.append({
                **af,
                "title": f"[Attachment: {aa['filename']}] {af['title']}",
            })

    # Composite Email Risk Score: weighted fusion without double-counting benign baselines
    header_contrib = min(55, header_score)
    pretext_contrib = round(pretext_analysis["risk_score"] * 0.45)
    url_contrib = round(max_url_score * 0.45)
    att_contrib = round(max_att_score * 0.55)

    # Ensure any single critical vector (e.g. severe header spoof + high URL) reaches CRITICAL cleanly
    peak_vector = max(header_contrib, pretext_analysis["risk_score"], max_url_score, max_att_score)
    composite_raw = header_contrib + pretext_contrib + url_contrib + att_contrib
    risk_score = min(100, max(composite_raw, round(peak_vector * 0.85)))

    if risk_score >= 75:
        verdict = "CRITICAL"
    elif risk_score >= 50:
        verdict = "HIGH RISK"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    # Collect IOCs
    domains_set: list[str] = []
    for d in [from_info["domain"], reply_to_info["domain"], return_path_info["domain"]]:
        if d and d not in domains_set and not from_brand_check.get("is_legitimate_brand"):
            domains_set.append(d)
    for ua in url_analyses:
        for d in ua.get("iocs", {}).get("domains", []):
            if d and d not in domains_set and not ua["components"].get("is_legitimate_brand"):
                domains_set.append(d)

    ips_set: list[str] = []
    if x_orig_ip:
        ips_set.append(x_orig_ip)
    for h in hops:
        if h["ip"] and h["ip"] not in ips_set:
            ips_set.append(h["ip"])

    hashes_set = [aa["sha256"] for aa in attachment_analyses]

    sensitive_iocs = extract_sensitive_iocs(analyzed_text)
    iocs = {
        "urls": raw_urls,
        "domains": domains_set,
        "ips": ips_set,
        "hashes": hashes_set,
        "ibans": sensitive_iocs["ibans"],
        "phones": sensitive_iocs["phones"],
    }

    mitre_techniques = map_findings_to_mitre(finding_codes)
    playbook = generate_playbook("email", finding_codes, iocs, mitre_techniques)
    layers = build_five_layer_result(
        module="email",
        summary=f"{subject or 'No Subject'} ({from_info['address'] or 'unknown'})",
        language=pretext_analysis.get("language", "EN"),
        risk_score=risk_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre_techniques,
        principle_scores=pretext_analysis.get("principle_scores", {}),
        highlights=pretext_analysis.get("highlights", []),
        technical_indicators={
            "spf": auth["spf"],
            "dkim": auth["dkim"],
            "dmarc": auth["dmarc"],
            "hops_count": len(hops),
            "urls_count": len(url_analyses),
            "attachments_count": len(attachment_analyses),
        },
        playbook_legacy=playbook,
        has_technical_signal=True,
    )

    return {
        "subject": subject,
        "message_id": message_id,
        "date": date_hdr,
        "x_originating_ip": x_orig_ip or None,
        "headers": {
            "from": from_info,
            "to": to_info,
            "reply_to": reply_to_info,
            "return_path": return_path_info,
        },
        "authentication": auth,
        "received_hops": hops,
        "sender_brand_check": from_brand_check,
        "analyzed_text": analyzed_text,
        "pretext_analysis": pretext_analysis,
        "urls_extracted": url_analyses,
        "attachments": attachment_analyses,
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre_techniques,
        "playbook": playbook,
        "layers": layers,
    }
