"""Campaign Correlation, STIX 2.1 / CSV / Blocklist IOC Export, Takedown Templates & Technique Library."""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any


TECHNIQUE_LIBRARY: list[dict[str, Any]] = [
    {
        "id": "email_phishing",
        "category": "Digital",
        "title": "Spearphishing & Header Spoofing",
        "example": "Display name 'Kapital Bank Security' sent from alert@kapitalbank-verify-az.xyz with Reply-To mismatch.",
        "red_flags": ["SPF/DKIM/DMARC fail or misalignment", "Reply-To differs from From domain", "Lookalike or Punycode domain"],
        "defense": "Enforce DMARC p=reject, verify sender domain manually, and use FIDO2/WebAuthn MFA.",
    },
    {
        "id": "messages_smishing",
        "category": "Digital",
        "title": "Messages, Smishing & Pig-Butchering",
        "example": "SMS claiming Azərpoçt customs fee or WhatsApp stranger migrating to fake crypto trading platform.",
        "red_flags": ["Shortened URLs", "Fake customs/courier fee", "Stage-by-stage off-platform grooming & withdrawal tax"],
        "defense": "Never click tracking links in unsolicited SMS; verify parcels directly on official portal.",
    },
    {
        "id": "vishing_toad",
        "category": "Digital",
        "title": "Vishing & Callback Phishing (TOAD)",
        "example": "Caller claims bank security team and instructs victim to install AnyDesk or move funds to a 'safe account'.",
        "red_flags": ["Refuses to let you hang up", "Requests OTP/CVV or AnyDesk", "Callback phone number inside fake invoice"],
        "defense": "Hang up immediately and call the official number printed on your card or organization directory.",
    },
    {
        "id": "quishing_qr",
        "category": "Digital",
        "title": "Quishing (QR Code Phishing)",
        "example": "Email or poster QR code encoding login.microsoftonline.com.account-verify-auth.xyz.",
        "red_flags": ["QR bypasses email text URL filters", "Subdomain mimics trusted brand", "OAuth consent or credential prompt"],
        "defense": "Decode QR URLs via LureLens before opening and verify the registrable domain.",
    },
    {
        "id": "fake_login",
        "category": "Digital",
        "title": "Fake Login & Credential Harvesting",
        "example": "Cloned corporate or banking portal with form action posting credentials to an external domain.",
        "red_flags": ["Form action points to third-party host", "Brand mismatch between <title> and hostname", "Requests OTP/CVV"],
        "defense": "Use password managers and origin-bound FIDO2 passkeys that refuse to autofill on lookalike domains.",
    },
    {
        "id": "attachment_malware",
        "category": "Digital",
        "title": "Malicious Attachments & HTML Smuggling",
        "example": "faktura.pdf.exe, macro-enabled .xlsm, .iso/.lnk containers, or HTML using Blob/atob() to drop payloads.",
        "red_flags": ["Double extension or U+202E RLO", "Magic bytes differ from extension", "Password-protected ZIP"],
        "defense": "Disable macros from internet, block dangerous extensions at gateway, inspect archives statically.",
    },
    {
        "id": "bec_invoice",
        "category": "Digital",
        "title": "BEC & Invoice / IBAN Fraud",
        "example": "CEO asks finance to process confidential wire to updated IBAN while 'in a meeting and can't talk'.",
        "red_flags": ["Urgent IBAN change", "Secrecy and off-channel WhatsApp instruction", "Typosquatted executive domain"],
        "defense": "Enforce dual-control out-of-band voice verification on all IBAN and wire changes.",
    },
    {
        "id": "scareware",
        "category": "Digital",
        "title": "Tech-Support Scam & Scareware",
        "example": "Full-screen browser popup claiming Windows Defender detected a Trojan and urging a toll-free call.",
        "red_flags": ["Fake OS alert with phone number", "Urgent 'do not restart' panic", "Remote desktop tool install"],
        "defense": "Close browser via Task Manager; real OS security alerts never ask you to call a support hotline.",
    },
    {
        "id": "sextortion",
        "category": "Digital",
        "title": "Sextortion & Blackmail Blasts",
        "example": "Email claiming Pegasus/webcam recording and demanding Bitcoin within 48 hours to prevent contact blast.",
        "red_flags": ["Generic template without real proof", "Crypto wallet deadline", "Quotes old leaked password"],
        "defense": "Do not pay or reply; rotate any quoted leaked password and enable MFA.",
    },
    {
        "id": "mfa_fatigue",
        "category": "Digital",
        "title": "MFA Fatigue (Push Bombing)",
        "example": "Dozens of MFA push prompts triggered at 03:00 AM from an anomalous country until victim taps Approve.",
        "red_flags": ["Rapid burst of denied pushes", "Odd local hours", "Impossible travel across countries"],
        "defense": "Rotate primary password immediately and switch to number-matching or FIDO2 hardware keys.",
    },
    {
        "id": "deepfake_impersonation",
        "category": "Digital",
        "title": "Deepfake Voice / Video Impersonation",
        "example": "Synthetic executive voice/video call demanding confidential transfer without standard approval.",
        "red_flags": ["Urgency + secrecy", "Refuses callback on internal line", "Lip-sync/audio cadence artifacts"],
        "defense": "Do not rely on visual/audio gut feeling; hang up and verify via second-channel callback + code word.",
    },
    {
        "id": "ai_phishing",
        "category": "Digital",
        "title": "AI-Assisted Phishing Pretexts",
        "example": "Fluently written localized lures lacking traditional spelling mistakes, often with over-formal phrasing.",
        "red_flags": ["Polished grammar still paired with urgency, impersonation, or suspicious links", "Weak stylistic clues"],
        "defense": "Treat AI phrasing only as a weak supporting cue; rely on authentication, domain, and behavioral verification.",
    },
    {
        "id": "tailgating",
        "category": "Physical",
        "title": "Tailgating & Physical Impersonation",
        "example": "Person carrying network gear asks employee to hold the badge-controlled server-room door open.",
        "red_flags": ["No visible visitor badge", "No confirmed internal sponsor", "Exploits politeness while carrying boxes"],
        "defense": "Never hold secure doors open; escort unbadged visitors to reception and call sponsor directly.",
    },
    {
        "id": "baiting_usb",
        "category": "Physical",
        "title": "Baiting (Dropped USB Media)",
        "example": "USB drive labeled 'Q4 Executive Bonuses' left in office lobby or parking lot.",
        "red_flags": ["Enticing label", "Unattended removable media", "BadUSB HID injection risk"],
        "defense": "Never plug unknown USB drives into any workstation; deliver to SOC for offline triage.",
    },
    {
        "id": "phone_pretext",
        "category": "Hybrid",
        "title": "Phone Pretexting & Elicitation",
        "example": "Caller posing as auditor or HR asks employee for FIN code, VPN token, or internal server names.",
        "red_flags": ["Requests sensitive PII or credentials", "Relies on authority without ticket verification"],
        "defense": "Apply 'Can this question be answered?' policy; deny sensitive disclosures and verify via directory.",
    },
    {
        "id": "insider_qpq",
        "category": "Hybrid",
        "title": "Insider Manipulation & Quid Pro Quo",
        "example": "External actor offers cash/gift card in exchange for customer database export or approval bypass.",
        "red_flags": ["Personal benefit offer", "Request to bypass policy or export sensitive data off-record"],
        "defense": "Refuse and escalate immediately to Information Security and Compliance.",
    },
    {
        "id": "physical_audit",
        "category": "Physical",
        "title": "Physical Workplace Exposures",
        "example": "Unshredded printouts (dumpster diving), unlocked screens without privacy filters (shoulder surfing).",
        "red_flags": ["Missing clean-desk enforcement", "Unprotected USB ports", "Unescorted lobbies"],
        "defense": "Conduct periodic physical security audits covering badges, shredders, privacy filters, and USB locks.",
    },
]


def correlate_campaigns(full_scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Group analyzed cases sharing domains, URLs, phones, IBANs, or high-risk sender patterns."""
    buckets: dict[str, dict[str, Any]] = {}

    def add_to_bucket(key_type: str, key_val: str, scan: dict[str, Any]) -> None:
        if not key_val or len(key_val) < 3:
            return
        bucket_id = f"{key_type}:{key_val.lower()}"
        if bucket_id not in buckets:
            buckets[bucket_id] = {
                "campaign_id": f"CMP-{uuid.uuid5(uuid.NAMESPACE_DNS, bucket_id).hex[:6].upper()}",
                "indicator_type": key_type,
                "indicator": key_val,
                "cases": [],
                "max_risk": 0,
            }
        entry = buckets[bucket_id]
        if not any(c["case_id"] == scan["case_id"] for c in entry["cases"]):
            entry["cases"].append({
                "scan_id": scan["scan_id"],
                "case_id": scan["case_id"],
                "module": scan["module"],
                "risk_score": scan["risk_score"],
                "verdict": scan["verdict"],
                "created_at": scan["created_at"],
                "summary": scan["input_summary"],
            })
            entry["max_risk"] = max(entry["max_risk"], int(scan["risk_score"]))

    for scan in full_scans:
        res = scan.get("result", {})
        iocs = res.get("iocs", {})
        for d in iocs.get("domains", []) or []:
            add_to_bucket("domain", str(d), scan)
        for p in iocs.get("phones", []) or []:
            add_to_bucket("phone", str(p), scan)
        for ib in iocs.get("ibans", []) or []:
            add_to_bucket("iban", str(ib), scan)
        sender = res.get("headers", {}).get("from", {}).get("address")
        if sender and int(scan.get("risk_score", 0)) >= 25:
            add_to_bucket("sender", str(sender), scan)

    # Sort multi-case campaigns first, then single high-risk clusters
    campaigns = sorted(
        buckets.values(),
        key=lambda c: (-len(c["cases"]), -c["max_risk"], c["indicator"]),
    )

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    for cmp in campaigns[:12]:
        ind_node_id = f"ind:{cmp['indicator_type']}:{cmp['indicator']}"
        if ind_node_id not in seen_nodes:
            seen_nodes.add(ind_node_id)
            nodes.append({
                "id": ind_node_id,
                "type": "indicator",
                "subtype": cmp["indicator_type"],
                "label": cmp["indicator"],
                "risk_score": cmp["max_risk"],
            })
        for c in cmp["cases"]:
            case_node_id = f"case:{c['case_id']}"
            if case_node_id not in seen_nodes:
                seen_nodes.add(case_node_id)
                nodes.append({
                    "id": case_node_id,
                    "type": "case",
                    "subtype": c["module"],
                    "label": c["case_id"],
                    "verdict": c["verdict"],
                    "risk_score": c["risk_score"],
                })
            edges.append({
                "source": case_node_id,
                "target": ind_node_id,
                "relation": cmp["indicator_type"],
            })

    return {
        "total_campaigns": len(campaigns),
        "multi_case_campaigns": sum(1 for c in campaigns if len(c["cases"]) > 1),
        "campaigns": campaigns[:25],
        "graph": {"nodes": nodes, "edges": edges},
    }


def export_iocs_bundle(full_scans: list[dict[str, Any]], fmt: str = "stix2") -> tuple[str, str, str]:
    """
    Export aggregated IOCs from stored cases in 'stix2', 'csv', 'json', or 'blocklist'.
    Returns (content_str, media_type, filename).
    """
    domains: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    hashes: set[str] = set()
    phones: set[str] = set()
    ibans: set[str] = set()
    rows: list[dict[str, str]] = []

    for scan in full_scans:
        if int(scan.get("risk_score", 0)) < 25:
            continue
        iocs = scan.get("result", {}).get("iocs", {})
        for t_key, bucket, stix_type in (
            ("domains", domains, "domain"),
            ("urls", urls, "url"),
            ("ips", ips, "ipv4-addr"),
            ("hashes", hashes, "sha256"),
            ("phones", phones, "phone"),
            ("ibans", ibans, "iban"),
        ):
            for val in iocs.get(t_key, []) or []:
                sval = str(val).strip()
                if sval and sval not in bucket:
                    bucket.add(sval)
                    rows.append({
                        "case_id": scan["case_id"],
                        "type": stix_type,
                        "value": sval,
                        "verdict": scan["verdict"],
                        "risk_score": str(scan["risk_score"]),
                    })

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["case_id", "type", "value", "verdict", "risk_score"])
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue(), "text/csv; charset=utf-8", "lurelens-iocs.csv"

    if fmt == "blocklist":
        lines = [
            "# LureLens by CaspCore — Defensive Blocklist",
            "# Domains",
            *sorted(domains),
            "",
            "# Masked / Observed IBANs",
            *sorted(ibans),
            "",
            "# Masked / Observed Phones",
            *sorted(phones),
            "",
            "# SHA-256 Attachment Hashes",
            *sorted(hashes),
        ]
        return "\n".join(lines), "text/plain; charset=utf-8", "lurelens-blocklist.txt"

    if fmt == "json":
        payload = {
            "platform": "LureLens by CaspCore",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "domains": sorted(domains),
            "urls": sorted(urls),
            "ips": sorted(ips),
            "hashes": sorted(hashes),
            "phones": sorted(phones),
            "ibans": sorted(ibans),
            "records": rows,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False), "application/json", "lurelens-iocs.json"

    # STIX 2.1 Bundle
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects: list[dict[str, Any]] = []
    for d in sorted(domains):
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, 'domain:' + d)}",
            "created": now,
            "modified": now,
            "name": f"Phishing/Lookalike Domain: {d}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[domain-name:value = '{d}']",
            "pattern_type": "stix",
            "valid_from": now,
        })
    for u in sorted(urls):
        safe_u = u.replace("'", "\\'")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'url:' + u)}",
            "created": now,
            "modified": now,
            "name": f"Malicious URL: {u[:80]}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[url:value = '{safe_u}']",
            "pattern_type": "stix",
            "valid_from": now,
        })
    for h in sorted(hashes):
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_OID, 'sha256:' + h)}",
            "created": now,
            "modified": now,
            "name": f"Malicious Attachment SHA-256: {h[:16]}...",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[file:hashes.'SHA-256' = '{h}']",
            "pattern_type": "stix",
            "valid_from": now,
        })

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2, ensure_ascii=False), "application/stix+json", "lurelens-stix21.json"


def generate_takedown_templates(
    domain: str,
    brand_name: str = "Targeted Institution",
    evidence_summary: str = "",
    case_id: str = "",
) -> dict[str, str]:
    """Generate editable Registrar, Hosting Abuse, and CERT.az-style complaint letters."""
    target = domain.strip() or "suspicious-domain.example"
    ref = case_id or "LL-CASE"
    ev = evidence_summary or "Lookalike domain conducting credential harvesting and social engineering."

    registrar = (
        f"Subject: Urgent Phishing Domain Abuse & Takedown Request — {target} (Ref: {ref})\n\n"
        f"To Registrar Abuse Team,\n\n"
        f"We are reporting active phishing and brand impersonation involving the domain '{target}', "
        f"which is impersonating {brand_name}.\n\n"
        f"Technical Evidence Summary:\n"
        f"- Case Reference: {ref}\n"
        f"- Reported Domain: {target}\n"
        f"- Observed Activity: {ev}\n\n"
        f"Please suspend resolution (ClientHold / ServerHold) and investigate this registration under your "
        f"anti-abuse terms of service.\n\n"
        f"Regards,\n"
        f"Incident Response / Security Team"
    )

    hosting = (
        f"Subject: Abuse Report — Phishing Infrastructure Hosted on {target} (Ref: {ref})\n\n"
        f"To Hosting / Infrastructure Abuse Desk,\n\n"
        f"Your infrastructure is currently serving or relaying phishing content associated with '{target}' "
        f"(impersonating {brand_name}).\n\n"
        f"Evidence Summary: {ev}\n"
        f"Case Reference: {ref}\n\n"
        f"We request immediate suspension of the offending virtual host / account and preservation of access logs "
        f"for law enforcement coordination.\n\n"
        f"Regards,\n"
        f"Security Operations"
    )

    cert_az = (
        f"MÖVZU: Sosial Mühəndislik / Fişinq İnsidenti Bildirişi — {target} (İstinad: {ref})\n\n"
        f"Hörmətli CERT.az / Elektron Təhlükəsizlik Xidməti komandası,\n\n"
        f"LureLens by CaspCore vasitəsilə aparılan lokal təhlil nəticəsində {brand_name} brendini təqlid edən "
        f"fişinq/sosial mühəndislik resursu aşkar edilmişdir.\n\n"
        f"İnsident Məlumatları:\n"
        f"- İş nömrəsi: {ref}\n"
        f"- Şübhəli domen / resurs: {target}\n"
        f"- Texniki əlamətlər: {ev}\n\n"
        f"Domenin milli/beynəlxalq səviyyədə bloklanması və müvafiq reyestr operatoruna yönləndirilməsi üçün "
        f"dəstək göstərməyiniz xahiş olunur.\n\n"
        f"Hörmətlə,\n"
        f"Təhlükəsizlik Əməliyyatları Bölməsi"
    )

    return {
        "registrar_abuse": registrar,
        "hosting_abuse": hosting,
        "cert_az": cert_az,
    }


def get_technique_library() -> list[dict[str, Any]]:
    return TECHNIQUE_LIBRARY
