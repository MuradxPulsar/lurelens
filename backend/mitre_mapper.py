"""MITRE ATT&CK technique mapper and tailored Countermeasure Playbook generator."""

from __future__ import annotations

from typing import Any


MITRE_CATALOG: dict[str, dict[str, Any]] = {
    "T1566.001": {
        "id": "T1566.001",
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/001/",
        "description": (
            "Adversaries send spearphishing emails containing malicious attachments "
            "(macro-enabled Office files, LNK shortcuts, ISO containers, HTML smuggling, or executables) "
            "to gain initial execution on target endpoints."
        ),
        "detection_guidance": (
            "Inspect MIME attachments at the secure email gateway for magic-byte vs. extension mismatches, "
            "nested scripts inside archives, and HTML smuggling payload builders (atob/Blob)."
        ),
        "mitigations": [
            "Block high-risk attachment extensions (.exe, .lnk, .iso, .vbs, .js, .hta, .docm, .xlsm) at mail gateway.",
            "Disable Office VBA macros from the internet via Group Policy / Attack Surface Reduction rules.",
            "Detonate suspicious attachments in an isolated sandbox before end-user delivery.",
        ],
    },
    "T1566.002": {
        "id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/002/",
        "description": (
            "Adversaries deliver deceptive links (including QR-encoded 'quishing' URLs, typosquatted domains, "
            "or brand-in-subdomain lures) designed to harvest credentials or session tokens."
        ),
        "detection_guidance": (
            "Analyze embedded hyperlinks and QR payloads for Punycode/IDN homographs, Levenshtein typosquatting, "
            "URL shorteners, and OAuth/login path spoofing prior to click."
        ),
        "mitigations": [
            "Enforce FIDO2 / WebAuthn phishing-resistant MFA (origin-bound keys block lookalike domains).",
            "Deploy DNS/proxy RPZ filtering and pre-click browser protection (LureLens Browser Guard).",
            "Require out-of-band verification for credential or banking portal links.",
        ],
    },
    "T1566.003": {
        "id": "T1566.003",
        "name": "Phishing: Spearphishing via Service",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/003/",
        "description": (
            "Adversaries abuse third-party messaging services (SMS/smishing, WhatsApp, Telegram, collaboration chat) "
            "to deliver social engineering pretexts outside corporate email controls."
        ),
        "detection_guidance": (
            "Flag urgent channel-switching requests ('reply only on WhatsApp/Telegram') and analyze pasted SMS/chat "
            "messages for authority impersonation and OTP harvesting."
        ),
        "mitigations": [
            "Prohibit executive or financial approvals conducted solely over personal messaging apps.",
            "Educate staff never to share OTP/SMS or ASAN Imza codes across any messaging channel.",
        ],
    },
    "T1598.003": {
        "id": "T1598.003",
        "name": "Phishing for Information: Spearphishing Link",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1598/003/",
        "description": (
            "Adversaries solicit sensitive authentication material, banking card details (CVV/PIN), OTPs, "
            "or organizational data through targeted deceptive links or pretexts."
        ),
        "detection_guidance": (
            "Correlate credential/OTP harvesting language with external unauthenticated senders and newly registered TLDs."
        ),
        "mitigations": [
            "Enforce strict anti-phishing policies against sharing OTPs, CVVs, or password reset tokens.",
            "Implement conditional access policies requiring compliant/managed devices.",
        ],
    },
    "T1656": {
        "id": "T1656",
        "name": "Impersonation",
        "tactic": "Defense Evasion / Social Engineering",
        "url": "https://attack.mitre.org/techniques/T1656/",
        "description": (
            "Adversaries impersonate trusted entities—such as banks (Kapital Bank, ABB, PASHA Bank), government portals "
            "(e-Gov, ASAN Imza), or corporate executives (CEO/CFO BEC)—to establish false authority."
        ),
        "detection_guidance": (
            "Check Display-Name vs. sender domain alignment, Reply-To/Return-Path mismatches, and SPF/DKIM/DMARC failures."
        ),
        "mitigations": [
            "Publish and enforce DMARC policy p=reject with strict SPF (-all) and DKIM alignment.",
            "Add external sender warning banners and VIP/executive display-name anti-spoofing rules.",
        ],
    },
    "T1204.001": {
        "id": "T1204.001",
        "name": "User Execution: Malicious Link",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/001/",
        "description": (
            "Adversaries rely on psychological triggers—artificial urgency, coercion, or financial reward—to "
            "persuade the victim to click a malicious link or scan a quishing QR code."
        ),
        "detection_guidance": (
            "Score linguistic manipulation vectors (urgency, fear, authority, secrecy) alongside destination URL telemetry."
        ),
        "mitigations": [
            "Deploy pre-click browser warnings on newly seen or brand-impersonating URLs.",
            "Conduct simulated phishing/quishing training focused on urgency and QR code hygiene.",
        ],
    },
    "T1204.002": {
        "id": "T1204.002",
        "name": "User Execution: Malicious File",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "description": (
            "Adversaries trick users into opening weaponized files disguised with double extensions (e.g., .pdf.exe), "
            "container formats (.iso, .zip), or spoofed file headers."
        ),
        "detection_guidance": (
            "Verify file magic bytes against declared extensions and inspect archive members without extracting."
        ),
        "mitigations": [
            "Enable Mark-of-the-Web (MotW) enforcement and Windows SmartScreen / ASR rules.",
            "Show full file extensions by default on Windows endpoints.",
        ],
    },
    "T1027.006": {
        "id": "T1027.006",
        "name": "Obfuscated Files or Information: HTML Smuggling",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1027/006/",
        "description": (
            "Adversaries embed Base64-encoded malware inside benign-looking HTML/SVG attachments that dynamically "
            "assemble and trigger a file download locally in the browser."
        ),
        "detection_guidance": (
            "Scan HTML/SVG attachments for JavaScript Blob/URL.createObjectURL/atob payload assembly patterns."
        ),
        "mitigations": [
            "Quarantine inbound .html/.htm/.svg attachments containing inline scripts or Base64 blobs.",
        ],
    },
    "T1036.007": {
        "id": "T1036.007",
        "name": "Masquerading: Double File Extension",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1036/007/",
        "description": (
            "Adversaries append a benign-looking decoy extension before an executable extension (e.g., invoice.pdf.exe) "
            "or use Right-to-Left Override (RLO) characters to deceive users."
        ),
        "detection_guidance": (
            "Detect multiple filename extensions where the terminal extension is executable/script and check for U+202E."
        ),
        "mitigations": [
            "Block double-extension and Unicode RLO filenames at mail and web proxies.",
        ],
    },
    "T1583.001": {
        "id": "T1583.001",
        "name": "Acquire Infrastructure: Domains",
        "tactic": "Resource Development",
        "url": "https://attack.mitre.org/techniques/T1583/001/",
        "description": (
            "Adversaries register lookalike, Punycode/IDN homograph, or suspicious-TLD domains to mimic trusted "
            "organizations during phishing campaigns."
        ),
        "detection_guidance": (
            "Monitor watchlist brands for Levenshtein distance 1-2 registrations, xn-- labels, and brand-in-subdomain patterns."
        ),
        "mitigations": [
            "Block newly registered domains (NRDs) and watchlist-typosquatted domains via DNS sinkholing.",
        ],
    },
}

# Mapping from deterministic finding codes to MITRE technique IDs
FINDING_TO_MITRE: dict[str, list[str]] = {
    # Email auth & headers
    "SPF_FAIL": ["T1656"],
    "DKIM_FAIL": ["T1656"],
    "DMARC_FAIL": ["T1656"],
    "AUTH_MISSING": ["T1656"],
    "REPLY_TO_MISMATCH": ["T1656"],
    "RETURN_PATH_MISMATCH": ["T1656"],
    "DISPLAY_NAME_SPOOFING": ["T1656"],
    "HEADER_ANOMALY": ["T1656"],
    # Social engineering tactics
    "TACTIC_URGENCY": ["T1204.001", "T1566.002"],
    "TACTIC_AUTHORITY": ["T1656"],
    "TACTIC_FEAR": ["T1204.001"],
    "TACTIC_FINANCIAL": ["T1566.002", "T1566.003"],
    "TACTIC_CREDENTIAL": ["T1598.003", "T1566.002"],
    "TACTIC_CHANNEL_SECRECY": ["T1566.003", "T1656"],
    # URL & Quishing
    "URL_HOMOGRAPH": ["T1583.001", "T1566.002", "T1656"],
    "URL_TYPOSQUAT": ["T1583.001", "T1566.002"],
    "URL_BRAND_SUBDOMAIN": ["T1566.002", "T1656"],
    "URL_IP_LITERAL": ["T1566.002"],
    "URL_SUSPICIOUS_TLD": ["T1583.001", "T1566.002"],
    "URL_OBFUSCATED": ["T1566.002", "T1204.001"],
    "URL_SHORTENER": ["T1566.002"],
    "URL_CREDENTIAL_PATH": ["T1598.003", "T1566.002"],
    "QUISHING_QR": ["T1566.002", "T1204.001"],
    # Attachments
    "ATT_DANGEROUS_EXT": ["T1566.001", "T1204.002"],
    "ATT_DOUBLE_EXT": ["T1036.007", "T1566.001"],
    "ATT_RLO_SPOOF": ["T1036.007"],
    "ATT_MAGIC_MISMATCH": ["T1036.007", "T1204.002"],
    "ATT_HTML_SMUGGLING": ["T1027.006", "T1566.001"],
    "ATT_ARCHIVE_THREAT": ["T1566.001", "T1204.002"],
    "ATT_MACRO_DOC": ["T1566.001", "T1204.002"],
}


def map_findings_to_mitre(finding_codes: list[str]) -> list[dict[str, Any]]:
    """Map deterministic finding codes into deduplicated MITRE ATT&CK technique objects."""
    seen: list[str] = []
    for code in finding_codes:
        for tech_id in FINDING_TO_MITRE.get(code, []):
            if tech_id not in seen and tech_id in MITRE_CATALOG:
                seen.append(tech_id)
    return [MITRE_CATALOG[tid] for tid in seen]


def generate_playbook(
    module: str,
    finding_codes: list[str],
    iocs: dict[str, Any] | None = None,
    mitre_techniques: list[dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Generate tailored defensive playbook across 4 operational pillars."""
    iocs = iocs or {}
    codes = set(finding_codes)

    email_auth: list[dict[str, str]] = []
    identity_mfa: list[dict[str, str]] = []
    technical_iocs: list[dict[str, str]] = []
    human_verification: list[dict[str, str]] = []

    if codes & {"SPF_FAIL", "DKIM_FAIL", "DMARC_FAIL", "AUTH_MISSING", "REPLY_TO_MISMATCH", "RETURN_PATH_MISMATCH"}:
        email_auth.append({
            "priority": "P1",
            "action": "Enforce DMARC p=reject & Strict Alignment",
            "detail": (
                "Configure domain DMARC record with v=DMARC1; p=reject; adkim=s; aspf=s; rua=... "
                "and quarantine inbound mail failing SPF/DKIM alignment."
            ),
        })
    if "DISPLAY_NAME_SPOOFING" in codes or "TACTIC_AUTHORITY" in codes:
        email_auth.append({
            "priority": "P1",
            "action": "Enable Display-Name & Executive Anti-Spoofing Rules",
            "detail": (
                "Add transport rules flagging external emails whose Display Name matches executives "
                "or watched Azerbaijani/global financial institutions."
            ),
        })
    if not email_auth and module == "email":
        email_auth.append({
            "priority": "INFO",
            "action": "Maintain SPF/DKIM/DMARC Monitoring",
            "detail": "Email authentication headers aligned; continue reviewing aggregate DMARC RUA reports.",
        })

    if codes & {"TACTIC_CREDENTIAL", "URL_CREDENTIAL_PATH", "URL_HOMOGRAPH", "URL_TYPOSQUAT", "URL_BRAND_SUBDOMAIN", "QUISHING_QR"}:
        identity_mfa.append({
            "priority": "P1",
            "action": "Mandate Phishing-Resistant MFA (FIDO2 / WebAuthn)",
            "detail": (
                "Replace SMS/push OTPs with FIDO2 hardware keys or passkeys bound to canonical origins; "
                "cryptographic origin binding defeats typosquatted and quishing login pages."
            ),
        })
        identity_mfa.append({
            "priority": "P2",
            "action": "Revoke Active Sessions if Interaction Occurred",
            "detail": (
                "If any user clicked or submitted credentials, immediately revoke refresh tokens, "
                "reset passwords, and audit sign-in logs for anomalous IP/ASN activity."
            ),
        })

    domains = iocs.get("domains", []) or []
    urls = iocs.get("urls", []) or []
    ips = iocs.get("ips", []) or []
    hashes = iocs.get("hashes", []) or []

    if domains or urls:
        sample_targets = ", ".join((domains + urls)[:4])
        technical_iocs.append({
            "priority": "P1",
            "action": "Block Malicious Domains & URLs at DNS/SWG",
            "detail": f"Add observed IOC indicators to DNS RPZ / Secure Web Gateway deny list: {sample_targets}.",
        })
    if ips:
        technical_iocs.append({
            "priority": "P2",
            "action": "Block Originating / Relay Threat IPs",
            "detail": f"Correlate and block suspicious relay IPs in SIEM/firewall: {', '.join(ips[:4])}.",
        })
    if hashes:
        technical_iocs.append({
            "priority": "P1",
            "action": "Quarantine Attachment SHA-256 at EDR & Mail Gateway",
            "detail": f"Push SHA-256 block indicator across EDR/AV consoles: {', '.join(hashes[:3])}.",
        })
    if codes & {"ATT_DOUBLE_EXT", "ATT_MAGIC_MISMATCH", "ATT_DANGEROUS_EXT", "ATT_HTML_SMUGGLING", "ATT_ARCHIVE_THREAT"}:
        technical_iocs.append({
            "priority": "P1",
            "action": "Harden Attachment & Script Execution Policy",
            "detail": (
                "Block HTML smuggling (.html/.svg with Blob/atob), double extensions, .lnk/.iso attachments, "
                "and enforce Windows Attack Surface Reduction (ASR) rules."
            ),
        })

    if codes & {"TACTIC_URGENCY", "TACTIC_FEAR", "TACTIC_FINANCIAL", "TACTIC_CHANNEL_SECRECY"}:
        human_verification.append({
            "priority": "P1",
            "action": "Out-of-Band Callback Verification",
            "detail": (
                "Verify any urgent wire transfer, legal threat, or credential request via a known official phone "
                "number (never reply to the message or switch to WhatsApp/Telegram as instructed)."
            ),
        })
    if "QUISHING_QR" in codes:
        human_verification.append({
            "priority": "P1",
            "action": "QR Code (Quishing) Safety Protocol",
            "detail": (
                "Never scan unsolicited QR codes on mobile devices that bypass corporate web proxies; "
                "inspect decoded domains before entering corporate or banking credentials."
            ),
        })
    if not human_verification:
        human_verification.append({
            "priority": "INFO",
            "action": "Standard Pre-Click Verification",
            "detail": "Confirm sender domain authenticity and avoid submitting sensitive data via unverified links.",
        })

    return {
        "email_auth": email_auth,
        "identity_mfa": identity_mfa,
        "technical_iocs": technical_iocs,
        "human_verification": human_verification,
    }


def get_mitre_catalog() -> list[dict[str, Any]]:
    return list(MITRE_CATALOG.values())
