"""Physical & Hybrid Social Engineering Decision-Support Modules (13-17)."""

from __future__ import annotations

import re
from typing import Any

from mitre_mapper import generate_playbook, map_findings_to_mitre
from schema_builder import build_five_layer_result
from social_eng_engine import analyze_pretext, score_to_verdict


def evaluate_tailgating(
    claimed_role: str = "IT Technician",
    badge_visible: bool = False,
    escort_confirmed: bool = False,
    carrying_equipment: bool = False,
    notes: str = "",
) -> dict[str, Any]:
    """Tailgating / physical impersonation verification script and incident scoring."""
    findings: list[dict[str, Any]] = []
    score = 0

    if not badge_visible:
        score += 35
        findings.append({
            "code": "PHYS_NO_BADGE",
            "category": "PHYSICAL_IMPERSONATION",
            "severity": "HIGH",
            "title": "No Valid Visitor or Contractor Badge Displayed",
            "detail": f"Individual claiming '{claimed_role}' has no visible facility badge.",
            "score_contribution": 35,
        })
    if not escort_confirmed:
        score += 35
        findings.append({
            "code": "PHYS_UNESCORTED",
            "category": "PHYSICAL_IMPERSONATION",
            "severity": "CRITICAL",
            "title": "Unconfirmed Internal Sponsor / Escort",
            "detail": "Claimed host or work order has not been confirmed via internal directory.",
            "score_contribution": 35,
        })
    if carrying_equipment:
        score += 15
        findings.append({
            "code": "PHYS_HANDS_FULL",
            "category": "SOCIAL_ENGINEERING",
            "severity": "MEDIUM",
            "title": "Hands-Full Politeness Exploitation",
            "detail": "Carrying heavy boxes/ladders exploits social politeness to get doors held open.",
            "score_contribution": 15,
        })

    pretext = analyze_pretext(notes, channel="physical") if notes.strip() else None
    if pretext:
        score = min(100, score + round(pretext["risk_score"] * 0.4))
        findings.extend(pretext["findings"])

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    mitre = map_findings_to_mitre(["TACTIC_AUTHORITY"])
    pb = generate_playbook("physical", ["TACTIC_AUTHORITY"], {}, mitre)

    verification_script = [
        f"1. Politely hold the door closed: 'I cannot badge you in under company policy, even for {claimed_role}.'",
        "2. Ask for government photo ID and the name/ticket number of the internal sponsor.",
        "3. Escort the visitor to reception and call the sponsor on your internal directory extension.",
        "4. Log visitor name, company, badge ID, and arrival time in the security register.",
    ]

    summary = f"[TAILGATING] {claimed_role} (badge={badge_visible}, escort={escort_confirmed})"
    layers = build_five_layer_result(
        module="tailgating",
        summary=summary,
        language="EN",
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores={"authority": 75 if not badge_visible else 15, "liking": 40 if carrying_equipment else 0},
        highlights=pretext["highlights"] if pretext else [],
        technical_indicators={
            "claimed_role": claimed_role,
            "badge_visible": badge_visible,
            "escort_confirmed": escort_confirmed,
            "verification_script": verification_script,
        },
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "claimed_role": claimed_role,
        "verification_script": verification_script,
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def evaluate_found_usb(
    location: str = "Parking lot",
    labeled_text: str = "",
    plugged_in: bool = False,
) -> dict[str, Any]:
    """Baiting ('I found a USB') containment wizard and incident form."""
    findings: list[dict[str, Any]] = [
        {
            "code": "BAITING_FOUND_MEDIA",
            "category": "PHYSICAL_BAITING",
            "severity": "HIGH",
            "title": f"Unattended Removable Media Found ({location})",
            "detail": "Unknown USB drives may act as BadUSB HID keystroke injectors or carry autorun/LNK payloads.",
            "score_contribution": 45,
        }
    ]
    score = 45

    if labeled_text.strip():
        score += 20
        findings.append({
            "code": "BAITING_CURIOSITY_LABEL",
            "category": "PSYCHOLOGICAL_LURE",
            "severity": "HIGH",
            "title": f"Enticing Label Detected ('{labeled_text.strip()[:50]}')",
            "detail": "Labels like 'Salaries', 'Confidential', or 'Bonus' deliberately weaponize human curiosity.",
            "score_contribution": 20,
        })

    if plugged_in:
        score += 35
        findings.append({
            "code": "BAITING_ENDPOINT_EXPOSURE",
            "category": "EXECUTION_RISK",
            "severity": "CRITICAL",
            "title": "Device Was Already Inserted Into Workstation",
            "detail": "Immediate endpoint network isolation and forensic triage required.",
            "score_contribution": 35,
        })

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    mitre = map_findings_to_mitre(["ATT_DANGEROUS_EXT", "TACTIC_URGENCY"])
    pb = generate_playbook("baiting_usb", ["ATT_DANGEROUS_EXT"], {}, mitre)

    wizard_steps = (
        [
            "DO NOT unplug or reboot if active IR forensics are requested; disconnect Ethernet/Wi-Fi immediately.",
            "Report workstation hostname, USB location, and exact time to Security Operations.",
            "Change passwords entered since insertion from a separate clean device.",
        ]
        if plugged_in
        else [
            "DO NOT insert the USB drive into any corporate or personal laptop (not even to 'check who owns it').",
            "Pick it up with a note of exact location, date/time, and visible label.",
            "Deliver the drive in a sealed bag to IT Security / SOC for offline sandbox inspection.",
        ]
    )

    summary = f"[FOUND USB] {location} — label='{labeled_text or 'Unlabeled'}' (plugged_in={plugged_in})"
    layers = build_five_layer_result(
        module="baiting_usb",
        summary=summary,
        language="EN",
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores={"curiosity": 85 if labeled_text else 60},
        highlights=[],
        technical_indicators={
            "location": location,
            "labeled_text": labeled_text,
            "plugged_in": plugged_in,
            "wizard_steps": wizard_steps,
        },
        playbook_legacy=pb,
        has_technical_signal=plugged_in,
    )

    return {
        "location": location,
        "plugged_in": plugged_in,
        "wizard_steps": wizard_steps,
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def classify_phone_pretext(question_text: str, caller_claim: str = "") -> dict[str, Any]:
    """Pretexting by phone: 'Can this question be answered?' sensitive-info classifier."""
    q = f"{caller_claim} {question_text}".strip()
    pretext = analyze_pretext(q, channel="phone")
    findings = list(pretext["findings"])
    score = pretext["risk_score"]

    forbidden_re = re.compile(
        r"\b(?:password|passcode|otp|sms\s*code|cvv|pin|fin\s*kod|asan\s*imza|vpn\s*token|api\s*key|"
        r"salary|payroll|employee\s+list|server\s+ip|firewall|backup|пароль|смс|зарплата|şifrə|kart)\b",
        re.IGNORECASE | re.UNICODE,
    )
    verify_re = re.compile(
        r"\b(?:confirm\s+your\s+(?:dob|birth\s*date|address|manager|department)|invoice\s+status|reset\s+ticket|"
        r"vendor\s+account|doğum\s*tarixi|ü[n]van|номер\s+заявки)\b",
        re.IGNORECASE | re.UNICODE,
    )

    if forbidden_re.search(q):
        decision = "DO_NOT_ANSWER"
        score = max(score, 85)
        findings.append({
            "code": "PRETEXT_SENSITIVE_DISCLOSURE",
            "category": "INFORMATION_ELICITATION",
            "severity": "CRITICAL",
            "title": "Prohibited Sensitive Credential / Internal Data Request",
            "detail": "Never disclose passwords, OTPs, CVVs, FINs, internal infrastructure, or employee lists over the phone.",
            "score_contribution": 45,
        })
    elif verify_re.search(q) or score >= 35:
        decision = "VERIFY_FIRST"
        score = max(score, 55)
        findings.append({
            "code": "PRETEXT_VERIFY_CALLER",
            "category": "INFORMATION_ELICITATION",
            "severity": "HIGH",
            "title": "Caller Identity Verification Required Before Answering",
            "detail": "Hang up and confirm caller authority via official internal directory or ticketing system.",
            "score_contribution": 25,
        })
    else:
        decision = "SAFE_PUBLIC"

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    mitre = map_findings_to_mitre(["TACTIC_CREDENTIAL", "TACTIC_AUTHORITY"] if decision != "SAFE_PUBLIC" else [])
    pb = generate_playbook("phone_pretext", ["TACTIC_CREDENTIAL"] if decision != "SAFE_PUBLIC" else [], {}, mitre)

    summary = f"[PHONE PRETEXT: {decision}] {' '.join(question_text.split())[:95]}"
    layers = build_five_layer_result(
        module="phone_pretext",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores=pretext["principle_scores"],
        highlights=pretext["highlights"],
        technical_indicators={"decision": decision, "caller_claim": caller_claim or None},
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "decision": decision,
        "analyzed_text": question_text,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def evaluate_insider_quid_pro_quo(request_text: str, offered_benefit: str = "") -> dict[str, Any]:
    """Insider manipulation / quid pro quo detection & escalation workflow."""
    combined = f"{request_text}\n{offered_benefit}".strip()
    pretext = analyze_pretext(combined, channel="insider")
    findings = list(pretext["findings"])
    score = pretext["risk_score"]

    qpq_req_re = re.compile(
        r"\b(?:share\s+the\s+database|export\s+customer|bypass\s+approval|"
        r"loan\s+me\s+your\s+badge|share\s+credentials|send\s+via\s+(?:telegram|whatsapp)|слить\s+базу|bazanı\s+göndər)\b",
        re.IGNORECASE | re.UNICODE,
    )
    qpq_benefit_re = re.compile(
        r"\b(?:bonus|cash|gift\s*card|crypto|взятка|откат|mükafat)\b",
        re.IGNORECASE | re.UNICODE,
    )
    if qpq_req_re.search(combined):
        score += 36
        findings.append({
            "code": "INSIDER_POLICY_BYPASS",
            "category": "INSIDER_MANIPULATION",
            "severity": "HIGH",
            "title": "Unauthorized Data Export or Policy-Bypass Request",
            "detail": "Request asks an insider to export sensitive records, share access, or bypass approval.",
            "score_contribution": 36,
        })
    if qpq_benefit_re.search(combined) or offered_benefit.strip():
        pts = 30 if qpq_benefit_re.search(combined) else 22
        score += pts
        findings.append({
            "code": "INSIDER_QUID_PRO_QUO",
            "category": "INSIDER_MANIPULATION",
            "severity": "HIGH",
            "title": "Quid Pro Quo Personal Inducement",
            "detail": "Offer of personal benefit or favor in exchange for insider cooperation.",
            "score_contribution": pts,
        })

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    mitre = map_findings_to_mitre(["TACTIC_CHANNEL_SECRECY", "TACTIC_FINANCIAL"])
    pb = generate_playbook("insider", ["TACTIC_CHANNEL_SECRECY"], {}, mitre)

    escalation_path = [
        "1. Do not confront the requester aggressively or agree to 'off-the-record' favors.",
        "2. Preserve exact chat/email screenshots and note date, time, and offered benefit.",
        "3. Escalate confidentially to Information Security + Compliance / Ethics Officer.",
    ]

    summary = f"[INSIDER / QPQ] {' '.join(request_text.split())[:100]}"
    layers = build_five_layer_result(
        module="insider_qpq",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores={**pretext["principle_scores"], "reciprocity": max(pretext["principle_scores"]["reciprocity"], 80 if final_score >= 50 else 0)},
        highlights=pretext["highlights"],
        technical_indicators={"escalation_path": escalation_path},
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "escalation_path": escalation_path,
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


PHYSICAL_AUDIT_CONTROLS: list[tuple[str, str, int]] = [
    ("badge_enforced", "Electronic badge access enforced on all entrances (anti-tailgating)", 18),
    ("visitor_escort", "Visitors sign in, wear visible temporary badges, and require an escort", 16),
    ("clean_desk", "Clean desk policy enforced (no sticky-note passwords or sensitive printouts)", 14),
    ("privacy_screens", "Privacy filters installed on screens facing lobbies or public areas (anti-shoulder surfing)", 12),
    ("shredding_bins", "Cross-cut shredders and locked bins used for paper waste (anti-dumpster diving)", 14),
    ("usb_port_control", "Workstation USB mass-storage ports restricted via endpoint policy", 14),
    ("reception_callback", "Reception verifies contractor/vendor identity via pre-registered callback", 12),
]


def score_physical_audit(checks: dict[str, bool]) -> dict[str, Any]:
    """Score organization physical-security posture (returns security posture + residual risk score)."""
    implemented_points = 0
    findings: list[dict[str, Any]] = []
    for key, label, weight in PHYSICAL_AUDIT_CONTROLS:
        if checks.get(key, False):
            implemented_points += weight
        else:
            findings.append({
                "code": f"AUDIT_GAP_{key.upper()}",
                "category": "PHYSICAL_SECURITY_AUDIT",
                "severity": "HIGH" if weight >= 16 else "MEDIUM",
                "title": f"Missing Control: {label}",
                "detail": f"Control '{key}' is unchecked, exposing facility to physical social engineering.",
                "score_contribution": weight,
            })

    posture_score = implemented_points
    residual_risk = 100 - posture_score
    verdict = score_to_verdict(residual_risk)
    mitre = map_findings_to_mitre(["TACTIC_AUTHORITY"] if residual_risk >= 25 else [])
    pb = generate_playbook("physical_audit", ["TACTIC_AUTHORITY"] if residual_risk >= 25 else [], {}, mitre)

    summary = f"[PHYSICAL AUDIT] Posture {posture_score}/100 (Residual risk {residual_risk}/100)"
    layers = build_five_layer_result(
        module="physical_audit",
        summary=summary,
        language="EN",
        risk_score=residual_risk,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores={"authority": residual_risk if residual_risk >= 25 else 0},
        highlights=[],
        technical_indicators={"posture_score": posture_score, "checks": checks},
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "posture_score": posture_score,
        "risk_score": residual_risk,
        "verdict": verdict,
        "controls": [{"id": k, "label": l, "weight": w, "passed": bool(checks.get(k, False))} for k, l, w in PHYSICAL_AUDIT_CONTROLS],
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }
