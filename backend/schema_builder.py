"""Unified 5-layer response builder for all LureLens detection & defense modules."""

from __future__ import annotations

import hashlib
from typing import Any


ALL_PRINCIPLE_KEYS = (
    "authority",
    "urgency",
    "scarcity",
    "reciprocity",
    "social_proof",
    "liking",
    "commitment",
    "fear",
    "reward",
    "curiosity",
)

PRINCIPLE_LABELS = {
    "authority": "Authority",
    "urgency": "Urgency",
    "scarcity": "Scarcity",
    "reciprocity": "Reciprocity",
    "social_proof": "Social proof",
    "liking": "Liking",
    "commitment": "Commitment / Consistency",
    "fear": "Fear / Coercion",
    "reward": "Financial / Reward",
    "curiosity": "Curiosity",
}

CODE_WORDS = (
    "CASPIAN-CEDAR-42",
    "BAKU-HARBOR-19",
    "SHIRVAN-GATE-73",
    "GOBUSTAN-ROCK-84",
    "ABSHIRON-WIND-56",
)


def compute_confidence(risk_score: int, findings: list[dict[str, Any]], has_technical_signal: bool) -> tuple[int, str]:
    """Deterministic confidence score (0-100) based on signal count and technical corroboration."""
    count = len(findings)
    if risk_score == 0 and count == 0:
        return (86 if has_technical_signal else 74), ("High" if has_technical_signal else "Medium")
    base = 52 + min(28, count * 7) + (14 if has_technical_signal else 0)
    if risk_score >= 75:
        base = max(base, 88)
    conf = min(98, base)
    label = "High" if conf >= 80 else ("Medium" if conf >= 60 else "Low")
    return conf, label


def build_verify_first(module: str, target_hint: str = "") -> dict[str, Any]:
    """Generate a tailored second-channel verification script and team/family code-word."""
    idx = int(hashlib.sha256((module + target_hint).encode("utf-8")).hexdigest()[:6], 16) % len(CODE_WORDS)
    code_word = CODE_WORDS[idx]

    scripts = {
        "email": (
            "Do not use links or Reply-To addresses inside the message. Open a new browser tab, "
            "type the official domain manually, or call the sender via your saved corporate directory."
        ),
        "messages": (
            "Stop chatting on SMS/WhatsApp/Telegram. Call the institution's official hotline printed on "
            "the back of your bank card or gov portal and confirm whether the alert exists."
        ),
        "vishing": (
            "Hang up immediately without pressing keypad prompts. Dial the verified official number "
            "from a separate line and ask to verify the ticket or reference number."
        ),
        "bec": (
            "Never approve IBAN or beneficiary changes by email alone. Require a live voice or video "
            "callback to a pre-registered finance contact and confirm the pre-agreed code word."
        ),
        "deepfake": (
            "Terminate the live call/video, initiate an independent callback over a secondary trusted "
            "channel, ask a dynamic personal/internal challenge question, and require the team code word."
        ),
        "physical": (
            "Ask the visitor for photo ID and sponsor name, keep them at reception, and call the internal "
            "extension of the claimed host or facilities manager before granting badge/area access."
        ),
    }

    script = scripts.get(module, scripts["email"])
    return {
        "script": script,
        "code_word_suggestion": code_word,
        "second_channel_steps": [
            "Pause and break urgency — refuse single-channel confirmation.",
            "Initiate contact using an independently verified phone number or official app.",
            f"Validate identity with pre-shared family/team code word (example: {code_word}).",
        ],
    }


def build_five_branches(module: str, risk_score: int, iocs: dict[str, Any]) -> dict[str, list[str]]:
    """Provide actionable response steps across all 5 victim-action branches."""
    domain_note = f" ({', '.join((iocs.get('domains') or [])[:2])})" if iocs.get("domains") else ""
    return {
        "clicked": [
            "Close the browser tab immediately and clear site cookies/session storage.",
            f"Block the destination domain{domain_note} at local DNS / proxy / Secure Web Gateway.",
            "Run an endpoint EDR quick scan if any download started automatically.",
        ],
        "entered_password": [
            "Change the affected password immediately from a clean, trusted device.",
            "Revoke all active OAuth tokens and sign out all active sessions in account security settings.",
            "Enable FIDO2 / WebAuthn phishing-resistant MFA and monitor sign-in audit logs for 14 days.",
        ],
        "opened_file": [
            "Disconnect the workstation from Wi-Fi/Ethernet immediately to contain lateral movement.",
            "Do NOT reboot (preserve volatile memory); notify SOC / IR and submit the SHA-256 hash.",
            "Rotate local credentials and inspect Persistence/Scheduled Tasks/Startup items.",
        ],
        "sent_money": [
            "Call your bank's fraud desk immediately (within minutes) to request a SWIFT/card recall or freeze.",
            "Preserve full email headers, IBAN, chat logs, and transaction receipts as evidence.",
            "File an incident report with local cybercrime / CERT.az and notify your finance controller.",
        ],
        "gave_info_phone": [
            "If you shared an SMS OTP, CVV, PIN, or ASAN Imza confirmation, freeze cards and revoke certificates immediately.",
            "Warn colleagues/family that attackers may use your disclosed details for secondary pretexting.",
            "Document the caller number, claimed organization, and exact questions asked for incident correlation.",
        ],
    }


def build_learning_quiz(
    module: str,
    verdict_label: str,
    risk_score: int,
    findings: list[dict[str, Any]],
    top_principles: list[str],
    summary: str,
) -> dict[str, Any]:
    """Auto-generate a defensive 'Would you fall for it?' quiz question from the analyzed artifact."""
    is_malicious = risk_score >= 50
    red_flags = [f["title"] for f in findings[:4]]
    top_p = ", ".join(PRINCIPLE_LABELS.get(p, p) for p in top_principles[:3]) or "None"

    if is_malicious:
        question = (
            f"You receive this {module} artifact ('{summary[:90]}'). "
            f"What is the safest defensive decision?"
        )
        options = [
            "Act immediately because the deadline or penalty looks urgent.",
            "Reply directly to the sender to ask if the request is genuine.",
            "Refuse single-channel action, verify independently via an official number/app, and report the indicators.",
            "Forward the link or attachment to a colleague to open on their device first.",
        ]
        correct_index = 2
        explanation = (
            f"This artifact scored {risk_score}/100 ({verdict_label}). "
            f"Key manipulation triggers: {top_p}. "
            + (f"Observable red flags: {'; '.join(red_flags)}." if red_flags else "")
        )
    else:
        question = (
            f"This {module} artifact ('{summary[:90]}') scored {risk_score}/100 ({verdict_label}). "
            "Why is it still important to maintain standard hygiene?"
        )
        options = [
            "Clean messages can be ignored completely without checking sender alignment.",
            "Even when authentication and content look clean, verify unexpected sensitive requests out-of-band.",
            "Always click links faster when SPF passes because SPF alone stops all phishing.",
            "Share OTP codes if the email contains your real name.",
        ]
        correct_index = 1
        explanation = (
            "Low risk means no technical or psychological manipulation triggers were found, "
            "but high-impact actions should always follow standard verification hygiene."
        )

    return {
        "question": question,
        "options": options,
        "correct_index": correct_index,
        "explanation": explanation,
        "red_flags": red_flags,
        "is_malicious_sample": is_malicious,
    }


def build_five_layer_result(
    *,
    module: str,
    summary: str,
    language: str,
    risk_score: int,
    verdict_label: str,
    findings: list[dict[str, Any]],
    iocs: dict[str, Any],
    mitre_techniques: list[dict[str, Any]],
    principle_scores: dict[str, int],
    highlights: list[dict[str, Any]],
    technical_indicators: dict[str, Any],
    playbook_legacy: dict[str, Any],
    has_technical_signal: bool = True,
    pii_masked: bool = False,
) -> dict[str, Any]:
    """Construct the standardized 5-layer payload shared by every LureLens module."""
    normalized_principles = {k: int(min(100, max(0, principle_scores.get(k, 0)))) for k in ALL_PRINCIPLE_KEYS}
    sorted_principles = sorted(
        [(k, v) for k, v in normalized_principles.items() if v > 0],
        key=lambda kv: -kv[1],
    )
    top_principles = [k for k, _ in sorted_principles[:4]]

    confidence, confidence_label = compute_confidence(risk_score, findings, has_technical_signal)
    if risk_score >= 75:
        explanation = (
            f"Critical human-layer threat ({risk_score}/100): {len(findings)} correlated indicator(s) "
            "showing strong deception, impersonation, or credential/financial risk."
        )
    elif risk_score >= 50:
        explanation = (
            f"High risk ({risk_score}/100): {len(findings)} risk indicator(s) detected; "
            "verify via an independent second channel before taking action."
        )
    elif risk_score >= 25:
        explanation = (
            f"Suspicious signals ({risk_score}/100): {len(findings)} indicator(s) warrant caution "
            "and manual verification."
        )
    else:
        explanation = f"Low risk ({risk_score}/100): no high-confidence social engineering or technical anomalies detected."

    verify_first = build_verify_first(module, summary)
    branches = build_five_branches(module, risk_score, iocs)
    learning = build_learning_quiz(module, verdict_label, risk_score, findings, top_principles, summary)

    return {
        "detection": {
            "module": module,
            "language": language,
            "technical_indicators": technical_indicators,
            "findings": findings,
            "iocs": iocs,
            "pii_masked": pii_masked,
        },
        "manipulation_map": {
            "principles": normalized_principles,
            "principle_labels": PRINCIPLE_LABELS,
            "top_principles": top_principles,
            "highlights": highlights,
        },
        "verdict": {
            "risk_score": risk_score,
            "label": verdict_label,
            "confidence": confidence,
            "confidence_label": confidence_label,
            "explanation": explanation,
            "mitre_techniques": mitre_techniques,
        },
        "playbook": {
            "verify_first": verify_first,
            "branches": branches,
            "technical_controls": playbook_legacy,
        },
        "learning": learning,
    }
