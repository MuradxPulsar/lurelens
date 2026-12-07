"""Digital Social Engineering Modules (Messages, Vishing/TOAD, Fake Login, BEC, Scareware, Sextortion, MFA Fatigue, Deepfake Protocol)."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from mitre_mapper import generate_playbook, map_findings_to_mitre
from privacy import extract_sensitive_iocs
from schema_builder import build_five_layer_result
from social_eng_engine import analyze_pretext, detect_language, score_to_verdict
from url_analyzer import analyze_url
from watchlist import check_brand_impersonation


URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
PHONE_CALL_RE = re.compile(r"(\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3}[\s-]?\d{2,4}|\b1-?8(?:00|88|77|66|55|44|33)[-\s]?\d{3}[-\s]?\d{4}\b)")

# Messages / Smishing categories
MESSAGE_TEMPLATES: list[tuple[str, str, str, int]] = [
    ("FAKE_COURIER_CUSTOMS", r"\b(?:azerpo[çc]t|az[əe]rpo[çc]t|smartcustoms|dgk|g[öo]mr[üu]k|ba[ğg]lama|po[çc]t|посылка|таможня|parcel|delivery\s+failed|customs\s+fee|tracking\s+suspended)\b", "Courier / Customs delivery fee pretext", 24),
    ("FAKE_TAX_GOV", r"\b(?:e-gov|mygov|asan\s*imza|vergi|c[əe]rim[əe]|налог|штраф|tax\s+refund|gov\s+grant)\b", "Government / Tax / Fine pretext", 22),
    ("FAKE_JOB_TASK", r"\b(?:g[üu]nd[əe]lik\s*qazanc|evd[əe]n\s*i[şs]|part-time\s+task|like\s+videos?\s+and\s+earn|удаленная\s+работа|высокий\s+доход\s+без\s+опыта)\b", "Task-scam / fake remote job lure", 24),
    ("INVESTMENT_CRYPTO", r"\b(?:garantili\s*g[əe]lir|kripto|forex|vip\s*siqnal|инвестиции|пассивный\s+доход|крипто|guaranteed\s+(?:profit|returns)|double\s+your\s+(?:crypto|btc|usdt))\b", "Investment / Crypto profit scam", 26),
    ("ROMANCE_GROOMING", r"\b(?:lonely|soulmate|my\s+dear|send\s+gift\s+card|stuck\s+at\s+airport|военный\s+врач|подарок\s+на\s+таможне|s[əe]n[əe]\s+h[əe]diyy[əe]\s+g[öo]nd[əe]rdim)\b", "Romance / Trust-grooming pretext", 22),
]

PIG_BUTCHERING_STAGES: list[tuple[str, str]] = [
    ("Stage 1: Accidental Greeting & Rapport", r"\b(?:wrong\s+number|sorry\s+to\s+bother|are\s+you\s+the\s+tour\s+guide|случайно\s+написал|tan[ıi][şs]\s+olaq)\b"),
    ("Stage 2: Off-Platform Switch (WhatsApp/Telegram)", r"\b(?:add\s+me\s+on\s+(?:whatsapp|telegram)|let'?s\s+talk\s+on\s+(?:telegram|whatsapp)|reply\s+(?:via|on)\s+(?:telegram|whatsapp)|перейдем\s+в\s+(?:телеграм|telegram)|whatsapp-a\s+yaz|telegram\s+[üu]z[əe]rind[əe]n)\b"),
    ("Stage 3: Secret Trading / Guaranteed Profit", r"\b(?:my\s+uncle\s+teaches|insider\s+node|liquidity\s+mining|usdt\s+platform|garantili\s+g[əe]lir|торговую\s+платформу|торговая\s+платформа)\b"),
    ("Stage 4: Withdrawal Freeze / Tax Extortion", r"\b(?:pay\s+(?:\d+%?\s+)?(?:tax|margin|gas\s+fee)\s+to\s+withdraw|withdrawal\s+freeze|frozen\s+withdrawal|налог\s+на\s+вывод|[çc][ıi]xar[ıi][şs]\s*[üu][çc][üu]n\s*vergi)\b"),
]


def _extract_and_check_urls(text: str) -> list[dict[str, Any]]:
    urls = []
    for u in URL_IN_TEXT_RE.findall(text or ""):
        clean = u.rstrip(".,;)>\"'")
        if clean not in urls:
            urls.append(clean)
    return [analyze_url(u, live_check=False, source="message") for u in urls[:10]]


def analyze_message(text: str, channel: str = "sms") -> dict[str, Any]:
    """Analyze SMS, WhatsApp, Telegram, or Social DM messages including pig-butchering stages."""
    pretext = analyze_pretext(text, channel=channel)
    url_results = _extract_and_check_urls(text)
    findings = list(pretext["findings"])
    codes = [f["code"] for f in findings]
    score = pretext["risk_score"]

    matched_scam_types: list[str] = []
    for code, pat, label, pts in MESSAGE_TEMPLATES:
        if re.search(pat, text, re.IGNORECASE | re.UNICODE):
            matched_scam_types.append(label)
            codes.append("TACTIC_FINANCIAL" if "JOB" in code or "INVEST" in code else "TACTIC_AUTHORITY")
            findings.append({
                "code": code,
                "category": "SMISHING_SCAM",
                "severity": "HIGH",
                "title": label,
                "detail": f"Message matches known {channel.upper()} social engineering template ({label}).",
                "score_contribution": pts,
            })
            score += pts

    pig_stages: list[str] = []
    for stage_label, pat in PIG_BUTCHERING_STAGES:
        if re.search(pat, text, re.IGNORECASE | re.UNICODE):
            pig_stages.append(stage_label)

    if pig_stages:
        codes.append("TACTIC_CHANNEL_SECRECY")
        pts = min(40, 15 * len(pig_stages))
        findings.append({
            "code": "PIG_BUTCHERING_STAGE",
            "category": "ROMANCE_INVESTMENT_SCAM",
            "severity": "CRITICAL" if len(pig_stages) >= 2 else "HIGH",
            "title": "Pig-Butchering / Long-Con Grooming Indicators",
            "detail": f"Detected stages: {', '.join(pig_stages)}.",
            "score_contribution": pts,
        })
        score += pts

    max_url_score = max((u["risk_score"] for u in url_results), default=0)
    for u in url_results:
        for uf in u["findings"]:
            codes.append(uf["code"])
            findings.append({**uf, "title": f"[Link] {uf['title']}"})

    final_score = min(100, max(score, max_url_score))
    verdict = score_to_verdict(final_score)
    iocs = {
        "urls": [u["url"] for u in url_results],
        "domains": [d for u in url_results for d in u["iocs"]["domains"]],
        "ips": [],
        "hashes": [],
        **extract_sensitive_iocs(text),
    }
    mitre = map_findings_to_mitre(codes + ["TACTIC_CHANNEL_SECRECY"])
    pb = generate_playbook("messages", codes, iocs, mitre)
    summary = f"[{channel.upper()}] {' '.join(text.split())[:110]}"

    layers = build_five_layer_result(
        module="messages",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores=pretext["principle_scores"],
        highlights=pretext["highlights"],
        technical_indicators={
            "channel": channel,
            "scam_templates": matched_scam_types,
            "pig_butchering_stages": pig_stages,
            "urls_found": len(url_results),
        },
        playbook_legacy=pb,
        has_technical_signal=bool(url_results),
    )

    return {
        "channel": channel,
        "language": pretext["language"],
        "analyzed_text": text,
        "scam_templates": matched_scam_types,
        "pig_butchering_stages": pig_stages,
        "urls_extracted": url_results,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_vishing(transcript: str, claimed_org: str = "", caller_number: str = "") -> dict[str, Any]:
    """Analyze voice/callback phishing (TOAD) transcripts and provide live call red-flag checklist."""
    pretext = analyze_pretext(f"{claimed_org}\n{transcript}".strip(), channel="vishing")
    findings = list(pretext["findings"])
    codes = [f["code"] for f in findings]
    score = pretext["risk_score"]

    vishing_patterns = [
        ("VISHING_CALLBACK_TOAD", r"\b(?:call\s+(?:this|us\s+back|our\s+support|our\s+callback)|press\s+1|reference\s+number|callback\s+desk|z[əe]ng\s*edin|позвоните\s+по\s+номеру|перезвоните\s+по\s+номеру)\b", "Callback / TOAD Phishing Prompt", 24),
        ("VISHING_REMOTE_TOOL", r"\b(?:anydesk|teamviewer|ultraviewer|rustdesk|screen\s+share|ekran[ıi]\s*payla[şs]|удаленный\s+доступ)\b", "Remote-Access Tool Installation Request", 28),
        ("VISHING_SECRET_TRANSFER", r"\b(?:safe\s+account|security\s+deposit\s+box|t[əe]hl[üu]k[əe]siz\s*hesab|безопасный\s+счет|резервная\s+ячейка|crypto\s+atm)\b", "Safe-Account Fund Relocation Script", 30),
        ("VISHING_DO_NOT_HANG_UP", r"\b(?:stay\s+on\s+the\s+line|do\s+not\s+hang\s+up|x[əe]td[əe]\s*qal[ıi]n|не\s+кладите\s+трубку)\b", "Call-Isolation ('Do Not Hang Up') Tactic", 20),
    ]
    for code, pat, title, pts in vishing_patterns:
        if re.search(pat, transcript, re.IGNORECASE | re.UNICODE):
            codes.append("TACTIC_AUTHORITY")
            findings.append({
                "code": code,
                "category": "VISHING_TOAD",
                "severity": "CRITICAL" if pts >= 25 else "HIGH",
                "title": title,
                "detail": f"Transcript contains classic voice social-engineering indicator: {title}.",
                "score_contribution": pts,
            })
            score += pts

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    phones = sorted(set(PHONE_CALL_RE.findall(transcript)))
    if caller_number:
        phones.append(caller_number)
    iocs = {"urls": [], "domains": [], "ips": [], "hashes": [], "phones": phones[:6]}
    mitre = map_findings_to_mitre(codes + ["TACTIC_AUTHORITY"])
    pb = generate_playbook("vishing", codes, iocs, mitre)

    live_checklist = [
        "Does the caller insist you stay on the line and not hang up?",
        "Are they asking for an SMS OTP, CVV, PIN, or ASAN Imza confirmation?",
        "Are they asking you to install AnyDesk, TeamViewer, or share your screen?",
        "Are they directing you to move funds to a 'safe' or 'central bank' account?",
        "Did the call originate from an unexpected callback number inside an invoice/SMS?",
    ]

    summary = f"[VISHING] {claimed_org or 'Caller'} — {' '.join(transcript.split())[:90]}"
    layers = build_five_layer_result(
        module="vishing",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores=pretext["principle_scores"],
        highlights=pretext["highlights"],
        technical_indicators={
            "claimed_org": claimed_org or None,
            "live_red_flags_checklist": live_checklist,
        },
        playbook_legacy=pb,
        has_technical_signal=bool(phones),
    )

    return {
        "language": pretext["language"],
        "analyzed_text": transcript,
        "claimed_org": claimed_org,
        "live_checklist": live_checklist,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_login_page(url: str = "", html_content: str = "") -> dict[str, Any]:
    """Static analysis of a suspicious login page (URL + pasted HTML)."""
    url_res = analyze_url(url, live_check=False, source="login_page") if url.strip() else None
    findings = list(url_res["findings"]) if url_res else []
    codes = [f["code"] for f in findings]
    score = url_res["risk_score"] if url_res else 0

    html_blob = html_content or ""
    page_host = (urlparse(url).hostname or "").lower() if url.strip() else ""
    has_password = bool(re.search(r'<input[^>]+type\s*=\s*["\']?password["\']?', html_blob, re.IGNORECASE))
    has_otp = bool(re.search(r'(?:otp|cvv|pin|one-time-code|2fa)', html_blob, re.IGNORECASE))
    form_actions = re.findall(r'<form[^>]+action\s*=\s*["\']([^"\']+)["\']', html_blob, re.IGNORECASE)
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_blob, re.IGNORECASE | re.DOTALL)
    page_title = title_m.group(1).strip() if title_m else ""

    if has_password:
        findings.append({
            "code": "LOGIN_PASSWORD_FIELD",
            "category": "CREDENTIAL_FORM",
            "severity": "MEDIUM",
            "title": "Password Input Field Detected",
            "detail": "HTML contains <input type='password'> credential collection element.",
            "score_contribution": 12,
        })
        score += 12
        codes.append("URL_CREDENTIAL_PATH")

    if has_otp:
        findings.append({
            "code": "LOGIN_OTP_HARVEST",
            "category": "CREDENTIAL_FORM",
            "severity": "HIGH",
            "title": "OTP / Card Verification Input Detected",
            "detail": "HTML references OTP, 2FA, PIN, or CVV form fields.",
            "score_contribution": 18,
        })
        score += 18
        codes.append("TACTIC_CREDENTIAL")

    for act in form_actions:
        if act.startswith(("http://", "https://")):
            act_host = (urlparse(act).hostname or "").lower()
            if page_host and act_host and act_host != page_host:
                findings.append({
                    "code": "FORM_ACTION_MISMATCH",
                    "category": "EXFILTRATION",
                    "severity": "CRITICAL",
                    "title": "Form Action Posts Credentials to External Host",
                    "detail": f"Page host '{page_host}' submits form credentials to external host '{act_host}'.",
                    "score_contribution": 40,
                })
                score += 40
                codes.append("URL_CREDENTIAL_PATH")

    if page_title and page_host:
        brand_title = check_brand_impersonation(page_host, display_name=page_title)
        for m in brand_title.get("matches", []):
            if m["type"] == "DISPLAY_NAME_SPOOFING":
                findings.append({
                    "code": "PAGE_TITLE_IMPERSONATION",
                    "category": "IMPERSONATION",
                    "severity": "CRITICAL",
                    "title": f"Page Title Impersonates {m['brand_name']}",
                    "detail": f"HTML <title> ('{page_title}') references {m['brand_name']} on untrusted host '{page_host}'.",
                    "score_contribution": 38,
                })
                score += 38
                codes.append("DISPLAY_NAME_SPOOFING")

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    iocs = url_res["iocs"] if url_res else {"urls": [], "domains": [], "ips": [], "hashes": []}
    mitre = map_findings_to_mitre(codes)
    pb = generate_playbook("url", codes, iocs, mitre)
    summary = url or (f"HTML Login Inspection ({page_title or 'Untitled'})")

    layers = build_five_layer_result(
        module="login_page",
        summary=summary,
        language="EN",
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores={"authority": 65 if score >= 50 else 0, "urgency": 30 if has_otp else 0},
        highlights=[],
        technical_indicators={
            "url": url or None,
            "page_title": page_title or None,
            "has_password_field": has_password,
            "has_otp_field": has_otp,
            "form_actions": form_actions[:5],
        },
        playbook_legacy=pb,
        has_technical_signal=True,
    )

    return {
        "url": url,
        "page_title": page_title,
        "has_password_field": has_password,
        "has_otp_field": has_otp,
        "form_actions": form_actions[:5],
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_bec(text: str, sender_domain: str = "", claimed_role: str = "CEO") -> dict[str, Any]:
    """Analyze Business Email Compromise (BEC) and invoice/IBAN change fraud."""
    pretext = analyze_pretext(text, channel="email")
    findings = list(pretext["findings"])
    codes = [f["code"] for f in findings]
    score = pretext["risk_score"]

    bec_patterns = [
        ("BEC_IBAN_CHANGE", r"\b(?:new\s+iban|updated\s+(?:bank\s+details|iban|beneficiary)|iban\s+change|смена\s+реквизитов|новый\s+iban|yeni\s+iban|bank\s+rekvizit)\b", "IBAN / Beneficiary Bank Change Request", 26),
        ("BEC_WIRE_URGENCY", r"\b(?:urgent\s+wire|same-day\s+transfer|process\s+invoice\s+today|срочный\s+перевод|t[əe]cili\s*[öo]d[əe]ni[şs])\b", "Payment-Pressure / Urgent Wire Trigger", 22),
        ("BEC_EXEC_PRETEXT", r"\b(?:in\s+a\s+meeting|board\s+meeting|confidential\s+acquisition|на\s+совещании|iclasdayam|dan[ıi][şs]a\s+bilmir[əe]m)\b", "Executive Unavailability Excuse", 20),
    ]
    for code, pat, title, pts in bec_patterns:
        if re.search(pat, text, re.IGNORECASE | re.UNICODE):
            codes.append("TACTIC_FINANCIAL")
            findings.append({
                "code": code,
                "category": "BEC_INVOICE_FRAUD",
                "severity": "HIGH",
                "title": title,
                "detail": f"Detected BEC financial manipulation cue: {title}.",
                "score_contribution": pts,
            })
            score += pts

    if sender_domain:
        bc = check_brand_impersonation(sender_domain, display_name=claimed_role)
        for m in bc.get("matches", []):
            codes.append("URL_TYPOSQUAT")
            findings.append({
                "code": "BEC_DOMAIN_SPOOF",
                "category": "IMPERSONATION",
                "severity": m["severity"],
                "title": f"Sender Domain Lookalike ({m['brand_name']})",
                "detail": m["detail"],
                "score_contribution": 30,
            })
            score += 30

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    iocs = {
        "urls": [],
        "domains": [sender_domain] if sender_domain else [],
        "ips": [],
        "hashes": [],
        **extract_sensitive_iocs(text),
    }
    mitre = map_findings_to_mitre(codes + ["TACTIC_AUTHORITY", "TACTIC_FINANCIAL"])
    pb = generate_playbook("bec", codes, iocs, mitre)
    summary = f"[BEC/{claimed_role}] {' '.join(text.split())[:100]}"

    layers = build_five_layer_result(
        module="bec",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores=pretext["principle_scores"],
        highlights=pretext["highlights"],
        technical_indicators={"claimed_role": claimed_role, "sender_domain": sender_domain or None},
        playbook_legacy=pb,
        has_technical_signal=bool(sender_domain),
    )

    return {
        "language": pretext["language"],
        "analyzed_text": text,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_scareware(text: str) -> dict[str, Any]:
    """Analyze tech-support scam / scareware pop-up messages."""
    pretext = analyze_pretext(text, channel="scareware")
    findings = list(pretext["findings"])
    codes = [f["code"] for f in findings]
    score = pretext["risk_score"]

    scare_patterns = [
        ("SCAREWARE_FAKE_AV", r"\b(?:windows\s+defender\s+alert|trojan\s+spyware\s+alert|pc\s+infected|ip\s+address\s+compromised|vir[üu]s\s+tap[ıi]ld[ıi]|компьютер\s+заблокирован|обнаружен\s+троян)\b", "Fake Antivirus / System Infection Alert", 32),
        ("SCAREWARE_SUPPORT_CALL", r"\b(?:call\s+microsoft\s+support|toll-?free|do\s+not\s+restart|позвоните\s+в\s+поддержку|texniki\s+dəstəyə\s+zəng)\b", "Tech-Support Callback Trap", 26),
        ("SCAREWARE_RAT_LURE", r"\b(?:anydesk|teamviewer|quick\s*assist|connect\s+technician|удаленный\s+помощник)\b", "Remote Support Session Request", 24),
    ]
    for code, pat, title, pts in scare_patterns:
        if re.search(pat, text, re.IGNORECASE | re.UNICODE):
            codes.append("TACTIC_FEAR")
            findings.append({
                "code": code,
                "category": "SCAREWARE",
                "severity": "CRITICAL" if pts >= 30 else "HIGH",
                "title": title,
                "detail": f"Scareware indicator matched: {title}.",
                "score_contribution": pts,
            })
            score += pts

    phones = sorted(set(PHONE_CALL_RE.findall(text)))
    if phones:
        score += 14
        findings.append({
            "code": "SCAREWARE_PHONE_NUMBER",
            "category": "SCAREWARE",
            "severity": "HIGH",
            "title": "Callback Phone Number Embedded in Alert",
            "detail": "Real OS security alerts never display toll-free support phone numbers.",
            "score_contribution": 14,
        })

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    iocs = {"urls": [], "domains": [], "ips": [], "hashes": [], "phones": phones}
    mitre = map_findings_to_mitre(codes + ["TACTIC_FEAR"])
    pb = generate_playbook("scareware", codes, iocs, mitre)
    summary = f"[SCAREWARE] {' '.join(text.split())[:105]}"

    layers = build_five_layer_result(
        module="scareware",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores={**pretext["principle_scores"], "fear": max(pretext["principle_scores"]["fear"], 75 if final_score >= 50 else 0)},
        highlights=pretext["highlights"],
        technical_indicators={"phones_detected": len(phones)},
        playbook_legacy=pb,
        has_technical_signal=bool(phones),
    )

    return {
        "language": pretext["language"],
        "analyzed_text": text,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_sextortion(text: str) -> dict[str, Any]:
    """Recognize sextortion / blackmail templates and return a calm defensive playbook."""
    pretext = analyze_pretext(text, channel="email")
    findings = list(pretext["findings"])
    codes = [f["code"] for f in findings]
    score = pretext["risk_score"]

    sext_patterns = [
        ("SEXTORTION_WEBCAM", r"\b(?:pegasus|trojan\s+on\s+your\s+device|recorded\s+you|webcam|split-screen\s+video|записал\s+вас\s+на\s+веб-?камеру|kameradan\s+qeyd)\b", "Fake Spyware / Webcam Recording Claim", 34),
        ("SEXTORTION_BLACKMAIL", r"\b(?:send\s+to\s+all\s+your\s+contacts|ruin\s+your\s+reputation|разошлю\s+всем\s+контактам|b[üu]t[üu]n\s*kontaktlar[ıi]n[ıi]za)\b", "Contact-Blast Extortion Threat", 30),
        ("SEXTORTION_CRYPTO", r"\b(?:bitcoin|btc\s+wallet|usdt|trc20|erc20|within\s+48\s+hours|bc1[a-z0-9]{20,}|1[A-HJ-NP-Za-km-z1-9]{25,34})\b", "Cryptocurrency Extortion Payment Demand", 28),
    ]
    for code, pat, title, pts in sext_patterns:
        if re.search(pat, text, re.IGNORECASE | re.UNICODE):
            codes.append("TACTIC_FEAR")
            findings.append({
                "code": code,
                "category": "SEXTORTION_BLACKMAIL",
                "severity": "CRITICAL",
                "title": title,
                "detail": f"Matched mass-extortion template pattern: {title}.",
                "score_contribution": pts,
            })
            score += pts

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    iocs = {"urls": [], "domains": [], "ips": [], "hashes": []}
    mitre = map_findings_to_mitre(codes + ["TACTIC_FEAR"])
    pb = generate_playbook("sextortion", codes, iocs, mitre)
    pb["human_verification"] = [
        {
            "priority": "P1",
            "action": "Stay Calm and Do Not Pay",
            "detail": "Sextortion blasts are automated spam sent to leaked email lists; attackers almost never possess real video.",
        },
        {
            "priority": "P2",
            "action": "Check Breached Passwords & Enable MFA",
            "detail": "If an old password was quoted in the email, rotate that password everywhere and enable MFA.",
        },
    ]

    summary = f"[SEXTORTION] {' '.join(text.split())[:105]}"
    layers = build_five_layer_result(
        module="sextortion",
        summary=summary,
        language=pretext["language"],
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores={**pretext["principle_scores"], "fear": max(pretext["principle_scores"]["fear"], 80 if final_score >= 50 else 0)},
        highlights=pretext["highlights"],
        technical_indicators={"calm_guidance_attached": True},
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "language": pretext["language"],
        "analyzed_text": text,
        "risk_score": final_score,
        "verdict": verdict,
        "highlights": pretext["highlights"],
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def analyze_mfa_fatigue(raw_log: str) -> dict[str, Any]:
    """Analyze CSV or JSON authentication logs for MFA push bursts, odd hours, and impossible travel."""
    records: list[dict[str, Any]] = []
    stripped = (raw_log or "").strip()
    if not stripped:
        raise ValueError("No MFA log data provided.")

    if stripped.startswith("[") or stripped.startswith("{"):
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            records = parsed.get("events", [parsed])
        elif isinstance(parsed, list):
            records = parsed
    else:
        reader = csv.DictReader(io.StringIO(stripped))
        records = [dict(row) for row in reader]

    if not records:
        raise ValueError("Could not parse any authentication events from log.")

    timestamps: list[datetime] = []
    countries: list[str] = []
    ips: list[str] = []
    denied_pushes = 0
    odd_hour_events = 0

    for ev in records:
        norm_ev = {str(k).strip().lower(): str(v).strip() for k, v in ev.items() if v is not None}
        ts_raw = norm_ev.get("timestamp") or norm_ev.get("time") or norm_ev.get("date") or ""
        status = (norm_ev.get("status") or norm_ev.get("result") or "").lower()
        country = norm_ev.get("country") or norm_ev.get("location") or ""
        ip = norm_ev.get("ip") or norm_ev.get("src_ip") or ""

        if status in {"denied", "rejected", "timeout", "failed", "push_denied"}:
            denied_pushes += 1
        if country and country not in countries:
            countries.append(country)
        if ip and ip not in ips:
            ips.append(ip)
        if ts_raw:
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                timestamps.append(dt)
                if 0 <= dt.hour <= 5:
                    odd_hour_events += 1
            except ValueError:
                pass

    timestamps.sort()
    burst_detected = False
    max_burst_count = 0
    for i in range(len(timestamps)):
        window_count = sum(1 for j in range(i, len(timestamps)) if (timestamps[j] - timestamps[i]).total_seconds() <= 600)
        max_burst_count = max(max_burst_count, window_count)
    if max_burst_count >= 5:
        burst_detected = True

    impossible_travel = len(countries) >= 2 and len(timestamps) >= 2 and (timestamps[-1] - timestamps[0]).total_seconds() <= 7200

    findings: list[dict[str, Any]] = []
    codes: list[str] = []
    score = 0

    if burst_detected or denied_pushes >= 5:
        pts = 45
        score += pts
        codes.append("TACTIC_URGENCY")
        findings.append({
            "code": "MFA_PUSH_BURST",
            "category": "MFA_FATIGUE",
            "severity": "CRITICAL",
            "title": f"MFA Push Bombing Burst ({max_burst_count} events / 10 min, {denied_pushes} denied)",
            "detail": "Rapid repeated MFA push notifications indicate automated credential-stuffing + MFA fatigue attack.",
            "score_contribution": pts,
        })

    if impossible_travel:
        pts = 32
        score += pts
        codes.append("TACTIC_CREDENTIAL")
        findings.append({
            "code": "MFA_IMPOSSIBLE_TRAVEL",
            "category": "ACCOUNT_TAKEOVER",
            "severity": "CRITICAL",
            "title": f"Impossible Travel Across Locations ({', '.join(countries[:4])})",
            "detail": "Authentication attempts originated from multiple distant regions within 2 hours.",
            "score_contribution": pts,
        })

    if odd_hour_events >= 2:
        pts = 18
        score += pts
        findings.append({
            "code": "MFA_ODD_HOURS",
            "category": "ANOMALOUS_TIMING",
            "severity": "HIGH",
            "title": f"Off-Hours Authentication Attempts ({odd_hour_events} events 00:00-05:59)",
            "detail": "Adversaries deliberately trigger MFA pushes during sleeping hours hoping for accidental approval.",
            "score_contribution": pts,
        })

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    iocs = {"urls": [], "domains": [], "ips": ips[:10], "hashes": []}
    mitre = map_findings_to_mitre(codes + (["TACTIC_CREDENTIAL"] if final_score >= 50 else []))
    pb = generate_playbook("mfa_fatigue", codes, iocs, mitre)
    pb["identity_mfa"] = [
        {
            "priority": "P1",
            "action": "Migrate from Push MFA to Number-Matching or FIDO2",
            "detail": "Disable simple 'Approve/Deny' push prompts; enforce FIDO2 passkeys or Entra/Okta number matching.",
        },
        {
            "priority": "P1",
            "action": "Rotate Compromised Primary Password",
            "detail": "MFA fatigue only starts after the attacker already holds the user's valid password.",
        },
    ]

    summary = f"[MFA LOG] {len(records)} events ({denied_pushes} denied, {len(countries)} countries)"
    layers = build_five_layer_result(
        module="mfa_fatigue",
        summary=summary,
        language="EN",
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre,
        principle_scores={"urgency": 80 if burst_detected else 0, "fear": 40 if odd_hour_events else 0},
        highlights=[],
        technical_indicators={
            "total_events": len(records),
            "denied_pushes": denied_pushes,
            "max_10min_burst": max_burst_count,
            "countries": countries,
            "odd_hour_events": odd_hour_events,
            "impossible_travel": impossible_travel,
        },
        playbook_legacy=pb,
        has_technical_signal=True,
    )

    return {
        "total_events": len(records),
        "denied_pushes": denied_pushes,
        "max_10min_burst": max_burst_count,
        "countries": countries,
        "odd_hour_events": odd_hour_events,
        "impossible_travel": impossible_travel,
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }


def evaluate_deepfake_protocol(
    scenario: str = "executive_video",
    observable_signs: list[str] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """
    Deepfake Voice/Video Verification Protocol.
    Honestly states limitations (no fake/unreliable AI detector claims) and enforces out-of-band checks.
    """
    signs = observable_signs or []
    pretext = analyze_pretext(notes, channel="deepfake") if notes.strip() else None

    sign_catalog = {
        "unusual_secrecy": ("Demands secrecy or urgent financial approval during live call", 25),
        "audio_sync_lag": ("Lip-sync lag, metallic vocoder artifacts, or unnatural cadence", 18),
        "refuses_callback": ("Refuses to hang up and verify via a known internal extension", 30),
        "static_lighting": ("Blurred jawline/glasses edges or unblinking/flat facial lighting", 15),
        "off_hours_request": ("Unexpected video/voice call outside normal working hours", 15),
    }

    findings: list[dict[str, Any]] = []
    score = pretext["risk_score"] if pretext else 0
    for s in signs:
        if s in sign_catalog:
            desc, pts = sign_catalog[s]
            score += pts
            findings.append({
                "code": "DEEPFAKE_OBSERVABLE_SIGN",
                "category": "DEEPFAKE_VERIFICATION",
                "severity": "HIGH" if pts >= 25 else "MEDIUM",
                "title": desc,
                "detail": "Observable human/call behavior indicator; corroborate via independent second-channel callback.",
                "score_contribution": pts,
            })

    if pretext:
        findings.extend(pretext["findings"])

    final_score = min(100, score)
    verdict = score_to_verdict(final_score)
    mitre = map_findings_to_mitre(["TACTIC_AUTHORITY", "TACTIC_CHANNEL_SECRECY"])
    pb = generate_playbook("deepfake", ["TACTIC_AUTHORITY", "TACTIC_CHANNEL_SECRECY"], {}, mitre)

    honest_limitation = (
        "LureLens does not claim automated acoustic or visual deepfake classification accuracy. "
        "Automated deepfake detectors exhibit high false-positive/false-negative variance across compression codecs. "
        "Always rely on cryptographic or out-of-band procedural verification."
    )

    challenge_questions = [
        "Confirm our pre-agreed team/family code word before discussing funds or credentials.",
        "What internal project milestone did we review in Tuesday's standup?",
        "I am hanging up and calling your official directory number / internal Slack video to confirm.",
    ]

    summary = f"[DEEPFAKE PROTOCOL] {scenario} ({len(signs)} observable signs)"
    layers = build_five_layer_result(
        module="deepfake",
        summary=summary,
        language=pretext["language"] if pretext else "EN",
        risk_score=final_score,
        verdict_label=verdict,
        findings=findings,
        iocs={"urls": [], "domains": [], "ips": [], "hashes": []},
        mitre_techniques=mitre,
        principle_scores=pretext["principle_scores"] if pretext else {"authority": 60 if signs else 0},
        highlights=pretext["highlights"] if pretext else [],
        technical_indicators={
            "scenario": scenario,
            "honest_limitation": honest_limitation,
            "challenge_questions": challenge_questions,
            "observable_checklist": list(sign_catalog.keys()),
        },
        playbook_legacy=pb,
        has_technical_signal=False,
    )

    return {
        "scenario": scenario,
        "honest_limitation": honest_limitation,
        "challenge_questions": challenge_questions,
        "sign_catalog": [{"id": k, "label": v[0]} for k, v in sign_catalog.items()],
        "risk_score": final_score,
        "verdict": verdict,
        "findings": findings,
        "mitre_techniques": mitre,
        "playbook": pb,
        "layers": layers,
    }
