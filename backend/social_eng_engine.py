"""Trilingual (Azerbaijani + Russian + English) Social Engineering & Cialdini Manipulation Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from mitre_mapper import generate_playbook, map_findings_to_mitre
from privacy import extract_sensitive_iocs
from schema_builder import ALL_PRINCIPLE_KEYS, build_five_layer_result


@dataclass(frozen=True)
class TacticPattern:
    pattern: str
    weight: int
    reason: str
    lang: str  # "AZ" | "RU" | "EN"
    principles: tuple[str, ...]


TACTIC_METADATA: dict[str, dict[str, str]] = {
    "urgency_scarcity": {
        "label": "Artificial Urgency & Scarcity",
        "mitre_code": "TACTIC_URGENCY",
        "color": "#F59E0B",
        "description": "Compresses decision time and creates artificial scarcity to bypass verification.",
    },
    "authority_impersonation": {
        "label": "Authority & Institutional Impersonation",
        "mitre_code": "TACTIC_AUTHORITY",
        "color": "#38BDF8",
        "description": "Claims trusted banking, government, IT, or executive authority.",
    },
    "fear_coercion": {
        "label": "Fear, Coercion & Penalty Threats",
        "mitre_code": "TACTIC_FEAR",
        "color": "#EF4444",
        "description": "Threatens account suspension, legal penalties, or unauthorized loss.",
    },
    "financial_lure": {
        "label": "Financial, Reward & Reciprocity Lures",
        "mitre_code": "TACTIC_FINANCIAL",
        "color": "#F59E0B",
        "description": "Exploits wire transfers, refunds, prizes, or reciprocity/social-proof hooks.",
    },
    "credential_harvesting": {
        "label": "Credential, OTP & Sensitive Data Harvesting",
        "mitre_code": "TACTIC_CREDENTIAL",
        "color": "#EF4444",
        "description": "Solicits passwords, SMS OTPs, CVV/PINs, or ASAN Imza confirmation.",
    },
    "channel_secrecy": {
        "label": "Channel-Switching, Secrecy & Commitment Pretexting",
        "mitre_code": "TACTIC_CHANNEL_SECRECY",
        "color": "#A855F7",
        "description": "Uses liking, commitment, or secrecy to isolate the target off-channel.",
    },
}

TACTIC_PATTERNS: dict[str, list[TacticPattern]] = {
    "urgency_scarcity": [
        # AZ
        TacticPattern(r"\b(?:24|12|48|2|1)\s*saat\s*[əe]rzind[əe]\b", 18, "Artificial time deadline in Azerbaijani.", "AZ", ("urgency", "scarcity")),
        TacticPattern(r"\bt[əe]cili\s*(?:olaraq|t[əe]sdiq|m[üu]daxil[əe]|yenil[əe]m[əe]|bildiri[şs]|[öo]d[əe]ni[şs])?\b", 15, "Urgency framing ('təcili') in Azerbaijani.", "AZ", ("urgency",)),
        TacticPattern(r"\bd[əe]rhal\b(?:\s+(?:t[əe]sdiql[əe]yin|ke[çc]id\s+edin|yenil[əe]yin|cavab\s+verin))?", 15, "Immediate-action demand ('dərhal').", "AZ", ("urgency",)),
        TacticPattern(r"\bson\s*(?:x[əe]b[əe]rdarl[ıi]q|m[üu]dd[əe]t|tarix|şans|24\s*saat)\b", 18, "Last-chance / scarcity warning ('son xəbərdarlıq/müddət').", "AZ", ("urgency", "scarcity")),
        TacticPattern(r"\bm[əe]hdud\s*(?:sayda|vaxt|t[əe]klif)\b", 14, "Scarcity trigger ('məhdud sayda/vaxt').", "AZ", ("scarcity",)),
        # RU
        TacticPattern(r"\b(?:в\s+течение\s+(?:24|12|48|2)\s*час(?:ов|а)|срочно|немедленно|незамедлительно)\b", 17, "Urgency time pressure in Russian ('срочно / в течение 24 часов').", "RU", ("urgency",)),
        TacticPattern(r"\b(?:последнее\s+предупреждение|срок\s+истекает|ограниченное\s+предложение|осталось\s+мало)\b", 17, "Scarcity / expiration pressure in Russian.", "RU", ("urgency", "scarcity")),
        # EN
        TacticPattern(r"\bimmediate\s+action\s+required\b", 18, "Classic phishing urgency phrase ('immediate action required').", "EN", ("urgency",)),
        TacticPattern(r"\bwithin\s+(?:24|12|48|2|1)\s+hours?\b", 16, "Tight compliance deadline.", "EN", ("urgency", "scarcity")),
        TacticPattern(r"\b(?:urgent|urgently|immediately|right\s+away|asap|before\s+(?:close\s+of\s+business|eod|today|slot\s+expires?))\b", 15, "Time-compression urgency cue.", "EN", ("urgency",)),
        TacticPattern(r"\b(?:final\s+(?:warning|notice|reminder)|expires?\s+(?:shortly|today|soon)|limited\s+(?:time|slots?|spots?))\b", 17, "Expiration or scarcity trigger.", "EN", ("urgency", "scarcity")),
    ],
    "authority_impersonation": [
        # AZ
        TacticPattern(
            r"\b(?:kapital\s*bank|birbank|abb\s*bank|pasha\s*bank|pa[şs]a\s*bank|leobank|azerpo[çc]t|az[əe]rpo[çc]t|asan\s*imza|e-gov|mygov|d[öo]vl[əe]t\s*vergi\s*xidm[əe]ti|dgk|d[öo]vl[əe]t\s*g[öo]mr[üu]k)\b",
            18,
            "References high-trust Azerbaijani financial or government institution.",
            "AZ",
            ("authority",),
        ),
        TacticPattern(
            r"\b(?:t[əe]hl[üu]k[əe]sizlik\s*(?:xidm[əe]ti|departamenti|[şs][öo]b[əe]si|m[əe]rk[əe]zi)|m[üu][şs]t[əe]ri\s*xidm[əe]ti|r[əe]hb[əe]rlik)\b",
            16,
            "Claims official security department or leadership authority.",
            "AZ",
            ("authority",),
        ),
        # RU
        TacticPattern(
            r"\b(?:служба\s+безопасности|центральный\s+банк|налоговая\s+служба|таможня|техническая\s+поддержка|генеральный\s+директор|руководитель|отдел\s+кадров)\b",
            17,
            "Claims banking, regulatory, IT, or executive authority in Russian.",
            "RU",
            ("authority",),
        ),
        # EN
        TacticPattern(
            r"\b(?:chief\s+executive|ceo|cfo|managing\s+director|board\s+of\s+directors|it\s+(?:helpdesk|admin|security\s+team)|security\s+operations)\b",
            16,
            "Claims executive leadership or IT administrative authority.",
            "EN",
            ("authority",),
        ),
        TacticPattern(
            r"\b(?:microsoft\s*(?:365|account|security)|google\s*workspace|paypal\s*security|tax\s*authority|customs\s*clearance|compliance\s*department)\b",
            16,
            "Impersonates major service provider, customs, or compliance authority.",
            "EN",
            ("authority",),
        ),
    ],
    "fear_coercion": [
        # AZ
        TacticPattern(r"\b(?:bloklanacaq|bloklanmas[ıi]|bloklanman[ıi]n|m[əe]hdudla[şs]d[ıi]r[ıi]lacaq|dondurulacaq|l[əe][ğg]v\s*(?:edil[əe]c[əe]k|olunacaq))\b", 20, "Coercive account freeze/suspension threat in AZ.", "AZ", ("fear",)),
        TacticPattern(r"\b(?:[şs][üu]bh[əe]li\s*(?:giri[şs]|[əe]m[əe]liyyat|aktivlik)|icaz[əe]siz\s*(?:giri[şs]|daxil\s*olma))\b", 18, "Fear trigger claiming suspicious login or unauthorized transaction.", "AZ", ("fear",)),
        TacticPattern(r"\b(?:c[əe]rim[əe]|m[əe]hk[əe]m[əe]|h[üu]quqi\s*m[əe]suliyy[əe]t|cinay[əe]t\s*i[şs]i)\b", 20, "Legal penalty or prosecution coercion in AZ.", "AZ", ("fear",)),
        # RU
        TacticPattern(r"\b(?:заблокирован[ао]?|приостановлен[ао]?|заморожен[ао]?|подозрительный\s+вход|несанкционированный\s+доступ)\b", 20, "Account freeze or suspicious access fear trigger in Russian.", "RU", ("fear",)),
        TacticPattern(r"\b(?:штраф|уголовн(?:ая|ой)\s+ответственност|судебный\s+иск|утечка\s+данных|компрометация)\b", 19, "Legal penalty or breach coercion in Russian.", "RU", ("fear",)),
        # EN
        TacticPattern(r"\b(?:account\s+(?:will\s+be\s+)?(?:suspended|locked|terminated|deactivated|frozen)|account\s+deactivation|permanently\s+closed)\b", 20, "Coercive account suspension threat.", "EN", ("fear",)),
        TacticPattern(r"\b(?:unauthorized\s+(?:access|login|sign-in|transaction)|suspicious\s+(?:activity|sign-in|login)(?:\s+detected)?|security\s+breach|compromised\s+device)\b", 18, "Panic-inducing unauthorized activity claim.", "EN", ("fear",)),
        TacticPattern(r"\b(?:legal\s+action|audit\s+penalty|regulatory\s+fine|compliance\s+violation)\b", 18, "Regulatory or legal coercion threat.", "EN", ("fear",)),
    ],
    "financial_lure": [
        # AZ
        TacticPattern(r"\b(?:pul\s*(?:k[öo][çc][üu]rm[əe]si|m[üu]kafat[ıi]|geri\s*qaytar[ıi]lmas[ıi])|kompensasiya|vergi\s*geri\s*[öo]d[əe]m[əe]si|qazand[ıi]n[ıi]z|udduz|h[əe]diyy[əe])\b", 18, "Financial reward, gift, or refund lure in AZ.", "AZ", ("reward", "reciprocity", "curiosity")),
        TacticPattern(r"\b(?:t[əe]cili\s*[öo]d[əe]ni[şs]|faktura|hesab-faktura|[öo]d[əe]ni[şs]\s*tap[şs][ıi]r[ıi][ğg][ıi]|g[öo]mr[üu]k\s*r[üu]sumu)\b", 16, "Urgent invoice, customs fee, or payment pretext in AZ.", "AZ", ("reward", "urgency")),
        TacticPattern(r"\b(?:h[əe]r\s*k[əe]s\s*qazanc|minl[əe]rl[əe]\s*istifad[əe][çc]i|garantili\s*g[əe]lir|kripto\s*investisiya)\b", 17, "Social proof / guaranteed investment lure in AZ.", "AZ", ("social_proof", "reward")),
        # RU
        TacticPattern(r"\b(?:денежный\s+перевод|компенсация|возврат\s+налога|выигрыш|подарок|бесплатн(?:о|ый\s+бонус)|оплата\s+пошлины)\b", 18, "Financial reward, refund, or customs fee lure in Russian.", "RU", ("reward", "reciprocity")),
        TacticPattern(r"\b(?:срочный\s+сч[её]т|смена\s+реквизитов|новый\s+iban|оплатите\s+инвойс|гарантированный\s+доход|высокий\s+доход|торговая\s+платформа)\b", 19, "BEC payment redirection or guaranteed profit lure in Russian.", "RU", ("reward", "social_proof")),
        # EN
        TacticPattern(r"\b(?:wire\s+transfer|urgent\s+(?:payment|invoice|remittance)|bank\s+details\s+updated|iban\s+change|vendor\s+payment)\b", 20, "BEC wire transfer or IBAN change lure.", "EN", ("reward", "urgency")),
        TacticPattern(r"\b(?:tax\s+refund|unclaimed\s+(?:funds|reward|prize)|cashback\s+bonus|compensation\s+claim|guaranteed\s+returns?)\b", 18, "Financial payout, refund, or investment bait.", "EN", ("reward", "curiosity")),
        TacticPattern(r"\b(?:free\s+gift|complimentary\s+voucher|thousands\s+of\s+(?:users|members)\s+already|everyone\s+else\s+has\s+completed)\b", 15, "Reciprocity or social-proof compliance nudge.", "EN", ("reciprocity", "social_proof")),
    ],
    "credential_harvesting": [
        # AZ
        TacticPattern(r"\b(?:sms\s*(?:kod\w*|t[əe]sdiq)|otp\s*kod\w*|bird[əe]f[əe]lik\s*(?:sms\s*)?(?:kod\w*|[şs]ifr[əe]\w*)|t[əe]sdiq\s*kod\w*)\b", 22, "Solicits SMS/OTP verification code in AZ.", "AZ", ("urgency", "fear")),
        TacticPattern(r"\b(?:cvv|cvc|kart\s*(?:m[əe]lumatlar[ıi]|n[öo]mr[əe]si|pin|kodu)|pin\s*kod|fin\s*kod)\b", 22, "Solicits card CVV/PIN or FIN code in AZ.", "AZ", ("fear",)),
        TacticPattern(r"\b(?:[şs]ifr[əe]ni(?:zi)?\s*(?:yenil[əe]yin|daxil\s*edin|t[əe]sdiql[əe]yin)|hesab[ıi]n[ıi]z[ıi]\s*t[əe]sdiql[əe]yin|asan\s*imza\s*t[əe]sdiqi)\b", 20, "Prompts password entry or ASAN Imza confirmation.", "AZ", ("authority", "urgency")),
        # RU
        TacticPattern(r"\b(?:код\s+из\s+смс|одноразовый\s+пароль|смс-код|подтвердите\s+(?:аккаунт|личность|вход)|введите\s+(?:пароль|cvv|пин))\b", 22, "Solicits SMS OTP, CVV, or credentials in Russian.", "RU", ("urgency", "authority")),
        # EN
        TacticPattern(r"\b(?:verify\s+your\s+(?:account|identity|password|credentials)|reset\s+your\s+password|confirm\s+your\s+(?:login|mfa|otp))\b", 20, "Direct credential harvesting call-to-action.", "EN", ("authority", "urgency")),
        TacticPattern(r"\b(?:one-time\s+(?:passcode|password|code)|(?:otp|mfa)\s+code|cvv|card\s+number|pin\s+code|enter\s+your\s+credentials)\b", 22, "Explicitly requests OTP, MFA, CVV, PIN, or credentials.", "EN", ("urgency", "fear")),
        TacticPattern(r"\b(?:see\s+who\s+viewed|leaked\s+photo|private\s+document\s+shared\s+with\s+you)\b", 15, "Curiosity-driven click/credential lure.", "EN", ("curiosity",)),
    ],
    "channel_secrecy": [
        # AZ
        TacticPattern(r"\b(?:he[çc]\s*kim[əe]\s*(?:dem[əe]yin|bildirm[əe]yin)|m[əe]xfi\s*saxlay[ıi]n|gizli\s*saxlay[ıi]n)\b", 22, "Secrecy instruction in AZ.", "AZ", ("commitment", "liking")),
        TacticPattern(r"\b(?:yaln[ıi]z\s*(?:whatsapp|telegram|bu\s*n[öo]mr[əe])(?:\s*[üu]z[əe]rind[əe]n|\s*il[əe])?\s*(?:yaz[ıi]n|cavab\s*verin|[əe]laq[əe]\s*saxlay[ıi]n))\b", 22, "Forces off-channel WhatsApp/Telegram contact.", "AZ", ("commitment",)),
        TacticPattern(r"\b(?:d[üu]z[üu]n[üu]\s*des[əe]m|s[əe]n[əe]\s*g[üu]v[əe]nir[əe]m|arada\s*qals[ıi]n|[əe]vv[əe]lki\s*raz[ıi]la[şs]mam[ıi]za\s*g[öo]r[əe])\b", 16, "Liking / commitment rapport trigger in AZ.", "AZ", ("liking", "commitment")),
        # RU
        TacticPattern(r"\b(?:никому\s+не\s+говорите|держите\s+в\s+секрете|строго\s+конфиденциально|(?:ответьте\s+только\s+в|перейдем\s+в)\s+(?:whatsapp|telegram|телеграм))\b", 22, "Secrecy or off-channel switching in Russian.", "RU", ("commitment", "liking")),
        TacticPattern(r"\b(?:я\s+вам\s+доверяю|как\s+мы\s+договаривались|по\s+дружески|буду\s+очень\s+благодарен)\b", 15, "Liking, commitment, or reciprocity appeal in Russian.", "RU", ("liking", "commitment", "reciprocity")),
        # EN
        TacticPattern(r"\b(?:do\s+not\s+(?:tell|inform|share\s+with)\s+anyone|keep\s+(?:this|it)\s+(?:strictly\s+)?confidential|between\s+us\s+only|confidential\s+(?:acquisition|matter))\b", 22, "Secrecy pretext isolating target from verification.", "EN", ("commitment", "liking")),
        TacticPattern(r"\b(?:reply\s+(?:only\s+)?(?:on|via)\s+(?:whatsapp|telegram|signal|personal\s+email)|text\s+me\s+on\s+whatsapp|i\s+am\s+in\s+a\s+meeting\s+(?:and\s+)?can'?t\s+talk)\b", 22, "Channel-switching pretext avoiding monitored corporate phone/email.", "EN", ("commitment",)),
        TacticPattern(r"\b(?:i\s+trust\s+you\s+personally|as\s+we\s+agreed\s+earlier|returning\s+the\s+favor|quick\s+favor\s+for\s+me)\b", 15, "Liking / commitment / reciprocity compliance hook.", "EN", ("liking", "commitment", "reciprocity")),
    ],
}

AZ_MARKERS_RE = re.compile(
    r"[əƏıİğĞşŞçÇöÖüÜ]|\b(?:salam|h[əe]rm[əe]tli|t[əe]cili|d[əe]rhal|hesab|kart|bloklanacaq|[əe]rzind[əe]|t[əe]sdiq|z[əe]hm[əe]t|m[üu][şs]t[əe]ri)\b",
    re.IGNORECASE,
)
RU_MARKERS_RE = re.compile(r"[а-яА-ЯёЁ]{3,}")
EN_MARKERS_RE = re.compile(
    r"\b(?:the|your|account|urgent|please|verify|transfer|confidential|wire|security|suspended|click|password|hello|team)\b",
    re.IGNORECASE,
)

# Weak supporting AI-written phishing stylistic signal (never sole verdict; max +6)
AI_PHISH_CLICHE_RE = re.compile(
    r"\b(?:kindly\s+be\s+advised|rest\s+assured|we\s+regret\s+to\s+inform\s+you|"
    r"thank\s+you\s+for\s+your\s+prompt\s+attention\s+to\s+this\s+matter|"
    r"elevated\s+security\s+posture|unforeseen\s+discrepancies)\b",
    re.IGNORECASE,
)


def detect_language(text: str) -> str:
    az_hits = len(AZ_MARKERS_RE.findall(text))
    ru_hits = len(RU_MARKERS_RE.findall(text))
    en_hits = len(EN_MARKERS_RE.findall(text))
    langs = []
    if az_hits >= 1:
        langs.append(("AZ", az_hits))
    if ru_hits >= 2:
        langs.append(("RU", ru_hits))
    if en_hits >= 2:
        langs.append(("EN", en_hits))
    if not langs:
        return "EN" if any(c.isascii() and c.isalpha() for c in text) else "UNKNOWN"
    langs.sort(key=lambda x: -x[1])
    if len(langs) >= 2 and langs[1][1] >= max(2, langs[0][1] * 0.45):
        return f"MIXED ({langs[0][0]}/{langs[1][0]})"
    return langs[0][0]


def score_to_verdict(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH RISK"
    if score >= 25:
        return "SUSPICIOUS"
    return "CLEAN"


def analyze_pretext(text: str, channel: str = "email") -> dict[str, Any]:
    """
    Analyze AZ/RU/EN text across 6 behavioral tactics + 10 Cialdini/emotional principles.
    Returns both top-level legacy fields and the unified 5-layer `layers` payload.
    """
    source_text = text or ""
    if not source_text.strip():
        empty_principles = {k: 0 for k in ALL_PRINCIPLE_KEYS}
        pb = generate_playbook("pretext", [], {})
        layers = build_five_layer_result(
            module="pretext",
            summary="",
            language="UNKNOWN",
            risk_score=0,
            verdict_label="CLEAN",
            findings=[],
            iocs={"urls": [], "domains": [], "ips": [], "hashes": [], "ibans": [], "phones": []},
            mitre_techniques=[],
            principle_scores=empty_principles,
            highlights=[],
            technical_indicators={"channel": channel, "ai_phishing_weak_signal": False},
            playbook_legacy=pb,
            has_technical_signal=False,
        )
        return {
            "channel": channel,
            "language": "UNKNOWN",
            "analyzed_text": "",
            "risk_score": 0,
            "verdict": "CLEAN",
            "tactics_detected": [],
            "tactic_scores": {k: 0 for k in TACTIC_METADATA},
            "principle_scores": empty_principles,
            "highlights": [],
            "findings": [],
            "iocs": {"urls": [], "domains": [], "ips": [], "hashes": [], "ibans": [], "phones": []},
            "mitre_techniques": [],
            "playbook": pb,
            "layers": layers,
        }

    raw_matches: list[dict[str, Any]] = []
    for tactic_key, patterns in TACTIC_PATTERNS.items():
        meta = TACTIC_METADATA[tactic_key]
        for pat in patterns:
            for m in re.finditer(pat.pattern, source_text, flags=re.IGNORECASE | re.UNICODE):
                raw_matches.append({
                    "start": m.start(),
                    "end": m.end(),
                    "matched_text": source_text[m.start():m.end()],
                    "tactic": tactic_key,
                    "tactic_label": meta["label"],
                    "color": meta["color"],
                    "weight": pat.weight,
                    "lang": pat.lang,
                    "principles": list(pat.principles),
                    "reason": pat.reason,
                })

    raw_matches.sort(key=lambda x: (-x["weight"], -(x["end"] - x["start"]), x["start"]))
    selected_spans: list[dict[str, Any]] = []
    for cand in raw_matches:
        overlaps = any(not (cand["end"] <= s["start"] or cand["start"] >= s["end"]) for s in selected_spans)
        if not overlaps:
            selected_spans.append(cand)
    selected_spans.sort(key=lambda x: x["start"])

    tactic_scores: dict[str, int] = {k: 0 for k in TACTIC_METADATA}
    tactic_hits: dict[str, list[dict[str, Any]]] = {k: [] for k in TACTIC_METADATA}
    principle_scores: dict[str, int] = {k: 0 for k in ALL_PRINCIPLE_KEYS}

    for span in selected_spans:
        tk = span["tactic"]
        tactic_hits[tk].append(span)
        for p in span.get("principles", []):
            if p in principle_scores:
                principle_scores[p] = min(100, principle_scores[p] + span["weight"] * 3)

    for tk, hits in tactic_hits.items():
        if not hits:
            continue
        sorted_hits = sorted(hits, key=lambda h: -h["weight"])
        t_score = sorted_hits[0]["weight"] + sum(max(4, h["weight"] // 3) for h in sorted_hits[1:3])
        tactic_scores[tk] = min(35, t_score)

    active_tactics = [tk for tk, sc in tactic_scores.items() if sc > 0]
    base_sum = sum(tactic_scores.values())

    synergy_bonus = 0
    if len(active_tactics) == 2:
        synergy_bonus = 10
    elif len(active_tactics) == 3:
        synergy_bonus = 20
    elif len(active_tactics) >= 4:
        synergy_bonus = 30

    channel_bonus = 5 if (channel in {"sms", "whatsapp", "telegram", "dm"} and len(active_tactics) >= 2) else 0

    # Weak supporting AI-written phishing signal (only activates if other manipulation signals exist, max +6)
    ai_hits = AI_PHISH_CLICHE_RE.findall(source_text)
    ai_weak_signal = len(ai_hits) >= 2
    ai_bonus = 6 if (ai_weak_signal and active_tactics) else 0

    risk_score = min(100, base_sum + synergy_bonus + channel_bonus + ai_bonus)
    verdict = score_to_verdict(risk_score)
    language = detect_language(source_text)

    findings: list[dict[str, Any]] = []
    finding_codes: list[str] = []
    for tk in active_tactics:
        meta = TACTIC_METADATA[tk]
        finding_codes.append(meta["mitre_code"])
        phrases = [h["matched_text"] for h in tactic_hits[tk][:4]]
        findings.append({
            "code": meta["mitre_code"],
            "category": "SOCIAL_ENGINEERING",
            "severity": "CRITICAL" if tactic_scores[tk] >= 22 else ("HIGH" if tactic_scores[tk] >= 16 else "MEDIUM"),
            "title": meta["label"],
            "detail": f"{meta['description']} Matched indicators: {', '.join(repr(p) for p in phrases)}.",
            "score_contribution": tactic_scores[tk],
        })

    if ai_weak_signal:
        findings.append({
            "code": "AI_STYLE_WEAK_SIGNAL",
            "category": "LINGUISTIC_STYLE",
            "severity": "LOW",
            "title": "Synthetic Phishing Template Phrasing (Weak Supporting Signal)",
            "detail": (
                f"Detected {len(ai_hits)} over-formal template phrases ({', '.join(ai_hits[:3])}). "
                "Treated strictly as weak supporting context, never as a standalone verdict."
            ),
            "score_contribution": ai_bonus,
        })

    if channel in {"sms", "whatsapp", "telegram", "dm"} and active_tactics:
        finding_codes.append("TACTIC_CHANNEL_SECRECY")

    sensitive_iocs = extract_sensitive_iocs(source_text)
    iocs = {
        "urls": [],
        "domains": [],
        "ips": [],
        "hashes": [],
        "ibans": sensitive_iocs["ibans"],
        "phones": sensitive_iocs["phones"],
    }

    mitre_techniques = map_findings_to_mitre(finding_codes)
    playbook = generate_playbook("pretext", finding_codes, iocs, mitre_techniques)
    summary = " ".join(source_text.strip().split())[:140]

    layers = build_five_layer_result(
        module="pretext",
        summary=summary,
        language=language,
        risk_score=risk_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre_techniques,
        principle_scores=principle_scores,
        highlights=selected_spans,
        technical_indicators={
            "channel": channel,
            "ai_phishing_weak_signal": ai_weak_signal,
            "tactics_count": len(active_tactics),
        },
        playbook_legacy=playbook,
        has_technical_signal=False,
    )

    return {
        "channel": channel,
        "language": language,
        "analyzed_text": source_text,
        "risk_score": risk_score,
        "verdict": verdict,
        "tactics_detected": [
            {
                "id": tk,
                "label": TACTIC_METADATA[tk]["label"],
                "score": tactic_scores[tk],
                "hit_count": len(tactic_hits[tk]),
                "color": TACTIC_METADATA[tk]["color"],
            }
            for tk in active_tactics
        ],
        "tactic_scores": tactic_scores,
        "principle_scores": layers["manipulation_map"]["principles"],
        "highlights": selected_spans,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre_techniques,
        "playbook": playbook,
        "layers": layers,
    }
