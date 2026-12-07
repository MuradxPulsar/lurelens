"""PII masking utilities for stored cases and exports (IBAN, card numbers, phones, emails, FIN)."""

from __future__ import annotations

import copy
import re
from typing import Any

IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{4}[A-Z0-9\s]{8,26}[A-Z0-9]{2,4})\b")
CARD_RE = re.compile(r"\b(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})\b")
PHONE_INTL_RE = re.compile(r"(\+\d{1,3}[\s-]?\(?\d{2,3}\)?[\s-]?\d{2,3}[\s-]?\d{2}[\s-]?\d{2}\b|\+\d{9,15}\b)")
PHONE_AZ_LOCAL_RE = re.compile(r"\b(0(?:10|50|51|55|70|77|99|12))[\s-]?(\d{3})[\s-]?(\d{2})[\s-]?(\d{2})\b")
FIN_RE = re.compile(r"\b(FIN|FİN|ŞV|PASSPORT)[\s:#-]+([A-Z0-9]{6,10})\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def _mask_iban(match: re.Match[str]) -> str:
    compact = re.sub(r"\s+", "", match.group(1))
    if len(compact) < 12:
        return match.group(0)
    return f"{compact[:4]} {'*' * max(4, len(compact) - 8)} {compact[-4:]}"


def _mask_card(match: re.Match[str]) -> str:
    return f"{match.group(1)} **** **** {match.group(4)}"


def _mask_intl_phone(match: re.Match[str]) -> str:
    digits = re.sub(r"[^\d+]", "", match.group(0))
    if len(digits) < 8:
        return match.group(0)
    return f"{digits[:5]}****{digits[-2:]}"


def _mask_az_phone(match: re.Match[str]) -> str:
    return f"{match.group(1)} *** ** {match.group(4)}"


def _mask_fin(match: re.Match[str]) -> str:
    val = match.group(2)
    masked = f"{val[:2]}{'*' * max(2, len(val) - 3)}{val[-1:]}" if len(val) >= 4 else "****"
    return f"{match.group(1)}: {masked}"


def _mask_email(match: re.Match[str]) -> str:
    local, domain = match.group(1), match.group(2)
    masked_local = f"{local[0]}***" if len(local) > 1 else "***"
    return f"{masked_local}@{domain}"


def mask_sensitive_text(text: str, mask_emails: bool = False) -> str:
    """Mask IBANs, card numbers, phone numbers, FIN codes, and optionally email local parts."""
    if not text:
        return text
    out = IBAN_RE.sub(_mask_iban, text)
    out = CARD_RE.sub(_mask_card, out)
    out = PHONE_INTL_RE.sub(_mask_intl_phone, out)
    out = PHONE_AZ_LOCAL_RE.sub(_mask_az_phone, out)
    out = FIN_RE.sub(_mask_fin, out)
    if mask_emails:
        out = EMAIL_RE.sub(_mask_email, out)
    return out


def extract_sensitive_iocs(text: str) -> dict[str, list[str]]:
    """Extract masked-safe phone and IBAN indicators before storage."""
    ibans = sorted({_mask_iban(m) for m in IBAN_RE.finditer(text or "")})
    phones = sorted(
        {_mask_intl_phone(m) for m in PHONE_INTL_RE.finditer(text or "")}
        | {_mask_az_phone(m) for m in PHONE_AZ_LOCAL_RE.finditer(text or "")}
    )
    return {"ibans": ibans, "phones": phones}


def mask_object_pii(obj: Any, mask_emails: bool = True) -> Any:
    """Recursively mask PII strings inside a JSON-serializable dict/list for safe persistence/export."""
    if isinstance(obj, str):
        return mask_sensitive_text(obj, mask_emails=mask_emails)
    if isinstance(obj, list):
        return [mask_object_pii(item, mask_emails=mask_emails) for item in obj]
    if isinstance(obj, dict):
        masked: dict[str, Any] = {}
        for k, v in obj.items():
            # Preserve exact URLs, domains, hashes, and MITRE IDs uncorrupted
            if k in {"url", "urls", "domain", "domains", "hostname", "decoded_hostname", "registrable_domain", "sha256", "md5", "integrity_sha256", "mitre_ids", "id", "case_id", "scan_id"}:
                masked[k] = copy.deepcopy(v)
            elif k in {"matched_text", "analyzed_text"} and isinstance(v, str):
                # Keep length/offsets intact for highlights by masking in-place only when safe or masking summary
                masked[k] = mask_sensitive_text(v, mask_emails=False)
            else:
                masked[k] = mask_object_pii(v, mask_emails=mask_emails)
        return masked
    return obj
