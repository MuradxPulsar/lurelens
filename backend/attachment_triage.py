"""Static Attachment Triage Engine (SHA-256, double extensions, magic bytes, HTML smuggling, safe ZIP inspection)."""

from __future__ import annotations

import hashlib
import io
import os
import re
import zipfile
from typing import Any

from mitre_mapper import generate_playbook, map_findings_to_mitre
from schema_builder import build_five_layer_result

MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024  # 25 MB safety limit

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".iso",
    ".img", ".vhd", ".vhdx", ".msi", ".msp", ".jar", ".chm", ".cpl", ".reg",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam"}

DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".csv", ".rtf",
}

MAGIC_SIGNATURES: list[tuple[bytes, int, str, set[str]]] = [
    (b"MZ", 0, "Windows PE Executable (MZ)", {".exe", ".dll", ".scr", ".cpl", ".sys", ".ocx"}),
    (b"\x7fELF", 0, "Linux ELF Binary", {"", ".elf", ".so", ".bin"}),
    (b"%PDF-", 0, "PDF Document", {".pdf"}),
    (b"PK\x03\x04", 0, "ZIP / OOXML Archive", {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk", ".odt"}),
    (b"PK\x05\x06", 0, "ZIP Archive (Empty)", {".zip"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Microsoft OLE2 Compound Document", {".doc", ".xls", ".ppt", ".msg", ".msi"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "Windows Shortcut (LNK)", {".lnk"}),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", {".png"}),
    (b"\xff\xd8\xff", 0, "JPEG Image", {".jpg", ".jpeg"}),
    (b"GIF87a", 0, "GIF Image", {".gif"}),
    (b"GIF89a", 0, "GIF Image", {".gif"}),
    (b"Rar!\x1a\x07", 0, "RAR Archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip Archive", {".7z"}),
]

HTML_SMUGGLING_PATTERNS = [
    (r"\bnew\s+Blob\s*\(", "Constructs binary Blob payload in browser memory"),
    (r"\bURL\.createObjectURL\s*\(", "Synthesizes client-side download URL from memory Blob"),
    (r"\batob\s*\(", "Decodes Base64-embedded binary payload via atob()"),
    (r"\bmsSaveOrOpenBlob\b", "Triggers legacy IE/Edge Blob download API"),
    (r"data:application/(?:octet-stream|x-msdownload|zip|x-iso9660);base64,", "Embedded Base64 binary Data URI"),
    (r"download\s*=\s*['\"][^'\"]+\.(?:exe|zip|iso|lnk|vbs|js|hta)['\"]", "Auto-download attribute targeting executable/container"),
]


def _detect_magic(content: bytes) -> tuple[str, set[str] | None]:
    for sig, offset, label, expected_exts in MAGIC_SIGNATURES:
        if len(content) >= offset + len(sig) and content[offset : offset + len(sig)] == sig:
            return label, expected_exts
    # ISO9660 CD001 signature at offset 32769
    if len(content) >= 32774 and content[32769:32774] == b"CD001":
        return "ISO-9660 Disk Image", {".iso"}

    head = content[:2048].lstrip()
    head_lower = head.lower()
    if head_lower.startswith(b"<!doctype html") or head_lower.startswith(b"<html") or b"<script" in head_lower:
        return "HTML / Script Document", {".html", ".htm", ".svg", ".xhtml", ".hta"}
    if head_lower.startswith(b"<svg") or b"<svg" in head_lower[:256]:
        return "SVG Vector Graphic", {".svg"}
    if head_lower.startswith(b"<?xml"):
        return "XML Document", {".xml", ".svg", ".xsd", ".xsl"}

    # Check if mostly ASCII/UTF-8 text
    sample = content[:4096]
    if sample and all((32 <= b <= 126) or b in (9, 10, 13) or b >= 128 for b in sample):
        return "Plain Text / Script", None

    return "Unknown Binary Data", None


def _inspect_zip_in_memory(content: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {
        "is_valid_zip": False,
        "entry_count": 0,
        "entries": [],
        "dangerous_entries": [],
        "encrypted_entries": [],
        "traversal_entries": [],
        "error": None,
    }
    try:
        with zipfile.ZipFile(io.BytesIO(content), mode="r") as zf:
            info["is_valid_zip"] = True
            infos = zf.infolist()
            info["entry_count"] = len(infos)
            for zi in infos[:200]:
                name = zi.filename
                is_dir = zi.is_dir()
                encrypted = bool(zi.flag_bits & 0x1)
                _, ext = os.path.splitext(name.lower())
                parts = name.lower().split(".")
                is_double_ext = len(parts) >= 3 and f".{parts[-1]}" in DANGEROUS_EXTENSIONS and f".{parts[-2]}" in DECOY_EXTENSIONS
                is_dangerous = (not is_dir) and (ext in DANGEROUS_EXTENSIONS or ext in MACRO_EXTENSIONS or is_double_ext)
                has_traversal = ".." in name.replace("\\", "/").split("/") or name.startswith("/") or name.startswith("\\")

                entry_dict = {
                    "filename": name,
                    "size_bytes": zi.file_size,
                    "compressed_bytes": zi.compress_size,
                    "encrypted": encrypted,
                    "is_dangerous": is_dangerous,
                    "is_double_ext": is_double_ext,
                }
                info["entries"].append(entry_dict)
                if is_dangerous:
                    info["dangerous_entries"].append(name)
                if encrypted:
                    info["encrypted_entries"].append(name)
                if has_traversal:
                    info["traversal_entries"].append(name)
    except Exception as exc:
        info["error"] = f"Archive could not be parsed cleanly ({type(exc).__name__})."
    return info


def analyze_attachment(filename: str, content: bytes) -> dict[str, Any]:
    """
    Perform static, non-executing inspection of an attachment byte buffer.
    """
    raw_name = filename or "unknown.bin"
    safe_name = os.path.basename(raw_name)
    size_bytes = len(content)

    if size_bytes > MAX_ATTACHMENT_BYTES:
        raise ValueError(f"Attachment exceeds {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB safety limit.")

    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()
    _, ext = os.path.splitext(safe_name.lower())
    magic_label, magic_expected_exts = _detect_magic(content)

    findings: list[dict[str, Any]] = []
    finding_codes: list[str] = []
    score = 0

    # 1. Unicode Right-to-Left Override (RLO U+202E) spoofing
    if "\u202e" in safe_name or "\u202d" in safe_name:
        finding_codes.append("ATT_RLO_SPOOF")
        findings.append({
            "code": "ATT_RLO_SPOOF",
            "category": "MASQUERADING",
            "severity": "CRITICAL",
            "title": "Unicode RLO (U+202E) Filename Spoofing",
            "detail": "Filename contains directional override characters to visually disguise an executable extension.",
            "score_contribution": 50,
        })
        score += 50

    # 2. Double extension check (e.g., faktura.pdf.exe)
    name_parts = [p for p in safe_name.lower().split(".") if p]
    if len(name_parts) >= 3:
        last_ext = f".{name_parts[-1]}"
        prev_ext = f".{name_parts[-2]}"
        if (last_ext in DANGEROUS_EXTENSIONS or last_ext in MACRO_EXTENSIONS) and prev_ext in DECOY_EXTENSIONS:
            finding_codes.append("ATT_DOUBLE_EXT")
            findings.append({
                "code": "ATT_DOUBLE_EXT",
                "category": "MASQUERADING",
                "severity": "CRITICAL",
                "title": f"Double File Extension Masquerading ({prev_ext}{last_ext})",
                "detail": f"Filename '{safe_name}' pairs decoy extension '{prev_ext}' with executable/script extension '{last_ext}'.",
                "score_contribution": 45,
            })
            score += 45

    # 3. Dangerous / Macro extensions
    if ext in DANGEROUS_EXTENSIONS:
        finding_codes.append("ATT_DANGEROUS_EXT")
        findings.append({
            "code": "ATT_DANGEROUS_EXT",
            "category": "EXECUTION_RISK",
            "severity": "CRITICAL" if ext in {".exe", ".lnk", ".iso", ".vbs", ".hta", ".ps1", ".scr"} else "HIGH",
            "title": f"High-Risk Executable or Container Extension ({ext})",
            "detail": f"File extension '{ext}' can execute code or bypass Mark-of-the-Web controls.",
            "score_contribution": 40,
        })
        score += 40
    elif ext in MACRO_EXTENSIONS:
        finding_codes.append("ATT_MACRO_DOC")
        findings.append({
            "code": "ATT_MACRO_DOC",
            "category": "EXECUTION_RISK",
            "severity": "HIGH",
            "title": f"Macro-Enabled Office Document ({ext})",
            "detail": f"Extension '{ext}' supports embedded VBA macros frequently abused for initial access.",
            "score_contribution": 32,
        })
        score += 32

    # 4. Magic bytes vs declared extension mismatch
    if magic_expected_exts is not None and ext and ext not in magic_expected_exts:
        finding_codes.append("ATT_MAGIC_MISMATCH")
        is_exec_disguise = "PE Executable" in magic_label or "ELF Binary" in magic_label or "LNK" in magic_label or "ISO" in magic_label
        pts = 50 if is_exec_disguise else 28
        findings.append({
            "code": "ATT_MAGIC_MISMATCH",
            "category": "MASQUERADING",
            "severity": "CRITICAL" if is_exec_disguise else "HIGH",
            "title": "Magic Bytes vs. Declared Extension Mismatch",
            "detail": (
                f"File claims extension '{ext}' but binary header signature identifies it as "
                f"'{magic_label}'."
            ),
            "score_contribution": pts,
        })
        score += pts

    # 5. HTML Smuggling inspection (for HTML/SVG/HTM or text-based HTML payloads)
    html_smuggling_hits: list[str] = []
    if ext in {".html", ".htm", ".svg", ".xhtml", ".hta"} or "HTML" in magic_label or "SVG" in magic_label:
        decoded_text = content[:512_000].decode("utf-8", errors="ignore")
        for pat, desc in HTML_SMUGGLING_PATTERNS:
            if re.search(pat, decoded_text, re.IGNORECASE):
                html_smuggling_hits.append(desc)
        if html_smuggling_hits:
            finding_codes.append("ATT_HTML_SMUGGLING")
            pts = min(55, 25 + 12 * len(html_smuggling_hits))
            findings.append({
                "code": "ATT_HTML_SMUGGLING",
                "category": "DEFENSE_EVASION",
                "severity": "CRITICAL",
                "title": "HTML Smuggling Payload Assembly Detected",
                "detail": "; ".join(html_smuggling_hits),
                "score_contribution": pts,
            })
            score += pts

    # 6. Safe in-memory ZIP inspection (only for .zip or non-OOXML pure ZIPs)
    zip_inspection: dict[str, Any] | None = None
    if ext == ".zip" or (magic_label.startswith("ZIP") and ext not in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt"}):
        zip_inspection = _inspect_zip_in_memory(content)
        if zip_inspection.get("dangerous_entries"):
            finding_codes.append("ATT_ARCHIVE_THREAT")
            entries_preview = ", ".join(zip_inspection["dangerous_entries"][:4])
            findings.append({
                "code": "ATT_ARCHIVE_THREAT",
                "category": "EXECUTION_RISK",
                "severity": "CRITICAL",
                "title": "Dangerous Payload Nested Inside Archive",
                "detail": f"ZIP archive contains high-risk files without extraction: {entries_preview}.",
                "score_contribution": 45,
            })
            score += 45
        if zip_inspection.get("encrypted_entries"):
            finding_codes.append("ATT_ARCHIVE_THREAT")
            findings.append({
                "code": "ATT_ARCHIVE_THREAT",
                "category": "DEFENSE_EVASION",
                "severity": "HIGH",
                "title": "Password-Encrypted Archive Entries",
                "detail": "Archive contains encrypted entries, a common tactic to evade gateway AV scanning.",
                "score_contribution": 22,
            })
            score += 22
        if zip_inspection.get("traversal_entries"):
            finding_codes.append("ATT_ARCHIVE_THREAT")
            findings.append({
                "code": "ATT_ARCHIVE_THREAT",
                "category": "EXECUTION_RISK",
                "severity": "HIGH",
                "title": "Zip-Slip Path Traversal Entry",
                "detail": f"Archive contains path traversal members: {', '.join(zip_inspection['traversal_entries'][:3])}.",
                "score_contribution": 30,
            })
            score += 30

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
        "urls": [],
        "domains": [],
        "ips": [],
        "hashes": [sha256],
    }
    playbook = generate_playbook("attachment", finding_codes, iocs, mitre_techniques)
    layers = build_five_layer_result(
        module="attachment",
        summary=f"{safe_name} ({magic_label})",
        language="EN",
        risk_score=risk_score,
        verdict_label=verdict,
        findings=findings,
        iocs=iocs,
        mitre_techniques=mitre_techniques,
        principle_scores={"curiosity": 45 if risk_score >= 50 else 0},
        highlights=[],
        technical_indicators={
            "filename": safe_name,
            "magic_type": magic_label,
            "extension": ext or "(none)",
            "extension_mismatch": bool(magic_expected_exts is not None and ext and ext not in magic_expected_exts),
            "sha256": sha256,
        },
        playbook_legacy=playbook,
        has_technical_signal=True,
    )

    return {
        "filename": safe_name,
        "extension": ext or "(none)",
        "size_bytes": size_bytes,
        "sha256": sha256,
        "md5": md5,
        "magic_type": magic_label,
        "extension_mismatch": bool(magic_expected_exts is not None and ext and ext not in magic_expected_exts),
        "zip_inspection": zip_inspection,
        "html_smuggling_indicators": html_smuggling_hits,
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": findings,
        "iocs": iocs,
        "mitre_techniques": mitre_techniques,
        "playbook": playbook,
        "layers": layers,
    }
