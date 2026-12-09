"""LureLens by CaspCore — FastAPI Server & Static Workbench Host."""

from __future__ import annotations

import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
SAMPLES_DIR = PROJECT_ROOT / "samples"
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"

# Support PyInstaller onefile/onedir bundle (_MEIPASS)
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    meipass = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    if (meipass / "frontend" / "dist").exists():
        FRONTEND_DIST = meipass / "frontend" / "dist"
    if (meipass / "samples").exists():
        SAMPLES_DIR = meipass / "samples"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from attachment_triage import MAX_ATTACHMENT_BYTES, analyze_attachment
from database import (
    delete_scan,
    export_all_cases,
    get_analytics_overview,
    get_scan,
    get_settings,
    import_cases,
    init_db,
    list_full_scans,
    list_scans,
    save_scan,
    update_settings,
)
from digital_modules import (
    analyze_bec,
    analyze_login_page,
    analyze_message,
    analyze_mfa_fatigue,
    analyze_scareware,
    analyze_sextortion,
    analyze_vishing,
    evaluate_deepfake_protocol,
)
from email_forensics import analyze_email
from mail_monitor import (
    IMAP_PRESETS,
    folder_watcher,
    imap_monitor,
    scan_imap_inbox,
    test_imap_connection,
)
from intelligence import (
    correlate_campaigns,
    export_iocs_bundle,
    generate_takedown_templates,
    get_technique_library,
)
from mitre_mapper import get_mitre_catalog
from physical_modules import (
    classify_phone_pretext,
    evaluate_found_usb,
    evaluate_insider_quid_pro_quo,
    evaluate_tailgating,
    score_physical_audit,
)
from report_generator import generate_dashboard_pdf, generate_json_report, generate_pdf_report
from social_eng_engine import analyze_pretext
from url_analyzer import analyze_url
from watchlist import get_watchlist_summary


SAMPLE_FIXTURES: dict[str, dict[str, str]] = {
    "az_kapital_bank_phish": {
        "id": "az_kapital_bank_phish",
        "title": "Azerbaijani Bank Phishing (.eml)",
        "subtitle": "Kapital Bank / Birbank display-name spoofing, SPF/DMARC fail, AZ urgency & OTP lure",
        "filename": "az_kapital_bank_phish.eml",
        "module": "email",
        "expected_verdict": "CRITICAL",
    },
    "en_ceo_bec_wire": {
        "id": "en_ceo_bec_wire",
        "title": "Executive CEO / BEC Wire Fraud (.eml)",
        "subtitle": "Typosquatted executive domain, Reply-To mismatch, secrecy & WhatsApp channel switch",
        "filename": "en_ceo_bec_wire.eml",
        "module": "email",
        "expected_verdict": "CRITICAL",
    },
    "quishing_login_qr": {
        "id": "quishing_login_qr",
        "title": "Quishing QR Code Payload (.png)",
        "subtitle": "QR-encoded Microsoft OAuth brand-in-subdomain credential phishing link",
        "filename": "quishing_login_qr.png",
        "module": "quishing",
        "expected_verdict": "CRITICAL",
    },
    "clean_legit_notification": {
        "id": "clean_legit_notification",
        "title": "Legitimate GitHub Notification (.eml)",
        "subtitle": "SPF/DKIM/DMARC pass, aligned domain, clean URL",
        "filename": "clean_legit_notification.eml",
        "module": "email",
        "expected_verdict": "CLEAN",
    },
}

QUISHING_SAMPLE_PAYLOAD = (
    "https://login.microsoftonline.com.account-verify-auth.xyz/"
    "oauth2/authorize?session=YWJjZGVmMTIzNDU2Nzg5MA=="
)


def verify_optional_token(
    request: Request,
    x_lurelens_token: str | None = Header(default=None),
) -> None:
    """Enforce localhost API token only when user explicitly enables token protection in Settings."""
    cfg = get_settings()
    if not cfg.get("api_token_enabled"):
        return
    # Allow same-origin UI browser requests from 127.0.0.1 workbench unless external client
    referer = request.headers.get("referer", "")
    if referer.startswith(("http://127.0.0.1:8742", "http://localhost:8742")) and not x_lurelens_token:
        return
    expected = cfg.get("api_token", "")
    if expected and x_lurelens_token != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-LureLens-Token.")


class PretextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=100_000)
    channel: str = Field(default="email", max_length=32)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    live_check: bool = False
    source: str = Field(default="url", max_length=32)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class EmailJsonRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=5_000_000)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class MessageRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    channel: str = Field(default="sms", max_length=32)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class VishingRequest(BaseModel):
    transcript: str = Field(..., min_length=1, max_length=50_000)
    claimed_org: str = Field(default="", max_length=120)
    caller_number: str = Field(default="", max_length=64)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class LoginPageRequest(BaseModel):
    url: str = Field(default="", max_length=4096)
    html_content: str = Field(default="", max_length=500_000)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class BecRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    sender_domain: str = Field(default="", max_length=255)
    claimed_role: str = Field(default="CEO", max_length=120)
    department: str = Field(default="Finance", max_length=64)
    persist: bool = True


class SimpleTextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class DeepfakeRequest(BaseModel):
    scenario: str = Field(default="executive_video", max_length=64)
    observable_signs: list[str] = Field(default_factory=list)
    notes: str = Field(default="", max_length=10_000)
    department: str = Field(default="Executive", max_length=64)
    persist: bool = True


class TailgatingRequest(BaseModel):
    claimed_role: str = Field(default="IT Technician", max_length=120)
    badge_visible: bool = False
    escort_confirmed: bool = False
    carrying_equipment: bool = False
    notes: str = Field(default="", max_length=5_000)
    department: str = Field(default="Facilities", max_length=64)
    persist: bool = True


class FoundUsbRequest(BaseModel):
    location: str = Field(default="Parking lot", max_length=120)
    labeled_text: str = Field(default="", max_length=200)
    plugged_in: bool = False
    department: str = Field(default="IT", max_length=64)
    persist: bool = True


class PhonePretextRequest(BaseModel):
    question_text: str = Field(..., min_length=1, max_length=10_000)
    caller_claim: str = Field(default="", max_length=200)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class InsiderQpqRequest(BaseModel):
    request_text: str = Field(..., min_length=1, max_length=10_000)
    offered_benefit: str = Field(default="", max_length=500)
    department: str = Field(default="General", max_length=64)
    persist: bool = True


class PhysicalAuditRequest(BaseModel):
    checks: dict[str, bool]
    department: str = Field(default="Facilities", max_length=64)
    persist: bool = True


class TakedownRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    brand_name: str = Field(default="Targeted Institution", max_length=120)
    evidence_summary: str = Field(default="", max_length=2000)
    case_id: str = Field(default="", max_length=64)


class ImapConnectRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=993, ge=1, le=65535)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=512)
    folder: str = Field(default="INBOX", max_length=120)


class ImapScanRequest(ImapConnectRequest):
    limit: int = Field(default=10, ge=1, le=50)
    unseen_only: bool = False
    department: str = Field(default="General", max_length=64)


class ImapMonitorStartRequest(ImapConnectRequest):
    interval_sec: int = Field(default=30, ge=15, le=3600)
    initial_limit: int = Field(default=5, ge=1, le=25)
    department: str = Field(default="General", max_length=64)


class FolderWatchRequest(BaseModel):
    folder_path: str = Field(..., min_length=1, max_length=1024)
    department: str = Field(default="General", max_length=64)
    interval_sec: int = Field(default=5, ge=2, le=300)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield
    imap_monitor.stop()
    folder_watcher.stop()


app = FastAPI(
    title="LureLens by CaspCore API",
    description="Local-First Social Engineering Detection, Prevention & Defense Platform",
    version="1.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8742",
        "http://localhost:8742",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-LureLens-Token"],
)


def _persist_or_preview(module: str, summary: str, result: dict[str, Any], persist: bool, department: str = "General") -> dict[str, Any]:
    if persist:
        return save_scan(module, summary, result, department=department)
    return {
        "scan_id": None,
        "case_id": "PREVIEW",
        "module": module,
        "department": department,
        "input_summary": summary[:240],
        "risk_score": result["risk_score"],
        "verdict": result["verdict"],
        "mitre_ids": [m["id"] for m in result.get("mitre_techniques", [])],
        "integrity_sha256": None,
        "created_at": None,
        "result": result,
    }


@app.get("/api/v1/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "LureLens by CaspCore",
        "version": "1.2.0",
        "frontend_built": (FRONTEND_DIST / "index.html").exists(),
    }


@app.post("/api/v1/mail/imap/test", dependencies=[Depends(verify_optional_token)])
def api_imap_test(payload: ImapConnectRequest) -> dict[str, Any]:
    try:
        return test_imap_connection(
            host=payload.host,
            port=payload.port,
            email_addr=payload.email,
            password=payload.password,
            folder=payload.folder,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"IMAP connection failed: {exc}") from exc


@app.post("/api/v1/mail/imap/scan", dependencies=[Depends(verify_optional_token)])
def api_imap_scan(payload: ImapScanRequest) -> dict[str, Any]:
    try:
        return scan_imap_inbox(
            host=payload.host,
            port=payload.port,
            email_addr=payload.email,
            password=payload.password,
            folder=payload.folder,
            limit=payload.limit,
            unseen_only=payload.unseen_only,
            department=payload.department,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"IMAP scan failed: {exc}") from exc


@app.post("/api/v1/mail/imap/monitor/start", dependencies=[Depends(verify_optional_token)])
def api_imap_monitor_start(payload: ImapMonitorStartRequest) -> dict[str, Any]:
    try:
        return imap_monitor.start(
            host=payload.host,
            port=payload.port,
            email_addr=payload.email,
            password=payload.password,
            folder=payload.folder,
            interval_sec=payload.interval_sec,
            department=payload.department,
            initial_limit=payload.initial_limit,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Live monitor failed: {exc}") from exc


@app.post("/api/v1/mail/imap/monitor/stop", dependencies=[Depends(verify_optional_token)])
def api_imap_monitor_stop() -> dict[str, Any]:
    return imap_monitor.stop()


@app.post("/api/v1/mail/folder/start", dependencies=[Depends(verify_optional_token)])
def api_folder_watch_start(payload: FolderWatchRequest) -> dict[str, Any]:
    try:
        return folder_watcher.start(
            folder_path=payload.folder_path,
            department=payload.department,
            interval_sec=payload.interval_sec,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Folder watcher failed: {exc}") from exc


@app.post("/api/v1/mail/folder/stop", dependencies=[Depends(verify_optional_token)])
def api_folder_watch_stop() -> dict[str, Any]:
    return folder_watcher.stop()


@app.get("/api/v1/mail/status", dependencies=[Depends(verify_optional_token)])
def api_mail_status() -> dict[str, Any]:
    return {
        "presets": IMAP_PRESETS,
        "imap": imap_monitor.status(),
        "folder": folder_watcher.status(),
    }


@app.get("/api/v1/settings")
def api_get_settings(_: None = Depends(verify_optional_token)) -> dict[str, Any]:
    return get_settings()


@app.put("/api/v1/settings")
def api_update_settings(patch: dict[str, Any], _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    return update_settings(patch)


@app.post("/api/v1/email/analyze")
async def api_analyze_email(
    request: Request,
    file: UploadFile | None = File(default=None),
    raw_email: str | None = Form(default=None),
    department: str = Form(default="General"),
    persist: bool = Form(default=True),
    _: None = Depends(verify_optional_token),
) -> dict[str, Any]:
    raw_bytes: bytes | None = None
    summary = "Raw Email Submission"

    if file is not None:
        raw_bytes = await file.read()
        if len(raw_bytes) > 15 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Email file exceeds 15 MB limit.")
        summary = file.filename or "uploaded.eml"
    elif raw_email:
        raw_bytes = raw_email.encode("utf-8", errors="replace")
    else:
        ctype = request.headers.get("content-type", "")
        if "application/json" in ctype:
            try:
                body = await request.json()
                req = EmailJsonRequest(**body)
                raw_bytes = req.raw_email.encode("utf-8", errors="replace")
                persist = req.persist
                department = req.department
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid email payload: {exc}") from exc

    if not raw_bytes or not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Provide an .eml file or raw_email content.")

    result = analyze_email(raw_bytes=raw_bytes)
    subj = result.get("subject") or summary
    sender = result.get("headers", {}).get("from", {}).get("address") or "unknown"
    return _persist_or_preview("email", f"{subj} ({sender})", result, persist, department)


@app.post("/api/v1/pretext/analyze")
def api_analyze_pretext(payload: PretextRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_pretext(payload.text, channel=payload.channel)
    snippet = " ".join(payload.text.strip().split())[:120]
    return _persist_or_preview("pretext", f"[{payload.channel.upper()}] {snippet}", result, payload.persist, payload.department)


@app.post("/api/v1/url/analyze")
def api_analyze_url(payload: UrlRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    cfg = get_settings()
    allow_live = payload.live_check and not cfg.get("offline_only", True)
    result = analyze_url(payload.url, live_check=allow_live, source=payload.source)
    module_name = "quishing" if payload.source == "quishing_qr" else "url"
    return _persist_or_preview(module_name, payload.url[:240], result, payload.persist, payload.department)


@app.post("/api/v1/attachment/analyze")
async def api_analyze_attachment(
    file: UploadFile = File(...),
    department: str = Form(default="General"),
    persist: bool = Form(default=True),
    _: None = Depends(verify_optional_token),
) -> dict[str, Any]:
    content = await file.read()
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(status_code=413, detail="Attachment exceeds 25 MB limit.")
    filename = file.filename or "attachment.bin"
    result = analyze_attachment(filename, content)
    summary = f"{result['filename']} ({result['magic_type']}, {result['size_bytes']} B)"
    return _persist_or_preview("attachment", summary, result, persist, department)


# Extended Digital Modules
@app.post("/api/v1/messages/analyze")
def api_analyze_message(payload: MessageRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_message(payload.text, channel=payload.channel)
    summary = f"[{payload.channel.upper()}] {' '.join(payload.text.split())[:110]}"
    return _persist_or_preview("messages", summary, result, payload.persist, payload.department)


@app.post("/api/v1/vishing/analyze")
def api_analyze_vishing(payload: VishingRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_vishing(payload.transcript, payload.claimed_org, payload.caller_number)
    summary = f"[VISHING] {payload.claimed_org or 'Caller'} — {' '.join(payload.transcript.split())[:90]}"
    return _persist_or_preview("vishing", summary, result, payload.persist, payload.department)


@app.post("/api/v1/login-page/analyze")
def api_analyze_login_page(payload: LoginPageRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    if not payload.url.strip() and not payload.html_content.strip():
        raise HTTPException(status_code=400, detail="Provide a URL or HTML content.")
    result = analyze_login_page(payload.url, payload.html_content)
    summary = payload.url or f"HTML Login ({result.get('page_title') or 'Untitled'})"
    return _persist_or_preview("login_page", summary, result, payload.persist, payload.department)


@app.post("/api/v1/bec/analyze")
def api_analyze_bec(payload: BecRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_bec(payload.text, payload.sender_domain, payload.claimed_role)
    summary = f"[BEC/{payload.claimed_role}] {' '.join(payload.text.split())[:100]}"
    return _persist_or_preview("bec", summary, result, payload.persist, payload.department)


@app.post("/api/v1/scareware/analyze")
def api_analyze_scareware(payload: SimpleTextRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_scareware(payload.text)
    summary = f"[SCAREWARE] {' '.join(payload.text.split())[:105]}"
    return _persist_or_preview("scareware", summary, result, payload.persist, payload.department)


@app.post("/api/v1/sextortion/analyze")
def api_analyze_sextortion(payload: SimpleTextRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = analyze_sextortion(payload.text)
    summary = f"[SEXTORTION] {' '.join(payload.text.split())[:105]}"
    return _persist_or_preview("sextortion", summary, result, payload.persist, payload.department)


@app.post("/api/v1/mfa-fatigue/analyze")
def api_analyze_mfa_fatigue(payload: SimpleTextRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    try:
        result = analyze_mfa_fatigue(payload.text)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    summary = f"[MFA LOG] {result['total_events']} events ({result['denied_pushes']} denied)"
    return _persist_or_preview("mfa_fatigue", summary, result, payload.persist, payload.department)


@app.post("/api/v1/deepfake/protocol")
def api_deepfake_protocol(payload: DeepfakeRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = evaluate_deepfake_protocol(payload.scenario, payload.observable_signs, payload.notes)
    summary = f"[DEEPFAKE PROTOCOL] {payload.scenario}"
    return _persist_or_preview("deepfake", summary, result, payload.persist, payload.department)


# Physical & Hybrid Modules
@app.post("/api/v1/physical/tailgating")
def api_tailgating(payload: TailgatingRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = evaluate_tailgating(
        payload.claimed_role,
        payload.badge_visible,
        payload.escort_confirmed,
        payload.carrying_equipment,
        payload.notes,
    )
    summary = f"[TAILGATING] {payload.claimed_role}"
    return _persist_or_preview("tailgating", summary, result, payload.persist, payload.department)


@app.post("/api/v1/physical/found-usb")
def api_found_usb(payload: FoundUsbRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = evaluate_found_usb(payload.location, payload.labeled_text, payload.plugged_in)
    summary = f"[FOUND USB] {payload.location} (plugged_in={payload.plugged_in})"
    return _persist_or_preview("baiting_usb", summary, result, payload.persist, payload.department)


@app.post("/api/v1/physical/phone-pretext")
def api_phone_pretext(payload: PhonePretextRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = classify_phone_pretext(payload.question_text, payload.caller_claim)
    summary = f"[PHONE: {result['decision']}] {' '.join(payload.question_text.split())[:95]}"
    return _persist_or_preview("phone_pretext", summary, result, payload.persist, payload.department)


@app.post("/api/v1/physical/insider-qpq")
def api_insider_qpq(payload: InsiderQpqRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = evaluate_insider_quid_pro_quo(payload.request_text, payload.offered_benefit)
    summary = f"[INSIDER / QPQ] {' '.join(payload.request_text.split())[:100]}"
    return _persist_or_preview("insider_qpq", summary, result, payload.persist, payload.department)


@app.post("/api/v1/physical/audit")
def api_physical_audit(payload: PhysicalAuditRequest, _: None = Depends(verify_optional_token)) -> dict[str, Any]:
    result = score_physical_audit(payload.checks)
    summary = f"[PHYSICAL AUDIT] Posture {result['posture_score']}/100"
    return _persist_or_preview("physical_audit", summary, result, payload.persist, payload.department)


# Cases, Intelligence, Exports & Samples
@app.get("/api/v1/scans")
def api_list_scans(limit: int = 100, module: str | None = None) -> dict[str, Any]:
    bounded_limit = max(1, min(limit, 500))
    return {"items": list_scans(limit=bounded_limit, module=module)}


@app.get("/api/v1/scans/{scan_id}")
def api_get_scan(scan_id: str) -> dict[str, Any]:
    rec = get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan case not found.")
    return rec


@app.delete("/api/v1/scans/{scan_id}")
def api_delete_scan(scan_id: str) -> dict[str, Any]:
    if not delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan case not found.")
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/v1/cases/export")
def api_export_cases() -> JSONResponse:
    return JSONResponse(
        content=export_all_cases(),
        headers={"Content-Disposition": 'attachment; filename="lurelens-cases-backup.json"'},
    )


@app.post("/api/v1/cases/import")
def api_import_cases(payload: dict[str, Any]) -> dict[str, Any]:
    count = import_cases(payload)
    return {"imported": count}


@app.get("/api/v1/analytics/overview")
def api_analytics_overview() -> dict[str, Any]:
    return get_analytics_overview()


@app.get("/api/v1/intelligence/campaigns")
def api_campaigns() -> dict[str, Any]:
    return correlate_campaigns(list_full_scans(limit=300))


@app.get("/api/v1/intelligence/iocs/export")
def api_export_iocs(format: str = "stix2") -> Response:
    if format not in {"stix2", "csv", "json", "blocklist"}:
        raise HTTPException(status_code=400, detail="Unsupported IOC format.")
    content, media_type, fname = export_iocs_bundle(list_full_scans(limit=500), fmt=format)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.post("/api/v1/intelligence/takedown")
def api_takedown(payload: TakedownRequest) -> dict[str, str]:
    return generate_takedown_templates(
        payload.domain,
        payload.brand_name,
        payload.evidence_summary,
        payload.case_id,
    )


@app.get("/api/v1/intelligence/library")
def api_technique_library() -> dict[str, Any]:
    return {"techniques": get_technique_library()}


@app.get("/api/v1/mitre/catalog")
def api_mitre_catalog() -> dict[str, Any]:
    overview = get_analytics_overview()
    counts = {item["id"]: item["count"] for item in overview.get("mitre_distribution", [])}
    return {"techniques": [{**tech, "observed_count": counts.get(tech["id"], 0)} for tech in get_mitre_catalog()]}


@app.get("/api/v1/watchlist")
def api_watchlist() -> dict[str, Any]:
    return {"brands": get_watchlist_summary()}


@app.get("/api/v1/samples")
def api_list_samples() -> dict[str, Any]:
    items = []
    for meta in SAMPLE_FIXTURES.values():
        fpath = SAMPLES_DIR / meta["filename"]
        items.append({**meta, "available": fpath.exists()})
    return {"samples": items}


@app.get("/api/v1/samples/{sample_id}/raw")
def api_get_sample_raw(sample_id: str) -> Response:
    meta = SAMPLE_FIXTURES.get(sample_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Sample fixture not found.")
    fpath = SAMPLES_DIR / meta["filename"]
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Sample file missing on disk.")
    if meta["filename"].endswith(".png"):
        return FileResponse(fpath, media_type="image/png", filename=meta["filename"])
    return Response(content=fpath.read_bytes(), media_type="text/plain; charset=utf-8")


@app.post("/api/v1/samples/{sample_id}/run")
def api_run_sample(sample_id: str) -> dict[str, Any]:
    meta = SAMPLE_FIXTURES.get(sample_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Sample fixture not found.")
    fpath = SAMPLES_DIR / meta["filename"]
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Sample file missing on disk.")

    if meta["module"] == "email":
        raw_bytes = fpath.read_bytes()
        result = analyze_email(raw_bytes=raw_bytes)
        subj = result.get("subject") or meta["title"]
        sender = result.get("headers", {}).get("from", {}).get("address") or "unknown"
        return save_scan("email", f"[SAMPLE] {subj} ({sender})", result, department="Finance")

    if meta["module"] == "quishing":
        result = analyze_url(QUISHING_SAMPLE_PAYLOAD, live_check=False, source="quishing_qr")
        return save_scan("quishing", f"[SAMPLE QR] {QUISHING_SAMPLE_PAYLOAD}", result, department="IT")

    raise HTTPException(status_code=400, detail="Unsupported sample module.")


@app.get("/api/v1/reports/dashboard/pdf")
def api_export_dashboard_pdf() -> Response:
    ov = get_analytics_overview()
    pdf_bytes = generate_dashboard_pdf(ov, ov.get("recent_scans", []))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="LureLens-Dashboard-Summary.pdf"'},
    )


@app.get("/api/v1/reports/{scan_id}/pdf")
def api_export_pdf(scan_id: str) -> Response:
    rec = get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan case not found.")
    pdf_bytes = generate_pdf_report(rec)
    filename = f"LureLens-Report-{rec['case_id']}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/v1/reports/{scan_id}/json")
def api_export_json(scan_id: str) -> JSONResponse:
    rec = get_scan(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan case not found.")
    report_obj = generate_json_report(rec)
    filename = f"LureLens-IOC-{rec['case_id']}.json"
    return JSONResponse(
        content=report_obj,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")
    brand_dir = FRONTEND_DIST / "brand"
    if brand_dir.exists():
        app.mount("/brand", StaticFiles(directory=str(brand_dir)), name="brand")

    @app.get("/{full_path:path}")
    def spa_fallback(full_path: str) -> Response:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = (FRONTEND_DIST / full_path).resolve()
        if full_path and str(candidate).startswith(str(FRONTEND_DIST.resolve())) and candidate.is_file():
            return FileResponse(candidate)
        index_file = FRONTEND_DIST / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        raise HTTPException(status_code=404, detail="Frontend bundle not found.")


if __name__ == "__main__":
    import os
    import uvicorn

    if getattr(sys, "frozen", False):
        log_dir = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LureLens"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = open(log_dir / "engine.log", "a", encoding="utf-8")
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file

    init_db()
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8742,
        log_config=None if getattr(sys, "frozen", False) else uvicorn.config.LOGGING_CONFIG,
    )
