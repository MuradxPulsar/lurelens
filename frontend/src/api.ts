import type {
  AnalyticsOverview,
  AppSettings,
  BaseModuleResult,
  CampaignResponse,
  EmailResult,
  FolderWatcherStatus,
  ImapMonitorStatus,
  MailMonitorStatusResponse,
  MailScanSummaryItem,
  MitreTechnique,
  ScanRecord,
  TechniqueLibraryItem,
} from "./types";

const API_BASE = "";

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.detail) message = String(data.detail);
    } catch {
      // ignore
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return handleJson<T>(res);
}

export async function getHealth(): Promise<{ status: string; service: string; version: string }> {
  return handleJson(await fetch(`${API_BASE}/api/v1/health`));
}

export async function getSettings(): Promise<AppSettings> {
  return handleJson(await fetch(`${API_BASE}/api/v1/settings`));
}

export async function updateSettings(patch: Partial<AppSettings>): Promise<AppSettings> {
  const res = await fetch(`${API_BASE}/api/v1/settings`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  return handleJson(res);
}

export async function analyzeEmailRaw(rawEmail: string, department = "General"): Promise<ScanRecord<EmailResult>> {
  return postJson("/api/v1/email/analyze", { raw_email: rawEmail, department, persist: true });
}

export async function analyzeEmailFile(file: File, department = "General"): Promise<ScanRecord<EmailResult>> {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("department", department);
  fd.append("persist", "true");
  return handleJson(await fetch(`${API_BASE}/api/v1/email/analyze`, { method: "POST", body: fd }));
}

export async function analyzePretext(text: string, channel: string, department = "General"): Promise<ScanRecord> {
  return postJson("/api/v1/pretext/analyze", { text, channel, department, persist: true });
}

export async function analyzeMessage(text: string, channel: string, department = "General"): Promise<ScanRecord> {
  return postJson("/api/v1/messages/analyze", { text, channel, department, persist: true });
}

export async function analyzeVishing(transcript: string, claimedOrg: string, callerNumber: string, department = "General"): Promise<ScanRecord> {
  return postJson("/api/v1/vishing/analyze", {
    transcript,
    claimed_org: claimedOrg,
    caller_number: callerNumber,
    department,
    persist: true,
  });
}

export async function analyzeBec(text: string, senderDomain: string, claimedRole: string, department = "Finance"): Promise<ScanRecord> {
  return postJson("/api/v1/bec/analyze", {
    text,
    sender_domain: senderDomain,
    claimed_role: claimedRole,
    department,
    persist: true,
  });
}

export async function analyzeScareware(text: string): Promise<ScanRecord> {
  return postJson("/api/v1/scareware/analyze", { text, persist: true });
}

export async function analyzeSextortion(text: string): Promise<ScanRecord> {
  return postJson("/api/v1/sextortion/analyze", { text, persist: true });
}

export async function analyzeUrl(url: string, liveCheck = false, source = "url"): Promise<ScanRecord> {
  return postJson("/api/v1/url/analyze", { url, live_check: liveCheck, source, persist: true });
}

export async function analyzeLoginPage(url: string, htmlContent: string): Promise<ScanRecord> {
  return postJson("/api/v1/login-page/analyze", { url, html_content: htmlContent, persist: true });
}

export async function analyzeAttachment(file: File): Promise<ScanRecord> {
  const fd = new FormData();
  fd.append("file", file);
  fd.append("persist", "true");
  return handleJson(await fetch(`${API_BASE}/api/v1/attachment/analyze`, { method: "POST", body: fd }));
}

export async function analyzeMfaFatigue(logText: string): Promise<ScanRecord> {
  return postJson("/api/v1/mfa-fatigue/analyze", { text: logText, department: "IT", persist: true });
}

export async function evaluateDeepfake(scenario: string, observableSigns: string[], notes: string): Promise<ScanRecord> {
  return postJson("/api/v1/deepfake/protocol", { scenario, observable_signs: observableSigns, notes, persist: true });
}

export async function evaluateTailgating(payload: {
  claimed_role: string;
  badge_visible: boolean;
  escort_confirmed: boolean;
  carrying_equipment: boolean;
  notes: string;
}): Promise<ScanRecord> {
  return postJson("/api/v1/physical/tailgating", { ...payload, persist: true });
}

export async function evaluateFoundUsb(payload: {
  location: string;
  labeled_text: string;
  plugged_in: boolean;
}): Promise<ScanRecord> {
  return postJson("/api/v1/physical/found-usb", { ...payload, persist: true });
}

export async function classifyPhonePretext(questionText: string, callerClaim: string): Promise<ScanRecord> {
  return postJson("/api/v1/physical/phone-pretext", {
    question_text: questionText,
    caller_claim: callerClaim,
    persist: true,
  });
}

export async function evaluateInsiderQpq(requestText: string, offeredBenefit: string): Promise<ScanRecord> {
  return postJson("/api/v1/physical/insider-qpq", {
    request_text: requestText,
    offered_benefit: offeredBenefit,
    persist: true,
  });
}

export async function scorePhysicalAudit(checks: Record<string, boolean>): Promise<ScanRecord> {
  return postJson("/api/v1/physical/audit", { checks, persist: true });
}

export async function getAnalyticsOverview(): Promise<AnalyticsOverview> {
  return handleJson(await fetch(`${API_BASE}/api/v1/analytics/overview`));
}

export async function listScans(moduleFilter = "all"): Promise<{ items: Array<Omit<ScanRecord, "result">> }> {
  const q = moduleFilter && moduleFilter !== "all" ? `?module=${encodeURIComponent(moduleFilter)}` : "";
  return handleJson(await fetch(`${API_BASE}/api/v1/scans${q}`));
}

export async function getScanById(scanId: string): Promise<ScanRecord<BaseModuleResult>> {
  return handleJson(await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}`));
}

export async function deleteScanById(scanId: string): Promise<{ deleted: boolean }> {
  return handleJson(await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" }));
}

export async function getMitreCatalog(): Promise<{ techniques: MitreTechnique[] }> {
  return handleJson(await fetch(`${API_BASE}/api/v1/mitre/catalog`));
}

export async function getCampaigns(): Promise<CampaignResponse> {
  return handleJson(await fetch(`${API_BASE}/api/v1/intelligence/campaigns`));
}

export async function generateTakedown(payload: {
  domain: string;
  brand_name: string;
  evidence_summary: string;
  case_id: string;
}): Promise<{ registrar_abuse: string; hosting_abuse: string; cert_az: string }> {
  return postJson("/api/v1/intelligence/takedown", payload);
}

export async function getTechniqueLibrary(): Promise<{ techniques: TechniqueLibraryItem[] }> {
  return handleJson(await fetch(`${API_BASE}/api/v1/intelligence/library`));
}

export async function testImapConnection(payload: {
  host: string;
  port: number;
  email: string;
  password: string;
  folder?: string;
}): Promise<{ ok: boolean; host: string; port: number; folder: string; total_messages: number; unseen_messages: number }> {
  return postJson("/api/v1/mail/imap/test", payload);
}

export async function scanImapInbox(payload: {
  host: string;
  port: number;
  email: string;
  password: string;
  folder?: string;
  limit?: number;
  unseen_only?: boolean;
  department?: string;
}): Promise<{ scanned_count: number; alert_count: number; max_uid: number; items: MailScanSummaryItem[] }> {
  return postJson("/api/v1/mail/imap/scan", payload);
}

export async function startImapMonitor(payload: {
  host: string;
  port: number;
  email: string;
  password: string;
  folder?: string;
  interval_sec?: number;
  initial_limit?: number;
  department?: string;
}): Promise<ImapMonitorStatus> {
  return postJson("/api/v1/mail/imap/monitor/start", payload);
}

export async function stopImapMonitor(): Promise<ImapMonitorStatus> {
  return postJson("/api/v1/mail/imap/monitor/stop", {});
}

export async function startFolderWatcher(payload: {
  folder_path: string;
  department?: string;
  interval_sec?: number;
}): Promise<FolderWatcherStatus> {
  return postJson("/api/v1/mail/folder/start", payload);
}

export async function stopFolderWatcher(): Promise<FolderWatcherStatus> {
  return postJson("/api/v1/mail/folder/stop", {});
}

export async function getMailMonitorStatus(): Promise<MailMonitorStatusResponse> {
  return handleJson(await fetch(`${API_BASE}/api/v1/mail/status`));
}

export async function importCasesJson(payload: unknown): Promise<{ imported: number }> {
  return postJson("/api/v1/cases/import", payload);
}

export function getPdfReportUrl(scanId: string): string {
  return `${API_BASE}/api/v1/reports/${encodeURIComponent(scanId)}/pdf`;
}

export function getJsonReportUrl(scanId: string): string {
  return `${API_BASE}/api/v1/reports/${encodeURIComponent(scanId)}/json`;
}

export function getDashboardPdfUrl(): string {
  return `${API_BASE}/api/v1/reports/dashboard/pdf`;
}

export function getIocExportUrl(format: "stix2" | "csv" | "json" | "blocklist"): string {
  return `${API_BASE}/api/v1/intelligence/iocs/export?format=${format}`;
}
