export type Verdict = "CLEAN" | "SUSPICIOUS" | "HIGH RISK" | "CRITICAL";

export type ModuleName =
  | "email"
  | "pretext"
  | "url"
  | "quishing"
  | "attachment"
  | "messages"
  | "vishing"
  | "login_page"
  | "bec"
  | "scareware"
  | "sextortion"
  | "mfa_fatigue"
  | "deepfake"
  | "tailgating"
  | "baiting_usb"
  | "phone_pretext"
  | "insider_qpq"
  | "physical_audit";

export interface FindingItem {
  code: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  detail: string;
  score_contribution?: number;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  url: string;
  description: string;
  detection_guidance: string;
  mitigations: string[];
  observed_count?: number;
}

export interface PlaybookItem {
  priority: string;
  action: string;
  detail: string;
}

export interface Playbook {
  email_auth: PlaybookItem[];
  identity_mfa: PlaybookItem[];
  technical_iocs: PlaybookItem[];
  human_verification: PlaybookItem[];
}

export interface FiveLayerResult {
  detection: {
    module: string;
    language: string;
    technical_indicators: Record<string, unknown>;
    findings: FindingItem[];
    iocs: IOCs;
    pii_masked: boolean;
  };
  manipulation_map: {
    principles: Record<string, number>;
    principle_labels: Record<string, string>;
    top_principles: string[];
    highlights: PretextHighlight[];
  };
  verdict: {
    risk_score: number;
    label: Verdict;
    confidence: number;
    confidence_label: string;
    explanation: string;
    mitre_techniques: MitreTechnique[];
  };
  playbook: {
    verify_first: {
      script: string;
      code_word_suggestion: string;
      second_channel_steps: string[];
    };
    branches: {
      clicked: string[];
      entered_password: string[];
      opened_file: string[];
      sent_money: string[];
      gave_info_phone: string[];
    };
    technical_controls: Playbook;
  };
  learning: {
    question: string;
    options: string[];
    correct_index: number;
    explanation: string;
    red_flags: string[];
    is_malicious_sample: boolean;
  };
}

export interface IOCs {
  urls: string[];
  domains: string[];
  ips: string[];
  hashes: string[];
  ibans?: string[];
  phones?: string[];
}

export interface PretextHighlight {
  start: number;
  end: number;
  matched_text: string;
  tactic: string;
  tactic_label: string;
  color: string;
  weight: number;
  lang: string;
  reason: string;
}

export interface EmailAddressField {
  raw: string;
  display_name: string;
  address: string;
  domain: string;
  registrable_domain: string;
}

export interface ReceivedHop {
  hop: number;
  from_host: string;
  by_host: string;
  ip: string | null;
  protocol: string;
  timestamp: string;
  raw: string;
}

export interface BaseModuleResult {
  risk_score: number;
  verdict: Verdict;
  findings: FindingItem[];
  mitre_techniques: MitreTechnique[];
  playbook: Playbook;
  layers?: FiveLayerResult;
  analyzed_text?: string;
  highlights?: PretextHighlight[];
  iocs?: IOCs;
  [key: string]: unknown;
}

export interface EmailResult extends BaseModuleResult {
  subject: string;
  message_id: string;
  date: string;
  x_originating_ip: string | null;
  headers: {
    from: EmailAddressField;
    to: EmailAddressField;
    reply_to: EmailAddressField;
    return_path: EmailAddressField;
  };
  authentication: {
    spf: string;
    dkim: string;
    dmarc: string;
    dkim_domain: string | null;
    spf_aligned: boolean;
    dkim_aligned: boolean;
    has_authentication_results: boolean;
  };
  received_hops: ReceivedHop[];
  analyzed_text: string;
  pretext_analysis: {
    language: string;
    risk_score: number;
    highlights: PretextHighlight[];
  };
  urls_extracted: Array<{ url: string; verdict: Verdict; risk_score: number }>;
  attachments: Array<{ filename: string; verdict: Verdict; risk_score: number; magic_type: string; sha256: string }>;
}

export interface ScanRecord<T = BaseModuleResult> {
  scan_id: string | null;
  case_id: string;
  module: ModuleName;
  department?: string;
  input_summary: string;
  risk_score: number;
  verdict: Verdict;
  mitre_ids: string[];
  integrity_sha256: string | null;
  created_at: string | null;
  result: T;
}

export interface AppSettings {
  language: "en" | "az" | "ru";
  mask_pii: boolean;
  offline_only: boolean;
  animations_enabled: boolean;
  org_mode: boolean;
  api_token_enabled: boolean;
  api_token: string;
  theme: string;
}

export interface AnalyticsOverview {
  total_scans: number;
  flagged_count: number;
  critical_count: number;
  avg_risk_score: number;
  verdict_breakdown: Record<Verdict, number>;
  module_breakdown: Record<string, number>;
  mitre_distribution: Array<{ id: string; count: number }>;
  tactic_distribution?: Array<{ id: string; count: number }>;
  department_breakdown?: Array<{ department: string; cases: number; flagged: number; avg_risk: number }>;
  timeline?: Array<{ date: string; total: number; flagged: number }>;
  recent_scans: Array<Omit<ScanRecord, "result">>;
}

export interface CampaignResponse {
  total_campaigns: number;
  multi_case_campaigns: number;
  campaigns: Array<{
    campaign_id: string;
    indicator_type: string;
    indicator: string;
    max_risk: number;
    cases: Array<{
      scan_id: string;
      case_id: string;
      module: string;
      risk_score: number;
      verdict: Verdict;
      created_at: string;
      summary: string;
    }>;
  }>;
  graph: {
    nodes: Array<{ id: string; type: "indicator" | "case"; subtype: string; label: string; risk_score: number; verdict?: string }>;
    edges: Array<{ source: string; target: string; relation: string }>;
  };
}

export interface MailScanSummaryItem {
  scan_id: string;
  case_id: string;
  subject: string;
  from_addr: string;
  verdict: Verdict;
  risk_score: number;
  created_at: string;
  uid?: number;
  filename?: string;
}

export interface ImapMonitorStatus {
  running: boolean;
  host: string;
  port: number;
  email_masked: string;
  folder: string;
  interval_sec: number;
  total_scanned: number;
  total_alerts: number;
  last_checked: string | null;
  last_error: string | null;
  recent_items: MailScanSummaryItem[];
}

export interface FolderWatcherStatus {
  running: boolean;
  folder_path: string;
  interval_sec: number;
  total_scanned: number;
  total_alerts: number;
  last_checked: string | null;
  last_error: string | null;
  recent_items: MailScanSummaryItem[];
}

export interface MailMonitorStatusResponse {
  presets: Record<string, { label: string; host: string; port: number }>;
  imap: ImapMonitorStatus;
  folder: FolderWatcherStatus;
}

export interface TechniqueLibraryItem {
  id: string;
  category: string;
  title: string;
  example: string;
  red_flags: string[];
  defense: string;
}
