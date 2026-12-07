import { useCallback, useEffect, useState, type DragEvent } from "react";
import {
  analyzeEmailFile,
  analyzeEmailRaw,
  getMailMonitorStatus,
  getScanById,
  scanImapInbox,
  startFolderWatcher,
  startImapMonitor,
  stopFolderWatcher,
  stopImapMonitor,
  testImapConnection,
} from "../api";
import { FiveLayerResult } from "../components/FiveLayerResult";
import { formatVerdictLabel, verdictChipClasses } from "../components/VerdictHeader";
import { ScanningBar } from "../components/animations/ScanningBar";
import type { UiLang } from "../i18n";
import type {
  EmailResult,
  FolderWatcherStatus,
  ImapMonitorStatus,
  MailScanSummaryItem,
  ScanRecord,
} from "../types";

type EmailInputMode = "manual" | "imap" | "folder";

const IMAP_PROVIDER_PRESETS: Record<string, { label: string; host: string; port: number }> = {
  gmail: { label: "Gmail (App Password)", host: "imap.gmail.com", port: 993 },
  outlook: { label: "Outlook / Microsoft 365", host: "outlook.office365.com", port: 993 },
  yandex: { label: "Yandex Mail", host: "imap.yandex.com", port: 993 },
  mailru: { label: "Mail.ru", host: "imap.mail.ru", port: 993 },
  custom: { label: "Custom IMAP Server", host: "", port: 993 },
};

interface EmailInspectorViewProps {
  activeRecord: ScanRecord<EmailResult> | null;
  lang: UiLang;
  animationsEnabled: boolean;
  onScanComplete: (record: ScanRecord<EmailResult>) => void;
  onCasesRefresh?: () => void;
}

export function EmailInspectorView({
  activeRecord,
  lang,
  animationsEnabled,
  onScanComplete,
  onCasesRefresh,
}: EmailInspectorViewProps) {
  const [inputMode, setInputMode] = useState<EmailInputMode>("manual");
  const [rawEmail, setRawEmail] = useState("");
  const [department, setDepartment] = useState("General");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);

  // Live IMAP state (password stays strictly in component memory, never persisted)
  const [imapPreset, setImapPreset] = useState("gmail");
  const [imapHost, setImapHost] = useState("imap.gmail.com");
  const [imapPort, setImapPort] = useState(993);
  const [imapEmail, setImapEmail] = useState("");
  const [imapPassword, setImapPassword] = useState("");
  const [imapFolder, setImapFolder] = useState("INBOX");
  const [imapLimit, setImapLimit] = useState(10);
  const [imapUnseenOnly, setImapUnseenOnly] = useState(false);
  const [imapTestInfo, setImapTestInfo] = useState<string | null>(null);
  const [imapScanItems, setImapScanItems] = useState<MailScanSummaryItem[]>([]);
  const [imapStatus, setImapStatus] = useState<ImapMonitorStatus | null>(null);

  // Local folder watcher state
  const [watchFolderPath, setWatchFolderPath] = useState("");
  const [folderStatus, setFolderStatus] = useState<FolderWatcherStatus | null>(null);

  const fetchMailStatus = useCallback(async () => {
    try {
      const st = await getMailMonitorStatus();
      setImapStatus(st.imap);
      setFolderStatus(st.folder);
      if (st.imap.recent_items.length > 0) {
        setImapScanItems(st.imap.recent_items);
      }
      if (!watchFolderPath && st.folder.folder_path) {
        setWatchFolderPath(st.folder.folder_path);
      }
    } catch {
      // ignore if engine offline
    }
  }, [watchFolderPath]);

  useEffect(() => {
    void fetchMailStatus();
  }, [fetchMailStatus]);

  useEffect(() => {
    if (!imapStatus?.running && !folderStatus?.running) return;
    const id = window.setInterval(() => {
      void fetchMailStatus();
      onCasesRefresh?.();
    }, 10000);
    return () => window.clearInterval(id);
  }, [imapStatus?.running, folderStatus?.running, fetchMailStatus, onCasesRefresh]);

  const handleOpenScannedItem = async (scanId: string) => {
    setError(null);
    try {
      const rec = await getScanById(scanId);
      onScanComplete(rec as ScanRecord<EmailResult>);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan record.");
    }
  };

  const handleImapPresetChange = (key: string) => {
    setImapPreset(key);
    const preset = IMAP_PROVIDER_PRESETS[key];
    if (preset && preset.host) {
      setImapHost(preset.host);
      setImapPort(preset.port);
    }
  };

  const handleTestImap = async () => {
    setLoading(true);
    setError(null);
    setImapTestInfo(null);
    try {
      const res = await testImapConnection({
        host: imapHost,
        port: imapPort,
        email: imapEmail,
        password: imapPassword,
        folder: imapFolder,
      });
      setImapTestInfo(
        `Connected to ${res.host} (${res.folder}): ${res.total_messages} messages, ${res.unseen_messages} unread.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "IMAP connection failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleScanImapNow = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await scanImapInbox({
        host: imapHost,
        port: imapPort,
        email: imapEmail,
        password: imapPassword,
        folder: imapFolder,
        limit: imapLimit,
        unseen_only: imapUnseenOnly,
        department,
      });
      setImapScanItems(res.items);
      setImapTestInfo(`Scanned ${res.scanned_count} email(s); flagged ${res.alert_count} high-risk.`);
      onCasesRefresh?.();
      if (res.items.length > 0) {
        await handleOpenScannedItem(res.items[0].scan_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "IMAP inbox scan failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleToggleImapMonitor = async () => {
    setLoading(true);
    setError(null);
    try {
      if (imapStatus?.running) {
        const st = await stopImapMonitor();
        setImapStatus(st);
      } else {
        const st = await startImapMonitor({
          host: imapHost,
          port: imapPort,
          email: imapEmail,
          password: imapPassword,
          folder: imapFolder,
          interval_sec: 30,
          initial_limit: 5,
          department,
        });
        setImapStatus(st);
        setImapScanItems(st.recent_items);
        onCasesRefresh?.();
        if (st.recent_items.length > 0) {
          await handleOpenScannedItem(st.recent_items[0].scan_id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle live IMAP monitor.");
    } finally {
      setLoading(false);
    }
  };

  const handleToggleFolderWatcher = async () => {
    setLoading(true);
    setError(null);
    try {
      if (folderStatus?.running) {
        const st = await stopFolderWatcher();
        setFolderStatus(st);
      } else {
        const st = await startFolderWatcher({
          folder_path: watchFolderPath,
          department,
          interval_sec: 5,
        });
        setFolderStatus(st);
        onCasesRefresh?.();
        if (st.recent_items.length > 0) {
          await handleOpenScannedItem(st.recent_items[0].scan_id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle folder watcher.");
    } finally {
      setLoading(false);
    }
  };

  const handleAnalyzeRaw = async () => {
    if (!rawEmail.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const rec = await analyzeEmailRaw(rawEmail, department);
      onScanComplete(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze email.");
    } finally {
      setLoading(false);
    }
  };

  const handleFile = async (file: File) => {
    setLoading(true);
    setError(null);
    try {
      const rec = await analyzeEmailFile(file, department);
      onScanComplete(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to parse email file.");
    } finally {
      setLoading(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleFile(file);
  };

  const data = activeRecord?.result;

  const emailEvidence = data ? (
    <div className="space-y-4">
      <div className="overflow-x-auto border-t border-borderSubtle">
        <table className="w-full text-left text-[13px]">
          <tbody className="divide-y divide-borderSubtle">
            <tr>
              <th className="w-40 whitespace-nowrap py-2 pr-4 font-medium text-inkSecondary">From</th>
              <td className="break-all py-2 font-data text-xs text-inkPrimary">
                {data.headers.from.raw || "-"}
              </td>
            </tr>
            <tr>
              <th className="whitespace-nowrap py-2 pr-4 font-medium text-inkSecondary">Reply-To</th>
              <td className="break-all py-2 font-data text-xs text-inkPrimary">
                {data.headers.reply_to.raw || "-"}
              </td>
            </tr>
            <tr>
              <th className="whitespace-nowrap py-2 pr-4 font-medium text-inkSecondary">Return-Path</th>
              <td className="break-all py-2 font-data text-xs text-inkPrimary">
                {data.headers.return_path.raw || "-"}
              </td>
            </tr>
            <tr>
              <th className="whitespace-nowrap py-2 pr-4 font-medium text-inkSecondary">Authentication</th>
              <td className="py-2 font-data text-xs text-inkPrimary">
                SPF: {data.authentication.spf} · DKIM: {data.authentication.dkim} · DMARC:{" "}
                {data.authentication.dmarc}
              </td>
            </tr>
            <tr>
              <th className="whitespace-nowrap py-2 pr-4 font-medium text-inkSecondary">Originating IP</th>
              <td className="py-2 font-data text-xs text-inkPrimary">
                {data.x_originating_ip || "-"}
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      {data.received_hops.length > 0 && (
        <div>
          <h3 className="mb-2 text-[13px] font-medium text-inkPrimary">Relay path</h3>
          <div className="overflow-x-auto border-t border-borderSubtle">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-borderSubtle font-medium text-inkSecondary">
                  <th className="py-2 pr-3">Hop</th>
                  <th className="py-2 pr-3">From</th>
                  <th className="py-2 pr-3">By</th>
                  <th className="py-2 pr-3">IP</th>
                  <th className="py-2">Protocol</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle">
                {data.received_hops.map((hop) => (
                  <tr key={hop.hop}>
                    <td className="py-2 pr-3 font-data text-inkSecondary">{hop.hop}</td>
                    <td className="py-2 pr-3 font-data text-inkPrimary">{hop.from_host}</td>
                    <td className="py-2 pr-3 font-data text-inkPrimary">{hop.by_host}</td>
                    <td className="py-2 pr-3 font-data text-inkSecondary">{hop.ip || "-"}</td>
                    <td className="py-2 font-data text-inkSecondary">{hop.protocol}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {data.urls_extracted.length > 0 && (
        <div>
          <h3 className="mb-2 text-[13px] font-medium text-inkPrimary">Extracted URLs</h3>
          <div className="overflow-x-auto border-t border-borderSubtle">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-borderSubtle font-medium text-inkSecondary">
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2">URL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle">
                {data.urls_extracted.map((u, idx) => (
                  <tr key={idx}>
                    <td className="py-2 pr-3 whitespace-nowrap">
                      <span
                        className={`inline-flex rounded-[4px] border px-2 py-0.5 text-xs font-medium ${verdictChipClasses(
                          u.verdict
                        )}`}
                      >
                        {formatVerdictLabel(u.verdict)}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-data text-inkPrimary">{u.risk_score}</td>
                    <td className="break-all py-2 font-data text-inkSecondary">{u.url}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  ) : null;

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[360px_1fr] ll-page-enter">
      {/* Left pane */}
      <div className="space-y-4">
        <div className="grid grid-cols-3 rounded-[6px] border border-borderSubtle bg-surface p-0.5 text-xs">
          {(
            [
              ["manual", "Manual (.eml)"],
              ["imap", "Live IMAP"],
              ["folder", "Folder Watch"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setInputMode(id);
                setError(null);
              }}
              className={`rounded-[4px] px-2 py-1.5 font-medium transition-colors ${
                inputMode === id
                  ? "bg-raised text-inkPrimary"
                  : "text-inkSecondary hover:text-inkPrimary"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="space-y-1.5">
          <label htmlFor="email-dept" className="block text-xs font-medium text-inkSecondary">
            Target department
          </label>
          <select
            id="email-dept"
            value={department}
            onChange={(e) => setDepartment(e.target.value)}
            className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 text-[13px] text-inkPrimary"
          >
            <option value="General">General</option>
            <option value="Finance">Finance</option>
            <option value="HR">HR</option>
            <option value="IT">IT</option>
            <option value="Executive">Executive</option>
          </select>
        </div>

        {inputMode === "manual" && (
          <>
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={handleDrop}
              className={`rounded-[6px] border border-dashed p-5 text-center transition-colors ${
                dragOver ? "border-accent bg-raised" : "border-borderSubtle bg-surface"
              }`}
            >
              <p className="text-[13px] text-inkPrimary">Drop an .eml file here</p>
              <p className="mt-1 text-xs text-inkMuted">RFC-5322 email messages up to 15 MB</p>
              <label className="mt-3 inline-block cursor-pointer rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-xs font-medium text-inkPrimary hover:border-inkMuted">
                Choose file
                <input
                  type="file"
                  accept=".eml,.txt,message/rfc822"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleFile(f);
                  }}
                />
              </label>
            </div>

            <div className="space-y-2">
              <label htmlFor="raw-email-input" className="block text-xs font-medium text-inkSecondary">
                Raw headers and body
              </label>
              <textarea
                id="raw-email-input"
                value={rawEmail}
                onChange={(e) => setRawEmail(e.target.value)}
                rows={10}
                placeholder="Return-Path: <...>&#10;From: ...&#10;Subject: ..."
                className="w-full rounded-[6px] border border-borderSubtle bg-surface p-3 font-data text-xs text-inkPrimary placeholder:text-inkMuted"
              />
            </div>

            <button
              type="button"
              disabled={loading || !rawEmail.trim()}
              onClick={handleAnalyzeRaw}
              className="w-full rounded-[6px] bg-accent px-4 py-2 text-[13px] font-medium text-white hover:bg-accentHover disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading ? "Analyzing email..." : "Analyze email"}
            </button>
          </>
        )}

        {inputMode === "imap" && (
          <div className="space-y-3">
            <div className="space-y-1.5">
              <label htmlFor="imap-preset" className="block text-xs font-medium text-inkSecondary">
                Mail provider
              </label>
              <select
                id="imap-preset"
                value={imapPreset}
                onChange={(e) => handleImapPresetChange(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 text-[13px] text-inkPrimary"
              >
                {Object.entries(IMAP_PROVIDER_PRESETS).map(([k, p]) => (
                  <option key={k} value={k}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-[1fr_84px] gap-2">
              <div className="space-y-1">
                <label htmlFor="imap-host" className="block text-xs font-medium text-inkSecondary">
                  IMAP host
                </label>
                <input
                  id="imap-host"
                  type="text"
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                  placeholder="imap.gmail.com"
                  className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 font-data text-xs text-inkPrimary"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="imap-port" className="block text-xs font-medium text-inkSecondary">
                  Port
                </label>
                <input
                  id="imap-port"
                  type="number"
                  value={imapPort}
                  onChange={(e) => setImapPort(Number(e.target.value) || 993)}
                  className="w-full rounded-[6px] border border-borderSubtle bg-surface px-2.5 py-1.5 font-data text-xs text-inkPrimary"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="imap-email" className="block text-xs font-medium text-inkSecondary">
                Email address
              </label>
              <input
                id="imap-email"
                type="email"
                value={imapEmail}
                onChange={(e) => setImapEmail(e.target.value)}
                placeholder="name@company.com"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 text-[13px] text-inkPrimary"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="imap-password" className="block text-xs font-medium text-inkSecondary">
                App Password / IMAP Password
              </label>
              <input
                id="imap-password"
                type="password"
                value={imapPassword}
                onChange={(e) => setImapPassword(e.target.value)}
                placeholder="16-char App Password (memory-only)"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 text-[13px] text-inkPrimary"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label htmlFor="imap-folder" className="block text-xs font-medium text-inkSecondary">
                  Folder
                </label>
                <input
                  id="imap-folder"
                  type="text"
                  value={imapFolder}
                  onChange={(e) => setImapFolder(e.target.value)}
                  className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 font-data text-xs text-inkPrimary"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="imap-limit" className="block text-xs font-medium text-inkSecondary">
                  Fetch latest
                </label>
                <select
                  id="imap-limit"
                  value={imapLimit}
                  onChange={(e) => setImapLimit(Number(e.target.value))}
                  className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 text-xs text-inkPrimary"
                >
                  <option value={5}>5 emails</option>
                  <option value={10}>10 emails</option>
                  <option value={25}>25 emails</option>
                </select>
              </div>
            </div>

            <label className="flex cursor-pointer items-center gap-2 text-xs text-inkSecondary">
              <input
                type="checkbox"
                checked={imapUnseenOnly}
                onChange={(e) => setImapUnseenOnly(e.target.checked)}
              />
              Unread messages only (read-only peek)
            </label>

            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={loading || !imapHost.trim() || !imapEmail.trim() || !imapPassword}
                onClick={handleTestImap}
                className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-xs font-medium text-inkPrimary hover:border-accent disabled:cursor-not-allowed disabled:opacity-50"
              >
                Test connection
              </button>
              <button
                type="button"
                disabled={loading || !imapHost.trim() || !imapEmail.trim() || !imapPassword}
                onClick={handleScanImapNow}
                className="rounded-[6px] bg-accent px-3 py-1.5 text-xs font-medium text-white hover:bg-accentHover disabled:cursor-not-allowed disabled:opacity-50"
              >
                Scan inbox now
              </button>
            </div>

            <button
              type="button"
              disabled={loading || (!imapStatus?.running && (!imapHost.trim() || !imapEmail.trim() || !imapPassword))}
              onClick={handleToggleImapMonitor}
              className={`w-full rounded-[6px] border px-3 py-2 text-xs font-medium ${
                imapStatus?.running
                  ? "border-sevCritical text-sevCritical hover:bg-raised"
                  : "border-borderSubtle bg-surface text-inkPrimary hover:border-accent"
              } disabled:cursor-not-allowed disabled:opacity-50`}
            >
              {imapStatus?.running ? "Stop live monitor" : "Start live monitor (every 30s)"}
            </button>

            {imapTestInfo && <p className="text-xs text-sevClean">{imapTestInfo}</p>}

            {imapStatus && (imapStatus.running || imapStatus.total_scanned > 0) && (
              <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs text-inkSecondary space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-inkPrimary">
                    Monitor: {imapStatus.running ? "Active" : "Stopped"}
                  </span>
                  <span className="font-data">
                    {imapStatus.total_scanned} scanned · {imapStatus.total_alerts} alerts
                  </span>
                </div>
                {imapStatus.last_checked && (
                  <div className="font-data text-inkMuted">Last check: {imapStatus.last_checked}</div>
                )}
                {imapStatus.last_error && (
                  <div className="text-sevCritical">{imapStatus.last_error}</div>
                )}
              </div>
            )}

            {imapScanItems.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-inkSecondary">Scanned inbox messages</div>
                <ul className="max-h-56 divide-y divide-borderSubtle overflow-y-auto rounded-[6px] border border-borderSubtle bg-surface">
                  {imapScanItems.map((item) => (
                    <li key={item.scan_id}>
                      <button
                        type="button"
                        onClick={() => void handleOpenScannedItem(item.scan_id)}
                        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left hover:bg-raised"
                      >
                        <div className="min-w-0">
                          <div className="truncate text-xs font-medium text-inkPrimary">
                            {item.subject}
                          </div>
                          <div className="truncate font-data text-[11px] text-inkMuted">
                            {item.from_addr}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-medium ${verdictChipClasses(
                            item.verdict
                          )}`}
                        >
                          {item.risk_score}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {inputMode === "folder" && (
          <div className="space-y-3">
            <div className="space-y-1.5">
              <label htmlFor="watch-folder-path" className="block text-xs font-medium text-inkSecondary">
                Local .eml watch directory
              </label>
              <input
                id="watch-folder-path"
                type="text"
                value={watchFolderPath}
                onChange={(e) => setWatchFolderPath(e.target.value)}
                placeholder="C:\Users\...\Downloads"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-1.5 font-data text-xs text-inkPrimary"
              />
              <p className="text-xs text-inkMuted">
                Automatically scans any new .eml message saved into this folder every 5 seconds.
              </p>
            </div>

            <button
              type="button"
              disabled={loading || (!folderStatus?.running && !watchFolderPath.trim())}
              onClick={handleToggleFolderWatcher}
              className={`w-full rounded-[6px] px-4 py-2 text-[13px] font-medium ${
                folderStatus?.running
                  ? "border border-sevCritical bg-surface text-sevCritical hover:bg-raised"
                  : "bg-accent text-white hover:bg-accentHover"
              } disabled:cursor-not-allowed disabled:opacity-50`}
            >
              {folderStatus?.running ? "Stop folder watcher" : "Start folder watcher"}
            </button>

            {folderStatus && (folderStatus.running || folderStatus.total_scanned > 0) && (
              <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs text-inkSecondary space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-inkPrimary">
                    Watcher: {folderStatus.running ? "Active" : "Stopped"}
                  </span>
                  <span className="font-data">
                    {folderStatus.total_scanned} scanned · {folderStatus.total_alerts} alerts
                  </span>
                </div>
                {folderStatus.last_checked && (
                  <div className="font-data text-inkMuted">Last check: {folderStatus.last_checked}</div>
                )}
                {folderStatus.last_error && (
                  <div className="text-sevCritical">{folderStatus.last_error}</div>
                )}
              </div>
            )}

            {folderStatus && folderStatus.recent_items.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-inkSecondary">Auto-scanned .eml files</div>
                <ul className="max-h-56 divide-y divide-borderSubtle overflow-y-auto rounded-[6px] border border-borderSubtle bg-surface">
                  {folderStatus.recent_items.map((item) => (
                    <li key={item.scan_id}>
                      <button
                        type="button"
                        onClick={() => void handleOpenScannedItem(item.scan_id)}
                        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left hover:bg-raised"
                      >
                        <div className="min-w-0">
                          <div className="truncate text-xs font-medium text-inkPrimary">
                            {item.subject}
                          </div>
                          <div className="truncate font-data text-[11px] text-inkMuted">
                            {item.filename || item.from_addr}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-medium ${verdictChipClasses(
                            item.verdict
                          )}`}
                        >
                          {item.risk_score}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        <ScanningBar active={loading} label="Running header, URL, and Cialdini analysis..." />

        {error && (
          <p role="alert" className="text-xs text-sevCritical">
            {error}
          </p>
        )}
      </div>

      {/* Right pane */}
      <div className="min-w-0 lg:border-l lg:border-borderSubtle lg:pl-8">
        {!activeRecord || !data ? (
          <div className="rounded-[6px] border border-borderSubtle bg-surface px-5 py-8 text-[13px] text-inkSecondary">
            Upload an .eml file or paste raw headers to run the 5-layer forensic and social engineering pipeline.
          </div>
        ) : (
          <FiveLayerResult
            record={activeRecord}
            lang={lang}
            animationsEnabled={animationsEnabled}
            extraEvidence={emailEvidence}
          />
        )}
      </div>
    </div>
  );
}
