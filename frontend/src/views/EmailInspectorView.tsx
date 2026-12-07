import { useState, type DragEvent } from "react";
import { analyzeEmailFile, analyzeEmailRaw } from "../api";
import { FiveLayerResult } from "../components/FiveLayerResult";
import { formatVerdictLabel, verdictChipClasses } from "../components/VerdictHeader";
import { ScanningBar } from "../components/animations/ScanningBar";
import type { UiLang } from "../i18n";
import type { EmailResult, ScanRecord } from "../types";

interface EmailInspectorViewProps {
  activeRecord: ScanRecord<EmailResult> | null;
  lang: UiLang;
  animationsEnabled: boolean;
  onScanComplete: (record: ScanRecord<EmailResult>) => void;
}

export function EmailInspectorView({
  activeRecord,
  lang,
  animationsEnabled,
  onScanComplete,
}: EmailInspectorViewProps) {
  const [rawEmail, setRawEmail] = useState("");
  const [department, setDepartment] = useState("General");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);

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
