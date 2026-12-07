import { getJsonReportUrl, getPdfReportUrl } from "../api";
import type { Verdict } from "../types";

export function formatVerdictLabel(verdict: Verdict | string): string {
  switch (verdict) {
    case "CRITICAL":
      return "Critical";
    case "HIGH RISK":
      return "High";
    case "SUSPICIOUS":
      return "Suspicious";
    default:
      return "Clean";
  }
}

export function verdictChipClasses(verdict: Verdict | string): string {
  switch (verdict) {
    case "CRITICAL":
      return "border-sevCritical/40 bg-sevCritical/10 text-sevCritical";
    case "HIGH RISK":
      return "border-sevHigh/40 bg-sevHigh/10 text-sevHigh";
    case "SUSPICIOUS":
      return "border-sevSuspicious/40 bg-sevSuspicious/10 text-sevSuspicious";
    default:
      return "border-sevClean/40 bg-sevClean/10 text-sevClean";
  }
}

export function riskBarClass(score: number): string {
  if (score >= 75) return "bg-sevCritical";
  if (score >= 50) return "bg-sevHigh";
  if (score >= 25) return "bg-sevSuspicious";
  return "bg-sevClean";
}

interface VerdictHeaderProps {
  caseId: string;
  scanId: string | null;
  verdict: Verdict;
  riskScore: number;
  summary: string;
  integritySha256: string | null;
}

export function VerdictHeader({
  caseId,
  scanId,
  verdict,
  riskScore,
  summary,
  integritySha256,
}: VerdictHeaderProps) {
  return (
    <div className="border-b border-borderSubtle pb-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <span
            className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-xs font-medium ${verdictChipClasses(
              verdict
            )}`}
          >
            {formatVerdictLabel(verdict)}
          </span>
          <span className="font-data text-[13px] font-medium text-inkPrimary">
            {riskScore} / 100
          </span>
          <div className="h-1 w-24 overflow-hidden rounded-full bg-raised">
            <div
              className={`h-full ${riskBarClass(riskScore)}`}
              style={{ width: `${riskScore}%` }}
            />
          </div>
          <span className="font-data text-xs text-inkSecondary">{caseId}</span>
        </div>

        {scanId && (
          <div className="flex items-center gap-3 text-xs">
            <a
              href={getPdfReportUrl(scanId)}
              target="_blank"
              rel="noreferrer"
              className="text-accent hover:underline"
            >
              Export report
            </a>
            <a
              href={getJsonReportUrl(scanId)}
              target="_blank"
              rel="noreferrer"
              className="text-inkSecondary hover:text-inkPrimary hover:underline"
            >
              Export JSON
            </a>
          </div>
        )}
      </div>

      <p className="mt-2 truncate text-[13px] text-inkPrimary" title={summary}>
        {summary}
      </p>
      {integritySha256 && (
        <p className="mt-1 truncate font-data text-xs text-inkMuted" title={integritySha256}>
          {integritySha256}
        </p>
      )}
    </div>
  );
}
