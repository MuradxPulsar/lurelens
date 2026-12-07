import { getJsonReportUrl, getPdfReportUrl } from "../api";
import { formatVerdictLabel, verdictChipClasses } from "../components/VerdictHeader";
import type { ScanRecord } from "../types";

interface HistoryReportsViewProps {
  scans: Array<Omit<ScanRecord, "result">>;
  moduleFilter: string;
  onChangeFilter: (mod: string) => void;
  onInspectScan: (scanId: string) => void;
  onDeleteScan: (scanId: string) => void;
}

const MODULES: Array<{ id: string; label: string }> = [
  { id: "all", label: "All" },
  { id: "email", label: "Email" },
  { id: "messages", label: "Messages" },
  { id: "pretext", label: "Pretext" },
  { id: "vishing", label: "Vishing" },
  { id: "bec", label: "BEC" },
  { id: "url", label: "URL" },
  { id: "quishing", label: "Quishing" },
  { id: "attachment", label: "Attachment" },
  { id: "mfa_fatigue", label: "MFA" },
];

export function HistoryReportsView({
  scans,
  moduleFilter,
  onChangeFilter,
  onInspectScan,
  onDeleteScan,
}: HistoryReportsViewProps) {
  return (
    <div className="space-y-4 ll-page-enter">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap rounded-[6px] border border-borderSubtle bg-surface p-1">
          {MODULES.map((mod) => (
            <button
              key={mod.id}
              type="button"
              onClick={() => onChangeFilter(mod.id)}
              className={`rounded-[4px] px-2.5 py-1 text-xs font-medium transition-colors ${
                moduleFilter === mod.id
                  ? "bg-raised text-inkPrimary"
                  : "text-inkSecondary hover:text-inkPrimary"
              }`}
            >
              {mod.label}
            </button>
          ))}
        </div>
        <span className="text-xs text-inkSecondary">{scans.length} cases</span>
      </div>

      <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
        {scans.length === 0 ? (
          <p className="px-5 py-8 text-center text-[13px] text-inkSecondary">
            No cases recorded for this filter.
          </p>
        ) : (
          <table className="w-full text-left text-[13px]">
            <thead>
              <tr className="border-b border-borderSubtle text-xs font-medium text-inkSecondary">
                <th className="px-4 py-2.5">Case</th>
                <th className="px-4 py-2.5">Verdict</th>
                <th className="px-4 py-2.5">Module</th>
                <th className="px-4 py-2.5">Source</th>
                <th className="px-4 py-2.5">Score</th>
                <th className="px-4 py-2.5">Time</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle">
              {scans.map((s) => (
                <tr key={s.scan_id ?? s.case_id} className="hover:bg-raised/60">
                  <td className="px-4 py-2.5 font-data text-xs text-inkPrimary whitespace-nowrap">
                    {s.case_id}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span
                      className={`inline-flex rounded-[4px] border px-2 py-0.5 text-xs font-medium ${verdictChipClasses(
                        s.verdict
                      )}`}
                    >
                      {formatVerdictLabel(s.verdict)}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-xs text-inkSecondary whitespace-nowrap">{s.module}</td>
                  <td className="max-w-xs truncate px-4 py-2.5 text-inkPrimary" title={s.input_summary}>
                    {s.input_summary}
                  </td>
                  <td className="px-4 py-2.5 font-data text-xs text-inkPrimary whitespace-nowrap">
                    {s.risk_score}
                  </td>
                  <td className="px-4 py-2.5 font-data text-xs text-inkSecondary whitespace-nowrap">
                    {s.created_at ? new Date(s.created_at).toLocaleString() : "-"}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    {s.scan_id && (
                      <div className="inline-flex items-center gap-3 text-xs">
                        <button
                          type="button"
                          onClick={() => onInspectScan(s.scan_id!)}
                          className="font-medium text-accent hover:underline"
                        >
                          Open
                        </button>
                        <a
                          href={getPdfReportUrl(s.scan_id)}
                          target="_blank"
                          rel="noreferrer"
                          className="text-inkSecondary hover:text-inkPrimary hover:underline"
                        >
                          PDF
                        </a>
                        <a
                          href={getJsonReportUrl(s.scan_id)}
                          target="_blank"
                          rel="noreferrer"
                          className="text-inkSecondary hover:text-inkPrimary hover:underline"
                        >
                          JSON
                        </a>
                        <button
                          type="button"
                          onClick={() => onDeleteScan(s.scan_id!)}
                          className="text-inkMuted hover:text-sevCritical"
                        >
                          Delete
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
