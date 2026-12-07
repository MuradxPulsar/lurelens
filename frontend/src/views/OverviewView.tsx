import { getDashboardPdfUrl } from "../api";
import { formatVerdictLabel, verdictChipClasses } from "../components/VerdictHeader";
import { tr, type UiLang } from "../i18n";
import type { AnalyticsOverview, ScanRecord, Verdict } from "../types";

interface OverviewViewProps {
  analytics: AnalyticsOverview | null;
  lang: UiLang;
  orgMode: boolean;
  onInspectScan: (scanId: string) => void;
  onPrimaryAction: () => void;
}

const VERDICT_SERIES: Array<{ key: Verdict; label: string; barClass: string }> = [
  { key: "CRITICAL", label: "Critical", barClass: "bg-sevCritical" },
  { key: "HIGH RISK", label: "High", barClass: "bg-sevHigh" },
  { key: "SUSPICIOUS", label: "Suspicious", barClass: "bg-sevSuspicious" },
  { key: "CLEAN", label: "Clean", barClass: "bg-sevClean" },
];

export function OverviewView({
  analytics,
  lang,
  orgMode,
  onInspectScan,
  onPrimaryAction,
}: OverviewViewProps) {
  const total = analytics?.total_scans ?? 0;
  const flagged = analytics?.flagged_count ?? 0;
  const critical = analytics?.critical_count ?? 0;
  const avgScore = analytics?.avg_risk_score ?? 0;
  const recent = analytics?.recent_scans ?? [];
  const mitreList = analytics?.mitre_distribution ?? [];
  const maxMitre = Math.max(1, ...mitreList.map((m) => m.count));
  const depts = analytics?.department_breakdown ?? [];
  const timeline = analytics?.timeline ?? [];

  return (
    <div className="space-y-8 ll-page-enter">
      {/* 1. Stat row */}
      <section aria-label="Key metrics">
        <div className="grid grid-cols-2 divide-y divide-borderSubtle rounded-[6px] border border-borderSubtle bg-surface sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <div className="px-5 py-4">
            <div className="text-xs text-inkSecondary">{tr(lang, "total_cases")}</div>
            <div className="mt-1 text-2xl font-medium text-inkPrimary tabular-nums">{total}</div>
          </div>
          <div className="px-5 py-4">
            <div className="text-xs text-inkSecondary">{tr(lang, "flagged")}</div>
            <div className="mt-1 text-2xl font-medium text-inkPrimary tabular-nums">{flagged}</div>
          </div>
          <div className="px-5 py-4">
            <div className="text-xs text-inkSecondary">{tr(lang, "critical")}</div>
            <div className="mt-1 text-2xl font-medium text-sevCritical tabular-nums">{critical}</div>
          </div>
          <div className="px-5 py-4">
            <div className="text-xs text-inkSecondary">{tr(lang, "mean_risk")}</div>
            <div className="mt-1 text-2xl font-medium text-inkPrimary tabular-nums">{avgScore}</div>
          </div>
        </div>
      </section>

      {/* 2. Recent cases */}
      <section aria-label="Recent cases">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-[14px] font-medium text-inkPrimary">{tr(lang, "recent_cases")}</h2>
          {total > 0 && (
            <a
              href={getDashboardPdfUrl()}
              target="_blank"
              rel="noreferrer"
              className="text-xs text-accent hover:underline"
            >
              {tr(lang, "export_dashboard_pdf")}
            </a>
          )}
        </div>

        {recent.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-[6px] border border-borderSubtle bg-surface px-5 py-6">
            <p className="ll-ambient-pulse text-[13px] text-inkSecondary">{tr(lang, "empty_cases")}</p>
            <button
              type="button"
              onClick={onPrimaryAction}
              className="rounded-[6px] bg-accent px-3.5 py-2 text-[13px] font-medium text-white hover:bg-accentHover"
            >
              {tr(lang, "analyze_artifact")}
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-borderSubtle text-xs font-medium text-inkSecondary">
                  <th className="px-4 py-2.5">Verdict</th>
                  <th className="px-4 py-2.5">Source</th>
                  <th className="px-4 py-2.5">Score</th>
                  <th className="px-4 py-2.5">Time</th>
                  <th className="px-4 py-2.5 text-right">Open</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle">
                {recent.map((scan: Omit<ScanRecord, "result">) => (
                  <tr key={scan.scan_id ?? scan.case_id} className="hover:bg-raised/60">
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-xs font-medium ${verdictChipClasses(
                          scan.verdict
                        )}`}
                      >
                        {formatVerdictLabel(scan.verdict)}
                      </span>
                    </td>
                    <td className="max-w-md truncate px-4 py-2.5 text-inkPrimary" title={scan.input_summary}>
                      {scan.input_summary}
                    </td>
                    <td className="px-4 py-2.5 font-data text-xs text-inkPrimary whitespace-nowrap">
                      {scan.risk_score}
                    </td>
                    <td className="px-4 py-2.5 font-data text-xs text-inkSecondary whitespace-nowrap">
                      {scan.created_at ? new Date(scan.created_at).toLocaleString() : "-"}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      {scan.scan_id && (
                        <button
                          type="button"
                          onClick={() => onInspectScan(scan.scan_id!)}
                          className="text-xs font-medium text-accent hover:underline"
                        >
                          Open
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. Verdict distribution and MITRE techniques */}
      <section className="grid grid-cols-1 gap-8 border-t border-borderSubtle pt-6 lg:grid-cols-2">
        <div>
          <h2 className="mb-3 text-[14px] font-medium text-inkPrimary">
            {tr(lang, "verdict_distribution")}
          </h2>
          <div className="space-y-3">
            {VERDICT_SERIES.map((item) => {
              const count = analytics?.verdict_breakdown?.[item.key] ?? 0;
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              return (
                <div key={item.key}>
                  <div className="mb-1.5 flex items-center justify-between text-xs">
                    <span className="text-inkSecondary">{item.label}</span>
                    <span className="font-data text-inkPrimary">{count}</span>
                  </div>
                  <div className="h-1 w-full overflow-hidden rounded-full bg-raised">
                    <div className={`h-full ${item.barClass}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div>
          <h2 className="mb-3 text-[14px] font-medium text-inkPrimary">
            {tr(lang, "mitre_techniques")}
          </h2>
          {mitreList.length === 0 ? (
            <p className="text-[13px] text-inkMuted">No techniques recorded yet.</p>
          ) : (
            <div className="space-y-3">
              {mitreList.slice(0, 6).map((m) => {
                const pct = Math.round((m.count / maxMitre) * 100);
                return (
                  <div key={m.id}>
                    <div className="mb-1.5 flex items-center justify-between text-xs">
                      <span className="font-data text-inkSecondary">{m.id}</span>
                      <span className="font-data text-inkPrimary">{m.count}</span>
                    </div>
                    <div className="h-1 w-full overflow-hidden rounded-full bg-raised">
                      <div className="h-full bg-inkSecondary" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Organization Mode: Department Targeting & Timeline */}
      {orgMode && (depts.length > 0 || timeline.length > 0) && (
        <section className="grid grid-cols-1 gap-8 border-t border-borderSubtle pt-6 lg:grid-cols-2">
          <div>
            <h2 className="mb-3 text-[14px] font-medium text-inkPrimary">Department exposure</h2>
            <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-borderSubtle text-inkSecondary">
                    <th className="px-3 py-2">Department</th>
                    <th className="px-3 py-2">Cases</th>
                    <th className="px-3 py-2">Flagged</th>
                    <th className="px-3 py-2">Mean risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderSubtle">
                  {depts.map((d) => (
                    <tr key={d.department}>
                      <td className="px-3 py-2 text-inkPrimary">{d.department}</td>
                      <td className="px-3 py-2 font-data text-inkSecondary">{d.cases}</td>
                      <td className="px-3 py-2 font-data text-inkPrimary">{d.flagged}</td>
                      <td className="px-3 py-2 font-data text-inkSecondary">{d.avg_risk}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div>
            <h2 className="mb-3 text-[14px] font-medium text-inkPrimary">Daily detection trend</h2>
            <div className="space-y-2">
              {timeline.map((t) => (
                <div key={t.date} className="grid grid-cols-[90px_1fr_50px] items-center gap-3 text-xs">
                  <span className="font-data text-inkSecondary">{t.date}</span>
                  <div className="h-1.5 overflow-hidden rounded-full bg-raised">
                    <div
                      className="h-full bg-sevHigh"
                      style={{ width: `${t.total > 0 ? Math.round((t.flagged / t.total) * 100) : 0}%` }}
                    />
                  </div>
                  <span className="text-right font-data text-inkPrimary">
                    {t.flagged}/{t.total}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
