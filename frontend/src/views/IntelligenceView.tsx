import { useEffect, useState } from "react";
import { generateTakedown, getCampaigns, getIocExportUrl } from "../api";
import { formatVerdictLabel, verdictChipClasses } from "../components/VerdictHeader";
import { CampaignGraph } from "../components/animations/CampaignGraph";
import type { CampaignResponse } from "../types";

export function IntelligenceView({ animationsEnabled }: { animationsEnabled: boolean }) {
  const [campaigns, setCampaigns] = useState<CampaignResponse | null>(null);
  const [domain, setDomain] = useState("kapitalbank-verify-az.xyz");
  const [brand, setBrand] = useState("Kapital Bank");
  const [caseId, setCaseId] = useState("LL-CASE");
  const [evidence, setEvidence] = useState("Display-name spoofing and credential harvesting form.");
  const [templates, setTemplates] = useState<{
    registrar_abuse: string;
    hosting_abuse: string;
    cert_az: string;
  } | null>(null);
  const [activeTpl, setActiveTpl] = useState<"cert_az" | "registrar_abuse" | "hosting_abuse">("cert_az");

  useEffect(() => {
    void getCampaigns().then(setCampaigns).catch(() => {});
  }, []);

  const handleGenerate = async () => {
    const res = await generateTakedown({
      domain,
      brand_name: brand,
      evidence_summary: evidence,
      case_id: caseId,
    });
    setTemplates(res);
  };

  return (
    <div className="space-y-8 ll-page-enter">
      {/* IOC Exports */}
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-[6px] border border-borderSubtle bg-surface px-5 py-4">
        <div>
          <h2 className="text-[14px] font-medium text-inkPrimary">IOC export &amp; blocklists</h2>
          <p className="mt-0.5 text-xs text-inkSecondary">
            Export correlated domains, URLs, SHA-256 hashes, masked IBANs, and phone indicators.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <a
            href={getIocExportUrl("stix2")}
            className="rounded-[6px] bg-accent px-3 py-1.5 font-medium text-white hover:bg-accentHover"
          >
            STIX 2.1
          </a>
          <a
            href={getIocExportUrl("csv")}
            className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-inkPrimary hover:border-inkMuted"
          >
            CSV
          </a>
          <a
            href={getIocExportUrl("json")}
            className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-inkPrimary hover:border-inkMuted"
          >
            JSON
          </a>
          <a
            href={getIocExportUrl("blocklist")}
            className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-inkPrimary hover:border-inkMuted"
          >
            Blocklist (.txt)
          </a>
        </div>
      </section>

      {/* Campaign Correlation Graph & Clusters */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-[14px] font-medium text-inkPrimary">Campaign correlation graph</h2>
          {campaigns && (
            <span className="font-data text-xs text-inkSecondary">
              {campaigns.total_campaigns} clusters · {campaigns.multi_case_campaigns} multi-case
            </span>
          )}
        </div>

        <CampaignGraph
          graph={campaigns?.graph ?? { nodes: [], edges: [] }}
          animationsEnabled={animationsEnabled}
        />

        {campaigns && campaigns.campaigns.length > 0 && (
          <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-borderSubtle text-inkSecondary">
                  <th className="px-4 py-2">Campaign</th>
                  <th className="px-4 py-2">Indicator type</th>
                  <th className="px-4 py-2">Shared indicator</th>
                  <th className="px-4 py-2">Cases</th>
                  <th className="px-4 py-2">Peak risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle">
                {campaigns.campaigns.map((c) => (
                  <tr key={c.campaign_id} className="hover:bg-raised/60">
                    <td className="px-4 py-2.5 font-data text-inkPrimary">{c.campaign_id}</td>
                    <td className="px-4 py-2.5 text-inkSecondary">{c.indicator_type}</td>
                    <td className="px-4 py-2.5 font-data text-inkPrimary">{c.indicator}</td>
                    <td className="px-4 py-2.5 font-data text-inkSecondary">{c.cases.length}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`inline-flex rounded-[4px] border px-2 py-0.5 text-xs font-medium ${verdictChipClasses(
                          c.max_risk >= 75 ? "CRITICAL" : c.max_risk >= 50 ? "HIGH RISK" : "SUSPICIOUS"
                        )}`}
                      >
                        {formatVerdictLabel(
                          c.max_risk >= 75 ? "CRITICAL" : c.max_risk >= 50 ? "HIGH RISK" : "SUSPICIOUS"
                        )}{" "}
                        ({c.max_risk})
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Takedown / CERT.az Complaint Generator */}
      <section className="space-y-4 border-t border-borderSubtle pt-6">
        <h2 className="text-[14px] font-medium text-inkPrimary">
          Takedown &amp; CERT.az incident report generator
        </h2>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[340px_1fr]">
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-inkSecondary">Phishing domain</label>
              <input
                type="text"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 font-data text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Impersonated brand</label>
              <input
                type="text"
                value={brand}
                onChange={(e) => setBrand(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Case reference</label>
              <input
                type="text"
                value={caseId}
                onChange={(e) => setCaseId(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 font-data text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Evidence summary</label>
              <textarea
                value={evidence}
                onChange={(e) => setEvidence(e.target.value)}
                rows={3}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface p-2.5 text-inkPrimary"
              />
            </div>
            <button
              type="button"
              onClick={() => void handleGenerate()}
              className="w-full rounded-[6px] bg-accent px-4 py-2 text-[13px] font-medium text-white hover:bg-accentHover"
            >
              Generate complaint letters
            </button>
          </div>

          <div className="space-y-3">
            <div className="inline-flex rounded-[6px] border border-borderSubtle bg-surface p-1 text-xs">
              {(
                [
                  { id: "cert_az", label: "CERT.az report" },
                  { id: "registrar_abuse", label: "Registrar abuse" },
                  { id: "hosting_abuse", label: "Hosting abuse" },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveTpl(t.id)}
                  className={`rounded-[4px] px-3 py-1 font-medium ${
                    activeTpl === t.id ? "bg-raised text-inkPrimary" : "text-inkSecondary"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <textarea
              readOnly={false}
              value={templates ? templates[activeTpl] : "Click 'Generate complaint letters' to create an editable template."}
              onChange={(e) => {
                if (!templates) return;
                setTemplates({ ...templates, [activeTpl]: e.target.value });
              }}
              rows={13}
              className="w-full rounded-[6px] border border-borderSubtle bg-surface p-3 font-data text-xs leading-relaxed text-inkPrimary"
            />
          </div>
        </div>
      </section>
    </div>
  );
}
