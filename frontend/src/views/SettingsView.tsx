import { useState } from "react";
import { importCasesJson } from "../api";
import type { AppSettings, SampleFixture } from "../types";

interface SettingsViewProps {
  settings: AppSettings;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  samples: SampleFixture[];
  runningSampleId: string | null;
  onLoadSample: (sampleId: string) => void;
  onCasesImported: () => void;
  apiOnline: boolean;
}

export function SettingsView({
  settings,
  onUpdateSettings,
  samples,
  runningSampleId,
  onLoadSample,
  onCasesImported,
  apiOnline,
}: SettingsViewProps) {
  const [importStatus, setImportStatus] = useState<string | null>(null);

  const handleImportFile = async (file: File) => {
    try {
      const txt = await file.text();
      const parsed = JSON.parse(txt);
      const res = await importCasesJson(parsed);
      setImportStatus(`Imported ${res.imported} case(s).`);
      onCasesImported();
    } catch {
      setImportStatus("Invalid backup JSON file.");
    }
  };

  return (
    <div className="max-w-3xl space-y-8 ll-page-enter">
      {/* Preferences */}
      <section aria-label="Preferences" className="space-y-3">
        <h2 className="text-[14px] font-medium text-inkPrimary">Preferences</h2>
        <div className="divide-y divide-borderSubtle rounded-[6px] border border-borderSubtle bg-surface text-[13px]">
          <div className="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">Interface language</div>
              <div className="text-xs text-inkSecondary">Azerbaijani, English, or Russian</div>
            </div>
            <select
              value={settings.language}
              onChange={(e) => onUpdateSettings({ language: e.target.value as "en" | "az" | "ru" })}
              className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-xs text-inkPrimary"
            >
              <option value="en">English (EN)</option>
              <option value="az">Azərbaycan (AZ)</option>
              <option value="ru">Русский (RU)</option>
            </select>
          </div>

          <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">Mask sensitive PII by default</div>
              <div className="text-xs text-inkSecondary">
                Masks IBANs, card numbers, phone numbers, and email local parts in stored cases and exports
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.mask_pii}
              onChange={(e) => onUpdateSettings({ mask_pii: e.target.checked })}
            />
          </label>

          <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">Strict offline mode</div>
              <div className="text-xs text-inkSecondary">
                Disables optional live DNS/TLS lookups; all detection runs 100% locally
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.offline_only}
              onChange={(e) => onUpdateSettings({ offline_only: e.target.checked })}
            />
          </label>

          <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">UI animations</div>
              <div className="text-xs text-inkSecondary">
                Toggle risk gauge count-up, radar sweep, and page transitions (also obeys OS reduced-motion)
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.animations_enabled}
              onChange={(e) => onUpdateSettings({ animations_enabled: e.target.checked })}
            />
          </label>

          <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">Organization mode</div>
              <div className="text-xs text-inkSecondary">
                Show department targeting breakdown and daily trend charts on Overview
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.org_mode}
              onChange={(e) => onUpdateSettings({ org_mode: e.target.checked })}
            />
          </label>

          <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3">
            <div>
              <div className="font-medium text-inkPrimary">Localhost API token protection</div>
              <div className="text-xs text-inkSecondary">
                Require X-LureLens-Token header for external CLI/extension requests
                {settings.api_token_enabled && settings.api_token ? ` (${settings.api_token})` : ""}
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.api_token_enabled}
              onChange={(e) => onUpdateSettings({ api_token_enabled: e.target.checked })}
            />
          </label>
        </div>
      </section>

      {/* Backup / Export & Import */}
      <section aria-label="Case data management" className="space-y-3">
        <h2 className="text-[14px] font-medium text-inkPrimary">Data export &amp; import</h2>
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[6px] border border-borderSubtle bg-surface px-4 py-3 text-xs">
          <div className="flex items-center gap-3">
            <a
              href="/api/v1/cases/export"
              className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 font-medium text-inkPrimary hover:border-accent"
            >
              Export all cases (JSON)
            </a>
            <label className="cursor-pointer rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 font-medium text-inkPrimary hover:border-accent">
              Import cases (JSON)
              <input
                type="file"
                accept="application/json,.json"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleImportFile(f);
                }}
              />
            </label>
          </div>
          {importStatus && <span className="text-inkSecondary">{importStatus}</span>}
        </div>
      </section>

      {/* Sample data */}
      <section aria-label="Sample data">
        <h2 className="text-[14px] font-medium text-inkPrimary">Sample data</h2>
        <p className="mt-1 text-xs text-inkSecondary">
          Load local test artifacts to inspect email headers, pretext highlights, and QR payloads.
        </p>

        <ul className="mt-3 divide-y divide-borderSubtle rounded-[6px] border border-borderSubtle bg-surface">
          {samples.map((s) => (
            <li
              key={s.id}
              className="flex flex-wrap items-center justify-between gap-4 px-4 py-3"
            >
              <div className="min-w-0">
                <div className="text-[13px] font-medium text-inkPrimary">{s.title}</div>
                <div className="mt-0.5 font-data text-xs text-inkMuted">samples/{s.filename}</div>
              </div>
              <button
                type="button"
                disabled={!s.available || runningSampleId === s.id}
                onClick={() => onLoadSample(s.id)}
                className="rounded-[6px] border border-borderSubtle bg-raised px-3 py-1.5 text-xs font-medium text-inkPrimary hover:border-accent disabled:cursor-not-allowed disabled:opacity-50"
              >
                {runningSampleId === s.id ? "Loading..." : "Load"}
              </button>
            </li>
          ))}
        </ul>
      </section>

      {/* About */}
      <section aria-label="About">
        <h2 className="mb-3 text-[14px] font-medium text-inkPrimary">About</h2>
        <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
          <table className="w-full text-left text-[13px]">
            <tbody className="divide-y divide-borderSubtle">
              <tr>
                <th className="w-40 px-4 py-2.5 font-medium text-inkSecondary">Product</th>
                <td className="px-4 py-2.5 text-inkPrimary">LureLens by CaspCore</td>
              </tr>
              <tr>
                <th className="px-4 py-2.5 font-medium text-inkSecondary">Description</th>
                <td className="px-4 py-2.5 text-inkSecondary">
                  Human-layer threat and social engineering defense
                </td>
              </tr>
              <tr>
                <th className="px-4 py-2.5 font-medium text-inkSecondary">Version</th>
                <td className="px-4 py-2.5 font-data text-xs text-inkPrimary">1.0.0</td>
              </tr>
              <tr>
                <th className="px-4 py-2.5 font-medium text-inkSecondary">Local endpoint</th>
                <td className="px-4 py-2.5 font-data text-xs text-inkSecondary">
                  http://127.0.0.1:8742 ({apiOnline ? "online" : "offline"})
                </td>
              </tr>
              <tr>
                <th className="px-4 py-2.5 font-medium text-inkSecondary">Storage</th>
                <td className="px-4 py-2.5 font-data text-xs text-inkSecondary">
                  backend/lurelens.db
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
