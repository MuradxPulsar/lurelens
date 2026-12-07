import { useState } from "react";
import {
  analyzeBec,
  analyzeMessage,
  analyzePretext,
  analyzeScareware,
  analyzeSextortion,
  analyzeVishing,
} from "../api";
import { FiveLayerResult } from "../components/FiveLayerResult";
import { ScanningBar } from "../components/animations/ScanningBar";
import type { UiLang } from "../i18n";
import type { BaseModuleResult, ScanRecord } from "../types";

export type MessageSubTab = "messages" | "pretext" | "vishing" | "bec" | "scareware" | "sextortion";

interface MessagesVishingViewProps {
  subTab: MessageSubTab;
  onChangeSubTab: (tab: MessageSubTab) => void;
  activeRecord: ScanRecord<BaseModuleResult> | null;
  lang: UiLang;
  animationsEnabled: boolean;
  onScanComplete: (record: ScanRecord<BaseModuleResult>) => void;
}

export function MessagesVishingView({
  subTab,
  onChangeSubTab,
  activeRecord,
  lang,
  animationsEnabled,
  onScanComplete,
}: MessagesVishingViewProps) {
  const [text, setText] = useState("");
  const [msgChannel, setMsgChannel] = useState("sms");
  const [claimedOrg, setClaimedOrg] = useState("");
  const [callerNumber, setCallerNumber] = useState("");
  const [senderDomain, setSenderDomain] = useState("");
  const [claimedRole, setClaimedRole] = useState("CEO");
  const [liveChecked, setLiveChecked] = useState<Record<number, boolean>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRun = async () => {
    if (!text.trim()) return;
    setLoading(true);
    setError(null);
    try {
      let rec: ScanRecord<BaseModuleResult>;
      if (subTab === "messages") {
        rec = await analyzeMessage(text, msgChannel);
      } else if (subTab === "pretext") {
        rec = await analyzePretext(text, msgChannel);
      } else if (subTab === "vishing") {
        rec = await analyzeVishing(text, claimedOrg, callerNumber);
      } else if (subTab === "bec") {
        rec = await analyzeBec(text, senderDomain, claimedRole);
      } else if (subTab === "scareware") {
        rec = await analyzeScareware(text);
      } else {
        rec = await analyzeSextortion(text);
      }
      onScanComplete(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  const res = activeRecord?.result;
  const vishingChecklist = (res?.live_checklist as string[] | undefined) || [];
  const pigStages = (res?.pig_butchering_stages as string[] | undefined) || [];

  const extraEvidence = res ? (
    <div className="space-y-3">
      {pigStages.length > 0 && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <div className="font-medium text-inkPrimary">Pig-butchering stages detected</div>
          <ul className="mt-1 list-disc pl-5 text-inkSecondary">
            {pigStages.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </div>
      )}

      {vishingChecklist.length > 0 && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 space-y-2 text-xs">
          <div className="font-medium text-inkPrimary">Live call red-flags checklist</div>
          {vishingChecklist.map((q, idx) => (
            <label key={idx} className="flex items-start gap-2 text-inkSecondary cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(liveChecked[idx])}
                onChange={(e) => setLiveChecked((prev) => ({ ...prev, [idx]: e.target.checked }))}
                className="mt-0.5 rounded border-borderSubtle bg-canvas"
              />
              <span>{q}</span>
            </label>
          ))}
        </div>
      )}
    </div>
  ) : null;

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[360px_1fr] ll-page-enter">
      {/* Left pane */}
      <div className="space-y-4">
        <div className="grid grid-cols-3 gap-1 rounded-[6px] border border-borderSubtle bg-surface p-1">
          {(
            [
              { id: "messages", label: "Messages" },
              { id: "vishing", label: "Vishing" },
              { id: "bec", label: "BEC / IBAN" },
              { id: "scareware", label: "Scareware" },
              { id: "sextortion", label: "Sextortion" },
              { id: "pretext", label: "Pretext" },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => onChangeSubTab(t.id)}
              className={`rounded-[4px] py-1.5 text-xs font-medium transition-colors ${
                subTab === t.id
                  ? "bg-raised text-inkPrimary"
                  : "text-inkSecondary hover:text-inkPrimary"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {(subTab === "messages" || subTab === "pretext") && (
          <div className="space-y-1.5">
            <label htmlFor="msg-channel" className="block text-xs font-medium text-inkSecondary">
              Channel
            </label>
            <select
              id="msg-channel"
              value={msgChannel}
              onChange={(e) => setMsgChannel(e.target.value)}
              className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-[13px] text-inkPrimary"
            >
              <option value="sms">SMS / Smishing</option>
              <option value="whatsapp">WhatsApp</option>
              <option value="telegram">Telegram</option>
              <option value="dm">Social DM</option>
            </select>
          </div>
        )}

        {subTab === "vishing" && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="vish-org" className="block text-xs text-inkSecondary">
                Claimed organization
              </label>
              <input
                id="vish-org"
                type="text"
                value={claimedOrg}
                onChange={(e) => setClaimedOrg(e.target.value)}
                placeholder="Kapital Bank / Tax"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-2.5 py-1.5 text-xs text-inkPrimary"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="vish-num" className="block text-xs text-inkSecondary">
                Caller / Callback number
              </label>
              <input
                id="vish-num"
                type="text"
                value={callerNumber}
                onChange={(e) => setCallerNumber(e.target.value)}
                placeholder="+994..."
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-2.5 py-1.5 font-data text-xs text-inkPrimary"
              />
            </div>
          </div>
        )}

        {subTab === "bec" && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="bec-role" className="block text-xs text-inkSecondary">
                Claimed role
              </label>
              <input
                id="bec-role"
                type="text"
                value={claimedRole}
                onChange={(e) => setClaimedRole(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-2.5 py-1.5 text-xs text-inkPrimary"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="bec-dom" className="block text-xs text-inkSecondary">
                Sender domain (optional)
              </label>
              <input
                id="bec-dom"
                type="text"
                value={senderDomain}
                onChange={(e) => setSenderDomain(e.target.value)}
                placeholder="micros0ft-partner.com"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-2.5 py-1.5 font-data text-xs text-inkPrimary"
              />
            </div>
          </div>
        )}

        <div className="space-y-1.5">
          <label htmlFor="mv-text" className="block text-xs font-medium text-inkSecondary">
            {subTab === "vishing" ? "Call transcript or notes (AZ/RU/EN)" : "Message / popup text (AZ/RU/EN)"}
          </label>
          <textarea
            id="mv-text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={11}
            placeholder="Paste suspicious text, transcript, invoice email, scareware alert, or extortion note..."
            className="w-full rounded-[6px] border border-borderSubtle bg-surface p-3 text-[13px] leading-relaxed text-inkPrimary placeholder:text-inkMuted"
          />
        </div>

        <button
          type="button"
          disabled={loading || !text.trim()}
          onClick={() => void handleRun()}
          className="w-full rounded-[6px] bg-accent px-4 py-2 text-[13px] font-medium text-white hover:bg-accentHover disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? "Analyzing..." : "Analyze"}
        </button>

        <ScanningBar active={loading} label="Evaluating AZ/RU/EN linguistic and Cialdini vectors..." />

        {error && (
          <p role="alert" className="text-xs text-sevCritical">
            {error}
          </p>
        )}
      </div>

      {/* Right pane */}
      <div className="min-w-0 lg:border-l lg:border-borderSubtle lg:pl-8">
        {!activeRecord || !res ? (
          <div className="rounded-[6px] border border-borderSubtle bg-surface px-5 py-8 text-[13px] text-inkSecondary">
            Select a module tab on the left and paste a message, call transcript, invoice change request, scareware popup, or extortion email.
          </div>
        ) : (
          <FiveLayerResult
            record={activeRecord}
            lang={lang}
            animationsEnabled={animationsEnabled}
            extraEvidence={extraEvidence}
          />
        )}
      </div>
    </div>
  );
}
