import { useState } from "react";
import {
  classifyPhonePretext,
  evaluateDeepfake,
  evaluateFoundUsb,
  evaluateInsiderQpq,
  evaluateTailgating,
  scorePhysicalAudit,
} from "../api";
import { FiveLayerResult } from "../components/FiveLayerResult";
import type { UiLang } from "../i18n";
import type { BaseModuleResult, ScanRecord } from "../types";

export type PhysicalSubTab = "deepfake" | "tailgating" | "usb" | "phone" | "insider" | "audit";

interface PhysicalDefenseViewProps {
  activeRecord: ScanRecord<BaseModuleResult> | null;
  lang: UiLang;
  animationsEnabled: boolean;
  onScanComplete: (rec: ScanRecord<BaseModuleResult>) => void;
}

const DEEPFAKE_SIGNS = [
  { id: "unusual_secrecy", label: "Demands secrecy or urgent financial approval during live call" },
  { id: "audio_sync_lag", label: "Lip-sync lag or metallic vocoder artifacts" },
  { id: "refuses_callback", label: "Refuses to hang up and verify via internal extension" },
  { id: "static_lighting", label: "Blurred jawline/glasses or unnatural facial lighting" },
  { id: "off_hours_request", label: "Unexpected call outside normal working hours" },
];

const AUDIT_CONTROLS = [
  { id: "badge_enforced", label: "Electronic badge access enforced on all entrances (anti-tailgating)" },
  { id: "visitor_escort", label: "Visitors sign in, wear temporary badges, and require an escort" },
  { id: "clean_desk", label: "Clean desk policy enforced (no sticky-note passwords or sensitive printouts)" },
  { id: "privacy_screens", label: "Privacy filters installed on screens facing public areas (anti-shoulder surfing)" },
  { id: "shredding_bins", label: "Cross-cut shredders and locked bins used for waste (anti-dumpster diving)" },
  { id: "usb_port_control", label: "Workstation USB mass-storage ports restricted via policy" },
  { id: "reception_callback", label: "Reception verifies contractor/vendor identity via callback" },
];

export function PhysicalDefenseView({
  activeRecord,
  lang,
  animationsEnabled,
  onScanComplete,
}: PhysicalDefenseViewProps) {
  const [subTab, setSubTab] = useState<PhysicalSubTab>("deepfake");
  const [loading, setLoading] = useState(false);

  // Deepfake
  const [dfScenario, setDfScenario] = useState("executive_video");
  const [dfSigns, setDfSigns] = useState<string[]>([]);
  const [dfNotes, setDfNotes] = useState("");

  // Tailgating
  const [claimedRole, setClaimedRole] = useState("IT Technician");
  const [badgeVisible, setBadgeVisible] = useState(false);
  const [escortConfirmed, setEscortConfirmed] = useState(false);
  const [carryingEquip, setCarryingEquip] = useState(true);
  const [tailNotes, setTailNotes] = useState("");

  // USB
  const [usbLocation, setUsbLocation] = useState("Parking lot");
  const [usbLabel, setUsbLabel] = useState("Q4 Bonuses");
  const [usbPlugged, setUsbPlugged] = useState(false);

  // Phone pretext
  const [phoneQuestion, setPhoneQuestion] = useState("");
  const [callerClaim, setCallerClaim] = useState("");

  // Insider QPQ
  const [insiderReq, setInsiderReq] = useState("");
  const [insiderBenefit, setInsiderBenefit] = useState("");

  // Physical audit
  const [auditChecks, setAuditChecks] = useState<Record<string, boolean>>({
    badge_enforced: true,
    visitor_escort: true,
    clean_desk: false,
    privacy_screens: false,
    shredding_bins: true,
    usb_port_control: false,
    reception_callback: true,
  });

  const handleSubmit = async () => {
    setLoading(true);
    try {
      let rec: ScanRecord<BaseModuleResult>;
      if (subTab === "deepfake") {
        rec = await evaluateDeepfake(dfScenario, dfSigns, dfNotes);
      } else if (subTab === "tailgating") {
        rec = await evaluateTailgating({
          claimed_role: claimedRole,
          badge_visible: badgeVisible,
          escort_confirmed: escortConfirmed,
          carrying_equipment: carryingEquip,
          notes: tailNotes,
        });
      } else if (subTab === "usb") {
        rec = await evaluateFoundUsb({
          location: usbLocation,
          labeled_text: usbLabel,
          plugged_in: usbPlugged,
        });
      } else if (subTab === "phone") {
        rec = await classifyPhonePretext(phoneQuestion, callerClaim);
      } else if (subTab === "insider") {
        rec = await evaluateInsiderQpq(insiderReq, insiderBenefit);
      } else {
        rec = await scorePhysicalAudit(auditChecks);
      }
      onScanComplete(rec);
    } finally {
      setLoading(false);
    }
  };

  const res = activeRecord?.result;
  const extraEvidence = res ? (
    <div className="space-y-3">
      {typeof res.honest_limitation === "string" && (
        <div className="rounded-[6px] border border-sevHigh/40 bg-sevHigh/10 p-3 text-xs leading-relaxed text-inkPrimary">
          <div className="font-medium">Verification scope &amp; honest limitation</div>
          <p className="mt-1 text-inkSecondary">{res.honest_limitation}</p>
        </div>
      )}
      {Array.isArray(res.challenge_questions) && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <div className="font-medium text-inkPrimary">Second-channel challenge questions</div>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-inkSecondary">
            {(res.challenge_questions as string[]).map((q, i) => (
              <li key={i}>{q}</li>
            ))}
          </ul>
        </div>
      )}
      {Array.isArray(res.verification_script) && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <div className="font-medium text-inkPrimary">Identity verification script</div>
          <ul className="mt-1.5 space-y-1 text-inkSecondary">
            {(res.verification_script as string[]).map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </div>
      )}
      {Array.isArray(res.wizard_steps) && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <div className="font-medium text-inkPrimary">Found USB containment wizard</div>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-inkSecondary">
            {(res.wizard_steps as string[]).map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </div>
      )}
      {typeof res.decision === "string" && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <span className="text-inkSecondary">Classification: </span>
          <span className="font-data font-medium text-inkPrimary">{res.decision}</span>
        </div>
      )}
      {typeof res.posture_score === "number" && (
        <div className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-xs">
          <span className="text-inkSecondary">Facility security posture score: </span>
          <span className="font-data font-medium text-inkPrimary">{res.posture_score} / 100</span>
        </div>
      )}
    </div>
  ) : null;

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[380px_1fr] ll-page-enter">
      {/* Left pane */}
      <div className="space-y-4">
        <div className="grid grid-cols-3 gap-1 rounded-[6px] border border-borderSubtle bg-surface p-1">
          {(
            [
              { id: "deepfake", label: "Deepfake" },
              { id: "tailgating", label: "Tailgating" },
              { id: "usb", label: "Found USB" },
              { id: "phone", label: "Phone pretext" },
              { id: "insider", label: "Insider QPQ" },
              { id: "audit", label: "Facility audit" },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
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

        {subTab === "deepfake" && (
          <div className="space-y-3 text-xs">
            <p className="rounded-[6px] border border-borderSubtle bg-surface p-3 text-inkSecondary leading-relaxed">
              No synthetic detector claims are made. Use observable call signs and out-of-band verification protocols.
            </p>
            <div>
              <label className="mb-1 block text-inkSecondary">Scenario</label>
              <select
                value={dfScenario}
                onChange={(e) => setDfScenario(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-[13px] text-inkPrimary"
              >
                <option value="executive_video">Executive video call</option>
                <option value="voice_clone_bank">Voice clone / urgent callback</option>
                <option value="family_emergency">Family emergency voice request</option>
              </select>
            </div>
            <div className="space-y-2">
              <div className="text-inkSecondary">Observable signs</div>
              {DEEPFAKE_SIGNS.map((s) => (
                <label key={s.id} className="flex items-start gap-2 text-inkSecondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dfSigns.includes(s.id)}
                    onChange={(e) =>
                      setDfSigns((prev) =>
                        e.target.checked ? [...prev, s.id] : prev.filter((x) => x !== s.id)
                      )
                    }
                    className="mt-0.5 rounded border-borderSubtle bg-surface"
                  />
                  <span>{s.label}</span>
                </label>
              ))}
            </div>
            <textarea
              value={dfNotes}
              onChange={(e) => setDfNotes(e.target.value)}
              rows={3}
              placeholder="Optional call notes..."
              className="w-full rounded-[6px] border border-borderSubtle bg-surface p-2.5 text-xs text-inkPrimary"
            />
          </div>
        )}

        {subTab === "tailgating" && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-inkSecondary">Claimed role</label>
              <input
                type="text"
                value={claimedRole}
                onChange={(e) => setClaimedRole(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
            <label className="flex items-center gap-2 text-inkSecondary cursor-pointer">
              <input type="checkbox" checked={badgeVisible} onChange={(e) => setBadgeVisible(e.target.checked)} />
              <span>Visible visitor/contractor badge displayed</span>
            </label>
            <label className="flex items-center gap-2 text-inkSecondary cursor-pointer">
              <input type="checkbox" checked={escortConfirmed} onChange={(e) => setEscortConfirmed(e.target.checked)} />
              <span>Internal sponsor confirmed by directory call</span>
            </label>
            <label className="flex items-center gap-2 text-inkSecondary cursor-pointer">
              <input type="checkbox" checked={carryingEquip} onChange={(e) => setCarryingEquip(e.target.checked)} />
              <span>Carrying equipment / packages ("hands full")</span>
            </label>
            <textarea
              value={tailNotes}
              onChange={(e) => setTailNotes(e.target.value)}
              rows={4}
              placeholder="Incident notes..."
              className="w-full rounded-[6px] border border-borderSubtle bg-surface p-2.5 text-xs text-inkPrimary"
            />
          </div>
        )}

        {subTab === "usb" && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-inkSecondary">Found location</label>
              <input
                type="text"
                value={usbLocation}
                onChange={(e) => setUsbLocation(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Label text on drive</label>
              <input
                type="text"
                value={usbLabel}
                onChange={(e) => setUsbLabel(e.target.value)}
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
            <label className="flex items-center gap-2 text-inkSecondary cursor-pointer">
              <input type="checkbox" checked={usbPlugged} onChange={(e) => setUsbPlugged(e.target.checked)} />
              <span>Device was already inserted into a workstation</span>
            </label>
          </div>
        )}

        {subTab === "phone" && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-inkSecondary">Caller claims to be</label>
              <input
                type="text"
                value={callerClaim}
                onChange={(e) => setCallerClaim(e.target.value)}
                placeholder="IT Helpdesk / Tax Inspector / Vendor"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Question asked by caller</label>
              <textarea
                value={phoneQuestion}
                onChange={(e) => setPhoneQuestion(e.target.value)}
                rows={6}
                placeholder="Can you read back the SMS OTP code or employee payroll list?"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface p-2.5 text-xs text-inkPrimary"
              />
            </div>
          </div>
        )}

        {subTab === "insider" && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-inkSecondary">Suspicious request</label>
              <textarea
                value={insiderReq}
                onChange={(e) => setInsiderReq(e.target.value)}
                rows={5}
                placeholder="Asked to export the customer database and send via Telegram..."
                className="w-full rounded-[6px] border border-borderSubtle bg-surface p-2.5 text-xs text-inkPrimary"
              />
            </div>
            <div>
              <label className="mb-1 block text-inkSecondary">Offered benefit / inducement</label>
              <input
                type="text"
                value={insiderBenefit}
                onChange={(e) => setInsiderBenefit(e.target.value)}
                placeholder="Cash bonus / gift card / favor"
                className="w-full rounded-[6px] border border-borderSubtle bg-surface px-3 py-2 text-inkPrimary"
              />
            </div>
          </div>
        )}

        {subTab === "audit" && (
          <div className="space-y-2 text-xs">
            <div className="text-inkSecondary">Physical security controls in place</div>
            {AUDIT_CONTROLS.map((c) => (
              <label key={c.id} className="flex items-start gap-2 text-inkSecondary cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(auditChecks[c.id])}
                  onChange={(e) => setAuditChecks((prev) => ({ ...prev, [c.id]: e.target.checked }))}
                  className="mt-0.5 rounded border-borderSubtle bg-surface"
                />
                <span>{c.label}</span>
              </label>
            ))}
          </div>
        )}

        <button
          type="button"
          disabled={loading}
          onClick={() => void handleSubmit()}
          className="w-full rounded-[6px] bg-accent px-4 py-2 text-[13px] font-medium text-white hover:bg-accentHover disabled:opacity-50"
        >
          {loading ? "Evaluating..." : "Evaluate scenario"}
        </button>
      </div>

      {/* Right pane */}
      <div className="min-w-0 lg:border-l lg:border-borderSubtle lg:pl-8">
        {!activeRecord || !res ? (
          <div className="rounded-[6px] border border-borderSubtle bg-surface px-5 py-8 text-[13px] text-inkSecondary">
            Select a physical, voice, or deepfake defense workflow on the left to generate a risk assessment and verification protocol.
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
