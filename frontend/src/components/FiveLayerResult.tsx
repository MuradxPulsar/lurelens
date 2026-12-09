import { useState, type ReactNode } from "react";
import { tr, type UiLang } from "../i18n";
import type { BaseModuleResult, ScanRecord } from "../types";
import { CaspCard } from "./CaspCard";
import { HighlightedText } from "./HighlightedText";
import { VerdictHeader } from "./VerdictHeader";
import { CialdiniRadar } from "./animations/CialdiniRadar";
import { RiskGauge } from "./animations/RiskGauge";

interface FiveLayerResultProps {
  record: ScanRecord<BaseModuleResult>;
  lang: UiLang;
  animationsEnabled?: boolean;
  extraEvidence?: ReactNode;
}

type PlaybookBranch = "clicked" | "entered_password" | "opened_file" | "sent_money" | "gave_info_phone";

const BRANCH_LABELS: Array<{ id: PlaybookBranch; label: string }> = [
  { id: "clicked", label: "I clicked" },
  { id: "entered_password", label: "I entered a password" },
  { id: "opened_file", label: "I opened a file" },
  { id: "sent_money", label: "I sent money" },
  { id: "gave_info_phone", label: "I gave info by phone" },
];

export function FiveLayerResult({
  record,
  lang,
  animationsEnabled = true,
  extraEvidence,
}: FiveLayerResultProps) {
  const [branch, setBranch] = useState<PlaybookBranch>("clicked");
  const [quizChoice, setQuizChoice] = useState<number | null>(null);

  const res = record.result;
  const layers = res.layers;

  const findings = layers?.detection.findings ?? res.findings ?? [];
  const mitre = layers?.verdict.mitre_techniques ?? res.mitre_techniques ?? [];
  const highlights = layers?.manipulation_map.highlights ?? res.highlights ?? [];
  const analyzedText = res.analyzed_text ?? "";

  return (
    <div className="space-y-6 ll-page-enter">
      {/* Layer 3 (Top summary): Verdict + Animated Risk Gauge */}
      <div className="flex flex-wrap items-center gap-4">
        <RiskGauge score={record.risk_score} animationsEnabled={animationsEnabled} />
        <div className="min-w-0 flex-1">
          <VerdictHeader
            caseId={record.case_id}
            scanId={record.scan_id}
            verdict={record.verdict}
            riskScore={record.risk_score}
            summary={record.input_summary}
            integritySha256={record.integrity_sha256}
          />
        </div>
      </div>

      {layers && (
        <CaspCard className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs text-inkSecondary">
          <span>{layers.verdict.explanation}</span>
          <span className="font-data text-inkPrimary">
            Confidence: {layers.verdict.confidence}% ({layers.verdict.confidence_label})
          </span>
        </CaspCard>
      )}

      {/* Layer 1: Detection & technical indicators */}
      <section className="space-y-4">
        <h2 className="text-[14px] font-medium text-inkPrimary">{tr(lang, "layer_detection")}</h2>

        {extraEvidence}

        <div>
          <h3 className="mb-2 text-[13px] font-medium text-inkPrimary">Findings ({findings.length})</h3>
          {findings.length === 0 ? (
            <p className="text-[13px] text-inkMuted">No risk indicators detected.</p>
          ) : (
            <ul className="divide-y divide-borderSubtle border-t border-borderSubtle">
              {findings.map((f, idx) => (
                <li key={idx} className="py-2.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-[13px] font-medium text-inkPrimary">{f.title}</span>
                    <span className="text-xs text-inkSecondary">
                      {f.severity.charAt(0) + f.severity.slice(1).toLowerCase()}
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-inkSecondary">{f.detail}</p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* Layer 2: Manipulation map + Highlighted text */}
      {layers && (
        <CaspCard className="p-4 space-y-4">
          <h2 className="text-[14px] font-semibold tracking-[-0.01em] text-inkPrimary">{tr(lang, "layer_manipulation")}</h2>
          <div className="casp-graph-stage rounded-[10px] border border-white/[0.07] p-3">
            <CialdiniRadar
              principles={layers.manipulation_map.principles}
              labels={layers.manipulation_map.principle_labels}
              animationsEnabled={animationsEnabled}
            />
          </div>
        </CaspCard>
      )}

      {analyzedText && (
        <section className="space-y-2">
          <h3 className="text-[13px] font-medium text-inkPrimary">Highlighted text</h3>
          <HighlightedText text={analyzedText} highlights={highlights} />
        </section>
      )}

      {/* MITRE ATT&CK mapping */}
      <section className="space-y-2 border-t border-borderSubtle pt-5">
        <h3 className="text-[13px] font-medium text-inkPrimary">MITRE ATT&amp;CK mapping</h3>
        {mitre.length === 0 ? (
          <p className="text-[13px] text-inkMuted">No techniques mapped.</p>
        ) : (
          <div className="overflow-x-auto border-t border-borderSubtle">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-borderSubtle text-xs font-medium text-inkSecondary">
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 pr-4">Technique</th>
                  <th className="py-2">Tactic</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle">
                {mitre.map((m) => (
                  <tr key={m.id}>
                    <td className="py-2 pr-4 font-data text-xs whitespace-nowrap">
                      <a href={m.url} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                        {m.id}
                      </a>
                    </td>
                    <td className="py-2 pr-4 text-inkPrimary">{m.name}</td>
                    <td className="py-2 text-inkSecondary whitespace-nowrap">{m.tactic}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Layer 4: 5-Branch Playbook + Verify-First */}
      {layers && (
        <section className="space-y-4 border-t border-borderSubtle pt-5">
          <h2 className="text-[14px] font-medium text-inkPrimary">{tr(lang, "layer_playbook")}</h2>

          <div className="rounded-[6px] border border-borderSubtle bg-surface p-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-inkPrimary">Verify-first script</span>
              <span className="font-data text-xs text-accent">
                Code word: {layers.playbook.verify_first.code_word_suggestion}
              </span>
            </div>
            <p className="text-xs leading-relaxed text-inkSecondary">
              {layers.playbook.verify_first.script}
            </p>
          </div>

          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {BRANCH_LABELS.map((b) => (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => setBranch(b.id)}
                  className={`rounded-[4px] border px-2.5 py-1 text-xs font-medium transition-colors ${
                    branch === b.id
                      ? "border-accent bg-raised text-inkPrimary"
                      : "border-borderSubtle bg-surface text-inkSecondary hover:text-inkPrimary"
                  }`}
                >
                  {b.label}
                </button>
              ))}
            </div>
            <ul className="list-disc space-y-1.5 pl-5 text-xs text-inkSecondary">
              {(layers.playbook.branches[branch] || []).map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          </div>
        </section>
      )}

      {/* Layer 5: Learning Quiz */}
      {layers?.learning && (
        <section className="space-y-3 border-t border-borderSubtle pt-5">
          <h2 className="text-[14px] font-medium text-inkPrimary">{tr(lang, "layer_learning")}</h2>
          <div className="rounded-[6px] border border-borderSubtle bg-surface p-4 space-y-3">
            <p className="text-[13px] text-inkPrimary">{layers.learning.question}</p>
            <div className="space-y-1.5">
              {layers.learning.options.map((opt, idx) => {
                const answered = quizChoice !== null;
                const isSelected = quizChoice === idx;
                const isRight = idx === layers.learning.correct_index;
                let cls = "border-borderSubtle bg-canvas text-inkSecondary hover:border-inkMuted hover:text-inkPrimary";
                if (answered && isRight) {
                  cls = "border-sevClean/60 bg-sevClean/10 text-inkPrimary";
                } else if (answered && isSelected && !isRight) {
                  cls = "border-sevCritical/60 bg-sevCritical/10 text-inkPrimary";
                }
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setQuizChoice(idx)}
                    className={`block w-full rounded-[4px] border px-3 py-2 text-left text-xs transition-colors ${cls}`}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>
            {quizChoice !== null && (
              <p className="border-t border-borderSubtle pt-2 text-xs leading-relaxed text-inkSecondary">
                {layers.learning.explanation}
              </p>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
