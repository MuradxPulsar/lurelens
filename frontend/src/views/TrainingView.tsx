import { useEffect, useState } from "react";
import { getScanById, getTechniqueLibrary, listScans } from "../api";
import type { FiveLayerResult, TechniqueLibraryItem } from "../types";

export function TrainingView() {
  const [library, setLibrary] = useState<TechniqueLibraryItem[]>([]);
  const [catFilter, setCatFilter] = useState("All");
  const [quizzes, setQuizzes] = useState<Array<{ caseId: string; summary: string; quiz: FiveLayerResult["learning"] }>>([]);
  const [quizIdx, setQuizIdx] = useState(0);
  const [selectedOpt, setSelectedOpt] = useState<number | null>(null);
  const [scoreStats, setScoreStats] = useState({ answered: 0, correct: 0 });

  useEffect(() => {
    void getTechniqueLibrary().then((r) => setLibrary(r.techniques)).catch(() => {});
    void listScans("all")
      .then(async (res) => {
        const loaded: Array<{ caseId: string; summary: string; quiz: FiveLayerResult["learning"] }> = [];
        for (const item of res.items.slice(0, 8)) {
          if (!item.scan_id) continue;
          const full = await getScanById(item.scan_id);
          const q = full.result?.layers?.learning;
          if (q) {
            loaded.push({ caseId: full.case_id, summary: full.input_summary, quiz: q });
          }
        }
        setQuizzes(loaded);
      })
      .catch(() => {});
  }, []);

  const currentQuiz = quizzes[quizIdx];
  const awarenessPct =
    scoreStats.answered > 0 ? Math.round((scoreStats.correct / scoreStats.answered) * 100) : 0;

  const handleAnswer = (idx: number) => {
    if (selectedOpt !== null || !currentQuiz) return;
    setSelectedOpt(idx);
    const isCorrect = idx === currentQuiz.quiz.correct_index;
    setScoreStats((prev) => ({
      answered: prev.answered + 1,
      correct: prev.correct + (isCorrect ? 1 : 0),
    }));
  };

  const filteredLib =
    catFilter === "All" ? library : library.filter((item) => item.category === catFilter);

  return (
    <div className="space-y-8 ll-page-enter">
      {/* Simulator: Would you fall for it? */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[14px] font-medium text-inkPrimary">
              Would you fall for it? — Interactive simulator
            </h2>
            <p className="mt-0.5 text-xs text-inkSecondary">
              Questions generated directly from artifacts analyzed in your local ledger.
            </p>
          </div>
          <div className="font-data text-xs text-inkPrimary">
            Awareness score: {scoreStats.correct}/{scoreStats.answered} ({awarenessPct}%)
          </div>
        </div>

        {!currentQuiz ? (
          <div className="rounded-[6px] border border-borderSubtle bg-surface px-5 py-6 text-[13px] text-inkSecondary">
            Analyze at least one sample or artifact to generate interactive training scenarios.
          </div>
        ) : (
          <div className="rounded-[6px] border border-borderSubtle bg-surface p-5 space-y-4 ll-page-enter">
            <div className="flex items-center justify-between text-xs text-inkSecondary">
              <span className="font-data">{currentQuiz.caseId}</span>
              <span>
                Scenario {quizIdx + 1} of {quizzes.length}
              </span>
            </div>
            <p className="text-[14px] font-medium text-inkPrimary">{currentQuiz.quiz.question}</p>
            <div className="space-y-2">
              {currentQuiz.quiz.options.map((opt, idx) => {
                const answered = selectedOpt !== null;
                const isSelected = selectedOpt === idx;
                const isRight = idx === currentQuiz.quiz.correct_index;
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
                    onClick={() => handleAnswer(idx)}
                    className={`block w-full rounded-[4px] border px-3.5 py-2.5 text-left text-xs transition-colors ${cls}`}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>
            {selectedOpt !== null && (
              <div className="flex flex-wrap items-center justify-between gap-4 border-t border-borderSubtle pt-3">
                <p className="text-xs leading-relaxed text-inkSecondary max-w-3xl">
                  {currentQuiz.quiz.explanation}
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedOpt(null);
                    setQuizIdx((prev) => (prev + 1) % quizzes.length);
                  }}
                  className="rounded-[6px] bg-accent px-3 py-1.5 text-xs font-medium text-white hover:bg-accentHover"
                >
                  Next scenario
                </button>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Interactive 17-Attack Technique Library */}
      <section className="space-y-4 border-t border-borderSubtle pt-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-[14px] font-medium text-inkPrimary">
            Social engineering technique library ({library.length})
          </h2>
          <div className="inline-flex rounded-[6px] border border-borderSubtle bg-surface p-1 text-xs">
            {["All", "Digital", "Physical", "Hybrid"].map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCatFilter(cat)}
                className={`rounded-[4px] px-3 py-1 font-medium ${
                  catFilter === cat ? "bg-raised text-inkPrimary" : "text-inkSecondary"
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-borderSubtle text-inkSecondary">
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Attack type</th>
                <th className="px-4 py-2.5">Example &amp; red flags</th>
                <th className="px-4 py-2.5">Defense</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle">
              {filteredLib.map((item) => (
                <tr key={item.id} className="align-top hover:bg-raised/60">
                  <td className="px-4 py-3 text-inkSecondary whitespace-nowrap">{item.category}</td>
                  <td className="px-4 py-3 font-medium text-inkPrimary whitespace-nowrap">{item.title}</td>
                  <td className="px-4 py-3 text-inkSecondary leading-relaxed">
                    <p className="text-inkPrimary">{item.example}</p>
                    <p className="mt-1 text-inkMuted">Red flags: {item.red_flags.join("; ")}</p>
                  </td>
                  <td className="px-4 py-3 text-inkSecondary leading-relaxed">{item.defense}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
