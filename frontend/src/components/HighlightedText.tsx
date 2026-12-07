import { useState, type ReactNode } from "react";
import type { PretextHighlight } from "../types";

interface HighlightedTextProps {
  text: string;
  highlights: PretextHighlight[];
}

export function HighlightedText({ text, highlights }: HighlightedTextProps) {
  const [selected, setSelected] = useState<PretextHighlight | null>(highlights[0] ?? null);

  if (!text) {
    return <p className="text-[13px] text-inkMuted">No text content available.</p>;
  }

  const sorted = [...highlights].sort((a, b) => a.start - b.start);
  const nodes: ReactNode[] = [];
  let cursor = 0;

  sorted.forEach((h, idx) => {
    if (h.start > cursor) {
      nodes.push(
        <span key={`p-${idx}`} className="text-inkSecondary">
          {text.slice(cursor, h.start)}
        </span>
      );
    }
    const isSelected = selected?.start === h.start && selected?.end === h.end;
    nodes.push(
      <button
        key={`h-${idx}`}
        type="button"
        onClick={() => setSelected(h)}
        style={{
          backgroundColor: isSelected ? "rgba(59, 130, 246, 0.22)" : "rgba(245, 158, 11, 0.14)",
          borderBottom: "1px solid #F59E0B",
          animationDelay: `${idx * 65}ms`,
        }}
        className="ll-hl-reveal inline rounded-[2px] px-1 text-left text-inkPrimary hover:bg-accent/25"
      >
        {text.slice(h.start, h.end)}
      </button>
    );
    cursor = Math.max(cursor, h.end);
  });

  if (cursor < text.length) {
    nodes.push(
      <span key="tail" className="text-inkSecondary">
        {text.slice(cursor)}
      </span>
    );
  }

  return (
    <div className="space-y-2">
      <div className="max-h-64 overflow-y-auto whitespace-pre-wrap rounded-[6px] border border-borderSubtle bg-surface p-3 text-[13px] leading-6">
        {nodes}
      </div>
      {selected ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-borderSubtle pt-2 text-xs text-inkSecondary">
          <span>
            <span className="font-medium text-inkPrimary">{selected.tactic_label}:</span>{" "}
            {selected.reason}
          </span>
          <span className="font-data text-xs text-inkMuted">
            {selected.lang} +{selected.weight}
          </span>
        </div>
      ) : (
        <p className="text-xs text-inkMuted">No manipulative phrases matched.</p>
      )}
    </div>
  );
}
