import { useState } from "react";
import type { CampaignResponse } from "../../types";

interface CampaignGraphProps {
  graph: CampaignResponse["graph"];
  animationsEnabled?: boolean;
}

export function CampaignGraph({ graph, animationsEnabled = true }: CampaignGraphProps) {
  const [hovered, setHovered] = useState<string | null>(null);
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];

  if (nodes.length === 0) {
    return (
      <div className="rounded-[6px] border border-borderSubtle bg-surface px-5 py-8 text-center text-[13px] text-inkSecondary">
        <span className="ll-ambient-pulse inline-block">
          No correlated campaign indicators yet. Analyze multiple cases to build the relationship graph.
        </span>
      </div>
    );
  }

  const allIndicators = nodes.filter((n) => n.type === "indicator").slice(0, 5);
  const allowedIds = new Set(allIndicators.map((n) => n.id));
  const filteredEdges = edges.filter((e) => allowedIds.has(e.source) || allowedIds.has(e.target));
  const connectedCaseIds = new Set<string>();
  for (const e of filteredEdges) {
    if (e.source.startsWith("case:")) connectedCaseIds.add(e.source);
    if (e.target.startsWith("case:")) connectedCaseIds.add(e.target);
  }
  const cases = nodes.filter((n) => n.type === "case" && connectedCaseIds.has(n.id)).slice(0, 6);
  const visibleNodes = [...allIndicators, ...cases];
  const visibleIds = new Set(visibleNodes.map((n) => n.id));
  const visibleEdges = filteredEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));

  const positions = new Map<string, { x: number; y: number; labelY: number }>();
  allIndicators.forEach((n, idx) => {
    const x = ((idx + 1) / (allIndicators.length + 1)) * 780 + 60;
    const y = 84;
    positions.set(n.id, { x, y, labelY: idx % 2 === 0 ? y - 22 : y - 36 });
  });
  cases.forEach((n, idx) => {
    const x = ((idx + 1) / (cases.length + 1)) * 780 + 60;
    const y = 212;
    positions.set(n.id, { x, y, labelY: idx % 2 === 0 ? y + 24 : y + 38 });
  });

  const hoveredNode = visibleNodes.find((n) => n.id === hovered);

  return (
    <div className="space-y-2">
      <div className="casp-graph-stage overflow-x-auto rounded-[12px] border border-white/[0.09] p-3">
        <svg viewBox="0 0 900 280" className="h-[260px] w-full min-w-[660px]">
          {visibleEdges.map((e, i) => {
            const s = positions.get(e.source);
            const t = positions.get(e.target);
            if (!s || !t) return null;
            const active = hovered === e.source || hovered === e.target;
            return (
              <line
                key={i}
                x1={s.x}
                y1={s.y}
                x2={t.x}
                y2={t.y}
                stroke={active ? "#3B82F6" : "#222A36"}
                strokeWidth={active ? 1.8 : 1}
                style={{ transition: animationsEnabled ? "stroke 200ms ease" : "none" }}
              />
            );
          })}

          {visibleNodes.map((n, idx) => {
            const pos = positions.get(n.id);
            if (!pos) return null;
            const isInd = n.type === "indicator";
            const fill =
              n.risk_score >= 75
                ? "#EF4444"
                : n.risk_score >= 50
                ? "#F59E0B"
                : isInd
                ? "#3B82F6"
                : "#22C55E";
            return (
              <g
                key={n.id}
                onMouseEnter={() => setHovered(n.id)}
                onMouseLeave={() => setHovered(null)}
                className="cursor-pointer"
                style={{
                  animationDelay: animationsEnabled ? `${idx * 40}ms` : "0ms",
                }}
              >
                <circle
                  cx={pos.x}
                  cy={pos.y}
                  r={isInd ? 13 : 10}
                  fill="#0B0E14"
                  stroke={hovered === n.id ? "#E6EAF0" : fill}
                  strokeWidth="2"
                />
                <text
                  x={pos.x}
                  y={pos.labelY}
                  textAnchor="middle"
                  fill="#E6EAF0"
                  fontSize="11"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {n.label.length > 20 ? n.label.slice(0, 18) + "..." : n.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="text-xs text-inkSecondary">
        {hoveredNode ? (
          <span>
            <span className="font-data text-inkPrimary">{hoveredNode.label}</span> ({hoveredNode.subtype}) · Risk{" "}
            <span className="font-data text-inkPrimary">{hoveredNode.risk_score}/100</span>
          </span>
        ) : (
          <span>Hover over a node to inspect indicator or case details.</span>
        )}
      </div>
    </div>
  );
}
