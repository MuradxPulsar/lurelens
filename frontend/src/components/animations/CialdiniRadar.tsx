import { useEffect, useState } from "react";

interface CialdiniRadarProps {
  principles: Record<string, number>;
  labels: Record<string, string>;
  animationsEnabled?: boolean;
}

const AXES = [
  "authority",
  "urgency",
  "scarcity",
  "reciprocity",
  "social_proof",
  "liking",
  "commitment",
  "fear",
  "reward",
  "curiosity",
];

export function CialdiniRadar({ principles, labels, animationsEnabled = true }: CialdiniRadarProps) {
  const [scale, setScale] = useState(animationsEnabled ? 0.05 : 1);

  useEffect(() => {
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!animationsEnabled || prefersReduced) {
      setScale(1);
      return;
    }
    setScale(0.05);
    const id = requestAnimationFrame(() => setScale(1));
    return () => cancelAnimationFrame(id);
  }, [principles, animationsEnabled]);

  const cx = 150;
  const cy = 125;
  const maxR = 78;
  const n = AXES.length;

  const pointFor = (idx: number, ratio: number): [number, number] => {
    const angle = (Math.PI * 2 * idx) / n - Math.PI / 2;
    return [cx + Math.cos(angle) * maxR * ratio, cy + Math.sin(angle) * maxR * ratio];
  };

  const polyPoints = AXES.map((k, idx) => {
    const val = ((principles[k] ?? 0) / 100) * scale;
    const [x, y] = pointFor(idx, Math.max(0.06, val));
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-[300px_1fr] items-center">
      <svg viewBox="0 0 300 250" className="h-[220px] w-full max-w-[300px]">
        {[0.25, 0.5, 0.75, 1].map((ring) => {
          const pts = AXES.map((_, idx) => pointFor(idx, ring).map((v) => v.toFixed(1)).join(",")).join(" ");
          return (
            <polygon
              key={ring}
              points={pts}
              fill="none"
              stroke="#222A36"
              strokeWidth="1"
            />
          );
        })}

        {AXES.map((k, idx) => {
          const [x, y] = pointFor(idx, 1);
          const [lx, ly] = pointFor(idx, 1.22);
          return (
            <g key={k}>
              <line x1={cx} y1={cy} x2={x} y2={y} stroke="#222A36" strokeWidth="1" />
              <text
                x={lx}
                y={ly}
                textAnchor="middle"
                dominantBaseline="middle"
                fill="#9AA4B2"
                fontSize="10"
                fontFamily="Inter, sans-serif"
              >
                {(labels[k] || k).split(" ")[0]}
              </text>
            </g>
          );
        })}

        <polygon
          points={polyPoints}
          fill="rgba(59, 130, 246, 0.20)"
          stroke="#3B82F6"
          strokeWidth="1.5"
          style={{ transition: animationsEnabled ? "all 420ms cubic-bezier(0.22, 1, 0.36, 1)" : "none" }}
        />
      </svg>

      <div className="space-y-1.5">
        {AXES.map((k) => {
          const v = principles[k] ?? 0;
          return (
            <div key={k} className="grid grid-cols-[150px_1fr_36px] items-center gap-2 text-xs">
              <span className="truncate text-inkSecondary">{labels[k] || k}</span>
              <div className="h-1 overflow-hidden rounded-full bg-raised">
                <div
                  className="h-full bg-inkSecondary"
                  style={{
                    width: `${v * scale}%`,
                    transition: animationsEnabled ? "width 420ms ease-out" : "none",
                  }}
                />
              </div>
              <span className="text-right font-data text-inkPrimary">{v}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
