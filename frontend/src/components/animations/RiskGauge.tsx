import { useEffect, useState } from "react";

interface RiskGaugeProps {
  score: number;
  animationsEnabled?: boolean;
}

export function RiskGauge({ score, animationsEnabled = true }: RiskGaugeProps) {
  const [displayScore, setDisplayScore] = useState(animationsEnabled ? 0 : score);

  useEffect(() => {
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (!animationsEnabled || prefersReduced) {
      setDisplayScore(score);
      return;
    }

    let raf = 0;
    const start = performance.now();
    const duration = 480;
    const initial = 0;

    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayScore(Math.round(initial + (score - initial) * eased));
      if (progress < 1) {
        raf = requestAnimationFrame(tick);
      }
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [score, animationsEnabled]);

  const strokeColor =
    displayScore >= 75
      ? "#EF4444"
      : displayScore >= 50
      ? "#F59E0B"
      : displayScore >= 25
      ? "#EAB308"
      : "#22C55E";

  const radius = 26;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (displayScore / 100) * circumference;

  return (
    <div className="relative flex h-16 w-16 shrink-0 items-center justify-center">
      <svg width="64" height="64" viewBox="0 0 64 64" className="-rotate-90">
        <circle
          cx="32"
          cy="32"
          r={radius}
          fill="none"
          stroke="#161B24"
          strokeWidth="5"
        />
        <circle
          cx="32"
          cy="32"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: animationsEnabled ? "stroke-dashoffset 120ms linear, stroke 200ms ease" : "none" }}
        />
      </svg>
      <span className="absolute font-data text-sm font-medium text-inkPrimary">
        {displayScore}
      </span>
    </div>
  );
}
