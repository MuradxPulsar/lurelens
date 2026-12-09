import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react";

export interface CaspCoreSplashProps {
  /** Total intro duration before the exit fade begins (ms). Default: 3000ms. */
  durationMs?: number;
  /** Exit fade-out duration into the main app (ms). Default: 450ms. */
  fadeOutMs?: number;
  /** Pure background color. Default: #000000. */
  backgroundColor?: string;
  /** Path to the verbatim CaspCore logo image asset. */
  logoSrc?: string;
  /** Rendered width of the logo in pixels. Default: 360. */
  logoWidth?: number;
  /** Allow click or Escape to skip early. Default: true. */
  skippable?: boolean;
  /** Respect user reduced-motion override. */
  reducedMotion?: boolean;
  /** Called once the splash completes or is skipped. */
  onComplete: () => void;
}

/**
 * Ported verbatim from TraceGraph's CaspCoreSplash.tsx:
 * GPU-composited opacity/transform emblem, Caspian water-surface shimmer,
 * #1C67AA core glow, wordmark rise, and silhouette-masked diagonal light sheen.
 */
export function CaspCoreSplash({
  durationMs = 3000,
  fadeOutMs = 450,
  backgroundColor = "#000000",
  logoSrc = "/brand/caspcore-logo.svg",
  logoWidth = 360,
  skippable = true,
  reducedMotion = false,
  onComplete,
}: CaspCoreSplashProps) {
  const [exiting, setExiting] = useState(false);
  const finishedRef = useRef(false);

  const effectiveDuration = reducedMotion ? 500 : durationMs;
  const effectiveFade = reducedMotion ? 160 : fadeOutMs;

  const dismiss = useCallback(() => {
    if (finishedRef.current) return;
    finishedRef.current = true;
    onComplete();
  }, [onComplete]);

  useEffect(() => {
    const fadeTimer = window.setTimeout(() => setExiting(true), effectiveDuration);
    const doneTimer = window.setTimeout(() => dismiss(), effectiveDuration + effectiveFade);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (skippable && event.key === "Escape") {
        dismiss();
      }
    };
    if (skippable) {
      window.addEventListener("keydown", handleKeyDown);
    }

    return () => {
      window.clearTimeout(fadeTimer);
      window.clearTimeout(doneTimer);
      if (skippable) {
        window.removeEventListener("keydown", handleKeyDown);
      }
    };
  }, [effectiveDuration, effectiveFade, skippable, dismiss]);

  const cssVars = {
    "--cc-duration": `${effectiveDuration}ms`,
  } as CSSProperties;

  return (
    <div
      role="dialog"
      aria-label="CaspCore Launch Splash"
      data-testid="launch-splash"
      onClick={skippable ? dismiss : undefined}
      style={{
        backgroundColor,
        opacity: exiting ? 0 : 1,
        transition: `opacity ${effectiveFade}ms ease-in-out`,
        ...cssVars,
      }}
      className="fixed inset-0 z-[9999] flex cursor-pointer select-none items-center justify-center overflow-hidden"
    >
      <style>{`
        @keyframes cc-emblem-in {
          0%, 16.7% {
            opacity: 0;
            transform: scale(0.975);
          }
          48.3%, 100% {
            opacity: 1;
            transform: scale(1);
          }
        }

        @keyframes cc-caspian-shimmer {
          0%, 18% {
            opacity: 0;
            transform: scaleX(0.92);
          }
          42% {
            opacity: 0.14;
            transform: scaleX(1.02);
          }
          64%, 100% {
            opacity: 0;
            transform: scaleX(1.06);
          }
        }

        @keyframes cc-core-glow {
          0%, 38.3% {
            opacity: 0;
            transform: translate(-50%, -50%) scale(0.92);
          }
          50% {
            opacity: 0.28;
            transform: translate(-50%, -50%) scale(1.02);
          }
          63%, 100% {
            opacity: 0;
            transform: translate(-50%, -50%) scale(1);
          }
        }

        @keyframes cc-wordmark-in {
          0%, 43.3% {
            opacity: 0;
            transform: translateY(6px);
          }
          66.7%, 100% {
            opacity: 1;
            transform: translateY(0);
          }
        }

        @keyframes cc-sheen-pass {
          0%, 61.7% {
            opacity: 0;
            transform: translateX(-115%);
          }
          68% {
            opacity: 1;
          }
          78% {
            opacity: 1;
          }
          81.7%, 100% {
            opacity: 0;
            transform: translateX(115%);
          }
        }

        .cc-emblem-layer {
          animation: cc-emblem-in var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-caspian-layer {
          animation: cc-caspian-shimmer var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-core-layer {
          animation: cc-core-glow var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-wordmark-layer {
          animation: cc-wordmark-in var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }
        .cc-sheen-layer {
          animation: cc-sheen-pass var(--cc-duration) ease-in-out forwards;
          will-change: transform, opacity;
        }

        @media (prefers-reduced-motion: reduce) {
          .cc-emblem-layer,
          .cc-wordmark-layer {
            animation: none !important;
            opacity: 1 !important;
            transform: none !important;
          }
          .cc-caspian-layer,
          .cc-core-layer,
          .cc-sheen-layer {
            animation: none !important;
            opacity: 0 !important;
          }
        }
      `}</style>

      <div
        className="relative max-w-[78vw]"
        style={{
          width: `${logoWidth}px`,
          aspectRatio: "840 / 280",
        }}
      >
        <div
          aria-hidden="true"
          className="cc-caspian-layer pointer-events-none absolute"
          style={{
            left: "4%",
            width: "25%",
            bottom: "-6%",
            height: "14%",
            background:
              "radial-gradient(ellipse at center, rgba(28, 103, 170, 0.45) 0%, rgba(28, 103, 170, 0.12) 48%, rgba(0, 0, 0, 0) 75%)",
            filter: "blur(3px)",
          }}
        />

        <div
          aria-hidden="true"
          className="cc-core-layer pointer-events-none absolute"
          style={{
            left: "16.43%",
            top: "50%",
            width: "20%",
            height: "58%",
            background:
              "radial-gradient(circle, rgba(28, 103, 170, 0.65) 0%, rgba(28, 103, 170, 0.18) 42%, rgba(0, 0, 0, 0) 72%)",
          }}
        />

        <img
          src={logoSrc}
          alt=""
          aria-hidden="true"
          draggable={false}
          className="cc-emblem-layer pointer-events-none absolute inset-0 h-full w-full object-contain"
          style={{
            clipPath: "inset(0 67% 0 0)",
            transformOrigin: "16.43% 50%",
          }}
        />

        <img
          src={logoSrc}
          alt="CaspCore"
          draggable={false}
          className="cc-wordmark-layer pointer-events-none absolute inset-0 h-full w-full object-contain"
          style={{
            clipPath: "inset(0 0 0 33%)",
          }}
        />

        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 overflow-hidden"
          style={{
            WebkitMaskImage: `url(${logoSrc})`,
            maskImage: `url(${logoSrc})`,
            WebkitMaskRepeat: "no-repeat",
            maskRepeat: "no-repeat",
            WebkitMaskSize: "contain",
            maskSize: "contain",
            WebkitMaskPosition: "center",
            maskPosition: "center",
          }}
        >
          <div
            className="cc-sheen-layer h-full w-full"
            style={{
              background:
                "linear-gradient(108deg, rgba(255,255,255,0) 40%, rgba(255,255,255,0.14) 50%, rgba(255,255,255,0) 60%)",
            }}
          />
        </div>
      </div>
    </div>
  );
}
