import { useCallback, useEffect, useRef, useState } from "react";

export interface CaspCoreSplashProps {
  onComplete: () => void;
}

/**
 * Flat, static 2D CaspCore launch wordmark shown for max 600ms with a simple
 * opacity fade, skippable on click or Escape.
 */
export function CaspCoreSplash({ onComplete }: CaspCoreSplashProps) {
  const [fading, setFading] = useState(false);
  const doneRef = useRef(false);

  const dismiss = useCallback(() => {
    if (doneRef.current) return;
    doneRef.current = true;
    onComplete();
  }, [onComplete]);

  useEffect(() => {
    const fadeTimer = window.setTimeout(() => setFading(true), 420);
    const doneTimer = window.setTimeout(() => dismiss(), 580);

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") dismiss();
    };
    window.addEventListener("keydown", onKey);

    return () => {
      window.clearTimeout(fadeTimer);
      window.clearTimeout(doneTimer);
      window.removeEventListener("keydown", onKey);
    };
  }, [dismiss]);

  return (
    <div
      role="dialog"
      aria-label="CaspCore"
      onClick={dismiss}
      style={{ opacity: fading ? 0 : 1, transition: "opacity 160ms linear" }}
      className="fixed inset-0 z-50 flex cursor-pointer items-center justify-center bg-[#0B0E14] select-none"
    >
      <img
        src="/brand/caspcore-logo.svg"
        alt="CaspCore"
        width={220}
        draggable={false}
        className="h-auto w-[220px]"
      />
    </div>
  );
}
