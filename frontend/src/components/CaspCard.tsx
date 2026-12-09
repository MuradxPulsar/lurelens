import type * as React from "react";

/**
 * Ported from TraceGraph's Card component:
 * Executive glass panel (`.casp-surface rounded-[12px]`) with mouse-tracking
 * radial Caspian spotlight (`--mx` / `--my`).
 */
export function CaspCard({
  className = "",
  onMouseMove,
  children,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  const handleMouseMove: React.MouseEventHandler<HTMLDivElement> = (e) => {
    const rect = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    e.currentTarget.style.setProperty("--my", `${e.clientY - rect.top}px`);
    onMouseMove?.(e);
  };

  return (
    <div
      onMouseMove={handleMouseMove}
      className={`casp-surface rounded-[12px] text-[#F4F6FA] ${className}`.trim()}
      {...props}
    >
      {children}
    </div>
  );
}
