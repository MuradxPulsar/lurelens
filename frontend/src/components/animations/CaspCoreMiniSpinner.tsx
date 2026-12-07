/** Adapted from TraceGraph CaspCoreLoadingOverlay.tsx */
export function CaspCoreMiniSpinner({
  size = 16,
  className = "",
}: {
  size?: number;
  className?: string;
}) {
  return (
    <img
      src="/brand/mark-color.svg"
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      className={`cc-mini-spin3d inline-block shrink-0 select-none ${className}`.trim()}
    />
  );
}
