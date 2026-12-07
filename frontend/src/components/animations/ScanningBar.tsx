import { CaspCoreMiniSpinner } from "./CaspCoreMiniSpinner";

export function ScanningBar({ active, label = "Analyzing..." }: { active: boolean; label?: string }) {
  if (!active) return null;
  return (
    <div className="space-y-2 rounded-[6px] border border-borderSubtle bg-surface p-3">
      <div className="flex items-center gap-2 text-xs text-inkSecondary">
        <CaspCoreMiniSpinner size={14} />
        <span>{label}</span>
      </div>
      <div className="relative h-1 w-full overflow-hidden rounded-full bg-raised">
        <div className="ll-scan-bar h-full w-1/3 rounded-full bg-accent" />
      </div>
    </div>
  );
}
