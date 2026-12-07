import type { MitreTechnique } from "../types";

interface MitreMatrixViewProps {
  catalog: MitreTechnique[];
}

export function MitreMatrixView({ catalog }: MitreMatrixViewProps) {
  return (
    <div className="space-y-4 ll-page-enter">
      <p className="text-[13px] text-inkSecondary">
        Pre-click MITRE ATT&amp;CK coverage mapped deterministically across all detection modules. Highlighted rows have observed detections.
      </p>

      <div className="overflow-x-auto rounded-[6px] border border-borderSubtle bg-surface">
        <table className="w-full text-left text-[13px]">
          <thead>
            <tr className="border-b border-borderSubtle text-xs font-medium text-inkSecondary">
              <th className="px-4 py-2.5">ID</th>
              <th className="px-4 py-2.5">Technique</th>
              <th className="px-4 py-2.5">Tactic</th>
              <th className="px-4 py-2.5">Hits</th>
              <th className="px-4 py-2.5">Detection and mitigation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle">
            {catalog.map((tech) => {
              const active = (tech.observed_count ?? 0) > 0;
              return (
                <tr
                  key={tech.id}
                  className={`align-top transition-colors ${
                    active ? "bg-accent/[0.06] hover:bg-accent/[0.10]" : "hover:bg-raised/60"
                  }`}
                >
                  <td className="px-4 py-3 font-data text-xs whitespace-nowrap">
                    <a
                      href={tech.url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-accent hover:underline"
                    >
                      {tech.id}
                    </a>
                  </td>
                  <td className="px-4 py-3 font-medium text-inkPrimary whitespace-nowrap">
                    {tech.name}
                  </td>
                  <td className="px-4 py-3 text-inkSecondary whitespace-nowrap">{tech.tactic}</td>
                  <td className="px-4 py-3 font-data text-xs whitespace-nowrap">
                    <span className={active ? "text-accent font-medium" : "text-inkMuted"}>
                      {tech.observed_count ?? 0}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs leading-relaxed text-inkSecondary">
                    <p className="text-inkPrimary">{tech.description}</p>
                    <p className="mt-1 text-inkSecondary">{tech.mitigations[0]}</p>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
