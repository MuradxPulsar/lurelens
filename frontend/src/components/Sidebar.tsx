import {
  Activity,
  BookOpen,
  History,
  LayoutDashboard,
  Link2,
  Mail,
  MessageSquare,
  Settings,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { tr, type UiLang } from "../i18n";
import { CaspCoreMark } from "./CaspCoreMark";

export type NavTab =
  | "overview"
  | "email"
  | "messages"
  | "payload"
  | "physical"
  | "intelligence"
  | "training"
  | "mitre"
  | "cases"
  | "settings";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  apiOnline: boolean;
  lang: UiLang;
}

const NAV_ITEMS: Array<{
  id: NavTab;
  key: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: "overview", key: "nav_overview", icon: LayoutDashboard },
  { id: "email", key: "nav_email", icon: Mail },
  { id: "messages", key: "nav_messages", icon: MessageSquare },
  { id: "payload", key: "nav_payload", icon: Link2 },
  { id: "physical", key: "nav_physical", icon: ShieldAlert },
  { id: "intelligence", key: "nav_intelligence", icon: Activity },
  { id: "training", key: "nav_training", icon: BookOpen },
  { id: "mitre", key: "nav_mitre", icon: Shield },
  { id: "cases", key: "nav_cases", icon: History },
  { id: "settings", key: "nav_settings", icon: Settings },
];

/**
 * Ported directly from TraceGraph's 68px vertical icon rail (`Sidebar.tsx`):
 * dark obsidian rail `#07090E`, Caspian active bar `#2388F5`, press scale-down,
 * and hover tooltips on the right edge.
 */
export function Sidebar({ activeTab, onSelectTab, apiOnline, lang }: SidebarProps) {
  return (
    <aside
      aria-label="Primary navigation"
      className="flex h-full w-[68px] shrink-0 flex-col items-center justify-between border-r border-white/[0.09] bg-[#07090E] py-4 select-none"
    >
      <div className="flex flex-col items-center">
        <button
          type="button"
          onClick={() => onSelectTab("overview")}
          data-testid="app-logo-caspcore"
          title="LureLens by CaspCore"
          aria-label="LureLens by CaspCore"
          className="mb-5 flex h-10 w-10 items-center justify-center rounded-[10px] border border-white/[0.1] bg-[#0C1018] transition-colors duration-200 hover:border-[#2388F5]/55"
        >
          <CaspCoreMark size={24} />
        </button>

        <nav className="flex flex-col items-center gap-2">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            const label = tr(lang, item.key);
            return (
              <div key={item.id} className="group relative flex items-center">
                <button
                  type="button"
                  data-testid={`nav-${item.id}`}
                  aria-label={label}
                  aria-current={active ? "page" : undefined}
                  onClick={() => onSelectTab(item.id)}
                  className={`relative flex h-10 w-10 items-center justify-center rounded-[10px] border transition-[color,background-color,border-color,transform] duration-150 active:scale-[0.96] ${
                    active
                      ? "border-[#2388F5]/55 bg-[#1677D2]/16 text-[#F4F6FA]"
                      : "border-transparent text-[#8B94A7] hover:border-white/[0.09] hover:bg-white/[0.04] hover:text-[#F4F6FA]"
                  }`}
                >
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute -left-[13px] h-5 w-[2px] rounded-r bg-[#2388F5]"
                    />
                  )}
                  <Icon className="h-[18px] w-[18px]" />
                </button>
                <span
                  role="tooltip"
                  className="pointer-events-none absolute left-[52px] z-50 whitespace-nowrap rounded-[6px] border border-white/[0.12] bg-[#0C1018] px-2.5 py-1 text-[11px] font-medium text-[#F4F6FA] opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100"
                >
                  {label}
                </span>
              </div>
            );
          })}
        </nav>
      </div>

      <div className="group relative flex items-center justify-center pt-3">
        <div
          className="flex h-8 w-8 items-center justify-center rounded-[8px] border border-white/[0.08] bg-[#0C1018]"
          aria-label={tr(lang, apiOnline ? "engine_online" : "engine_offline")}
        >
          <span
            aria-hidden="true"
            className={`h-2 w-2 rounded-full ${
              apiOnline ? "bg-[#00FFAA]" : "bg-[#EF4444]"
            }`}
          />
        </div>
        <span
          role="tooltip"
          className="pointer-events-none absolute left-[52px] z-50 whitespace-nowrap rounded-[6px] border border-white/[0.12] bg-[#0C1018] px-2.5 py-1 text-[11px] font-medium text-[#F4F6FA] opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100"
        >
          {tr(lang, apiOnline ? "engine_online" : "engine_offline")}
        </span>
      </div>
    </aside>
  );
}
