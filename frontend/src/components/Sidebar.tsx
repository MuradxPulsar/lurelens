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

export function Sidebar({ activeTab, onSelectTab, apiOnline, lang }: SidebarProps) {
  return (
    <aside className="flex h-full w-[220px] shrink-0 flex-col border-r border-borderSubtle bg-surface">
      <div className="flex h-14 items-center gap-2.5 border-b border-borderSubtle px-4">
        <CaspCoreMark size={20} />
        <span className="text-[14px] font-medium text-inkPrimary">LureLens</span>
      </div>

      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-3" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              aria-current={active ? "page" : undefined}
              className={`relative flex w-full items-center gap-2.5 rounded-[4px] px-3 py-2 text-left text-[13px] font-medium transition-colors ${
                active
                  ? "bg-raised text-inkPrimary"
                  : "text-inkSecondary hover:bg-raised/60 hover:text-inkPrimary"
              }`}
            >
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r bg-accent"
                />
              )}
              <Icon className={`h-4 w-4 shrink-0 ${active ? "text-accent" : "text-inkMuted"}`} />
              <span className="truncate">{tr(lang, item.key)}</span>
            </button>
          );
        })}
      </nav>

      <div className="border-t border-borderSubtle px-4 py-3">
        <div className="flex items-center gap-2 text-xs text-inkSecondary">
          <span
            aria-hidden="true"
            className={`h-2 w-2 rounded-full ${apiOnline ? "bg-sevClean" : "bg-sevCritical"}`}
          />
          <span>{tr(lang, apiOnline ? "engine_online" : "engine_offline")}</span>
        </div>
      </div>
    </aside>
  );
}
