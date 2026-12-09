import { motion, useReducedMotion } from "framer-motion";
import { Check, Copy, Maximize2, Minimize2, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  deleteScanById,
  getAnalyticsOverview,
  getHealth,
  getMitreCatalog,
  getScanById,
  getSettings,
  listScans,
  updateSettings,
} from "./api";
import { CaspCoreLoadingOverlay } from "./components/CaspCoreLoadingOverlay";
import { CaspCoreMark } from "./components/CaspCoreMark";
import { CaspCoreSplash } from "./components/CaspCoreSplash";
import { Sidebar, type NavTab } from "./components/Sidebar";
import { CaspCoreMiniSpinner } from "./components/animations/CaspCoreMiniSpinner";
import { tr, type UiLang } from "./i18n";
import type {
  AnalyticsOverview,
  AppSettings,
  BaseModuleResult,
  EmailResult,
  MitreTechnique,
  ScanRecord,
} from "./types";
import { EmailInspectorView } from "./views/EmailInspectorView";
import { HistoryReportsView } from "./views/HistoryReportsView";
import { IntelligenceView } from "./views/IntelligenceView";
import { MessagesVishingView, type MessageSubTab } from "./views/MessagesVishingView";
import { MitreMatrixView } from "./views/MitreMatrixView";
import { OverviewView } from "./views/OverviewView";
import { PayloadTriageView, type PayloadSubTab } from "./views/PayloadTriageView";
import { PhysicalDefenseView } from "./views/PhysicalDefenseView";
import { SettingsView } from "./views/SettingsView";
import { TrainingView } from "./views/TrainingView";

const DEFAULT_SETTINGS: AppSettings = {
  language: "en",
  mask_pii: true,
  offline_only: true,
  animations_enabled: true,
  org_mode: false,
  api_token_enabled: false,
  api_token: "",
  theme: "dark",
};

const TAB_TITLE_KEYS: Record<NavTab, string> = {
  overview: "nav_overview",
  email: "nav_email",
  messages: "nav_messages",
  payload: "nav_payload",
  physical: "nav_physical",
  intelligence: "nav_intelligence",
  training: "nav_training",
  mitre: "nav_mitre",
  cases: "nav_cases",
  settings: "nav_settings",
};

export function App() {
  const [showSplash, setShowSplash] = useState(true);
  const [initialized, setInitialized] = useState(false);
  const [refreshing, setRefreshing] = useState(true);
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [messageSubTab, setMessageSubTab] = useState<MessageSubTab>("messages");
  const [payloadSubTab, setPayloadSubTab] = useState<PayloadSubTab>("url");
  const [apiOnline, setApiOnline] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [analytics, setAnalytics] = useState<AnalyticsOverview | null>(null);
  const [mitreCatalog, setMitreCatalog] = useState<MitreTechnique[]>([]);
  const [scans, setScans] = useState<Array<Omit<ScanRecord, "result">>>([]);
  const [moduleFilter, setModuleFilter] = useState("all");

  const [activeEmailRecord, setActiveEmailRecord] = useState<ScanRecord<EmailResult> | null>(null);
  const [activeMsgRecord, setActiveMsgRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);
  const [activePayloadRecord, setActivePayloadRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);
  const [activePhysRecord, setActivePhysRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);

  const systemReducedMotion = useReducedMotion();
  const disableMotion = !settings.animations_enabled || Boolean(systemReducedMotion);

  useEffect(() => {
    document.documentElement.dataset.reducedMotion = settings.animations_enabled ? "false" : "true";
  }, [settings.animations_enabled]);

  const toggleFullscreen = useCallback(async () => {
    try {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
        setFullscreen(true);
      } else {
        await document.exitFullscreen();
        setFullscreen(false);
      }
    } catch {
      // ignore fullscreen gesture errors
    }
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "F11") {
        e.preventDefault();
        void toggleFullscreen();
      }
    };
    const onFsChange = () => setFullscreen(Boolean(document.fullscreenElement));
    window.addEventListener("keydown", onKeyDown);
    document.addEventListener("fullscreenchange", onFsChange);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("fullscreenchange", onFsChange);
    };
  }, [toggleFullscreen]);

  const refreshTelemetry = useCallback(
    async (filter = moduleFilter) => {
      setRefreshing(true);
      try {
        await getHealth();
        setApiOnline(true);
        const [ov, mitre, scanList, cfg] = await Promise.all([
          getAnalyticsOverview(),
          getMitreCatalog(),
          listScans(filter),
          getSettings(),
        ]);
        setAnalytics(ov);
        setMitreCatalog(mitre.techniques);
        setScans(scanList.items);
        setSettings(cfg);
      } catch {
        setApiOnline(false);
      } finally {
        setInitialized(true);
        setRefreshing(false);
      }
    },
    [moduleFilter]
  );

  useEffect(() => {
    void refreshTelemetry(moduleFilter);
  }, [moduleFilter, refreshTelemetry]);

  const handleUpdateSettings = async (patch: Partial<AppSettings>) => {
    const next = await updateSettings(patch);
    setSettings(next);
  };

  const routeRecordToView = (rec: ScanRecord<BaseModuleResult>) => {
    const m = rec.module;
    if (m === "email") {
      setActiveEmailRecord(rec as unknown as ScanRecord<EmailResult>);
      setActiveTab("email");
    } else if (m === "messages" || m === "pretext" || m === "vishing" || m === "bec" || m === "scareware" || m === "sextortion") {
      setActiveMsgRecord(rec);
      setMessageSubTab(m);
      setActiveTab("messages");
    } else if (m === "url" || m === "quishing" || m === "login_page" || m === "attachment" || m === "mfa_fatigue") {
      setActivePayloadRecord(rec);
      const sub: PayloadSubTab =
        m === "quishing" ? "qr" : m === "login_page" ? "login" : m === "attachment" ? "attachment" : m === "mfa_fatigue" ? "mfa" : "url";
      setPayloadSubTab(sub);
      setActiveTab("payload");
    } else {
      setActivePhysRecord(rec);
      setActiveTab("physical");
    }
  };

  const handleInspectScan = async (scanId: string) => {
    const rec = await getScanById(scanId);
    routeRecordToView(rec);
  };

  const handleDeleteScan = async (scanId: string) => {
    await deleteScanById(scanId);
    await refreshTelemetry();
  };

  const currentRecord =
    activeTab === "email"
      ? activeEmailRecord
      : activeTab === "messages"
      ? activeMsgRecord
      : activeTab === "payload"
      ? activePayloadRecord
      : activeTab === "physical"
      ? activePhysRecord
      : null;

  const activeSha = currentRecord?.integrity_sha256;
  const handleCopyHash = async () => {
    if (!activeSha) return;
    try {
      await navigator.clipboard.writeText(activeSha);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1500);
    } catch {
      setCopiedHash(false);
    }
  };

  const lang: UiLang = settings.language || "en";
  const isAnalysisTab = activeTab === "email" || activeTab === "messages" || activeTab === "payload" || activeTab === "physical";
  const primaryLabel = tr(lang, isAnalysisTab ? "view_cases" : "analyze_artifact");

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#050608] text-[#F4F6FA]">
      {showSplash && (
        <CaspCoreSplash
          reducedMotion={disableMotion}
          onComplete={() => setShowSplash(false)}
        />
      )}

      <CaspCoreLoadingOverlay
        visible={refreshing && !initialized && !showSplash}
        label="LureLens mühərrikinə bağlanır..."
        sublabel="Local-first social engineering defense & PII masking initializing"
      />

      {refreshing && initialized && !showSplash && (
        <div
          role="status"
          aria-live="polite"
          data-testid="caspcore-mini-loader"
          className="pointer-events-none fixed bottom-5 right-6 z-40 inline-flex items-center gap-2 rounded-full border border-white/10 bg-[#080B10]/90 px-3.5 py-1.5 text-xs text-[#C8D0DC] shadow-lg backdrop-blur-md"
        >
          <CaspCoreMiniSpinner size={16} />
          <span>Yenilənir...</span>
        </div>
      )}

      <Sidebar activeTab={activeTab} onSelectTab={setActiveTab} apiOnline={apiOnline} lang={lang} />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* TraceGraph TopCaseBar: 60px Obsidian glass bar */}
        <header className="flex h-[60px] shrink-0 items-center justify-between border-b border-white/[0.09] bg-[#080B10]/95 px-6 backdrop-blur-md">
          <div className="flex min-w-0 items-center gap-4">
            <div data-testid="topbar-brand" className="flex shrink-0 items-center gap-2.5">
              <CaspCoreMark size={26} />
              <div className="flex flex-col leading-none">
                <span className="text-[14px] font-semibold tracking-[-0.02em] text-[#F4F6FA]">
                  LureLens
                </span>
                <span className="mt-0.5 text-[10px] tracking-[0.02em] text-[#8B94A7]">
                  by <span className="font-medium text-white/85">CaspCore</span>
                </span>
              </div>
              <span className="ml-2 h-5 w-px bg-white/[0.09]" aria-hidden="true" />
            </div>

            <h1 className="truncate text-[13.5px] font-medium tracking-[-0.01em] text-[#F4F6FA]">
              {tr(lang, TAB_TITLE_KEYS[activeTab])}
            </h1>

            {activeSha && (
              <button
                type="button"
                onClick={() => void handleCopyHash()}
                title={activeSha}
                className="hidden items-center gap-1.5 rounded-md border border-white/[0.09] bg-[#050608] px-2.5 py-1 font-forensic text-[11px] text-[#8B94A7] transition-colors duration-150 hover:border-[#2388F5]/50 hover:text-[#F4F6FA] lg:inline-flex"
              >
                <span>SHA-256 {activeSha.slice(0, 12)}</span>
                {copiedHash ? (
                  <Check className="h-3 w-3 text-[#00FFAA]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
            )}

            <span
              className={`hidden shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium sm:inline-flex ${
                apiOnline
                  ? "border-[#00FFAA]/35 bg-[#00FFAA]/10 text-[#00FFAA]"
                  : "border-[#EF4444]/40 bg-[#EF4444]/10 text-[#EF4444]"
              }`}
            >
              <ShieldCheck className="h-3 w-3" />
              {tr(lang, apiOnline ? "engine_online" : "engine_offline")}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => void toggleFullscreen()}
              title={fullscreen ? "Exit Fullscreen (F11)" : "Fullscreen (F11)"}
              aria-label={fullscreen ? "Exit Fullscreen" : "Enter Fullscreen"}
              className="hidden h-8 w-8 items-center justify-center rounded-[8px] border border-white/[0.09] bg-[#0C1018] text-[#8B94A7] transition-colors duration-150 hover:border-[#3B9EFF]/40 hover:text-[#F4F6FA] sm:inline-flex"
            >
              {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>

            <button
              type="button"
              onClick={() => setActiveTab(isAnalysisTab ? "cases" : "email")}
              className="inline-flex h-8 items-center justify-center rounded-[10px] border border-[#3B9EFF]/35 bg-[#1677D2] px-3.5 text-xs font-medium text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.16)] transition-[color,background-color,transform] duration-150 hover:bg-[#2388F5] active:scale-[0.98]"
            >
              {primaryLabel}
            </button>
          </div>
        </header>

        <main className="caspcore-workspace-bg relative flex-1 overflow-y-auto px-7 py-7 lg:px-9 lg:py-8">
          <motion.div
            key={activeTab}
            initial={disableMotion ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{
              duration: disableMotion ? 0 : 0.22,
              ease: [0.22, 1, 0.36, 1],
            }}
            className="mx-auto max-w-6xl"
          >
            {activeTab === "overview" && (
              <OverviewView
                analytics={analytics}
                lang={lang}
                orgMode={settings.org_mode}
                onInspectScan={(id) => void handleInspectScan(id)}
                onPrimaryAction={() => setActiveTab("email")}
              />
            )}

            {activeTab === "email" && (
              <EmailInspectorView
                activeRecord={activeEmailRecord}
                lang={lang}
                animationsEnabled={!disableMotion}
                onScanComplete={(rec) => {
                  setActiveEmailRecord(rec);
                  void refreshTelemetry();
                }}
                onCasesRefresh={() => void refreshTelemetry()}
              />
            )}

            {activeTab === "messages" && (
              <MessagesVishingView
                subTab={messageSubTab}
                onChangeSubTab={setMessageSubTab}
                activeRecord={activeMsgRecord}
                lang={lang}
                animationsEnabled={!disableMotion}
                onScanComplete={(rec) => {
                  setActiveMsgRecord(rec);
                  void refreshTelemetry();
                }}
              />
            )}

            {activeTab === "payload" && (
              <PayloadTriageView
                activeSubTab={payloadSubTab}
                onChangeSubTab={setPayloadSubTab}
                activeRecord={activePayloadRecord}
                lang={lang}
                animationsEnabled={!disableMotion}
                onScanComplete={(rec) => {
                  setActivePayloadRecord(rec);
                  void refreshTelemetry();
                }}
              />
            )}

            {activeTab === "physical" && (
              <PhysicalDefenseView
                activeRecord={activePhysRecord}
                lang={lang}
                animationsEnabled={!disableMotion}
                onScanComplete={(rec) => {
                  setActivePhysRecord(rec);
                  void refreshTelemetry();
                }}
              />
            )}

            {activeTab === "intelligence" && (
              <IntelligenceView animationsEnabled={!disableMotion} />
            )}

            {activeTab === "training" && <TrainingView />}

            {activeTab === "mitre" && <MitreMatrixView catalog={mitreCatalog} />}

            {activeTab === "cases" && (
              <HistoryReportsView
                scans={scans}
                moduleFilter={moduleFilter}
                onChangeFilter={(mod) => setModuleFilter(mod)}
                onInspectScan={(id) => void handleInspectScan(id)}
                onDeleteScan={(id) => void handleDeleteScan(id)}
              />
            )}

            {activeTab === "settings" && (
              <SettingsView
                settings={settings}
                onUpdateSettings={(patch) => void handleUpdateSettings(patch)}
                onCasesImported={() => void refreshTelemetry()}
                apiOnline={apiOnline}
              />
            )}
          </motion.div>
        </main>
      </div>
    </div>
  );
}

export default App;
