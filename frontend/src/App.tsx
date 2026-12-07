import { useCallback, useEffect, useState } from "react";
import {
  deleteScanById,
  getAnalyticsOverview,
  getHealth,
  getMitreCatalog,
  getScanById,
  getSettings,
  listSamples,
  listScans,
  runSample,
  updateSettings,
} from "./api";
import { CaspCoreSplash } from "./components/CaspCoreSplash";
import { Sidebar, type NavTab } from "./components/Sidebar";
import { tr, type UiLang } from "./i18n";
import type {
  AnalyticsOverview,
  AppSettings,
  BaseModuleResult,
  EmailResult,
  MitreTechnique,
  SampleFixture,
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
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [messageSubTab, setMessageSubTab] = useState<MessageSubTab>("messages");
  const [payloadSubTab, setPayloadSubTab] = useState<PayloadSubTab>("url");
  const [apiOnline, setApiOnline] = useState(false);

  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [analytics, setAnalytics] = useState<AnalyticsOverview | null>(null);
  const [samples, setSamples] = useState<SampleFixture[]>([]);
  const [mitreCatalog, setMitreCatalog] = useState<MitreTechnique[]>([]);
  const [scans, setScans] = useState<Array<Omit<ScanRecord, "result">>>([]);
  const [moduleFilter, setModuleFilter] = useState("all");
  const [runningSampleId, setRunningSampleId] = useState<string | null>(null);

  const [activeEmailRecord, setActiveEmailRecord] = useState<ScanRecord<EmailResult> | null>(null);
  const [activeMsgRecord, setActiveMsgRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);
  const [activePayloadRecord, setActivePayloadRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);
  const [activePhysRecord, setActivePhysRecord] = useState<ScanRecord<BaseModuleResult> | null>(null);

  useEffect(() => {
    document.documentElement.dataset.reducedMotion = settings.animations_enabled ? "false" : "true";
  }, [settings.animations_enabled]);

  const refreshTelemetry = useCallback(
    async (filter = moduleFilter) => {
      try {
        await getHealth();
        setApiOnline(true);
        const [ov, samp, mitre, scanList, cfg] = await Promise.all([
          getAnalyticsOverview(),
          listSamples(),
          getMitreCatalog(),
          listScans(filter),
          getSettings(),
        ]);
        setAnalytics(ov);
        setSamples(samp.samples);
        setMitreCatalog(mitre.techniques);
        setScans(scanList.items);
        setSettings(cfg);
      } catch {
        setApiOnline(false);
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

  const handleLoadSample = async (sampleId: string) => {
    setRunningSampleId(sampleId);
    try {
      const rec = await runSample(sampleId);
      routeRecordToView(rec);
      await refreshTelemetry();
    } finally {
      setRunningSampleId(null);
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

  const lang: UiLang = settings.language || "en";
  const isAnalysisTab = activeTab === "email" || activeTab === "messages" || activeTab === "payload" || activeTab === "physical";
  const primaryLabel = tr(lang, isAnalysisTab ? "view_cases" : "analyze_artifact");

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-canvas text-inkPrimary">
      {showSplash && <CaspCoreSplash onComplete={() => setShowSplash(false)} />}

      <Sidebar activeTab={activeTab} onSelectTab={setActiveTab} apiOnline={apiOnline} lang={lang} />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-borderSubtle bg-canvas px-6">
          <h1 className="text-[15px] font-medium text-inkPrimary">
            {tr(lang, TAB_TITLE_KEYS[activeTab])}
          </h1>
          <button
            type="button"
            onClick={() => setActiveTab(isAnalysisTab ? "cases" : "email")}
            className="rounded-[6px] bg-accent px-3.5 py-1.5 text-[13px] font-medium text-white hover:bg-accentHover"
          >
            {primaryLabel}
          </button>
        </header>

        <main className="flex-1 overflow-y-auto px-6 py-6">
          <div className="mx-auto max-w-6xl">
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
                animationsEnabled={settings.animations_enabled}
                onScanComplete={(rec) => {
                  setActiveEmailRecord(rec);
                  void refreshTelemetry();
                }}
              />
            )}

            {activeTab === "messages" && (
              <MessagesVishingView
                subTab={messageSubTab}
                onChangeSubTab={setMessageSubTab}
                activeRecord={activeMsgRecord}
                lang={lang}
                animationsEnabled={settings.animations_enabled}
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
                animationsEnabled={settings.animations_enabled}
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
                animationsEnabled={settings.animations_enabled}
                onScanComplete={(rec) => {
                  setActivePhysRecord(rec);
                  void refreshTelemetry();
                }}
              />
            )}

            {activeTab === "intelligence" && (
              <IntelligenceView animationsEnabled={settings.animations_enabled} />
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
                samples={samples}
                runningSampleId={runningSampleId}
                onLoadSample={(id) => void handleLoadSample(id)}
                onCasesImported={() => void refreshTelemetry()}
                apiOnline={apiOnline}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}

export default App;
