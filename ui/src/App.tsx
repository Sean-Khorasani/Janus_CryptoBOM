import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, BarChart3, FileSearch, Gauge, TerminalSquare, Shield, Sliders, Activity, Brain, TrendingUp, Layers, Settings, ClipboardList, Building2 } from "lucide-react";
import { useApi } from "./hooks/useApi";
import { Header } from "./components/Header";
import type { SearchHit } from "./components/GlobalSearch";
import { OverviewView } from "./components/OverviewView";
import { CbomViewer } from "./components/CbomViewer";
import { MigrationConsole } from "./components/MigrationConsole";
import { ComplianceMatrix } from "./components/ComplianceMatrix";
import { ComplianceExceptions } from "./components/ComplianceExceptions";
import { CasesPanel } from "./components/CasesPanel";
import { DepartmentsPanel } from "./components/DepartmentsPanel";
import { TenantMembershipsPanel } from "./components/TenantMembershipsPanel";
import { TenantDataKeyPanel } from "./components/TenantDataKeyPanel";
import { FindingBaselinesPanel } from "./components/FindingBaselinesPanel";
import { PolicyStudio } from "./components/PolicyStudio";
import { FleetManagement } from "./components/FleetManagement";
import { LLMAnalysis } from "./components/LLMAnalysis";
import { AgilityDashboard } from "./components/AgilityDashboard";
import { AnalyticsPanel } from "./components/AnalyticsPanel";
import { ReportSchedulesPanel } from "./components/ReportSchedulesPanel";
import { MitigationWindowsPanel } from "./components/MitigationWindowsPanel";
import { RiskRegisterPanel } from "./components/RiskRegisterPanel";
import { CustomDashboardsPanel } from "./components/CustomDashboardsPanel";
import { WavePlanning } from "./components/WavePlanning";
import { AdminConsole } from "./components/AdminConsole";
import { CrisisResponsePanel } from "./components/CrisisResponsePanel";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { SkipLink } from "./a11y/SkipLink";
import { useI18n } from "./i18n";
import { useToast } from "./hooks/useToast";
import { authChangedEvent, hasSession } from "./auth";
import { normalizeFindingStatus } from "./findingStatus";

function TabButton({ active, onClick, icon, label, id }: { active: boolean; onClick: () => void; icon: React.ReactNode; label: string; id: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      role="tab"
      aria-selected={active}
      aria-controls={`tabpanel-${id}`}
      id={`tab-${id}`}
      className={`flex h-9 items-center gap-2 rounded px-3 text-sm tab-transition ${
        active
          ? "bg-[#17211c] text-white dark:bg-[#2a3a32] dark:text-[#e8ede9]"
          : "text-[#4d594f] hover:bg-[#eef2ec] dark:text-[#a8bbab] dark:hover:bg-[#2a3a32]"
      }`}
    >
      {icon}
      {label}
    </button>
  );
}

function App() {
  const [authenticated, setAuthenticated] = useState(hasSession);
  const {
    overview,
    assets,
    components,
    findings,
    migrations,
    activePolicy,
    policies,
    error,
    score,
    loading,
    live,
    lastUpdated,
    enqueueMigration,
    switchPolicy,
    refresh,
    fetchFleetConfig,
    saveFleetConfig,
    fetchAuditLogs,
    fetchAgentDiagnostics,
    updateFindingStatus,
  } = useApi(authenticated);
  const [tab, setTab] = useState<"overview" | "cbom" | "compliance" | "cases" | "org" | "policy" | "migrations" | "fleet" | "llm" | "agility" | "analytics" | "waves" | "crisis" | "admin">("overview");
  const { t } = useI18n();
  const { notify } = useToast();

  useEffect(() => {
    const updateAuthentication = () => setAuthenticated(hasSession());
    window.addEventListener(authChangedEvent, updateAuthentication);
    window.addEventListener("storage", updateAuthentication);
    return () => {
      window.removeEventListener(authChangedEvent, updateAuthentication);
      window.removeEventListener("storage", updateAuthentication);
    };
  }, []);

  // Server-authoritative lifecycle state: derive from findings, keep an optimistic
  // in-memory overlay while a triage request is in flight, and roll back on error.
  const [statuses, setStatuses] = useState<Record<string, string>>({});

  useEffect(() => {
    const serverStatuses: Record<string, string> = {};
    findings.forEach(f => {
      serverStatuses[f.finding_id] = normalizeFindingStatus(f.status);
    });
    setStatuses(serverStatuses);
  }, [findings]);

  const updateStatus = async (findingId: string, status: string) => {
    const canonical = normalizeFindingStatus(status);
    const previous = statuses[findingId] || "open";

    setStatuses(prev => ({ ...prev, [findingId]: canonical }));

    try {
      await updateFindingStatus(findingId, canonical);
      notify(`Finding marked ${canonical.replace("_", " ")}.`, "success");
    } catch {
      setStatuses(prev => (prev[findingId] === canonical ? { ...prev, [findingId]: previous } : prev));
      notify("Couldn't save the status change to the server.", "error");
    }
  };

  const [theme, setTheme] = useState(() => {
    const d = localStorage.getItem("darkMode");
    return localStorage.getItem("theme") === "dark" || d === "true" || d === "dark" ? "dark" : "light";
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("theme", theme);
    localStorage.setItem("darkMode", theme === "dark" ? "true" : "false");
  }, [theme]);

  const [highContrast, setHighContrast] = useState(() => {
    try {
      const saved = localStorage.getItem("janus_contrast");
      if (saved === "high") return true;
      if (saved === "standard") return false;
    } catch {
      // storage may be unavailable; fall back to the system preference
    }
    try {
      return window.matchMedia?.("(prefers-contrast: more)").matches ?? false;
    } catch {
      return false;
    }
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-contrast", highContrast ? "high" : "standard");
  }, [highContrast]);

  useEffect(() => {
    const media = window.matchMedia?.("(prefers-contrast: more)");
    if (!media?.addEventListener) return;
    const onChange = (event: MediaQueryListEvent) => {
      try {
        if (localStorage.getItem("janus_contrast") === null) setHighContrast(event.matches);
      } catch {
        setHighContrast(event.matches);
      }
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const toggleHighContrast = () => {
    setHighContrast(previous => {
      const next = !previous;
      try {
        localStorage.setItem("janus_contrast", next ? "high" : "standard");
      } catch {
        // storage may be unavailable; switching still applies for this session
      }
      return next;
    });
  };

  // Safety Score is server-authoritative (Overview computes it from open findings with a
  // lifecycle-aware formula and publishes readiness_breakdown for explainability).
  const effectiveScore = score;

  const tabs = [
    { id: "overview" as const, label: t("nav.overview"), icon: <Gauge size={16} /> },
    { id: "crisis" as const, label: t("nav.crisis", "Crisis Response"), icon: <AlertTriangle size={16} /> },
    { id: "cbom" as const, label: t("nav.cbom"), icon: <FileSearch size={16} /> },
    { id: "compliance" as const, label: t("nav.compliance"), icon: <Shield size={16} /> },
    { id: "cases" as const, label: t("nav.cases", "Cases"), icon: <ClipboardList size={16} /> },
    { id: "org" as const, label: t("nav.organization", "Organization"), icon: <Building2 size={16} /> },
    { id: "policy" as const, label: t("nav.policy_studio"), icon: <Sliders size={16} /> },
    { id: "migrations" as const, label: t("nav.migrations"), icon: <TerminalSquare size={16} /> },
    { id: "fleet" as const, label: t("nav.fleet_command"), icon: <Activity size={16} /> },
    { id: "agility" as const, label: t("nav.agility", "Agility"), icon: <TrendingUp size={16} /> },
    { id: "analytics" as const, label: t("nav.analytics", "Analytics"), icon: <BarChart3 size={16} /> },
    { id: "waves" as const, label: t("nav.waves", "Wave Plans"), icon: <Layers size={16} /> },
    { id: "llm" as const, label: t("nav.llm", "LLM Analysis"), icon: <Brain size={16} /> },
    { id: "admin" as const, label: t("nav.admin", "Settings & Admin"), icon: <Settings size={16} /> },
  ];

  const handleSearchNavigate = (hit: SearchHit) => {
    if (hit.type === "asset") {
      const params = new URLSearchParams(window.location.search);
      if (hit.host_uuid) params.set("agent", hit.host_uuid);
      else params.delete("agent");
      const query = params.toString();
      window.history.replaceState(null, "", `${window.location.pathname}${query ? `?${query}` : ""}`);
      setTab("fleet");
      return;
    }
    if (hit.type === "component") {
      setTab("cbom");
      return;
    }
    setTab("overview");
  };

  return (
    <main className="min-h-screen bg-[#f7f8f5] text-[#17211c] dark:bg-[#0d1210] dark:text-[#e8ede9]">
      <SkipLink targetId="main-content" />
      <Header error={error} authenticated={authenticated} live={live} lastUpdated={lastUpdated} onSearchNavigate={handleSearchNavigate} />

      {authenticated && <section id="main-content" className="mx-auto max-w-7xl px-5 py-5">
        {error && (
          <div className="mb-4 flex items-center gap-2 rounded-md border border-[#efb7a5] bg-[#fff4ee] px-3 py-2 text-sm text-[#8b2d16]" role="alert">
            <AlertTriangle size={17} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {/* First-run onboarding (UX-005): no agents have registered yet. */}
        {!loading && !error && assets.length === 0 && (
          <div className="mb-5 rounded-md border border-[#cfe3d4] bg-[#eef7f0] px-4 py-3 dark:border-[#2f6638] dark:bg-[#16281e]">
            <h2 className="text-sm font-semibold text-[#17211c] dark:text-[#e8ede9]">Welcome to Janus — no agents are registered yet</h2>
            <p className="mt-1 text-xs text-[#4d594f] dark:text-[#8fa991]">
              Run an agent against a codebase to populate the dashboard. The agent registers automatically on first contact:
            </p>
            <code className="mt-2 inline-block rounded border border-[#cfe3d4] bg-white px-2.5 py-1 font-mono text-xs text-[#3a7d44] dark:border-[#2f6638] dark:bg-[#0d1210] dark:text-[#4ade80]">
              janus-agent --config janus-agent.toml --once
            </code>
            <p className="mt-2 text-xs text-[#4d594f] dark:text-[#8fa991]">See <span className="font-medium">docs/QUICKSTART.md</span> for setup, credentials, and env vars.</p>
          </div>
        )}

        <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
          <nav className="inline-flex flex-wrap rounded-md border border-[#dfe5dc] bg-white p-1 dark:border-[#2a3a30] dark:bg-[#1a2620]" role="tablist" aria-label="Main navigation tabs">
            {tabs.map((t) => (
              <TabButton
                key={t.id}
                id={t.id}
                active={tab === t.id}
                onClick={() => setTab(t.id)}
                icon={t.icon}
                label={t.label}
              />
            ))}
          </nav>

          <div className="flex items-center gap-3">
            <button
              onClick={() => setTheme(t => t === "dark" ? "light" : "dark")}
              className="dark-mode-toggle h-9 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a] flex items-center gap-2"
              data-action="toggle-dark-mode"
              type="button"
              aria-label={`Theme: ${theme === "dark" ? "Dark" : "Light"} - switch to ${theme === "dark" ? "light" : "dark"} mode`}
            >
              Theme: {theme === "dark" ? "Dark" : "Light"}
            </button>
            <button
              onClick={toggleHighContrast}
              className="high-contrast-toggle h-9 px-3 rounded border border-[#dfe5dc] bg-white text-xs font-medium text-[#4d594f] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#6b7e6f] dark:hover:bg-[#22302a] flex items-center gap-2"
              data-action="toggle-high-contrast"
              type="button"
              aria-pressed={highContrast}
              aria-label={`${t("header.contrast")}: ${highContrast ? t("header.contrast_high") : t("header.contrast_standard")}`}
            >
              {t("header.contrast")}: {highContrast ? t("header.contrast_high") : t("header.contrast_standard")}
            </button>
          </div>
        </div>

        {loading ? (
          <div className="skeleton loading animate-pulse space-y-4" data-testid="skeleton" role="status" aria-label={t("msg.loading")}>
            <div className="h-12 skeleton-shimmer rounded w-1/4" />
            <div className="h-32 skeleton-shimmer rounded" />
            <div className="h-64 skeleton-shimmer rounded" />
            <span className="sr-only">{t("msg.loading")}</span>
          </div>
        ) : (
          <ErrorBoundary key={tab} label={tab}>
            {tab === "overview" && (
              <div role="tabpanel" id="tabpanel-overview" aria-labelledby="tab-overview">
                <OverviewView
                  overview={overview}
                  score={effectiveScore}
                  findings={findings}
                  components={components}
                  assets={assets}
                  statuses={statuses}
                  updateStatus={updateStatus}
                  onOpenFleet={(hostUuid) => {
                    if (hostUuid) {
                      const params = new URLSearchParams(window.location.search);
                      params.set("agent", hostUuid);
                      window.history.replaceState(null, "", `${window.location.pathname}?${params}`);
                    }
                    setTab("fleet");
                  }}
                />
              </div>
            )}
            {tab === "crisis" && (
              <div role="tabpanel" id="tabpanel-crisis" aria-labelledby="tab-crisis">
                <CrisisResponsePanel />
              </div>
            )}
            {tab === "cbom" && (
              <div role="tabpanel" id="tabpanel-cbom" aria-labelledby="tab-cbom">
                <CbomViewer assets={assets} components={components} findings={findings} overview={overview} statuses={statuses} updateStatus={updateStatus} />
              </div>
            )}
            {tab === "compliance" && (
              <div role="tabpanel" id="tabpanel-compliance" aria-labelledby="tab-compliance">
                <ComplianceMatrix assets={assets} findings={findings} statuses={statuses} />
                <div className="mt-4"><ComplianceExceptions findings={findings} /></div>
                <div className="mt-4"><FindingBaselinesPanel /></div>
              </div>
            )}
            {tab === "cases" && (
              <div role="tabpanel" id="tabpanel-cases" aria-labelledby="tab-cases">
                <CasesPanel />
              </div>
            )}
            {tab === "org" && (
              <div role="tabpanel" id="tabpanel-org" aria-labelledby="tab-org">
                <DepartmentsPanel />
              </div>
            )}
            {tab === "policy" && (
              <div role="tabpanel" id="tabpanel-policy" aria-labelledby="tab-policy">
                <PolicyStudio activePolicy={activePolicy} policies={policies} switchPolicy={switchPolicy} onPolicyChanged={refresh} />
              </div>
            )}
            {tab === "migrations" && (
              <div role="tabpanel" id="tabpanel-migrations" aria-labelledby="tab-migrations">
                <MigrationConsole migrations={migrations} assets={assets} enqueueMigration={enqueueMigration} />
              </div>
            )}
            {tab === "fleet" && (
              <div role="tabpanel" id="tabpanel-fleet" aria-labelledby="tab-fleet">
                <FleetManagement
                  assets={assets}
                  fetchFleetConfig={fetchFleetConfig}
                  saveFleetConfig={saveFleetConfig}
                  fetchAuditLogs={fetchAuditLogs}
                  fetchAgentDiagnostics={fetchAgentDiagnostics}
                />
              </div>
            )}
            {tab === "agility" && (
              <div role="tabpanel" id="tabpanel-agility" aria-labelledby="tab-agility">
                <AgilityDashboard />
              </div>
            )}
            {tab === "analytics" && (
              <div role="tabpanel" id="tabpanel-analytics" aria-labelledby="tab-analytics">
                <AnalyticsPanel assets={assets} />
                <div className="mt-4"><MitigationWindowsPanel /></div>
                <div className="mt-4"><RiskRegisterPanel /></div>
                <div className="mt-4"><CustomDashboardsPanel /></div>
                <div className="mt-4"><ReportSchedulesPanel /></div>
              </div>
            )}
            {tab === "admin" && (
              <div role="tabpanel" id="tabpanel-admin" aria-labelledby="tab-admin">
                <AdminConsole />
                <div className="mt-4"><TenantMembershipsPanel /></div>
                <div className="mt-4"><TenantDataKeyPanel /></div>
              </div>
            )}
            {tab === "waves" && (
              <div role="tabpanel" id="tabpanel-waves" aria-labelledby="tab-waves">
                <WavePlanning />
              </div>
            )}
            {tab === "llm" && (
              <div role="tabpanel" id="tabpanel-llm" aria-labelledby="tab-llm">
                <LLMAnalysis />
              </div>
            )}
          </ErrorBoundary>
        )}
      </section>}
    </main>
  );
}

export default App;
