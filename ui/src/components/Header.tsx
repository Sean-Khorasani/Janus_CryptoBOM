import { Activity, FileText, ShieldCheck, Lock, LogOut } from "lucide-react";
import { useState, useEffect, useRef } from "react";
import { FocusTrap } from "../a11y/FocusTrap";
import { clearSession, notifyAuthChanged } from "../auth";
import { openAuthenticatedResource } from "../authenticatedResource";
import { uiVersion } from "../version";
import { GlobalSearch, type SearchHit } from "./GlobalSearch";
import { useFormat, useI18n } from "../i18n";

interface HeaderProps {
  error: string;
  authenticated: boolean;
  live?: boolean;
  lastUpdated?: number | null;
  onSearchNavigate: (hit: SearchHit) => void;
}

type TenantOption = {
  tenant_id: string;
  role: string;
  primary?: boolean;
  current?: boolean;
};

function tokenTenant(): string {
  try {
    const token = localStorage.getItem("janus_token");
    if (!token) return "default";
    const b64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded));
    return typeof payload.tenant === "string" && payload.tenant ? payload.tenant : "default";
  } catch {
    return "default";
  }
}

export function Header({ error, authenticated, live, lastUpdated, onSearchNavigate }: HeaderProps) {
  const { t, locale, setLocale, locales } = useI18n();
  const { formatRelativeTime } = useFormat();
  const freshnessLabel = (updated?: number | null): string => {
    if (!updated) return "";
    const seconds = Math.max(0, Math.round((Date.now() - updated) / 1000));
    if (seconds < 5) return t("header.just_now");
    if (seconds < 60) return formatRelativeTime(-seconds, "second", { style: "narrow", numeric: "always" });
    const minutes = Math.max(1, Math.round(seconds / 60));
    return formatRelativeTime(-minutes, "minute", { style: "narrow", numeric: "always" });
  };
  const [user, setUser] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [isLoginOpen, setIsLoginOpen] = useState(!authenticated);
  const [usernameInput, setUsernameInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);
  const [memberships, setMemberships] = useState<TenantOption[]>([]);
  const [switchingTenant, setSwitchingTenant] = useState(false);
  const [tenantError, setTenantError] = useState<string | null>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const currentTenant = tokenTenant();

  useEffect(() => {
    const savedUser = localStorage.getItem("janus_user");
    const savedRole = localStorage.getItem("janus_role");
    if (savedUser && savedRole) {
      setUser(savedUser);
      setRole(savedRole);
    }
  }, []);

  useEffect(() => {
    setIsLoginOpen(!authenticated);
  }, [authenticated]);

  useEffect(() => {
    if (!authenticated || !user) {
      setMemberships([]);
      return;
    }
    const token = localStorage.getItem("janus_token");
    if (!token) {
      setMemberships([]);
      return;
    }
    let cancelled = false;
    fetch("/api/auth/memberships", { headers: { Authorization: `Bearer ${token}` } })
      .then(async response => {
        if (!response.ok) return [];
        const data = await response.json();
        return Array.isArray(data) ? (data as TenantOption[]) : [];
      })
      .then(rows => { if (!cancelled) setMemberships(rows); })
      .catch(() => { if (!cancelled) setMemberships([]); });
    return () => { cancelled = true; };
  }, [authenticated, user]);

  const switchTenant = async (target: string) => {
    if (!target || target === currentTenant) return;
    setSwitchingTenant(true);
    setTenantError(null);
    try {
      const token = localStorage.getItem("janus_token") || "";
      const res = await fetch("/api/auth/switch-tenant", {
        method: "POST",
        headers: { "content-type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ tenant_id: target }),
      });
      if (!res.ok) {
        let detail = "Tenant switch failed";
        try {
          const body = await res.json() as { error?: string };
          if (body?.error) detail = body.error;
        } catch { /* keep default */ }
        setTenantError(detail);
        return;
      }
      const data = await res.json() as { token: string; role: string; username?: string; tenant_id: string };
      localStorage.setItem("janus_token", data.token);
      localStorage.setItem("janus_role", data.role);
      if (data.username) localStorage.setItem("janus_user", data.username);
      notifyAuthChanged();
      window.location.reload();
    } catch (err) {
      setTenantError(err instanceof Error ? err.message : "Tenant switch failed");
    } finally {
      setSwitchingTenant(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username: usernameInput, password: passwordInput })
      });
      if (!res.ok) {
        throw new Error(await res.text() || "Invalid credentials");
      }
      const data = await res.json();
      localStorage.setItem("janus_token", data.token);
      localStorage.setItem("janus_user", usernameInput);
      localStorage.setItem("janus_role", data.role);
      setUser(usernameInput);
      setRole(data.role);
      notifyAuthChanged();
      setIsLoginOpen(false);
      setUsernameInput("");
      setPasswordInput("");
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Authentication failed");
    }
  };

  const handleLogout = () => {
    clearSession();
    setUser(null);
    setRole(null);
    notifyAuthChanged();
  };

  return (
    <header className="border-b border-[#dfe5dc] bg-white dark:border-[#2a3a30] dark:bg-[#1a2620]">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-md bg-[#17211c] text-white dark:bg-[#2a3a32]" aria-hidden="true">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-normal">Janus CryptoBOM</h1>
            <p className="text-sm text-[#697469] dark:text-[#8fa991]">{t("header.subtitle")} <span className="font-mono text-xs">v{uiVersion}</span></p>
          </div>
        </div>
        <div
          className="flex items-center gap-2 rounded-md border border-[#dfe5dc] bg-[#f7f8f5] px-3 py-2 text-sm dark:border-[#2a3a30] dark:bg-[#0d1210]"
          title={error ? error : live ? t("header.realtime_connected") : t("header.polling_updates")}
        >
          <Activity
            size={16}
            className={error ? "text-[#d33f49]" : live ? "text-[#11845b] dark:text-[#3da06a]" : "text-[#f59e0b]"}
            aria-hidden="true"
          />
          <span>
            {error ? t("header.offline") : live ? t("header.live") : t("header.polling")}
            {!error && lastUpdated ? (
              <span className="ml-1 text-xs text-[#697469] dark:text-[#8fa991]">· {freshnessLabel(lastUpdated)}</span>
            ) : null}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-1 text-xs">
            <span className="sr-only">{t("header.language", "Language")}</span>
            <select
              data-testid="locale-select"
              aria-label={t("header.language", "Language")}
              value={locale}
              onChange={event => setLocale(event.target.value as typeof locale)}
              className="h-8 rounded border border-[#dfe5dc] bg-white px-1.5 text-xs dark:border-[#2a3a30] dark:bg-[#121a15] dark:text-[#e8ede9]"
            >
              {locales.map(option => (
                <option key={option.code} value={option.code}>
                  {option.name}
                </option>
              ))}
            </select>
          </label>
          {authenticated && <GlobalSearch onNavigate={onSearchNavigate} />}
          {user ? (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {memberships.length > 1 && (
                <label className="flex items-center gap-1">
                  <span className="sr-only">{t("header.switch_tenant")}</span>
                  <select
                    aria-label={t("header.switch_tenant")}
                    value={currentTenant}
                    disabled={switchingTenant}
                    onChange={event => void switchTenant(event.target.value)}
                    className="h-8 rounded border border-[#dfe5dc] bg-white px-1.5 text-xs dark:border-[#2a3a30] dark:bg-[#121a15] dark:text-[#e8ede9]"
                  >
                    {memberships.map(option => (
                      <option key={option.tenant_id} value={option.tenant_id}>
                        {option.tenant_id} ({option.role})
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {tenantError && <span role="alert" className="text-red-600 dark:text-red-400">{tenantError}</span>}
              <span className="text-[#697469] dark:text-[#8fa991]">
                {t("header.session")}: <strong className="dark:text-[#e8ede9]">{user}</strong> ({role})
              </span>
              <button
                onClick={handleLogout}
                className="text-red-600 hover:text-red-800 font-semibold flex items-center gap-0.5 dark:text-red-400 dark:hover:text-red-300"
                title={t("header.logout")}
                type="button"
                aria-label={t("header.logout")}
              >
                <LogOut size={12} aria-hidden="true" />
                {t("header.logout")}
              </button>
            </div>
          ) : (
            <button
              onClick={() => setIsLoginOpen(true)}
              className="flex h-9 items-center gap-1.5 rounded-md border border-[#dfe5dc] bg-white px-3 text-sm text-[#17211c] hover:bg-[#edf1ea] transition dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#e8ede9] dark:hover:bg-[#22302a]"
              type="button"
              aria-haspopup="dialog"
              aria-expanded={isLoginOpen}
            >
              <Lock size={14} aria-hidden="true" />
              {t("header.login")}
            </button>
          )}

          {authenticated && (
            <button
              type="button"
              onClick={() => openAuthenticatedResource("/api/report.html", "text/html").catch(error => setLoginError(`Report failed: ${error.message}`))}
              className="flex h-9 items-center gap-2 rounded-md border border-[#dfe5dc] bg-white px-3 text-sm text-[#17211c] hover:bg-[#edf1ea] dark:border-[#2a3a30] dark:bg-[#1a2620] dark:text-[#e8ede9] dark:hover:bg-[#22302a]"
              aria-label={t("header.report_aria")}
            >
              <FileText size={16} aria-hidden="true" />
              {t("header.report")}
            </button>
          )}
        </div>
      </div>

      {/* Login Modal */}
      {isLoginOpen && (
        <FocusTrap active={isLoginOpen} onEscape={() => authenticated && setIsLoginOpen(false)} initialFocusRef={authenticated ? cancelRef : undefined}>
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm dark:bg-black/55"
            role="dialog"
            aria-modal="true"
            aria-labelledby="login-modal-title"
          >
            <div className="w-full max-w-sm rounded-md shadow-2xl p-6 border border-[#dfe5dc] bg-white dark:border-[#2a3a30] dark:bg-[#1a2620]">
              <h3 id="login-modal-title" className="text-base font-bold mb-4 text-[#17211c] dark:text-[#e8ede9]">
                {t("header.sign_in_title")}
              </h3>
              {loginError && (
                <div className="text-xs text-red-600 mb-3 font-semibold bg-red-50 p-2 rounded dark:bg-[#2d1518] dark:text-red-400" role="alert">
                  {loginError}
                </div>
              )}
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label htmlFor="login-username" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                    {t("header.username")}
                  </label>
                  <input
                    id="login-username"
                    type="text"
                    value={usernameInput}
                    onChange={e => setUsernameInput(e.target.value)}
                    placeholder="admin / operator"
                    className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                    required
                    autoComplete="username"
                  />
                </div>
                <div>
                  <label htmlFor="login-password" className="block text-xs font-semibold text-[#697469] mb-1 dark:text-[#8fa991]">
                    {t("header.password")}
                  </label>
                  <input
                    id="login-password"
                    type="password"
                    value={passwordInput}
                    onChange={e => setPasswordInput(e.target.value)}
                    placeholder="Password"
                    className="w-full rounded border border-[#dfe5dc] px-3 py-2 text-xs focus:outline-none focus:ring-1 dark:border-[#2a3a30] dark:bg-[#0d1210] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
                    required
                    autoComplete="current-password"
                  />
                </div>
                <div className="flex gap-2 justify-end pt-2">
                  {authenticated && (
                    <button
                      ref={cancelRef}
                      type="button"
                      onClick={() => setIsLoginOpen(false)}
                      className="rounded border border-[#dfe5dc] px-3 py-1.5 text-xs dark:border-[#2a3a30] dark:text-[#6b7e6f] dark:hover:bg-[#22302a]"
                    >
                      {t("action.cancel")}
                    </button>
                  )}
                  <button
                    type="submit"
                    className="rounded bg-[#17211c] text-white px-4 py-1.5 text-xs font-bold dark:bg-[#2a3a32] dark:hover:bg-[#3a4a42]"
                  >
                    {t("header.sign_in")}
                  </button>
                </div>
              </form>
            </div>
          </div>
        </FocusTrap>
      )}
    </header>
  );
}
