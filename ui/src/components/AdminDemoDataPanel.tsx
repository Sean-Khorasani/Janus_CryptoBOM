import { useState } from "react";
import { Database, Sparkles } from "lucide-react";
import { errorMessage } from "../apiError";
import { useFormat, useI18n } from "../i18n";

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

export function AdminDemoDataPanel() {
  const { formatNumber } = useFormat();
  const { t, tf } = useI18n();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const seed = async () => {
    setBusy(true);
    setStatus("");
    setError("");
    try {
      const response = await fetch("/api/admin/demo-data", { method: "POST", headers: authHeaders({ "Content-Type": "application/json" }), body: "{}" });
      if (!response.ok) throw new Error(await errorMessage(response));
      const data = (await response.json()) as { host_uuid?: string; findings?: number; components?: number };
      setStatus(tf("admin_demo.seeded", { findings: formatNumber(data.findings ?? 0), components: formatNumber(data.components ?? 0), host: data.host_uuid || t("findings.unknown") }));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("admin_demo.seed_failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-md border border-[#dfe5dc] bg-white p-4 dark:border-[#2a3a30] dark:bg-[#1a2620]" aria-labelledby="admin-demo-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="admin-demo-heading" className="flex items-center gap-2 text-sm font-semibold dark:text-[#e8ede9]">
            <Database size={15} aria-hidden="true" />
            {t("admin_demo.title")}
          </h3>
          <p className="mt-1 text-xs text-[#697469] dark:text-[#8fa991]">
            {t("admin_demo.description")}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void seed()}
          disabled={busy}
          className="inline-flex h-8 items-center gap-1.5 rounded bg-[#17211c] px-3 text-xs font-medium text-white hover:bg-[#25342c] disabled:opacity-50 dark:bg-[#2a3a32]"
        >
          <Sparkles size={13} aria-hidden="true" />
          {busy ? t("admin_demo.seeding") : t("admin_demo.seed")}
        </button>
      </div>
      {error && (
        <div role="alert" className="mt-2 rounded bg-[#fdecec] px-3 py-2 text-xs text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]">
          {error}
        </div>
      )}
      {status && (
        <div role="status" className="mt-2 rounded bg-[#edf1ea] px-3 py-2 text-xs dark:bg-[#22302a]">
          {status}
        </div>
      )}
    </div>
  );
}
