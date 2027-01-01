import { useEffect, useRef, useState } from "react";
import { Search, X } from "lucide-react";
import { errorMessage } from "../apiError";

export type SearchHit = {
  type: string;
  id: string;
  title: string;
  subtitle?: string;
  host_uuid?: string;
  hostname?: string;
  severity?: number;
  status?: string;
  lifecycle_status?: string;
  tags?: string[];
  not_after?: string;
};

type SearchResults = {
  query: string;
  limit: number;
  total: number;
  assets: SearchHit[];
  findings: SearchHit[];
  components: SearchHit[];
  certificates: SearchHit[];
};

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("janus_token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

const groups: { key: keyof Pick<SearchResults, "assets" | "findings" | "components" | "certificates">; label: string }[] = [
  { key: "assets", label: "Assets" },
  { key: "findings", label: "Findings" },
  { key: "components", label: "Components" },
  { key: "certificates", label: "Certificates" },
];

export function GlobalSearch({ onNavigate }: { onNavigate: (hit: SearchHit) => void }) {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResults | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        inputRef.current?.focus();
        setOpen(true);
      }
      if (event.key === "Escape") {
        setOpen(false);
        inputRef.current?.blur();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    const trimmed = query.trim();
    if (trimmed.length < 2) {
      setResults(null);
      setLoading(false);
      setError("");
      return;
    }
    const controller = new AbortController();
    const handle = window.setTimeout(async () => {
      setLoading(true);
      setError("");
      try {
        const response = await fetch(`/api/search?q=${encodeURIComponent(trimmed)}&limit=10`, {
          headers: authHeaders(),
          signal: controller.signal,
        });
        if (!response.ok) throw new Error(await errorMessage(response));
        setResults((await response.json()) as SearchResults);
      } catch (err) {
        if (controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : "Search failed");
        setResults(null);
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, 200);
    return () => {
      window.clearTimeout(handle);
      controller.abort();
    };
  }, [query]);

  const selectHit = (hit: SearchHit) => {
    onNavigate(hit);
    setOpen(false);
    setQuery("");
    setResults(null);
  };

  const clear = () => {
    setQuery("");
    setResults(null);
    setError("");
    inputRef.current?.focus();
  };

  const showDropdown = open && query.trim().length >= 2;

  return (
    <div ref={rootRef} className="relative w-full max-w-sm">
      <div className="flex h-9 items-center gap-2 rounded-md border border-[#dfe5dc] bg-white px-2.5 dark:border-[#2a3a30] dark:bg-[#0d1210]">
        <Search size={14} aria-hidden="true" className="shrink-0 text-[#697469] dark:text-[#8fa991]" />
        <input
          ref={inputRef}
          type="search"
          role="searchbox"
          aria-label="Global search"
          placeholder="Jump to asset, finding, component or certificate (Ctrl+K)"
          value={query}
          onChange={event => {
            setQuery(event.target.value);
            setOpen(true);
          }}
          onFocus={() => setOpen(true)}
          onBlur={() => {
            window.setTimeout(() => {
              if (!rootRef.current?.contains(document.activeElement)) setOpen(false);
            }, 120);
          }}
          className="h-full w-full bg-transparent text-xs text-[#17211c] outline-none placeholder-[#697469] dark:text-[#e8ede9] dark:placeholder-[#6b7e6f]"
        />
        {query && (
          <button type="button" aria-label="Clear global search" onClick={clear} className="rounded p-0.5 text-[#697469] hover:bg-[#edf1ea] dark:text-[#8fa991] dark:hover:bg-[#22302a]">
            <X size={13} aria-hidden="true" />
          </button>
        )}
      </div>

      {showDropdown && (
        <div
          role="region"
          aria-label="Global search results"
          className="absolute right-0 top-11 z-50 max-h-[70vh] w-[28rem] max-w-[90vw] overflow-auto rounded-md border border-[#dfe5dc] bg-white p-2 shadow-lg dark:border-[#2a3a30] dark:bg-[#1a2620]"
        >
          {loading && <p className="px-2 py-1.5 text-xs text-[#697469] dark:text-[#8fa991]">Searching...</p>}
          {error && <p role="alert" className="px-2 py-1.5 text-xs text-[#8b2d16] dark:text-[#f87171]">{error}</p>}
          {!loading && !error && results && results.total === 0 && (
            <p className="px-2 py-1.5 text-xs text-[#697469] dark:text-[#8fa991]">No results for "{results.query || query.trim()}"</p>
          )}
          {!loading && !error && results && results.total > 0 && (
            <div className="space-y-2">
              {groups.map(group => {
                const hits = results[group.key] || [];
                if (hits.length === 0) return null;
                return (
                  <div key={group.key}>
                    <p className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-[#697469] dark:text-[#8fa991]">
                      {group.label} ({hits.length})
                    </p>
                    <ul className="space-y-0.5">
                      {hits.map(hit => (
                        <li key={`${hit.type}-${hit.id}`}>
                          <button
                            type="button"
                            onMouseDown={event => event.preventDefault()}
                            onClick={() => selectHit(hit)}
                            className="flex w-full flex-col rounded px-2 py-1 text-left hover:bg-[#edf1ea] focus:bg-[#edf1ea] focus:outline-none dark:hover:bg-[#22302a] dark:focus:bg-[#22302a]"
                          >
                            <span className="flex items-center gap-2 text-xs font-medium text-[#17211c] dark:text-[#e8ede9]">
                              <span className="truncate">{hit.title}</span>
                              {hit.severity ? (
                                <span className="rounded bg-[#f5f0dd] px-1 text-[10px] text-[#725600] dark:bg-[#382f14] dark:text-[#fbbf24]">S{hit.severity}</span>
                              ) : null}
                              {hit.lifecycle_status && hit.lifecycle_status !== "active" ? (
                                <span className="rounded bg-[#fdecec] px-1 text-[10px] text-[#8b1d27] dark:bg-[#3a181c] dark:text-[#f87171]">{hit.lifecycle_status}</span>
                              ) : null}
                            </span>
                            {(hit.subtitle || hit.hostname) && (
                              <span className="truncate text-[11px] text-[#697469] dark:text-[#8fa991]">
                                {[hit.hostname, hit.subtitle].filter(Boolean).join(" · ")}
                              </span>
                            )}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
