import React, { createContext, useContext, useState, useCallback, useEffect, useMemo } from "react";
import type { Locale, TranslationKey } from "./types";
import { getLocaleFormatters, type LocaleFormatters } from "./format";
import en from "./locales/en.json";

const english = en as Record<string, string>;
const localeLoaders: Record<Locale, () => Promise<Record<string, string>>> = {
  en: async () => english,
  fa: () => import("./locales/fa.json").then(module => module.default as Record<string, string>),
  zh: () => import("./locales/zh.json").then(module => module.default as Record<string, string>),
  es: () => import("./locales/es.json").then(module => module.default as Record<string, string>),
};

interface I18nContextValue {
  t: (key: TranslationKey | string, fallback?: string) => string;
  tf: (key: TranslationKey | string, vars: Record<string, string | number>, fallback?: string) => string;
  locale: Locale;
  setLocale: (locale: Locale) => void;
  locales: { code: Locale; name: string }[];
}

const I18nContext = createContext<I18nContextValue | null>(null);

function detectBrowserLocale(): Locale {
  try {
    const raw = navigator.language?.split("-")[0] || "";
    if (raw in localeLoaders) return raw as Locale;
  } catch {
    // navigator may not be available (SSR)
  }
  return "en";
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    try {
      const saved = localStorage.getItem("janus_locale");
      if (saved && saved in localeLoaders) return saved as Locale;
    } catch {
      // storage may be unavailable (privacy mode / SSR)
    }
    return detectBrowserLocale();
  });
  const [loadedLocales, setLoadedLocales] = useState<Partial<Record<Locale, Record<string, string>>>>(() => ({ en: english }));

  useEffect(() => {
    document.documentElement.lang = locale === "fa" ? "fa" : locale === "zh" ? "zh-CN" : locale === "es" ? "es" : "en";
    document.documentElement.dir = locale === "fa" ? "rtl" : "ltr";
  }, [locale]);

  useEffect(() => {
    if (loadedLocales[locale]) return;
    let cancelled = false;
    void localeLoaders[locale]().then(translations => {
      if (!cancelled) {
        setLoadedLocales(previous => (previous[locale] ? previous : { ...previous, [locale]: translations }));
      }
    }).catch(() => {
      // keep serving English fallback if a translation chunk cannot load
    });
    return () => { cancelled = true; };
  }, [locale, loadedLocales]);

  const setLocale = useCallback((l: Locale) => {
    if (!(l in localeLoaders)) return;
    try {
      localStorage.setItem("janus_locale", l);
    } catch {
      // storage may be unavailable; switching still applies for this session
    }
    setLocaleState(l);
  }, []);

  const t = useCallback(
    (key: TranslationKey | string, fallback?: string): string => {
      const translations = loadedLocales[locale];
      return translations?.[key] ?? english[key] ?? fallback ?? key;
    },
    [locale, loadedLocales]
  );

  const tf = useCallback(
    (key: TranslationKey | string, vars: Record<string, string | number>, fallback?: string): string => {
      const template = t(key, fallback);
      return template.replace(/\{(\w+)\}/g, (match, name: string) =>
        Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match
      );
    },
    [t]
  );

  const locales = useMemo(
    () => [
      { code: "en" as Locale, name: "English" },
      { code: "fa" as Locale, name: "فارسی" },
      { code: "zh" as Locale, name: "中文 (简体)" },
      { code: "es" as Locale, name: "Español" },
    ],
    []
  );

  return (
    <I18nContext.Provider value={{ t, tf, locale, setLocale, locales }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within an I18nProvider");
  }
  return ctx;
}

/** Locale-aware Intl formatters bound to the active UI locale. */
export function useFormat(): LocaleFormatters {
  const { locale } = useI18n();
  return useMemo(() => getLocaleFormatters(locale), [locale]);
}
