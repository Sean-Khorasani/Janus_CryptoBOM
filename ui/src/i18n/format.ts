import type { Locale } from "./types";

/** BCP 47 tags used for Intl formatting for each shipped UI locale. */
export const INTL_LOCALES: Record<Locale, string> = {
  en: "en-US",
  fa: "fa-IR",
  zh: "zh-CN",
  es: "es-ES",
};

export type DateInput = string | number | Date | null | undefined;

export interface LocaleFormatters {
  intlLocale: string;
  formatDateTime: (value: DateInput, fallback?: string, options?: Intl.DateTimeFormatOptions) => string;
  formatDate: (value: DateInput, fallback?: string, options?: Intl.DateTimeFormatOptions) => string;
  formatTime: (value: DateInput, fallback?: string, options?: Intl.DateTimeFormatOptions) => string;
  formatRelativeTime: (value: number, unit: Intl.RelativeTimeFormatUnit, options?: Intl.RelativeTimeFormatOptions) => string;
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string;
  formatPercent: (fraction: number, options?: Intl.NumberFormatOptions) => string;
  formatPercentValue: (percent: number, options?: Intl.NumberFormatOptions) => string;
  formatCurrency: (value: number, currency?: string, options?: Intl.NumberFormatOptions) => string;
}

const DATE_TIME_OPTIONS: Intl.DateTimeFormatOptions = {
  year: "numeric",
  month: "numeric",
  day: "numeric",
  hour: "numeric",
  minute: "numeric",
  second: "numeric",
};

const DATE_OPTIONS: Intl.DateTimeFormatOptions = {
  year: "numeric",
  month: "numeric",
  day: "numeric",
};

const TIME_OPTIONS: Intl.DateTimeFormatOptions = {
  hour: "numeric",
  minute: "numeric",
  second: "numeric",
};

function parseDate(value: DateInput): Date | null {
  if (value === null || value === undefined || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Builds locale-aware formatters backed by Intl. All dashboard date, time,
 * number, percent and currency rendering should use these helpers so values
 * follow the selected UI locale (including Persian digits/calendar).
 */
export function createLocaleFormatters(locale: Locale): LocaleFormatters {
  const intlLocale = INTL_LOCALES[locale] ?? INTL_LOCALES.en;

  const formatDateWith = (value: DateInput, fallback: string, options: Intl.DateTimeFormatOptions) => {
    const date = parseDate(value);
    if (!date) return fallback;
    return new Intl.DateTimeFormat(intlLocale, options).format(date);
  };

  return {
    intlLocale,
    formatDateTime: (value, fallback = "-", options = DATE_TIME_OPTIONS) =>
      formatDateWith(value, fallback, options),
    formatDate: (value, fallback = "-", options = DATE_OPTIONS) =>
      formatDateWith(value, fallback, options),
    formatTime: (value, fallback = "-", options = TIME_OPTIONS) =>
      formatDateWith(value, fallback, options),
    formatRelativeTime: (value, unit, options) =>
      new Intl.RelativeTimeFormat(intlLocale, { numeric: "auto", ...options }).format(value, unit),
    formatNumber: (value, options) =>
      new Intl.NumberFormat(intlLocale, options).format(value),
    formatPercent: (fraction, options) =>
      new Intl.NumberFormat(intlLocale, { style: "percent", ...options }).format(fraction),
    formatPercentValue: (percent, options) =>
      new Intl.NumberFormat(intlLocale, { style: "percent", ...options }).format(percent / 100),
    formatCurrency: (value, currency = "USD", options) =>
      new Intl.NumberFormat(intlLocale, {
        style: "currency",
        currency,
        currencyDisplay: "narrowSymbol",
        ...options,
      }).format(value),
  };
}

const formatterCache = new Map<Locale, LocaleFormatters>();

/** Returns cached formatters for a locale. */
export function getLocaleFormatters(locale: Locale): LocaleFormatters {
  const cached = formatterCache.get(locale);
  if (cached) return cached;
  const formatters = createLocaleFormatters(locale);
  formatterCache.set(locale, formatters);
  return formatters;
}
