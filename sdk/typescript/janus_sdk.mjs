/**
 * Official TypeScript/JavaScript client for the Janus CryptoBOM HTTP API.
 *
 * Node 18+ / modern browsers (global fetch, AbortController, URL). No runtime
 * dependencies. Type declarations live in janus_sdk.d.ts.
 */

export const DEFAULT_TIMEOUT_MS = 30000;
export const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
export const USER_AGENT = "janus-typescript-sdk";
export const VALID_FINDING_STATUSES = ["open", "accepted_risk", "false_positive", "remediated"];

export class JanusError extends Error {
  constructor(message, { status = 0, code = "", body = "", retryAfter = null } = {}) {
    const prefix = status ? `janus api error ${status}` : "janus transport error";
    super(code ? `${prefix} (${code}): ${message || ""}` : `${prefix}: ${message || ""}`);
    this.name = new.target.name;
    this.status = status;
    this.code = code || "";
    this.body = body || "";
    this.retryAfter = retryAfter;
  }
}

export class AuthenticationError extends JanusError {}
export class ForbiddenError extends JanusError {}
export class NotFoundError extends JanusError {}
export class ConflictError extends JanusError {}
export class PreconditionFailedError extends JanusError {}
export class UnprocessableEntityError extends JanusError {}
export class ServerError extends JanusError {}

const STATUS_EXCEPTIONS = new Map([
  [401, AuthenticationError],
  [403, ForbiddenError],
  [404, NotFoundError],
  [409, ConflictError],
  [412, PreconditionFailedError],
  [422, UnprocessableEntityError],
]);

export class RateLimitError extends JanusError {
  constructor(message, options = {}) {
    super(message, options);
    this.retryAfter = options.retryAfter ?? null;
  }
}

function normalizeBase(baseURL, apiPrefix) {
  const raw = String(baseURL || "").trim().replace(/\/+$/, "");
  if (!raw) throw new Error("base_url is required");
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("base_url must be an http:// or https:// URL with a host");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("base_url must be an http:// or https:// URL with a host");
  }
  if (!parsed.host) throw new Error("base_url must be an http:// or https:// URL with a host");
  if (parsed.search || parsed.hash) throw new Error("base_url must not include a query string or fragment");
  let path = parsed.pathname.replace(/\/+$/, "");
  let detected = "";
  for (const candidate of ["/api/v1", "/api"]) {
    if (path.endsWith(candidate)) {
      detected = candidate;
      path = path.slice(0, -candidate.length);
      break;
    }
  }
  let prefix;
  if (apiPrefix) {
    prefix = String(apiPrefix).trim();
    if (!prefix || prefix === "/") throw new Error("api_prefix must be a non-empty path such as /api");
    if (!prefix.startsWith("/")) prefix = "/" + prefix;
    prefix = prefix.replace(/\/+$/, "");
  } else {
    prefix = detected || "/api";
  }
  const origin = `${parsed.protocol}//${parsed.host}${path.replace(/\/+$/, "")}`;
  return [origin, prefix];
}

function segment(value, label = "identifier") {
  const s = String(value || "").trim();
  if (!s || s.includes("/") || /[\x00\r\n]/.test(s)) {
    throw new Error(`${label} must be non-empty and contain no slashes or control characters`);
  }
  return encodeURIComponent(s);
}

function paramValue(value) {
  if (typeof value === "boolean") return value ? "true" : "false";
  return value;
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === "function") return headers.get(name);
  const key = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === key) return v;
  }
  return null;
}

export function parseRetryAfter(headers) {
  const raw = headerValue(headers, "Retry-After");
  if (!raw) return null;
  const secs = Number(raw);
  if (Number.isFinite(secs)) return Math.max(0, Math.min(secs, 10));
  const date = Date.parse(raw);
  if (Number.isFinite(date)) return Math.max(0, Math.min((date - Date.now()) / 1000, 10));
  return null;
}

export function caseFields(caseData, overrides = {}) {
  const body = {
    title: caseData?.title ?? "",
    summary: caseData?.summary ?? "",
    status: caseData?.status ?? "",
    priority: caseData?.priority ?? "",
    queue: caseData?.queue ?? "",
    assignee: caseData?.assignee ?? "",
    finding_ids: [...(caseData?.finding_ids || [])],
  };
  if (caseData?.due_at) body.due_at = caseData.due_at;
  return { ...body, ...overrides };
}

function withEtag(data, headers) {
  const out = { ...(data || {}) };
  const etag = headerValue(headers, "ETag");
  if (etag) out.etag = etag;
  return out;
}

function pageFrom(items, headers) {
  const list = Array.isArray(items) ? items : [];
  const rawTotal = headerValue(headers, "X-Total-Count");
  const total = rawTotal !== null && Number.isFinite(Number(rawTotal)) ? Number(rawTotal) : list.length;
  const nextCursor = headerValue(headers, "X-Next-Cursor") || "";
  return { items: list, total, nextCursor };
}

function defaultSleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export class JanusClient {
  constructor(baseURL, options = {}) {
    const { token = null, apiPrefix = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxRetries = 2,
      userAgent = USER_AGENT, fetchImpl = globalThis.fetch, sleep = defaultSleep,
      maxResponseBytes = MAX_RESPONSE_BYTES } = options;
    if (typeof fetchImpl !== "function") throw new Error("fetch API is not available; provide fetchImpl");
    [this.baseURL, this.apiPrefix] = normalizeBase(baseURL, apiPrefix);
    this.token = token ? String(token).trim() || null : null;
    this.timeoutMs = Math.max(1, Number(timeoutMs) || DEFAULT_TIMEOUT_MS);
    this.maxRetries = Math.max(0, Number(maxRetries) || 0);
    this.userAgent = userAgent || USER_AGENT;
    this.maxResponseBytes = Math.max(1, Number(maxResponseBytes) || MAX_RESPONSE_BYTES);
    this._fetch = fetchImpl;
    this._sleep = sleep;
  }

  setToken(token) {
    this.token = token ? String(token).trim() || null : null;
  }

  _url(path, params) {
    let url = `${this.baseURL}${this.apiPrefix}${path}`;
    if (params) {
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== null) query.set(key, String(paramValue(value)));
      }
      const encoded = query.toString();
      if (encoded) url += `?${encoded}`;
    }
    return url;
  }

  _retryDelay(headers, attempt) {
    const retryAfter = parseRetryAfter(headers);
    if (retryAfter !== null) return retryAfter * 1000;
    return Math.min(0.2 * 2 ** Math.min(attempt, 6), 2.0) * 1000;
  }

  _raiseApiError(status, headers, rawText) {
    const text = rawText.trim();
    let payload = {};
    try {
      if (rawText) payload = JSON.parse(rawText);
    } catch {
      payload = {};
    }
    let message = "";
    let code = "";
    if (payload && typeof payload === "object") {
      if (payload.error) message = String(payload.error);
      if (payload.code) code = String(payload.code);
    }
    if (!message) message = text || `HTTP ${status}`;
    message = message.slice(0, 1024);
    const body = text.slice(0, 4096);
    if (status === 429) {
      throw new RateLimitError(message, { status, code, body, retryAfter: parseRetryAfter(headers) });
    }
    const Exc = STATUS_EXCEPTIONS.get(status) || (status >= 500 ? ServerError : JanusError);
    throw new Exc(message, { status, code, body });
  }

  async _request(method, path, { params, body, headers, expected = [200], idempotent = false, allowStatus = [] } = {}) {
    const url = this._url(path, params);
    const requestHeaders = { Accept: "application/json", "User-Agent": this.userAgent };
    let payload;
    if (body !== undefined) {
      payload = JSON.stringify(body);
      requestHeaders["Content-Type"] = "application/json";
    }
    if (this.token) requestHeaders.Authorization = `Bearer ${this.token}`;
    for (const [k, v] of Object.entries(headers || {})) {
      if (v) requestHeaders[k] = v;
    }
    const retryableTransport = method === "GET" || method === "HEAD" || idempotent;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      let response;
      try {
        response = await this._fetch(url, {
          method, headers: requestHeaders, body: payload, redirect: "manual", signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timer);
        if (retryableTransport && attempt < this.maxRetries) {
          await this._sleep(this._retryDelay(null, attempt));
          continue;
        }
        throw new JanusError(`request failed: ${err?.message || err}`, { status: 0 });
      }
      try {
        const bytes = new Uint8Array(await response.arrayBuffer());
        if (bytes.byteLength > this.maxResponseBytes) {
          throw new JanusError("response body exceeds client limit", { status: response.status });
        }
        const text = new TextDecoder().decode(bytes);
        const status = response.status;
        const shouldRetry = status === 429 || (retryableTransport && [502, 503, 504].includes(status));
        if (shouldRetry && attempt < this.maxRetries) {
          await this._sleep(this._retryDelay(response.headers, attempt));
          continue;
        }
        if (expected.includes(status)) {
          let data = {};
          if (status !== 204 && text.trim()) {
            try {
              data = JSON.parse(text);
            } catch {
              throw new JanusError("invalid JSON in success response", { status, body: text.slice(0, 512) });
            }
          }
          return { status, headers: response.headers, data, rawText: text };
        }
        if (allowStatus.includes(status)) {
          return { status, headers: response.headers, data: bytes, rawText: text };
        }
        this._raiseApiError(status, response.headers, text);
      } finally {
        clearTimeout(timer);
      }
    }
    throw new JanusError("request failed after retries", { status: 0 });
  }

  async login(username, password, totpCode = null) {
    const payload = { username, password };
    if (totpCode) payload.totp_code = totpCode;
    const { data } = await this._request("POST", "/auth/login", { body: payload, expected: [200] });
    if (data?.token) this.setToken(data.token);
    return data;
  }

  async stepUp(password, code) {
    const { data } = await this._request("POST", "/auth/step-up", { body: { password, code }, expected: [200] });
    return data.step_up_token;
  }

  async health() {
    return (await this._request("GET", "/health", { expected: [200], idempotent: true })).data;
  }

  async getOverview() {
    return (await this._request("GET", "/overview", { expected: [200], idempotent: true })).data;
  }

  async listAssets(options = {}) {
    const { limit = 500, offset = 0, search, status, osName, severity, sort, order, cursor } = options;
    const { data, headers } = await this._request("GET", "/assets", {
      params: {
        limit: limit > 0 ? Math.trunc(limit) : 500, offset: Math.max(Math.trunc(offset), 0),
        search, status, os_name: osName, severity, sort, order, cursor,
      },
      expected: [200], idempotent: true,
    });
    return pageFrom(data, headers);
  }

  async *iterAssets(options = {}) {
    const limit = options.limit > 0 ? Math.trunc(options.limit) : 500;
    let cursor = options.cursor;
    let offset = Math.max(Math.trunc(options.offset || 0), 0);
    let seen = 0;
    while (true) {
      const page = await this.listAssets({ ...options, limit, offset, cursor });
      for (const item of page.items) yield item;
      if (page.items.length === 0) return;
      seen += page.items.length;
      if (page.nextCursor) {
        if (page.nextCursor === cursor) throw new JanusError("server returned a non-advancing pagination cursor");
        cursor = page.nextCursor;
        offset = 0;
        continue;
      }
      offset += page.items.length;
      if (page.total > 0 && seen >= page.total) return;
      if (page.total === 0 && page.items.length < limit) return;
    }
  }

  async listFindings(options = {}) {
    const { limit = 200, offset = 0, search, status, severityGte, severityLte, minConfidence, sort, order, cursor } = options;
    const { data, headers } = await this._request("GET", "/findings", {
      params: {
        limit: limit > 0 ? Math.trunc(limit) : 200, offset: Math.max(Math.trunc(offset), 0),
        search, status, severity_gte: severityGte, severity_lte: severityLte,
        min_confidence: minConfidence, sort, order, cursor,
      },
      expected: [200], idempotent: true,
    });
    return pageFrom(data, headers);
  }

  async updateFindingStatus(findingId, status) {
    const seg = segment(findingId, "finding_id");
    return (await this._request("PUT", `/findings/${seg}/status`, { body: { status }, expected: [200], idempotent: true })).data;
  }

  async listCases(options = {}) {
    const { status, priority, queue, assignee, overdue, q } = options;
    const { data } = await this._request("GET", "/cases", {
      params: { status, priority, queue, assignee, overdue, q }, expected: [200], idempotent: true,
    });
    return Array.isArray(data) ? data : [];
  }

  async createCase(input) {
    const { title, summary = "", status, priority, queue, assignee, dueAt, findingIds, idempotencyKey } = input || {};
    const body = { title, summary };
    for (const [key, value] of Object.entries({
      status, priority, queue, assignee, due_at: dueAt, finding_ids: findingIds,
    })) {
      if (value !== undefined && value !== null) body[key] = value;
    }
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {};
    const { data, headers: respHeaders } = await this._request("POST", "/cases", {
      body, headers, expected: [201], idempotent: Boolean(idempotencyKey),
    });
    return withEtag(data, respHeaders);
  }

  async getCase(caseId, options = {}) {
    const seg = segment(caseId, "case_id");
    const headers = options.ifNoneMatch ? { "If-None-Match": options.ifNoneMatch } : {};
    const { status, data, headers: respHeaders } = await this._request("GET", `/cases/${seg}`, {
      headers, expected: [200], idempotent: true, allowStatus: [304],
    });
    if (status === 304) return null;
    return withEtag(data, respHeaders);
  }

  async updateCase(caseId, fields, options = {}) {
    const seg = segment(caseId, "case_id");
    const headers = options.ifMatch ? { "If-Match": options.ifMatch } : {};
    const { data, headers: respHeaders } = await this._request("PUT", `/cases/${seg}`, {
      body: fields, headers, expected: [200],
    });
    return withEtag(data, respHeaders);
  }

  async enqueueMigration(input) {
    const { hostUuid, targetService, migrationProfile, configPath, patchUnifiedDiff, dryRun = true, stepUpToken } = input || {};
    const body = {
      host_uuid: hostUuid, target_service: targetService, migration_profile: migrationProfile,
      config_path: configPath, dry_run: Boolean(dryRun),
    };
    if (patchUnifiedDiff) body.patch_unified_diff = patchUnifiedDiff;
    const headers = stepUpToken ? { "X-Janus-Step-Up": stepUpToken } : {};
    const { data, headers: respHeaders } = await this._request("POST", "/migrations/enqueue", {
      body, headers, expected: [202],
    });
    const approval = headerValue(respHeaders, "X-Janus-Approval-Status") || "not_required";
    return { ...(data || {}), approval_status: approval };
  }
}
