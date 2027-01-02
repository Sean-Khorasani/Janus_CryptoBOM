export declare const DEFAULT_TIMEOUT_MS: number;
export declare const MAX_RESPONSE_BYTES: number;
export declare const USER_AGENT: string;
export declare const VALID_FINDING_STATUSES: string[];

export interface JanusErrorOptions {
  status?: number;
  code?: string;
  body?: string;
  retryAfter?: number | null;
}
export declare class JanusError extends Error {
  status: number;
  code: string;
  body: string;
  retryAfter: number | null;
  constructor(message: string, options?: JanusErrorOptions);
}
export declare class AuthenticationError extends JanusError {}
export declare class ForbiddenError extends JanusError {}
export declare class NotFoundError extends JanusError {}
export declare class ConflictError extends JanusError {}
export declare class PreconditionFailedError extends JanusError {}
export declare class UnprocessableEntityError extends JanusError {}
export declare class RateLimitError extends JanusError {
  retryAfter: number | null;
  constructor(message: string, options?: JanusErrorOptions);
}
export declare class ServerError extends JanusError {}

export interface Page<T = Record<string, any>> {
  items: T[];
  total: number;
  nextCursor: string;
}

export interface JanusClientOptions {
  token?: string | null;
  apiPrefix?: string | null;
  timeoutMs?: number;
  maxRetries?: number;
  userAgent?: string;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  maxResponseBytes?: number;
}

export interface CaseData extends Record<string, any> {
  title?: string;
  summary?: string;
  status?: string;
  priority?: string;
  queue?: string;
  assignee?: string;
  due_at?: string;
  finding_ids?: string[];
  etag?: string;
}

export interface CreateCaseInput {
  title: string;
  summary?: string;
  status?: string;
  priority?: string;
  queue?: string;
  assignee?: string;
  dueAt?: string;
  findingIds?: string[];
  idempotencyKey?: string;
}

export interface ListAssetsOptions {
  limit?: number;
  offset?: number;
  search?: string;
  status?: string;
  osName?: string;
  severity?: number;
  sort?: string;
  order?: string;
  cursor?: string;
}
export interface ListFindingsOptions {
  limit?: number;
  offset?: number;
  search?: string;
  status?: string;
  severityGte?: number;
  severityLte?: number;
  minConfidence?: number;
  sort?: string;
  order?: string;
  cursor?: string;
}
export interface ListCasesOptions {
  status?: string;
  priority?: string;
  queue?: string;
  assignee?: string;
  overdue?: boolean;
  q?: string;
}
export interface EnqueueMigrationInput {
  hostUuid: string;
  targetService: string;
  migrationProfile: string;
  configPath: string;
  patchUnifiedDiff?: string;
  dryRun?: boolean;
  stepUpToken?: string;
}

export declare function caseFields(caseData: CaseData | null | undefined, overrides?: Record<string, any>): Record<string, any>;
export declare function parseRetryAfter(headers: Headers | Record<string, string> | null | undefined): number | null;

export declare class JanusClient {
  baseURL: string;
  apiPrefix: string;
  token: string | null;
  timeoutMs: number;
  maxRetries: number;
  userAgent: string;
  maxResponseBytes: number;
  constructor(baseURL: string, options?: JanusClientOptions);
  setToken(token: string | null | undefined): void;
  login(username: string, password: string, totpCode?: string | null): Promise<Record<string, any>>;
  stepUp(password: string, code: string): Promise<string>;
  health(): Promise<Record<string, any>>;
  getOverview(): Promise<Record<string, any>>;
  listAssets(options?: ListAssetsOptions): Promise<Page>;
  iterAssets(options?: ListAssetsOptions): AsyncGenerator<Record<string, any>, void, void>;
  listFindings(options?: ListFindingsOptions): Promise<Page>;
  updateFindingStatus(findingId: string, status: string): Promise<Record<string, any>>;
  listCases(options?: ListCasesOptions): Promise<CaseData[]>;
  createCase(input: CreateCaseInput): Promise<CaseData>;
  getCase(caseId: string, options?: { ifNoneMatch?: string }): Promise<CaseData | null>;
  updateCase(caseId: string, fields: Record<string, any>, options?: { ifMatch?: string }): Promise<CaseData>;
  enqueueMigration(input: EnqueueMigrationInput): Promise<Record<string, any> & { approval_status: string }>;
}
