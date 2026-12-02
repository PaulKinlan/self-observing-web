export declare const DEFAULT_RING_BUFFER_SIZE: number;
export declare const LOAF_THRESHOLD_MS: number;
export declare const SLOW_RESOURCE_THRESHOLD_MS: number;
export declare const FAULT_CATEGORIES: readonly [
  "loaf",
  "cls",
  "network-error",
  "csp-violation",
  "console-error",
];
export declare const TELEMETRY_CATEGORIES: readonly [
  "loaf",
  "cls",
  "network-error",
  "csp-violation",
  "console-error",
  "resource-timing",
];

export type FaultCategory = (typeof FAULT_CATEGORIES)[number];
export type TelemetryCategory = (typeof TELEMETRY_CATEGORIES)[number];
export type SeverityLevel = "low" | "medium" | "high";

export interface RingBufferPolicy {
  deduplicate: boolean;
  pinHighSeverity: boolean;
}

export interface RingBufferOptions {
  deduplicate?: boolean;
  pinHighSeverity?: boolean;
}

export interface TelemetryEventInput {
  category: TelemetryCategory;
  severity?: SeverityLevel;
  atMs?: number | null;
  timestamp?: string;
  summary?: string;
  detail?: Record<string, unknown>;
}

export interface TelemetryEventRecord {
  seq: number;
  category: TelemetryCategory;
  severity: SeverityLevel;
  atMs: number | null;
  timestamp: string;
  summary: string;
  detail: Record<string, unknown>;
  occurrences?: number;
  lastSeq?: number;
  lastTimestamp?: string;
  lastAtMs?: number | null;
}

export interface RingBuffer {
  readonly maxSize: number;
  readonly size: number;
  readonly totalSeen: number;
  readonly droppedCount: number;
  readonly droppedHighSeverityCount: number;
  readonly deduplicatedCount: number;
  readonly policy: RingBufferPolicy;
  push(event: TelemetryEventInput): TelemetryEventRecord;
  resize(newCapacity: number): void;
  setPolicy(nextPolicy: RingBufferOptions): RingBufferPolicy;
  updateLatest(
    predicate: (entry: TelemetryEventRecord) => boolean,
    updater: (entry: TelemetryEventRecord) => Partial<TelemetryEventRecord> | void
  ): TelemetryEventRecord | null;
  removeLatest(
    predicate: (entry: TelemetryEventRecord) => boolean
  ): TelemetryEventRecord | null;
  toArray(): TelemetryEventRecord[];
  countsByCategory(): Record<TelemetryCategory, number>;
  clear(): void;
}

export interface DiagnosticHint {
  category: TelemetryCategory | "ring-buffer" | "healthy";
  severity: SeverityLevel;
  observation: string;
  suggestedCheck: string;
}

export interface FetchOutcomeInput {
  url: string;
  method?: string;
  status?: number;
  statusText?: string;
  durationMs?: number;
  error?: unknown;
  responseBodySnippet?: string | null;
  requestId?: string | null;
  atMs?: number | null;
  timestamp?: string | null;
}

export interface OpaqueFaultInput {
  targetUrl?: string;
  frameOrigin?: string;
  durationMs?: number;
  crossOriginResponseType?: string;
  crossOriginStatus?: number;
  visibleHeaderCount?: number;
  bodyLength?: number;
  redactedTimingFields?: string[];
  parentAccessError?: string | null;
  sameOriginStatus?: number | null;
  sameOriginResponseType?: string;
  sameOriginRequestId?: string | null;
  atMs?: number | null;
  timestamp?: string | null;
}

export interface ConsoleErrorInput {
  message: string;
  source?: string;
  stack?: string | null;
  atMs?: number | null;
  timestamp?: string | null;
}

export interface BuildFaultBundleInput {
  buffer: RingBuffer | TelemetryEventRecord[];
  url?: string;
  userAgent?: string;
  viewport?: Record<string, unknown> | null;
  featureSupport?: Record<string, boolean> | null;
  generatedAt?: string | null;
}

export interface FaultBundle {
  schemaVersion: string;
  generatedAt: string;
  environment: {
    url: string;
    userAgent: string;
    viewport: Record<string, unknown> | null;
    featureSupport: Record<string, boolean> | null;
  };
  buffer: {
    capacity: number;
    retained: number;
    totalObserved: number;
    dropped: number;
    droppedHighSeverity: number;
    deduplicated: number;
    policy: RingBufferPolicy;
  };
  health: {
    score: number;
    status: "healthy" | "degraded" | "critical";
    clsScore: number;
    maxLoafDurationMs: number;
    faultCount: number;
    severeFaultCount: number;
    droppedHighSeverityCount: number;
    evictionWarning: string | null;
    counts: Record<TelemetryCategory, number>;
  };
  diagnostics: DiagnosticHint[];
  timeline: TelemetryEventRecord[];
}

export function createRingBuffer(
  maxSize?: number,
  options?: RingBufferOptions
): RingBuffer;

export function computeEventSignature(event: {
  category: string;
  summary?: string;
  detail?: Record<string, unknown>;
}): string;

export function normalizeCspDedupTarget(uri: unknown, baseUrl?: string): string;

export function cspTargetMatches(
  blockedUri: string,
  targetUrl: string,
  documentOrigin?: string
): boolean;

export function computeFallbackClsScore(
  beforeRect: {
    left: number;
    top: number;
    right?: number;
    bottom?: number;
    width: number;
    height: number;
  },
  afterRect: {
    left: number;
    top: number;
    right?: number;
    bottom?: number;
    width: number;
    height: number;
  },
  viewport: { width: number; height: number }
): { value: number; impactFraction: number; distanceFraction: number };

export function classifyPerformanceEntry(
  entry: Record<string, unknown>
): TelemetryEventInput | null;

export function classifyFetchOutcome(
  input: FetchOutcomeInput
): TelemetryEventInput | null;

export function classifyOpaqueFault(
  input: OpaqueFaultInput
): TelemetryEventInput | null;

export function classifyCspReport(
  reportOrEvent: Record<string, unknown>
): TelemetryEventInput | null;

export function classifyConsoleError(
  input: ConsoleErrorInput
): TelemetryEventInput | null;

export function buildFaultBundle(input: BuildFaultBundleInput): FaultBundle;
