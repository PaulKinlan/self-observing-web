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
}

export interface RingBuffer {
  readonly maxSize: number;
  readonly size: number;
  readonly totalSeen: number;
  readonly droppedCount: number;
  push(event: TelemetryEventInput): TelemetryEventRecord;
  updateLatest(
    predicate: (entry: TelemetryEventRecord) => boolean,
    updater: (entry: TelemetryEventRecord) => Partial<TelemetryEventRecord> | void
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
  };
  health: {
    score: number;
    status: "healthy" | "degraded" | "critical";
    clsScore: number;
    maxLoafDurationMs: number;
    faultCount: number;
    severeFaultCount: number;
    counts: Record<TelemetryCategory, number>;
  };
  diagnostics: DiagnosticHint[];
  timeline: TelemetryEventRecord[];
}

export function createRingBuffer(maxSize?: number): RingBuffer;

export function classifyPerformanceEntry(
  entry: Record<string, unknown>
): TelemetryEventInput | null;

export function classifyFetchOutcome(input: {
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
}): TelemetryEventInput | null;

export function classifyCspReport(
  reportOrEvent: Record<string, unknown>
): TelemetryEventInput | null;

export function classifyConsoleError(input: {
  message: string;
  source?: string;
  stack?: string | null;
  atMs?: number | null;
  timestamp?: string | null;
}): TelemetryEventInput | null;

export function buildFaultBundle(input: {
  buffer: RingBuffer | TelemetryEventRecord[];
  url?: string;
  userAgent?: string;
  viewport?: Record<string, unknown> | null;
  featureSupport?: Record<string, boolean> | null;
  generatedAt?: string | null;
}): FaultBundle;
