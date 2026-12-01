/**
 * Pure fault ring buffer and deterministic regression bundle compiler.
 * Runs identically in browser, Worker, and Node test environments with zero DOM dependencies.
 */

export const DEFAULT_RING_BUFFER_SIZE = 64;
export const LOAF_THRESHOLD_MS = 50;
export const SLOW_RESOURCE_THRESHOLD_MS = 200;

export const FAULT_CATEGORIES = Object.freeze([
  "loaf",
  "cls",
  "network-error",
  "csp-violation",
  "console-error",
]);

export const TELEMETRY_CATEGORIES = Object.freeze([
  ...FAULT_CATEGORIES,
  "resource-timing",
]);

const CATEGORY_SET = new Set(TELEMETRY_CATEGORIES);
const FAULT_SET = new Set(FAULT_CATEGORIES);
const SEVERITY_SET = new Set(["low", "medium", "high"]);

function roundMs(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.round(num * 100) / 100;
}

function maybeRound(value) {
  if (value === null || value === undefined) {
    return null;
  }
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return null;
  }
  return Math.round(num * 100) / 100;
}

function roundScore(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.round(num * 10000) / 10000;
}

function shortUrl(input) {
  if (!input) {
    return "(unknown)";
  }
  const raw = String(input);
  try {
    const parsed = new URL(raw, "https://placeholder.local");
    if (raw.startsWith("/") || parsed.origin === "https://placeholder.local") {
      return parsed.pathname + parsed.search;
    }
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return raw.slice(0, 120);
  }
}

function errorMessage(error) {
  if (!error) {
    return "Unknown error";
  }
  if (typeof error === "string") {
    return error;
  }
  if (typeof error === "object" && "message" in error && error.message) {
    return String(error.message);
  }
  return String(error);
}

function describeNode(node) {
  if (!node) {
    return null;
  }
  if (typeof node === "string") {
    return node;
  }
  if (typeof node === "object") {
    const tag = typeof node.nodeName === "string" ? node.nodeName.toLowerCase() : "element";
    const id = typeof node.id === "string" && node.id ? `#${node.id}` : "";
    const className =
      typeof node.className === "string" && node.className.trim()
        ? `.${node.className.trim().split(/\s+/).slice(0, 2).join(".")}`
        : "";
    return `${tag}${id}${className}`;
  }
  return String(node);
}

function clonePlain(value) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => clonePlain(item));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "function" && typeof v !== "symbol" && v !== undefined) {
      out[k] = clonePlain(v);
    }
  }
  return out;
}

function normalizeSeverity(severity, category) {
  if (typeof severity === "string" && SEVERITY_SET.has(severity)) {
    return severity;
  }
  if (category === "resource-timing") {
    return "low";
  }
  if (category === "cls") {
    return "medium";
  }
  return "high";
}

function emptyCounts() {
  return {
    loaf: 0,
    cls: 0,
    "network-error": 0,
    "csp-violation": 0,
    "console-error": 0,
    "resource-timing": 0,
  };
}

/**
 * Creates a bounded circular ring buffer storing categorized runtime telemetry events.
 * Overwrites the oldest slot in O(1) once capacity is reached.
 */
export function createRingBuffer(maxSize = DEFAULT_RING_BUFFER_SIZE) {
  if (typeof maxSize !== "number" || !Number.isInteger(maxSize) || maxSize < 1) {
    throw new RangeError("maxSize must be a positive integer");
  }

  const slots = new Array(maxSize);
  let head = 0;
  let count = 0;
  let totalSeen = 0;

  function push(event) {
    if (!event || typeof event !== "object") {
      throw new TypeError("Event must be an object");
    }
    if (!CATEGORY_SET.has(event.category)) {
      throw new TypeError(
        `Unsupported telemetry category "${String(event.category)}". Expected one of: ${TELEMETRY_CATEGORIES.join(", ")}`
      );
    }

    totalSeen += 1;
    const entry = {
      seq: totalSeen,
      category: event.category,
      severity: normalizeSeverity(event.severity, event.category),
      atMs: maybeRound(event.atMs),
      timestamp:
        typeof event.timestamp === "string" && event.timestamp.length > 0
          ? event.timestamp
          : new Date().toISOString(),
      summary: String(event.summary || event.category),
      detail:
        event.detail && typeof event.detail === "object"
          ? clonePlain(event.detail)
          : {},
    };

    slots[head] = entry;
    head = (head + 1) % maxSize;
    if (count < maxSize) {
      count += 1;
    }

    return clonePlain(entry);
  }

  function toArray() {
    const result = [];
    for (let i = 0; i < count; i += 1) {
      const idx = (head - count + maxSize + i) % maxSize;
      result.push(clonePlain(slots[idx]));
    }
    return result;
  }

  function updateLatest(predicate, updater) {
    for (let i = count - 1; i >= 0; i -= 1) {
      const idx = (head - count + maxSize + i) % maxSize;
      const current = slots[idx];
      if (current && predicate(clonePlain(current))) {
        const updated = updater(clonePlain(current));
        if (updated && typeof updated === "object") {
          slots[idx] = {
            ...current,
            severity: normalizeSeverity(updated.severity ?? current.severity, current.category),
            summary: String(updated.summary ?? current.summary),
            detail:
              updated.detail && typeof updated.detail === "object"
                ? clonePlain(updated.detail)
                : current.detail,
          };
          return clonePlain(slots[idx]);
        }
      }
    }
    return null;
  }

  function countsByCategory() {
    const counts = emptyCounts();
    for (let i = 0; i < count; i += 1) {
      const idx = (head - count + maxSize + i) % maxSize;
      const entry = slots[idx];
      if (entry && Object.prototype.hasOwnProperty.call(counts, entry.category)) {
        counts[entry.category] += 1;
      }
    }
    return counts;
  }

  function clear() {
    slots.fill(undefined);
    head = 0;
    count = 0;
    totalSeen = 0;
  }

  return {
    get maxSize() {
      return maxSize;
    },
    get size() {
      return count;
    },
    get totalSeen() {
      return totalSeen;
    },
    get droppedCount() {
      return totalSeen - count;
    },
    push,
    updateLatest,
    toArray,
    countsByCategory,
    clear,
  };
}

/**
 * Classifies PerformanceObserver entries (LoAF, longtask fallback, layout-shift, slow resource).
 * Returns null for entries below fault/observation thresholds.
 */
export function classifyPerformanceEntry(entry) {
  if (!entry || typeof entry !== "object") {
    return null;
  }

  const entryType = entry.entryType;
  const timestamp =
    typeof entry.timestamp === "string" && entry.timestamp.length > 0
      ? entry.timestamp
      : undefined;

  if (entryType === "long-animation-frame") {
    const durationMs = roundMs(entry.duration ?? 0);
    if (durationMs < LOAF_THRESHOLD_MS) {
      return null;
    }
    const blockingDurationMs = roundMs(
      entry.blockingDuration !== undefined
        ? entry.blockingDuration
        : Math.max(0, durationMs - LOAF_THRESHOLD_MS)
    );
    const scripts = Array.isArray(entry.scripts)
      ? entry.scripts.slice(0, 5).map((script) => ({
          invoker: String(script?.invoker || ""),
          invokerType: String(script?.invokerType || ""),
          sourceURL: String(script?.sourceURL || ""),
          sourceFunctionName: String(script?.sourceFunctionName || ""),
          durationMs: roundMs(script?.duration ?? 0),
          executionStartMs: maybeRound(script?.executionStart),
        }))
      : [];

    return {
      category: "loaf",
      severity: durationMs >= 100 || blockingDurationMs >= 50 ? "high" : "medium",
      atMs: maybeRound(entry.startTime),
      timestamp,
      summary: `Long animation frame ${durationMs}ms (blocking ${blockingDurationMs}ms)`,
      detail: {
        entryType: "long-animation-frame",
        durationMs,
        blockingDurationMs,
        renderStartMs: maybeRound(entry.renderStart),
        styleAndLayoutStartMs: maybeRound(entry.styleAndLayoutStart),
        firstUIEventTimestampMs: maybeRound(entry.firstUIEventTimestamp),
        scripts,
      },
    };
  }

  if (entryType === "longtask") {
    const durationMs = roundMs(entry.duration ?? 0);
    if (durationMs < LOAF_THRESHOLD_MS) {
      return null;
    }
    const blockingDurationMs = roundMs(Math.max(0, durationMs - LOAF_THRESHOLD_MS));
    return {
      category: "loaf",
      severity: durationMs >= 100 ? "high" : "medium",
      atMs: maybeRound(entry.startTime),
      timestamp,
      summary: `Long task ${durationMs}ms (longtask fallback)`,
      detail: {
        entryType: "longtask",
        durationMs,
        blockingDurationMs,
        scripts: [],
      },
    };
  }

  if (entryType === "layout-shift") {
    if (entry.hadRecentInput) {
      return null;
    }
    const value = roundScore(entry.value ?? 0);
    if (!(value > 0)) {
      return null;
    }
    const sources = Array.isArray(entry.sources)
      ? entry.sources.slice(0, 5).map((src) => ({
          node: describeNode(src?.node),
          previousRect: src?.previousRect
            ? {
                x: roundMs(src.previousRect.x),
                y: roundMs(src.previousRect.y),
                width: roundMs(src.previousRect.width),
                height: roundMs(src.previousRect.height),
              }
            : null,
          currentRect: src?.currentRect
            ? {
                x: roundMs(src.currentRect.x),
                y: roundMs(src.currentRect.y),
                width: roundMs(src.currentRect.width),
                height: roundMs(src.currentRect.height),
              }
            : null,
        }))
      : [];

    const severity = value >= 0.1 ? "high" : value >= 0.025 ? "medium" : "low";
    return {
      category: "cls",
      severity,
      atMs: maybeRound(entry.startTime),
      timestamp,
      summary: `Layout shift ${value}`,
      detail: {
        value,
        hadRecentInput: false,
        sources,
      },
    };
  }

  if (entryType === "resource") {
    const durationMs = roundMs(entry.duration ?? 0);
    if (durationMs < SLOW_RESOURCE_THRESHOLD_MS) {
      return null;
    }
    const responseStatus =
      typeof entry.responseStatus === "number" ? entry.responseStatus : null;
    if (responseStatus !== null && responseStatus >= 400) {
      return null;
    }
    return {
      category: "resource-timing",
      severity: durationMs >= 500 ? "medium" : "low",
      atMs: maybeRound(entry.startTime),
      timestamp,
      summary: `Slow resource ${shortUrl(entry.name)} (${durationMs}ms)`,
      detail: {
        name: String(entry.name || ""),
        initiatorType: String(entry.initiatorType || "other"),
        durationMs,
        transferSize: Number(entry.transferSize ?? 0),
        responseStatus,
      },
    };
  }

  return null;
}

/**
 * Classifies an instrumented fetch() outcome into a network-error event when status >= 400 or fetch throws.
 */
export function classifyFetchOutcome(input) {
  if (!input || typeof input !== "object") {
    return null;
  }

  const method = String(input.method || "GET").toUpperCase();
  const url = String(input.url || "");
  const status = typeof input.status === "number" ? input.status : 0;
  const statusText = String(input.statusText || "");
  const durationMs = roundMs(input.durationMs ?? 0);
  const hasError = Boolean(input.error);

  if (!hasError && status < 400) {
    return null;
  }

  const errText = hasError ? errorMessage(input.error) : null;
  const severity = hasError || status >= 500 || status === 0 ? "high" : "medium";
  const summary = hasError
    ? `Fetch error on ${method} ${shortUrl(url)}: ${errText}`
    : `HTTP ${status} on ${method} ${shortUrl(url)}`;

  return {
    category: "network-error",
    severity,
    atMs: maybeRound(input.atMs),
    timestamp:
      typeof input.timestamp === "string" && input.timestamp.length > 0
        ? input.timestamp
        : undefined,
    summary,
    detail: {
      url,
      method,
      status,
      statusText,
      durationMs,
      requestId: input.requestId ? String(input.requestId) : null,
      error: errText,
      responseBodySnippet: input.responseBodySnippet
        ? String(input.responseBodySnippet).slice(0, 300)
        : null,
    },
  };
}

/**
 * Classifies SecurityPolicyViolationEvent or ReportingObserver csp-violation reports.
 */
export function classifyCspReport(reportOrEvent) {
  if (!reportOrEvent || typeof reportOrEvent !== "object") {
    return null;
  }

  const fromReportingObserver =
    reportOrEvent.body && typeof reportOrEvent.body === "object";
  const body = fromReportingObserver ? reportOrEvent.body : reportOrEvent;

  const blockedURI = String(body.blockedURL ?? body.blockedURI ?? "");
  const effectiveDirective = String(
    body.effectiveDirective ?? body.violatedDirective ?? "unknown"
  );
  const violatedDirective = String(body.violatedDirective ?? effectiveDirective);
  const disposition = String(body.disposition ?? "enforce");
  const originalPolicy = String(body.originalPolicy ?? "");
  const sourceFile = String(body.sourceFile ?? "");
  const lineNumber = typeof body.lineNumber === "number" ? body.lineNumber : null;
  const columnNumber = typeof body.columnNumber === "number" ? body.columnNumber : null;
  const statusCode = typeof body.statusCode === "number" ? body.statusCode : null;

  return {
    category: "csp-violation",
    severity: disposition === "report" ? "medium" : "high",
    atMs: maybeRound(reportOrEvent.atMs),
    timestamp:
      typeof reportOrEvent.timestamp === "string" && reportOrEvent.timestamp.length > 0
        ? reportOrEvent.timestamp
        : undefined,
    summary: `CSP ${disposition} blocked ${effectiveDirective}: ${blockedURI || "inline"}`,
    detail: {
      blockedURI,
      effectiveDirective,
      violatedDirective,
      disposition,
      originalPolicy,
      sourceFile,
      lineNumber,
      columnNumber,
      statusCode,
      source: fromReportingObserver ? "reporting-observer" : "securitypolicyviolation",
    },
  };
}

/**
 * Classifies console.error or uncaught runtime error records.
 */
export function classifyConsoleError(input) {
  if (!input || typeof input !== "object") {
    return null;
  }
  const message = String(input.message || "Console error");
  return {
    category: "console-error",
    severity: "high",
    atMs: maybeRound(input.atMs),
    timestamp:
      typeof input.timestamp === "string" && input.timestamp.length > 0
        ? input.timestamp
        : undefined,
    summary: message.slice(0, 160),
    detail: {
      message,
      source: String(input.source || "console.error"),
      stack: input.stack ? String(input.stack).slice(0, 600) : null,
    },
  };
}

function buildDiagnostics({ counts, timeline, clsScore, maxLoafDurationMs, dropped }) {
  const diagnostics = [];

  if (counts["network-error"] > 0) {
    const firstNet = timeline.find((entry) => entry.category === "network-error");
    const statusLabel = firstNet?.detail?.status
      ? `HTTP ${firstNet.detail.status}`
      : "network exception";
    diagnostics.push({
      category: "network-error",
      severity: "high",
      observation: `${counts["network-error"]} failed fetch response(s) captured (first: ${statusLabel} on ${shortUrl(firstNet?.detail?.url)}).`,
      suggestedCheck:
        "Inspect timeline[].detail.url, status, requestId, and responseBodySnippet against Worker route handlers and upstream responses.",
    });
  }

  if (counts["csp-violation"] > 0) {
    const firstCsp = timeline.find((entry) => entry.category === "csp-violation");
    diagnostics.push({
      category: "csp-violation",
      severity: "high",
      observation: `${counts["csp-violation"]} Content-Security-Policy block(s) captured (directive: ${firstCsp?.detail?.effectiveDirective || "unknown"}, blocked: ${firstCsp?.detail?.blockedURI || "inline"}).`,
      suggestedCheck:
        "Compare timeline[].detail.blockedURI against effectiveDirective in the emitted Content-Security-Policy header; either update target origin or explicitly allowlist the origin.",
    });
  }

  if (counts.loaf > 0) {
    diagnostics.push({
      category: "loaf",
      severity: maxLoafDurationMs >= 100 ? "high" : "medium",
      observation: `${counts.loaf} long animation frame(s) >= ${LOAF_THRESHOLD_MS}ms captured (max ${maxLoafDurationMs}ms).`,
      suggestedCheck:
        "Inspect timeline[].detail.scripts for sourceURL/invoker and split synchronous main-thread work into smaller tasks.",
    });
  }

  if (counts.cls > 0) {
    const firstCls = timeline.find((entry) => entry.category === "cls");
    const nodes = (firstCls?.detail?.sources || [])
      .map((s) => s.node)
      .filter(Boolean)
      .join(", ");
    diagnostics.push({
      category: "cls",
      severity: clsScore >= 0.1 ? "high" : "medium",
      observation: `${counts.cls} un-buffered layout shift(s) recorded (cumulative score ${clsScore}${nodes ? `, shifted nodes: ${nodes}` : ""}).`,
      suggestedCheck:
        "Reserve explicit dimensions or container space for late-inserted banners and avoid inserting nodes above existing viewport content.",
    });
  }

  if (counts["console-error"] > 0) {
    diagnostics.push({
      category: "console-error",
      severity: "high",
      observation: `${counts["console-error"]} runtime or console error(s) captured.`,
      suggestedCheck:
        "Inspect timeline[].detail.message and stack to trace the failing script call site.",
    });
  }

  if (counts["resource-timing"] > 0) {
    diagnostics.push({
      category: "resource-timing",
      severity: "low",
      observation: `${counts["resource-timing"]} slow resource timing entry/entries >= ${SLOW_RESOURCE_THRESHOLD_MS}ms recorded.`,
      suggestedCheck:
        "Inspect timeline[].detail.name and durationMs to evaluate caching headers or endpoint latency.",
    });
  }

  if (dropped > 0) {
    diagnostics.push({
      category: "ring-buffer",
      severity: "medium",
      observation: `${dropped} older telemetry event(s) overwritten because the bounded buffer reached capacity.`,
      suggestedCheck:
        "Increase ring buffer capacity or export bundles earlier in high-frequency failure paths.",
    });
  }

  if (diagnostics.length === 0) {
    diagnostics.push({
      category: "healthy",
      severity: "low",
      observation: "No faults recorded in the ring buffer.",
      suggestedCheck:
        "Trigger a fault scenario or keep observers attached during user interaction.",
    });
  }

  return diagnostics;
}

/**
 * Compiles a deterministic, JSON-serializable fault bundle from ring buffer state and runtime metadata.
 */
export function buildFaultBundle({
  buffer,
  url = "",
  userAgent = "",
  viewport = null,
  featureSupport = null,
  generatedAt = null,
}) {
  const isBufferObject = buffer && typeof buffer.toArray === "function";
  const timeline = isBufferObject
    ? buffer.toArray()
    : Array.isArray(buffer)
      ? clonePlain(buffer)
      : [];

  const capacity = isBufferObject ? buffer.maxSize : timeline.length;
  const totalObserved = isBufferObject ? buffer.totalSeen : timeline.length;
  const dropped = isBufferObject ? buffer.droppedCount : 0;

  const counts = emptyCounts();
  let clsScore = 0;
  let maxLoafDurationMs = 0;
  let faultCount = 0;
  let severeFaultCount = 0;

  let loafPenalty = 0;
  let networkPenalty = 0;
  let cspPenalty = 0;
  let consolePenalty = 0;
  let slowResourcePenalty = 0;

  for (const entry of timeline) {
    if (!entry || !Object.prototype.hasOwnProperty.call(counts, entry.category)) {
      continue;
    }
    counts[entry.category] += 1;

    if (FAULT_SET.has(entry.category)) {
      faultCount += 1;
      if (entry.severity === "high") {
        severeFaultCount += 1;
      }
    }

    if (entry.category === "loaf") {
      const durationMs = Number(entry.detail?.durationMs ?? 0);
      if (durationMs > maxLoafDurationMs) {
        maxLoafDurationMs = durationMs;
      }
      loafPenalty += durationMs >= 100 ? 12 : 8;
    } else if (entry.category === "cls") {
      clsScore += Number(entry.detail?.value ?? 0);
    } else if (entry.category === "network-error") {
      const status = Number(entry.detail?.status ?? 0);
      networkPenalty += status >= 500 || status === 0 ? 15 : 12;
    } else if (entry.category === "csp-violation") {
      cspPenalty += 12;
    } else if (entry.category === "console-error") {
      consolePenalty += 10;
    } else if (entry.category === "resource-timing") {
      slowResourcePenalty += 2;
    }
  }

  clsScore = roundScore(clsScore);
  maxLoafDurationMs = roundMs(maxLoafDurationMs);

  const clsPenalty =
    counts.cls > 0 ? Math.max(4, Math.min(35, Math.round(clsScore * 150))) : 0;

  const totalDeduction =
    Math.min(35, loafPenalty) +
    clsPenalty +
    Math.min(35, networkPenalty) +
    Math.min(30, cspPenalty) +
    Math.min(25, consolePenalty) +
    Math.min(10, slowResourcePenalty);

  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  const status = score >= 90 ? "healthy" : score >= 60 ? "degraded" : "critical";

  return {
    schemaVersion: "1.0.0",
    generatedAt:
      typeof generatedAt === "string" && generatedAt.length > 0
        ? generatedAt
        : new Date().toISOString(),
    environment: {
      url: String(url || ""),
      userAgent: String(userAgent || ""),
      viewport: viewport ? clonePlain(viewport) : null,
      featureSupport: featureSupport ? clonePlain(featureSupport) : null,
    },
    buffer: {
      capacity,
      retained: timeline.length,
      totalObserved,
      dropped,
    },
    health: {
      score,
      status,
      clsScore,
      maxLoafDurationMs,
      faultCount,
      severeFaultCount,
      counts,
    },
    diagnostics: buildDiagnostics({
      counts,
      timeline,
      clsScore,
      maxLoafDurationMs,
      dropped,
    }),
    timeline,
  };
}
