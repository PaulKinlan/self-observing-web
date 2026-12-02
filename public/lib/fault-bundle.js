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

const CATEGORY_SET = new Set(/** @type {readonly string[]} */ (TELEMETRY_CATEGORIES));
const FAULT_SET = new Set(/** @type {readonly string[]} */ (FAULT_CATEGORIES));
const SEVERITY_SET = new Set(["low", "medium", "high"]);

/** @type {Record<string, number>} */
const SEVERITY_RANK = {
  low: 1,
  medium: 2,
  high: 3,
};

/**
 * @param {unknown} value
 * @returns {number}
 */
function roundMs(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.round(num * 100) / 100;
}

/**
 * @param {unknown} value
 * @returns {number | null}
 */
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

/**
 * @param {unknown} value
 * @returns {number}
 */
function roundScore(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.round(num * 10000) / 10000;
}

/**
 * @param {unknown} input
 * @returns {string}
 */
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

/**
 * Normalizes a CSP blockedURI or fetch target URL to origin + pathname (dropping query/hash)
 * so deduplication does not collapse distinct paths on the same origin.
 *
 * @param {unknown} uri
 * @param {string} [baseUrl]
 * @returns {string}
 */
export function normalizeCspDedupTarget(uri, baseUrl = "https://placeholder.local/") {
  if (!uri) {
    return "inline";
  }
  const raw = String(uri).trim();
  if (!raw) {
    return "inline";
  }
  try {
    const parsed = new URL(raw, baseUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return raw;
  }
}

/**
 * Returns true if a reported CSP blockedURI corresponds to a rejected fetch targetUrl.
 * Matches exact origin + pathname; only falls back to origin-only matching when the browser
 * emitted a pathless cross-origin blockedURI (per CSP3 cross-origin URL stripping).
 *
 * @param {string} blockedUri
 * @param {string} targetUrl
 * @param {string} [documentOrigin]
 * @returns {boolean}
 */
export function cspTargetMatches(
  blockedUri,
  targetUrl,
  documentOrigin = "https://placeholder.local"
) {
  if (!blockedUri || !targetUrl) {
    return false;
  }
  if (blockedUri === targetUrl) {
    return true;
  }
  const baseUrl = `${documentOrigin.replace(/\/$/, "")}/`;
  const normBlocked = normalizeCspDedupTarget(blockedUri, baseUrl);
  const normTarget = normalizeCspDedupTarget(targetUrl, baseUrl);
  if (normBlocked === normTarget) {
    return true;
  }
  try {
    const parsedBlocked = new URL(blockedUri, baseUrl);
    const parsedTarget = new URL(targetUrl, baseUrl);
    const blockedHasExplicitPath =
      parsedBlocked.pathname !== "/" && parsedBlocked.pathname.length > 1;
    const isCrossOrigin = parsedBlocked.origin !== documentOrigin;
    if (!blockedHasExplicitPath && isCrossOrigin && parsedBlocked.origin === parsedTarget.origin) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Computes an approximate CLS score (impactFraction * distanceFraction) for browsers
 * lacking the native Layout Instability API (`layout-shift` PerformanceObserver).
 *
 * @param {{ left: number; top: number; right?: number; bottom?: number; width: number; height: number }} beforeRect
 * @param {{ left: number; top: number; right?: number; bottom?: number; width: number; height: number }} afterRect
 * @param {{ width: number; height: number }} viewport
 * @returns {{ value: number; impactFraction: number; distanceFraction: number }}
 */
export function computeFallbackClsScore(beforeRect, afterRect, viewport) {
  const vw = Math.max(1, Number(viewport?.width || 1));
  const vh = Math.max(1, Number(viewport?.height || 1));

  const clampRect = (
    /** @type {{ left: number; top: number; right?: number; bottom?: number; width: number; height: number }} */ rect
  ) => {
    const left = Math.max(0, Math.min(vw, Number(rect.left || 0)));
    const top = Math.max(0, Math.min(vh, Number(rect.top || 0)));
    const rawRight =
      typeof rect.right === "number" ? rect.right : Number(rect.left || 0) + Number(rect.width || 0);
    const rawBottom =
      typeof rect.bottom === "number"
        ? rect.bottom
        : Number(rect.top || 0) + Number(rect.height || 0);
    const right = Math.max(left, Math.min(vw, rawRight));
    const bottom = Math.max(top, Math.min(vh, rawBottom));
    return { left, top, right, bottom };
  };

  const b = clampRect(beforeRect);
  const a = clampRect(afterRect);

  const unionLeft = Math.min(b.left, a.left);
  const unionTop = Math.min(b.top, a.top);
  const unionRight = Math.max(b.right, a.right);
  const unionBottom = Math.max(b.bottom, a.bottom);

  const unionArea = Math.max(0, unionRight - unionLeft) * Math.max(0, unionBottom - unionTop);
  const impactFraction = Math.min(1, roundScore(unionArea / (vw * vh)));

  const deltaX = Math.abs(Number(afterRect.left || 0) - Number(beforeRect.left || 0));
  const deltaY = Math.abs(Number(afterRect.top || 0) - Number(beforeRect.top || 0));
  const maxDimension = Math.max(vw, vh);
  const distanceFraction = Math.min(1, roundScore(Math.max(deltaX, deltaY) / maxDimension));
  const value = Math.min(1, roundScore(impactFraction * distanceFraction));

  return { value, impactFraction, distanceFraction };
}

/**
 * @param {unknown} error
 * @returns {string}
 */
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

/**
 * @param {unknown} node
 * @returns {string | null}
 */
function describeNode(node) {
  if (!node) {
    return null;
  }
  if (typeof node === "string") {
    return node;
  }
  if (typeof node === "object") {
    const rec = /** @type {Record<string, unknown>} */ (node);
    const tag = typeof rec.nodeName === "string" ? rec.nodeName.toLowerCase() : "element";
    const id = typeof rec.id === "string" && rec.id ? `#${rec.id}` : "";
    const className =
      typeof rec.className === "string" && rec.className.trim()
        ? `.${rec.className.trim().split(/\s+/).slice(0, 2).join(".")}`
        : "";
    return `${tag}${id}${className}`;
  }
  return String(node);
}

/**
 * @template T
 * @param {T} value
 * @returns {T}
 */
function clonePlain(value) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return /** @type {T} */ (value.map((item) => clonePlain(item)));
  }
  /** @type {Record<string, unknown>} */
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "function" && typeof v !== "symbol" && v !== undefined) {
      out[k] = clonePlain(v);
    }
  }
  return /** @type {T} */ (out);
}

/**
 * @param {unknown} severity
 * @param {string} category
 * @returns {"low" | "medium" | "high"}
 */
function normalizeSeverity(severity, category) {
  if (typeof severity === "string" && SEVERITY_SET.has(severity)) {
    return /** @type {"low" | "medium" | "high"} */ (severity);
  }
  if (category === "resource-timing") {
    return "low";
  }
  if (category === "cls") {
    return "medium";
  }
  return "high";
}

/**
 * @returns {Record<import("./fault-bundle.d.ts").TelemetryCategory, number>}
 */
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
 * Computes a deterministic deduplication signature for a telemetry event.
 *
 * @param {{ category: string; summary?: string; detail?: Record<string, unknown> }} event
 * @returns {string}
 */
export function computeEventSignature(event) {
  const category = String(event?.category || "unknown");
  const detail = event?.detail && typeof event.detail === "object" ? event.detail : {};

  if (category === "network-error") {
    return [
      category,
      String(detail.method || "GET").toUpperCase(),
      shortUrl(detail.url),
      String(detail.status ?? 0),
      String(detail.error || ""),
    ].join("|");
  }
  if (category === "csp-violation") {
    return [
      category,
      String(detail.effectiveDirective || "unknown"),
      normalizeCspDedupTarget(detail.blockedURI || ""),
    ].join("|");
  }
  if (category === "resource-timing") {
    return [
      category,
      shortUrl(detail.name),
      String(detail.initiatorType || "other"),
    ].join("|");
  }
  if (category === "loaf") {
    const scripts = Array.isArray(detail.scripts) ? detail.scripts : [];
    const firstScript = /** @type {Record<string, unknown> | undefined} */ (scripts[0]);
    const site = String(
      firstScript?.sourceFunctionName || firstScript?.invoker || detail.entryType || "main"
    );
    return `${category}|${String(detail.entryType || "loaf")}|${site}`;
  }
  if (category === "cls") {
    const sources = Array.isArray(detail.sources) ? detail.sources : [];
    const nodes = sources
      .map((s) => (s && typeof s === "object" ? String(/** @type {Record<string, unknown>} */ (s).node || "") : ""))
      .filter(Boolean)
      .join(",");
    return `${category}|${nodes || "viewport"}`;
  }
  if (category === "console-error") {
    return [
      category,
      String(detail.source || "console.error"),
      String(detail.message || event.summary || "").slice(0, 80),
    ].join("|");
  }
  return `${category}|${String(event?.summary || "")}`;
}

/**
 * Creates a bounded circular ring buffer storing categorized runtime telemetry events.
 * Overwrites the oldest slot in O(1) in FIFO mode, or collapses identical signatures
 * and pins high-severity faults when deduplication / severity pinning are enabled.
 *
 * @param {number} [maxSize]
 * @param {{ deduplicate?: boolean; pinHighSeverity?: boolean }} [options]
 * @returns {import("./fault-bundle.d.ts").RingBuffer}
 */
export function createRingBuffer(maxSize = DEFAULT_RING_BUFFER_SIZE, options = {}) {
  if (typeof maxSize !== "number" || !Number.isInteger(maxSize) || maxSize < 1) {
    throw new RangeError("maxSize must be a positive integer");
  }

  let capacity = maxSize;
  /** @type {Array<import("./fault-bundle.d.ts").TelemetryEventRecord | undefined>} */
  let slots = new Array(capacity);
  let head = 0;
  let count = 0;
  let totalSeen = 0;
  let droppedCount = 0;
  let droppedHighSeverityCount = 0;
  let deduplicatedCount = 0;

  let deduplicate = Boolean(options?.deduplicate);
  let pinHighSeverity = Boolean(options?.pinHighSeverity);

  /**
   * Reads retained records in chronological order without cloning.
   * @returns {import("./fault-bundle.d.ts").TelemetryEventRecord[]}
   */
  function orderedRecords() {
    /** @type {import("./fault-bundle.d.ts").TelemetryEventRecord[]} */
    const list = [];
    for (let i = 0; i < count; i += 1) {
      const idx = (head - count + capacity + i) % capacity;
      const item = slots[idx];
      if (item) {
        list.push(item);
      }
    }
    return list;
  }

  /**
   * Rebuilds internal ring slots from an ordered list of retained records.
   * @param {import("./fault-bundle.d.ts").TelemetryEventRecord[]} list
   * @param {number} nextCapacity
   */
  function loadOrdered(list, nextCapacity) {
    capacity = nextCapacity;
    slots = new Array(capacity);
    const retained = list.slice(0, capacity);
    for (let i = 0; i < retained.length; i += 1) {
      slots[i] = retained[i];
    }
    count = retained.length;
    head = count % capacity;
  }

  /**
   * Chooses the index in an ordered list to evict under severity-pinning policy.
   * Returns -1 if incoming low/medium event must be dropped because all slots are pinned high.
   *
   * @param {import("./fault-bundle.d.ts").TelemetryEventRecord[]} list
   * @param {"low" | "medium" | "high" | null} incomingSeverity
   * @returns {number}
   */
  function chooseEvictionIndex(list, incomingSeverity) {
    if (!pinHighSeverity) {
      return 0;
    }
    const lowIdx = list.findIndex((item) => item.severity === "low");
    if (lowIdx !== -1) {
      return lowIdx;
    }
    const medIdx = list.findIndex((item) => item.severity === "medium");
    if (medIdx !== -1) {
      return medIdx;
    }
    // Every retained slot is high-severity.
    if (incomingSeverity === "low" || incomingSeverity === "medium") {
      return -1;
    }
    return 0;
  }

  /**
   * @param {import("./fault-bundle.d.ts").TelemetryEventInput} event
   * @returns {import("./fault-bundle.d.ts").TelemetryEventRecord}
   */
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
    const normalizedSeverity = normalizeSeverity(event.severity, event.category);
    const timestamp =
      typeof event.timestamp === "string" && event.timestamp.length > 0
        ? event.timestamp
        : new Date().toISOString();
    const atMs = maybeRound(event.atMs);
    const summary = String(event.summary || event.category);
    const detail =
      event.detail && typeof event.detail === "object" ? clonePlain(event.detail) : {};

    if (deduplicate) {
      const incomingSig = computeEventSignature({ category: event.category, summary, detail });
      for (let i = count - 1; i >= 0; i -= 1) {
        const idx = (head - count + capacity + i) % capacity;
        const existing = slots[idx];
        if (existing && computeEventSignature(existing) === incomingSig) {
          deduplicatedCount += 1;
          const nextSeverity =
            SEVERITY_RANK[normalizedSeverity] > SEVERITY_RANK[existing.severity]
              ? normalizedSeverity
              : existing.severity;
          /** @type {import("./fault-bundle.d.ts").TelemetryEventRecord} */
          const merged = {
            ...existing,
            severity: nextSeverity,
            occurrences: (existing.occurrences ?? 1) + 1,
            lastSeq: totalSeen,
            lastTimestamp: timestamp,
            lastAtMs: atMs,
          };
          slots[idx] = merged;
          return clonePlain(merged);
        }
      }
    }

    /** @type {import("./fault-bundle.d.ts").TelemetryEventRecord} */
    const entry = {
      seq: totalSeen,
      category: event.category,
      severity: normalizedSeverity,
      atMs,
      timestamp,
      summary,
      detail,
      ...(deduplicate ? { occurrences: 1 } : {}),
    };

    if (count < capacity) {
      slots[head] = entry;
      head = (head + 1) % capacity;
      count += 1;
      return clonePlain(entry);
    }

    if (!pinHighSeverity) {
      const evicted = slots[head];
      droppedCount += 1;
      if (evicted && evicted.severity === "high") {
        droppedHighSeverityCount += 1;
      }
      slots[head] = entry;
      head = (head + 1) % capacity;
      return clonePlain(entry);
    }

    const list = orderedRecords();
    const victimIdx = chooseEvictionIndex(list, normalizedSeverity);
    if (victimIdx === -1) {
      // All slots contain pinned high-severity faults; drop incoming lower-severity noise.
      droppedCount += 1;
      return clonePlain(entry);
    }

    const [evicted] = list.splice(victimIdx, 1);
    droppedCount += 1;
    if (evicted && evicted.severity === "high") {
      droppedHighSeverityCount += 1;
    }
    list.push(entry);
    loadOrdered(list, capacity);
    return clonePlain(entry);
  }

  /**
   * Resizes the ring buffer while preserving each retained event's original `seq`
   * and lifetime `totalSeen` / `droppedCount` / `droppedHighSeverityCount` history.
   *
   * @param {number} newCapacity
   * @returns {void}
   */
  function resize(newCapacity) {
    if (typeof newCapacity !== "number" || !Number.isInteger(newCapacity) || newCapacity < 1) {
      throw new RangeError("newCapacity must be a positive integer");
    }

    const list = orderedRecords();
    while (list.length > newCapacity) {
      const victimIdx = chooseEvictionIndex(list, null);
      const removeIdx = victimIdx === -1 ? 0 : victimIdx;
      const [evicted] = list.splice(removeIdx, 1);
      droppedCount += 1;
      if (evicted && evicted.severity === "high") {
        droppedHighSeverityCount += 1;
      }
    }

    loadOrdered(list, newCapacity);
  }

  /**
   * Updates deduplication and severity-pinning policy without clearing retained events.
   *
   * @param {{ deduplicate?: boolean; pinHighSeverity?: boolean }} nextPolicy
   * @returns {{ deduplicate: boolean; pinHighSeverity: boolean }}
   */
  function setPolicy(nextPolicy) {
    if (nextPolicy && typeof nextPolicy === "object") {
      if (typeof nextPolicy.deduplicate === "boolean") {
        deduplicate = nextPolicy.deduplicate;
      }
      if (typeof nextPolicy.pinHighSeverity === "boolean") {
        pinHighSeverity = nextPolicy.pinHighSeverity;
      }
    }
    return { deduplicate, pinHighSeverity };
  }

  /**
   * @returns {import("./fault-bundle.d.ts").TelemetryEventRecord[]}
   */
  function toArray() {
    return orderedRecords().map((item) => clonePlain(item));
  }

  /**
   * @param {(entry: import("./fault-bundle.d.ts").TelemetryEventRecord) => boolean} predicate
   * @param {(entry: import("./fault-bundle.d.ts").TelemetryEventRecord) => Partial<import("./fault-bundle.d.ts").TelemetryEventRecord> | void} updater
   * @returns {import("./fault-bundle.d.ts").TelemetryEventRecord | null}
   */
  function updateLatest(predicate, updater) {
    for (let i = count - 1; i >= 0; i -= 1) {
      const idx = (head - count + capacity + i) % capacity;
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
          return clonePlain(/** @type {import("./fault-bundle.d.ts").TelemetryEventRecord} */ (slots[idx]));
        }
      }
    }
    return null;
  }

  /**
   * Removes the most recent entry matching `predicate` (used for reconciling superseded duplicates).
   *
   * @param {(entry: import("./fault-bundle.d.ts").TelemetryEventRecord) => boolean} predicate
   * @returns {import("./fault-bundle.d.ts").TelemetryEventRecord | null}
   */
  function removeLatest(predicate) {
    const list = orderedRecords();
    for (let i = list.length - 1; i >= 0; i -= 1) {
      if (predicate(clonePlain(list[i]))) {
        const [removed] = list.splice(i, 1);
        loadOrdered(list, capacity);
        return clonePlain(removed);
      }
    }
    return null;
  }

  /**
   * @returns {Record<import("./fault-bundle.d.ts").TelemetryCategory, number>}
   */
  function countsByCategory() {
    const counts = emptyCounts();
    for (let i = 0; i < count; i += 1) {
      const idx = (head - count + capacity + i) % capacity;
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
    droppedCount = 0;
    droppedHighSeverityCount = 0;
    deduplicatedCount = 0;
  }

  return {
    get maxSize() {
      return capacity;
    },
    get size() {
      return count;
    },
    get totalSeen() {
      return totalSeen;
    },
    get droppedCount() {
      return droppedCount;
    },
    get droppedHighSeverityCount() {
      return droppedHighSeverityCount;
    },
    get deduplicatedCount() {
      return deduplicatedCount;
    },
    get policy() {
      return { deduplicate, pinHighSeverity };
    },
    push,
    resize,
    setPolicy,
    updateLatest,
    removeLatest,
    toArray,
    countsByCategory,
    clear,
  };
}

/**
 * Classifies PerformanceObserver entries (LoAF, longtask fallback, layout-shift, slow resource).
 * Returns null for entries below fault/observation thresholds.
 *
 * @param {Record<string, unknown>} entry
 * @returns {import("./fault-bundle.d.ts").TelemetryEventInput | null}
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
      ? entry.scripts.slice(0, 5).map((rawScript) => {
          const script = /** @type {Record<string, unknown>} */ (rawScript || {});
          return {
            invoker: String(script.invoker || ""),
            invokerType: String(script.invokerType || ""),
            sourceURL: String(script.sourceURL || ""),
            sourceFunctionName: String(script.sourceFunctionName || ""),
            durationMs: roundMs(script.duration ?? 0),
            executionStartMs: maybeRound(script.executionStart),
          };
        })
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
      ? entry.sources.slice(0, 5).map((rawSrc) => {
          const src = /** @type {Record<string, unknown>} */ (rawSrc || {});
          const prev = /** @type {Record<string, unknown> | null} */ (
            src.previousRect && typeof src.previousRect === "object" ? src.previousRect : null
          );
          const curr = /** @type {Record<string, unknown> | null} */ (
            src.currentRect && typeof src.currentRect === "object" ? src.currentRect : null
          );
          return {
            node: describeNode(src.node),
            previousRect: prev
              ? {
                  x: roundMs(prev.x),
                  y: roundMs(prev.y),
                  width: roundMs(prev.width),
                  height: roundMs(prev.height),
                }
              : null,
            currentRect: curr
              ? {
                  x: roundMs(curr.x),
                  y: roundMs(curr.y),
                  width: roundMs(curr.width),
                  height: roundMs(curr.height),
                }
              : null,
          };
        })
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
 *
 * @param {import("./fault-bundle.d.ts").FetchOutcomeInput} input
 * @returns {import("./fault-bundle.d.ts").TelemetryEventInput | null}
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
 * Classifies a cross-origin opaque probe result comparing same-origin telemetry against
 * an opaque-origin sandboxed frame lacking Timing-Allow-Origin.
 *
 * @param {import("./fault-bundle.d.ts").OpaqueFaultInput} input
 * @returns {import("./fault-bundle.d.ts").TelemetryEventInput | null}
 */
export function classifyOpaqueFault(input) {
  if (!input || typeof input !== "object") {
    return null;
  }
  const targetUrl = String(input.targetUrl || "/api/fault/opaque-resource");
  const redactedFields = Array.isArray(input.redactedTimingFields)
    ? input.redactedTimingFields.map(String)
    : [];
  const sameOriginStatus =
    typeof input.sameOriginStatus === "number" ? input.sameOriginStatus : null;
  const crossOriginStatus =
    typeof input.crossOriginStatus === "number" ? input.crossOriginStatus : 0;

  return {
    category: "network-error",
    severity: "high",
    atMs: maybeRound(input.atMs),
    timestamp:
      typeof input.timestamp === "string" && input.timestamp.length > 0
        ? input.timestamp
        : undefined,
    summary: `Cross-origin opaque redaction on ${shortUrl(targetUrl)} (status=${crossOriginStatus} vs same-origin ${sameOriginStatus ?? "n/a"})`,
    detail: {
      url: targetUrl,
      method: "GET",
      status: crossOriginStatus,
      statusText: "",
      durationMs: roundMs(input.durationMs ?? 0),
      requestId: null,
      error: "Cross-origin opaque response (Timing-Allow-Origin absent; status, body, and timing fields redacted)",
      responseBodySnippet: null,
      opaqueBoundary: {
        frameOrigin: String(input.frameOrigin || "null"),
        responseType: String(input.crossOriginResponseType || "opaque"),
        visibleHeaderCount: Number(input.visibleHeaderCount ?? 0),
        bodyLength: Number(input.bodyLength ?? 0),
        redactedTimingFields: redactedFields,
        parentAccessError: input.parentAccessError ? String(input.parentAccessError) : null,
        sameOriginBaseline: {
          status: sameOriginStatus,
          responseType: String(input.sameOriginResponseType || "basic"),
          requestId: input.sameOriginRequestId ? String(input.sameOriginRequestId) : null,
        },
      },
    },
  };
}

/**
 * Classifies SecurityPolicyViolationEvent or ReportingObserver csp-violation reports.
 *
 * @param {Record<string, unknown>} reportOrEvent
 * @returns {import("./fault-bundle.d.ts").TelemetryEventInput | null}
 */
export function classifyCspReport(reportOrEvent) {
  if (!reportOrEvent || typeof reportOrEvent !== "object") {
    return null;
  }

  const fromReportingObserver =
    Boolean(reportOrEvent.body && typeof reportOrEvent.body === "object");
  const body = /** @type {Record<string, unknown>} */ (
    fromReportingObserver ? reportOrEvent.body : reportOrEvent
  );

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
 *
 * @param {import("./fault-bundle.d.ts").ConsoleErrorInput} input
 * @returns {import("./fault-bundle.d.ts").TelemetryEventInput | null}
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

/**
 * @param {{
 *   counts: Record<import("./fault-bundle.d.ts").TelemetryCategory, number>;
 *   timeline: import("./fault-bundle.d.ts").TelemetryEventRecord[];
 *   clsScore: number;
 *   maxLoafDurationMs: number;
 *   dropped: number;
 *   droppedHighSeverityCount: number;
 * }} params
 * @returns {import("./fault-bundle.d.ts").DiagnosticHint[]}
 */
function buildDiagnostics({
  counts,
  timeline,
  clsScore,
  maxLoafDurationMs,
  dropped,
  droppedHighSeverityCount,
}) {
  /** @type {import("./fault-bundle.d.ts").DiagnosticHint[]} */
  const diagnostics = [];

  if (counts["network-error"] > 0) {
    const firstNet = timeline.find((entry) => entry.category === "network-error");
    const opaqueBoundary = firstNet?.detail?.opaqueBoundary;
    const statusLabel = firstNet?.detail?.status
      ? `HTTP ${firstNet.detail.status}`
      : opaqueBoundary
        ? "cross-origin opaque response (status=0)"
        : "network exception";
    diagnostics.push({
      category: "network-error",
      severity: "high",
      observation: `${counts["network-error"]} failed fetch response(s) captured (first: ${statusLabel} on ${shortUrl(firstNet?.detail?.url)}).`,
      suggestedCheck: opaqueBoundary
        ? "Inspect timeline[].detail.opaqueBoundary: cross-origin frames without Timing-Allow-Origin/CORS redact HTTP status, body, and ResourceTiming timestamps."
        : "Inspect timeline[].detail.url, status, requestId, and responseBodySnippet against Worker route handlers and upstream responses.",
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
    const sources = Array.isArray(firstCls?.detail?.sources) ? firstCls.detail.sources : [];
    const nodes = sources
      .map((s) => (s && typeof s === "object" ? String(/** @type {Record<string, unknown>} */ (s).node || "") : ""))
      .filter(Boolean)
      .join(", ");
    diagnostics.push({
      category: "cls",
      severity: clsScore >= 0.1 ? "high" : "medium",
      observation: `${counts.cls} unexpected layout shift(s) (!hadRecentInput) recorded (cumulative score ${clsScore}${nodes ? `, shifted nodes: ${nodes}` : ""}).`,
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

  if (droppedHighSeverityCount > 0) {
    diagnostics.push({
      category: "ring-buffer",
      severity: "high",
      observation: `${droppedHighSeverityCount} high-severity fault(s) evicted (${dropped} total overwritten) due to bounded buffer wrap-around.`,
      suggestedCheck:
        "Enable Severity-Pinning Deduplicator or increase ring buffer capacity so low-severity noise floods cannot overwrite root faults.",
    });
  } else if (dropped > 0) {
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
 *
 * @param {import("./fault-bundle.d.ts").BuildFaultBundleInput} input
 * @returns {import("./fault-bundle.d.ts").FaultBundle}
 */
export function buildFaultBundle({
  buffer,
  url = "",
  userAgent = "",
  viewport = null,
  featureSupport = null,
  generatedAt = null,
}) {
  const isBufferObject = Boolean(
    buffer && !Array.isArray(buffer) && typeof buffer.toArray === "function"
  );
  const ringObj = isBufferObject
    ? /** @type {import("./fault-bundle.d.ts").RingBuffer} */ (buffer)
    : null;
  const timeline = ringObj
    ? ringObj.toArray()
    : Array.isArray(buffer)
      ? clonePlain(buffer)
      : [];

  const capacity = ringObj ? ringObj.maxSize : timeline.length;
  const totalObserved = ringObj ? ringObj.totalSeen : timeline.length;
  const dropped = ringObj ? ringObj.droppedCount : 0;
  const droppedHighSeverityCount = ringObj ? ringObj.droppedHighSeverityCount ?? 0 : 0;
  const deduplicated = ringObj ? ringObj.deduplicatedCount ?? 0 : 0;
  const policy = ringObj?.policy
    ? {
        deduplicate: Boolean(ringObj.policy.deduplicate),
        pinHighSeverity: Boolean(ringObj.policy.pinHighSeverity),
      }
    : { deduplicate: false, pinHighSeverity: false };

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

  const retainedScore = Math.max(0, Math.min(100, 100 - totalDeduction));
  let score = retainedScore;
  /** @type {string | null} */
  let evictionWarning = null;

  if (droppedHighSeverityCount > 0) {
    // Cap score when high-severity faults were overwritten by FIFO wrap-around so
    // flooding the buffer with low-severity noise cannot artificially restore health to 90-100.
    const evictionCap = Math.max(50, 85 - (droppedHighSeverityCount - 1) * 12);
    score = Math.min(retainedScore, evictionCap);
    evictionWarning = `${droppedHighSeverityCount} high-severity fault(s) evicted by buffer wrap-around; health score capped at ${evictionCap} to prevent false healthy recovery.`;
  }

  /** @type {"healthy" | "degraded" | "critical"} */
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
      droppedHighSeverity: droppedHighSeverityCount,
      deduplicated,
      policy,
    },
    health: {
      score,
      status,
      clsScore,
      maxLoafDurationMs,
      faultCount,
      severeFaultCount,
      droppedHighSeverityCount,
      evictionWarning,
      counts,
    },
    diagnostics: buildDiagnostics({
      counts,
      timeline,
      clsScore,
      maxLoafDurationMs,
      dropped,
      droppedHighSeverityCount,
    }),
    timeline,
  };
}
