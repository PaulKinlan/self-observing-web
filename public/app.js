import {
  buildFaultBundle,
  classifyConsoleError,
  classifyCspReport,
  classifyFetchOutcome,
  classifyOpaqueFault,
  classifyPerformanceEntry,
  computeFallbackClsScore,
  createRingBuffer,
  cspTargetMatches,
  normalizeCspDedupTarget,
} from "./lib/fault-bundle.js";
import { highlightElement } from "./lib/syntax-highlight.js";

/** @type {import("./lib/fault-bundle.d.ts").RingBuffer} */
const ringBuffer = createRingBuffer(64);
/** @type {string[]} */
const wireLogs = [];
const MAX_WIRE_LOGS = 50;

/** @type {Map<string, number>} */
const recentCspByKey = new Map();
/** @type {Map<string, number>} */
const recentCspBlockedUrls = new Map();
/** @type {Array<{ seq: number; url: string; recordedAt: number }>} */
const recentZeroStatusFetches = [];

const nativeFetch = window.fetch.bind(window);

let frameCounter = 0;
let clsInjectionCount = 0;
let noiseBatchCounter = 0;
/** @type {ReturnType<typeof setTimeout> | null} */
let pendingClsTimer = null;
let handlingConsoleError = false;
let lastPostedEmbedHeight = 0;
let embedHeightRafPending = false;

/** @type {{ loaded: boolean; status: number | null; headers: Record<string, string | null>; error: string | null }} */
const livePolicyState = {
  loaded: false,
  status: null,
  headers: {
    "content-security-policy": null,
    "reporting-endpoints": null,
    "cache-control": null,
    "x-content-type-options": null,
    "referrer-policy": null,
  },
  error: null,
};

function detectFeatureSupport() {
  const supportedEntryTypes =
    typeof PerformanceObserver === "function" &&
    Array.isArray(PerformanceObserver.supportedEntryTypes)
      ? PerformanceObserver.supportedEntryTypes
      : [];

  return {
    longAnimationFrame: supportedEntryTypes.includes("long-animation-frame"),
    longTask: supportedEntryTypes.includes("longtask"),
    layoutShift: supportedEntryTypes.includes("layout-shift"),
    resourceTiming: supportedEntryTypes.includes("resource"),
    reportingObserver: "ReportingObserver" in window,
    securityPolicyViolationEvent:
      "onsecuritypolicyviolation" in window ||
      "SecurityPolicyViolationEvent" in window,
  };
}

const featureSupport = detectFeatureSupport();

const els = {
  healthBadge: document.getElementById("health-badge"),
  bufferUsage: document.getElementById("buffer-usage"),
  bundleSizePill: document.getElementById("bundle-size-pill"),
  bundleCaption: document.getElementById("bundle-caption"),
  bufferCapacitySelect: /** @type {HTMLSelectElement | null} */ (
    document.getElementById("buffer-capacity-select")
  ),
  dedupPinToggle: /** @type {HTMLInputElement | null} */ (
    document.getElementById("dedup-pin-toggle")
  ),
  policyModePill: document.getElementById("policy-mode-pill"),
  metricLoaf: document.getElementById("metric-loaf"),
  metricLoafSub: document.getElementById("metric-loaf-sub"),
  metricCls: document.getElementById("metric-cls"),
  metricClsSub: document.getElementById("metric-cls-sub"),
  metricNetwork: document.getElementById("metric-network"),
  metricNetworkSub: document.getElementById("metric-network-sub"),
  metricCsp: document.getElementById("metric-csp"),
  metricCspSub: document.getElementById("metric-csp-sub"),
  metricConsole: document.getElementById("metric-console"),
  metricConsoleSub: document.getElementById("metric-console-sub"),
  featureSupportBar: document.getElementById("feature-support-bar"),
  actionStatus: document.getElementById("action-status"),
  clsBannerSlot: document.getElementById("cls-banner-slot"),
  clsTargetCard: document.getElementById("cls-target-card"),
  loafWorkReadout: document.getElementById("loaf-work-readout"),
  bundleJsonView: document.getElementById("bundle-json-view"),
  wireLogView: document.getElementById("wire-log-view"),
  policyConfigView: document.getElementById("policy-config-view"),
  btnTriggerLoaf: document.getElementById("btn-trigger-loaf"),
  btnTriggerCls: document.getElementById("btn-trigger-cls"),
  btnTrigger500: document.getElementById("btn-trigger-500"),
  btnTriggerCsp: document.getElementById("btn-trigger-csp"),
  btnTriggerOpaque: document.getElementById("btn-trigger-opaque"),
  btnTriggerConsoleError: document.getElementById("btn-trigger-console-error"),
  btnTriggerRejection: document.getElementById("btn-trigger-rejection"),
  btnTriggerSlow: document.getElementById("btn-trigger-slow"),
  btnTriggerNoiseFlood: document.getElementById("btn-trigger-noise-flood"),
  btnCheckCollector: document.getElementById("btn-check-collector"),
  btnDownloadBundle: document.getElementById("btn-download-bundle"),
  btnResetAll: document.getElementById("btn-reset-all"),
  btnCopyJson: document.getElementById("btn-copy-json"),
};

function setupEmbedBridge() {
  const params = new URLSearchParams(window.location.search);
  const isEmbedParam = params.get("embed") === "1";
  if (isEmbedParam) {
    document.documentElement.dataset.embed = "1";
  }

  if (!window.parent || window.parent === window) {
    return;
  }

  const postHeightNow = () => {
    embedHeightRafPending = false;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== lastPostedEmbedHeight) {
      lastPostedEmbedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };

  const scheduleHeightPost = () => {
    if (embedHeightRafPending) {
      return;
    }
    embedHeightRafPending = true;
    requestAnimationFrame(postHeightNow);
  };

  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(() => {
      scheduleHeightPost();
    });
    observer.observe(document.documentElement);
    if (document.body) {
      observer.observe(document.body);
    }
  }

  document.querySelectorAll("details").forEach((detailsEl) => {
    detailsEl.addEventListener("toggle", scheduleHeightPost);
  });

  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

/**
 * @param {string} line
 */
function appendWireLog(line) {
  const stamp = new Date().toISOString().slice(11, 23);
  wireLogs.push(`[${stamp}] ${line}`);
  if (wireLogs.length > MAX_WIRE_LOGS) {
    wireLogs.shift();
  }
  renderWireLog();
}

/**
 * @param {string} message
 */
function setStatus(message) {
  if (els.actionStatus) {
    els.actionStatus.textContent = message;
  }
}

function currentViewport() {
  return {
    width: window.innerWidth,
    height: window.innerHeight,
    devicePixelRatio: Number(window.devicePixelRatio || 1),
  };
}

function compileCurrentBundle() {
  return buildFaultBundle({
    buffer: ringBuffer,
    url: window.location.href,
    userAgent: navigator.userAgent,
    viewport: currentViewport(),
    featureSupport,
  });
}

/**
 * @param {number} byteCount
 * @returns {string}
 */
function formatBytes(byteCount) {
  return `${(byteCount / 1024).toFixed(1)} KB`;
}

function renderFeatureSupport() {
  if (!els.featureSupportBar) {
    return;
  }

  const items = [
    {
      label: "LoAF",
      supported: featureSupport.longAnimationFrame,
      text: featureSupport.longAnimationFrame
        ? "LoAF: native (long-animation-frame)"
        : featureSupport.longTask
          ? "LoAF: longtask fallback"
          : "LoAF: rAF delta fallback",
    },
    {
      label: "CLS",
      supported: featureSupport.layoutShift,
      text: featureSupport.layoutShift
        ? "CLS: native (layout-shift)"
        : "CLS: DOM rect fallback",
    },
    {
      label: "Resource",
      supported: featureSupport.resourceTiming,
      text: featureSupport.resourceTiming
        ? "ResourceTiming: native"
        : "ResourceTiming: unavailable",
    },
    {
      label: "ReportingObserver",
      supported: featureSupport.reportingObserver,
      text: featureSupport.reportingObserver
        ? "ReportingObserver: native"
        : "ReportingObserver: unavailable",
    },
    {
      label: "CSP Event",
      supported: featureSupport.securityPolicyViolationEvent,
      text: featureSupport.securityPolicyViolationEvent
        ? "securitypolicyviolation: native"
        : "securitypolicyviolation: unavailable",
    },
  ];

  const chips = items.map((item) => {
    const chip = document.createElement("span");
    chip.className = `feature-chip ${item.supported ? "is-supported" : "is-fallback"}`;
    chip.textContent = item.text;
    return chip;
  });

  els.featureSupportBar.replaceChildren(...chips);
}

function renderWireLog() {
  if (!els.wireLogView) {
    return;
  }
  if (wireLogs.length === 0) {
    highlightElement(
      els.wireLogView,
      "// Waiting for HTTP fault requests or browser observer callbacks...",
      "wire"
    );
    return;
  }
  highlightElement(els.wireLogView, wireLogs.join("\n"), "wire");
}

function renderPolicyConfig() {
  if (!els.policyConfigView) {
    return;
  }

  /** @type {string[]} */
  const lines = [];

  if (!livePolicyState.loaded) {
    lines.push("# Fetching live HTTP response headers from HEAD / ...");
  } else if (livePolicyState.error) {
    lines.push(`# Live HEAD / header probe failed: ${livePolicyState.error}`);
  } else {
    lines.push(
      `# Live HTTP Response Headers observed on HEAD / (HTTP ${livePolicyState.status ?? 200})`
    );
    const csp = livePolicyState.headers["content-security-policy"];
    if (csp) {
      lines.push("Content-Security-Policy:");
      const directives = csp
        .split(";")
        .map((part) => part.trim())
        .filter(Boolean);
      for (const directive of directives) {
        lines.push(`  ${directive};`);
      }
    } else {
      lines.push("Content-Security-Policy: (header absent)");
    }

    lines.push("");
    lines.push(
      `Reporting-Endpoints: ${livePolicyState.headers["reporting-endpoints"] || "(header absent)"}`
    );
    lines.push(
      `Cache-Control: ${livePolicyState.headers["cache-control"] || "(header absent)"}`
    );
    lines.push(
      `X-Content-Type-Options: ${livePolicyState.headers["x-content-type-options"] || "(header absent)"}`
    );
    lines.push(
      `Referrer-Policy: ${livePolicyState.headers["referrer-policy"] || "(header absent)"}`
    );
  }

  lines.push("");
  lines.push("# Browser Observers Registered in public/app.js");
  lines.push(
    `- PerformanceObserver("long-animation-frame"): ${featureSupport.longAnimationFrame ? "active" : "unsupported -> fallback active"}`
  );
  lines.push(
    `- PerformanceObserver("layout-shift"):         ${featureSupport.layoutShift ? "active" : "unsupported -> fallback active"}`
  );
  lines.push(
    `- PerformanceObserver("resource"):             ${featureSupport.resourceTiming ? "active" : "unsupported"}`
  );
  lines.push(
    `- ReportingObserver(["csp-violation", ...]):   ${featureSupport.reportingObserver ? "active" : "unsupported"}`
  );
  lines.push(`- window.addEventListener("securitypolicyviolation"): active`);
  lines.push(`- window.addEventListener("error" / "unhandledrejection"): active`);
  lines.push(`- console.error wrapper (re-entrancy guarded): active`);
  lines.push(`- window.fetch instrumentation wrapper:        active`);

  highlightElement(els.policyConfigView, lines.join("\n"), "wire");
}

async function fetchLivePolicyHeaders() {
  try {
    const response = await nativeFetch("/", { method: "HEAD", cache: "no-store" });
    livePolicyState.loaded = true;
    livePolicyState.status = response.status;
    livePolicyState.error = null;
    livePolicyState.headers["content-security-policy"] =
      response.headers.get("content-security-policy");
    livePolicyState.headers["reporting-endpoints"] =
      response.headers.get("reporting-endpoints");
    livePolicyState.headers["cache-control"] = response.headers.get("cache-control");
    livePolicyState.headers["x-content-type-options"] =
      response.headers.get("x-content-type-options");
    livePolicyState.headers["referrer-policy"] =
      response.headers.get("referrer-policy");
    appendWireLog(
      `[POLICY-SYNC] HEAD / -> ${response.status} (live CSP & Reporting-Endpoints loaded)`
    );
  } catch (err) {
    livePolicyState.loaded = true;
    livePolicyState.error = err instanceof Error ? err.message : String(err);
  }
  renderPolicyConfig();
}

function renderWorkbench() {
  const bundle = compileCurrentBundle();
  const { health, buffer } = bundle;
  const serialized = JSON.stringify(bundle, null, 2);
  const byteSize = new TextEncoder().encode(serialized).byteLength;

  if (els.healthBadge) {
    const evictedTag =
      health.droppedHighSeverityCount > 0
        ? ` · ${health.droppedHighSeverityCount} severe evicted`
        : "";
    els.healthBadge.textContent = `Health: ${health.score} / 100 · ${health.status}${evictedTag}`;
    els.healthBadge.className = "status-pill";
    if (health.status === "healthy") {
      els.healthBadge.classList.add("status-ok");
    } else if (health.status === "degraded") {
      els.healthBadge.classList.add("status-warn");
    } else {
      els.healthBadge.classList.add("status-danger");
    }
  }

  if (els.bufferUsage) {
    const notes = [];
    if (buffer.dropped > 0) {
      notes.push(`${buffer.dropped} overwritten`);
    }
    if (buffer.deduplicated > 0) {
      notes.push(`${buffer.deduplicated} deduped`);
    }
    const suffix = notes.length > 0 ? ` (${notes.join(", ")})` : "";
    els.bufferUsage.textContent = `Buffer: ${buffer.retained} / ${buffer.capacity} slots${suffix}`;
  }

  if (els.policyModePill) {
    const pinnedActive = buffer.policy.deduplicate && buffer.policy.pinHighSeverity;
    els.policyModePill.textContent = pinnedActive
      ? "Mode: Severity-pinning dedup"
      : "Mode: FIFO overwrite";
    els.policyModePill.classList.toggle("is-pinned", pinnedActive);
  }

  if (els.bundleSizePill) {
    els.bundleSizePill.textContent = `Bundle: ${formatBytes(byteSize)}`;
  }

  if (els.bundleCaption) {
    els.bundleCaption.textContent = `buildFaultBundle() · schemaVersion ${bundle.schemaVersion} · ${formatBytes(byteSize)} (${byteSize} B)`;
  }

  if (els.metricLoaf) {
    els.metricLoaf.textContent = String(health.counts.loaf);
  }
  if (els.metricLoafSub) {
    els.metricLoafSub.textContent = `Max ${health.maxLoafDurationMs} ms (>= 50 ms threshold)`;
  }

  if (els.metricCls) {
    els.metricCls.textContent = health.clsScore.toFixed(3);
  }
  if (els.metricClsSub) {
    els.metricClsSub.textContent = `${health.counts.cls} unexpected shift(s) (!hadRecentInput)`;
  }

  if (els.metricNetwork) {
    els.metricNetwork.textContent = String(health.counts["network-error"]);
  }
  if (els.metricCsp) {
    els.metricCsp.textContent = String(health.counts["csp-violation"]);
  }
  if (els.metricConsole) {
    els.metricConsole.textContent = String(health.counts["console-error"]);
  }

  if (els.bundleJsonView) {
    highlightElement(els.bundleJsonView, serialized, "json");
  }
}

/**
 * @param {import("./lib/fault-bundle.d.ts").TelemetryEventInput | null} event
 * @returns {import("./lib/fault-bundle.d.ts").TelemetryEventRecord | null}
 */
function recordTelemetry(event) {
  if (!event) {
    return null;
  }
  const stored = ringBuffer.push(event);
  const occNote =
    stored.occurrences && stored.occurrences > 1
      ? ` [x${stored.occurrences}]`
      : "";
  appendWireLog(
    `[BUFFER #${stored.seq}] ${stored.category} (${stored.severity})${occNote}: ${stored.summary}`
  );
  renderWorkbench();
  return stored;
}

/**
 * @param {number} now
 */
function pruneStaleCspMaps(now) {
  for (const [k, ts] of recentCspByKey.entries()) {
    if (now - ts > 2500) {
      recentCspByKey.delete(k);
    }
  }
  for (const [u, ts] of recentCspBlockedUrls.entries()) {
    if (now - ts > 2500) {
      recentCspBlockedUrls.delete(u);
    }
  }
  for (let i = recentZeroStatusFetches.length - 1; i >= 0; i -= 1) {
    if (now - recentZeroStatusFetches[i].recordedAt > 2500) {
      recentZeroStatusFetches.splice(i, 1);
    }
  }
}

/**
 * @param {string} targetUrl
 * @returns {boolean}
 */
function wasUrlBlockedByCsp(targetUrl) {
  const now = performance.now();
  pruneStaleCspMaps(now);
  for (const [blockedUri, ts] of recentCspBlockedUrls.entries()) {
    if (
      now - ts <= 1500 &&
      cspTargetMatches(blockedUri, targetUrl, window.location.origin)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Removes a prematurely recorded status=0 network-error if a matching CSP violation
 * arrives late (e.g. delayed behind a 120ms LoAF stall), preventing double-counting.
 *
 * @param {string} blockedURI
 */
function reconcileLateCspWithFetchError(blockedURI) {
  if (!blockedURI) {
    return;
  }
  const now = performance.now();
  pruneStaleCspMaps(now);
  for (let i = recentZeroStatusFetches.length - 1; i >= 0; i -= 1) {
    const candidate = recentZeroStatusFetches[i];
    if (cspTargetMatches(blockedURI, candidate.url, window.location.origin)) {
      const removed = ringBuffer.removeLatest(
        (entry) =>
          entry.seq === candidate.seq &&
          entry.category === "network-error" &&
          Number(entry.detail?.status ?? -1) === 0
      );
      recentZeroStatusFetches.splice(i, 1);
      if (removed) {
        appendWireLog(
          `[CSP-RECONCILE] removed superseded fetch network-error #${removed.seq} for ${candidate.url}`
        );
      }
    }
  }
}

/**
 * @param {SecurityPolicyViolationEvent} event
 */
function handleCspViolationEvent(event) {
  const now = performance.now();
  pruneStaleCspMaps(now);

  const directive = String(event.effectiveDirective || event.violatedDirective || "unknown");
  const blockedURI = String(event.blockedURI || "");
  const dedupKey = `${directive}|${normalizeCspDedupTarget(blockedURI, window.location.href)}`;

  recentCspByKey.set(dedupKey, now);
  if (blockedURI) {
    recentCspBlockedUrls.set(blockedURI, now);
    reconcileLateCspWithFetchError(blockedURI);
  }

  const classified = classifyCspReport({
    blockedURI,
    effectiveDirective: directive,
    violatedDirective: event.violatedDirective,
    disposition: event.disposition,
    originalPolicy: event.originalPolicy,
    sourceFile: event.sourceFile,
    lineNumber: event.lineNumber,
    columnNumber: event.columnNumber,
    statusCode: event.statusCode,
    atMs: event.timeStamp,
  });

  recordTelemetry(classified);
  appendWireLog(
    `[CSP-EVENT] effectiveDirective=${directive} blockedURI=${blockedURI || "inline"}`
  );
}

/**
 * @param {Array<{ type?: string; url?: string; body?: Record<string, unknown> | null }>} reports
 */
function handleReportingObserverBatch(reports) {
  const now = performance.now();
  pruneStaleCspMaps(now);

  for (const report of reports) {
    if (!report) {
      continue;
    }
    if (report.type === "csp-violation") {
      const body = report.body || {};
      const directive = String(body.effectiveDirective || "unknown");
      const blockedURI = String(body.blockedURL || "");
      const dedupTarget = normalizeCspDedupTarget(blockedURI, window.location.href);
      const dedupKey = `${directive}|${dedupTarget}`;
      const existingAt = recentCspByKey.get(dedupKey);

      if (blockedURI) {
        recentCspBlockedUrls.set(blockedURI, now);
        reconcileLateCspWithFetchError(blockedURI);
      }

      if (existingAt !== undefined && now - existingAt <= 1500) {
        ringBuffer.updateLatest(
          (entry) =>
            entry.category === "csp-violation" &&
            entry.detail?.effectiveDirective === directive &&
            normalizeCspDedupTarget(String(entry.detail?.blockedURI || ""), window.location.href) ===
              dedupTarget,
          (entry) => ({
            detail: {
              ...entry.detail,
              source: "securitypolicyviolation + reporting-observer",
              reportingObserverConfirmed: true,
              reportUrl: report.url || "",
            },
          })
        );
        appendWireLog(
          `[REPORTING-OBSERVER] observed csp-violation batch (configured endpoint: /api/report-collector)`
        );
        renderWorkbench();
      } else {
        recentCspByKey.set(dedupKey, now);
        recordTelemetry(
          classifyCspReport({
            type: report.type,
            url: report.url,
            body: report.body,
            atMs: now,
          })
        );
      }
    } else {
      appendWireLog(`[REPORTING-OBSERVER] type=${report.type} url=${report.url}`);
    }
  }
}

function attachObservers() {
  if (featureSupport.longAnimationFrame) {
    try {
      const loafObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(
            /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (entry))
          );
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      loafObserver.observe({ type: "long-animation-frame", buffered: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendWireLog(`[OBSERVER-WARN] long-animation-frame attach failed: ${msg}`);
    }
  } else if (featureSupport.longTask) {
    try {
      const longTaskObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(
            /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (entry))
          );
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      longTaskObserver.observe({ type: "longtask", buffered: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendWireLog(`[OBSERVER-WARN] longtask attach failed: ${msg}`);
    }
  }

  if (featureSupport.layoutShift) {
    try {
      const clsObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(
            /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (entry))
          );
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      clsObserver.observe({ type: "layout-shift", buffered: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendWireLog(`[OBSERVER-WARN] layout-shift attach failed: ${msg}`);
    }
  }

  if (featureSupport.resourceTiming) {
    try {
      const resourceObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(
            /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (entry))
          );
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      resourceObserver.observe({ type: "resource", buffered: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendWireLog(`[OBSERVER-WARN] resource attach failed: ${msg}`);
    }
  }

  const ReportingObserverCtor = /** @type {any} */ (window).ReportingObserver;
  if (typeof ReportingObserverCtor === "function") {
    try {
      const reportingObserver = new ReportingObserverCtor(
        (/** @type {Array<{ type?: string; url?: string; body?: Record<string, unknown> | null }>} */ reports) =>
          handleReportingObserverBatch(reports),
        { types: ["csp-violation", "deprecation", "intervention"], buffered: true }
      );
      reportingObserver.observe();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendWireLog(`[OBSERVER-WARN] ReportingObserver attach failed: ${msg}`);
    }
  }

  window.addEventListener("securitypolicyviolation", handleCspViolationEvent);

  const originalConsoleError = console.error.bind(console);
  console.error = (...args) => {
    originalConsoleError(...args);
    if (handlingConsoleError) {
      return;
    }
    handlingConsoleError = true;
    try {
      /** @type {string | null} */
      let stack = null;
      const text = args
        .map((arg) => {
          if (arg instanceof Error) {
            if (!stack && arg.stack) {
              stack = arg.stack;
            }
            return arg.message;
          }
          if (typeof arg === "object" && arg !== null) {
            try {
              return JSON.stringify(arg);
            } catch {
              return String(arg);
            }
          }
          return String(arg);
        })
        .join(" ");
      recordTelemetry(
        classifyConsoleError({
          message: text,
          source: "console.error",
          stack,
          atMs: performance.now(),
        })
      );
    } finally {
      handlingConsoleError = false;
    }
  };

  window.addEventListener("error", (event) => {
    recordTelemetry(
      classifyConsoleError({
        message: event.message || "Uncaught error",
        source: event.filename ? `${event.filename}:${event.lineno}:${event.colno}` : "window.error",
        stack: event.error instanceof Error ? event.error.stack || null : null,
        atMs: event.timeStamp,
      })
    );
  });

  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason;
    recordTelemetry(
      classifyConsoleError({
        message: reason instanceof Error ? reason.message : String(reason || "Unhandled rejection"),
        source: "unhandledrejection",
        stack: reason instanceof Error ? reason.stack || null : null,
        atMs: event.timeStamp,
      })
    );
  });
}

function instrumentFetch() {
  window.fetch = async function instrumentedFetch(input, init) {
    const startedAt = performance.now();
    const requestUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input?.url || "";
    const method =
      init?.method ||
      (typeof input === "object" && input !== null && "method" in input ? input.method : "GET") ||
      "GET";

    try {
      const response = await nativeFetch(input, init);
      const durationMs = performance.now() - startedAt;
      appendWireLog(
        `[HTTP] ${String(method).toUpperCase()} ${requestUrl} -> ${response.status} (${durationMs.toFixed(1)}ms)`
      );

      if (response.status >= 400) {
        let bodySnippet = "";
        /** @type {string | null} */
        let requestId = null;
        try {
          bodySnippet = await response.clone().text();
          const parsed = JSON.parse(bodySnippet);
          if (parsed && typeof parsed.requestId === "string") {
            requestId = parsed.requestId;
          }
        } catch {
          // Non-JSON error body is still captured via bodySnippet.
        }

        recordTelemetry(
          classifyFetchOutcome({
            url: response.url || requestUrl,
            method,
            status: response.status,
            statusText: response.statusText,
            durationMs,
            requestId,
            responseBodySnippet: bodySnippet,
            atMs: startedAt,
          })
        );
      }

      return response;
    } catch (err) {
      const durationMs = performance.now() - startedAt;
      const errMsg = err instanceof Error ? err.message : String(err);

      const finalizeRejection = () => {
        if (wasUrlBlockedByCsp(requestUrl)) {
          appendWireLog(
            `[HTTP-CSP-DROP] ${String(method).toUpperCase()} ${requestUrl} rejected by CSP (${durationMs.toFixed(1)}ms)`
          );
          return;
        }
        appendWireLog(
          `[HTTP-ERROR] ${String(method).toUpperCase()} ${requestUrl} threw ${errMsg}`
        );
        const stored = recordTelemetry(
          classifyFetchOutcome({
            url: requestUrl,
            method,
            status: 0,
            durationMs,
            error: err,
            atMs: startedAt,
          })
        );
        if (stored) {
          recentZeroStatusFetches.push({
            seq: stored.seq,
            url: requestUrl,
            recordedAt: performance.now(),
          });
        }
      };

      if (wasUrlBlockedByCsp(requestUrl)) {
        finalizeRejection();
      } else {
        // Yield across an animation frame + 120ms so a queued securitypolicyviolation
        // task behind a LoAF stall runs first; late events still reconcile via
        // reconcileLateCspWithFetchError().
        requestAnimationFrame(() => {
          setTimeout(finalizeRejection, 120);
        });
      }

      throw err;
    }
  };
}

function triggerLongFrame() {
  setStatus("Scheduling 120ms synchronous work inside requestAnimationFrame...");
  requestAnimationFrame(() => {
    frameCounter += 1;
    if (els.loafWorkReadout) {
      els.loafWorkReadout.textContent = `frame-counter: ${frameCounter}`;
    }

    const start = performance.now();
    let checksum = 0;
    while (performance.now() - start < 122) {
      checksum = (checksum + 1) % 997;
    }
    const elapsed = performance.now() - start;

    appendWireLog(
      `[TRIGGER-LOAF] frame #${frameCounter} blocked main thread for ${elapsed.toFixed(1)}ms (checksum=${checksum})`
    );

    if (!featureSupport.longAnimationFrame && !featureSupport.longTask) {
      recordTelemetry({
        category: "loaf",
        severity: elapsed >= 100 ? "high" : "medium",
        atMs: start,
        summary: `Measured main-thread frame stall ${elapsed.toFixed(1)}ms (rAF fallback)`,
        detail: {
          entryType: "raf-measured-fallback",
          durationMs: Math.round(elapsed * 100) / 100,
          blockingDurationMs: Math.max(0, Math.round((elapsed - 50) * 100) / 100),
          scripts: [
            {
              invoker: "triggerLongFrame",
              sourceURL: "/app.js",
              durationMs: Math.round(elapsed * 100) / 100,
            },
          ],
        },
      });
    }

    setStatus(
      `Main thread stalled for ${elapsed.toFixed(1)}ms in animation frame #${frameCounter}.`
    );
  });
}

function triggerLayoutShift() {
  if (pendingClsTimer !== null) {
    clearTimeout(pendingClsTimer);
    pendingClsTimer = null;
  }

  setStatus(
    "Waiting 560ms to clear Blink's 500ms hadRecentInput window before inserting an unreserved CLS box..."
  );

  pendingClsTimer = setTimeout(() => {
    pendingClsTimer = null;
    if (!els.clsBannerSlot || !els.clsTargetCard) {
      return;
    }

    clsInjectionCount += 1;
    const beforeRect = els.clsTargetCard.getBoundingClientRect();

    const banner = document.createElement("div");
    banner.className = "cls-injected-banner";
    banner.id = `cls-injected-banner-${clsInjectionCount}`;
    banner.textContent = `Injected Banner #${clsInjectionCount}: unreserved DOM insertion pushing Observed Viewport Card downward.`;
    els.clsBannerSlot.appendChild(banner);

    const afterRect = els.clsTargetCard.getBoundingClientRect();
    const deltaPx = Math.round((afterRect.top - beforeRect.top) * 10) / 10;

    appendWireLog(
      `[TRIGGER-CLS] inserted #${banner.id} after 560ms input clear; target shifted +${deltaPx}px`
    );

    if (!featureSupport.layoutShift) {
      const clsFallback = computeFallbackClsScore(beforeRect, afterRect, {
        width: window.innerWidth,
        height: window.innerHeight,
      });
      recordTelemetry({
        category: "cls",
        severity:
          clsFallback.value >= 0.1
            ? "high"
            : clsFallback.value >= 0.025
              ? "medium"
              : "low",
        atMs: performance.now(),
        summary: `Layout shift ${clsFallback.value} (DOM rect fallback: +${deltaPx}px)`,
        detail: {
          value: clsFallback.value,
          impactFraction: clsFallback.impactFraction,
          distanceFraction: clsFallback.distanceFraction,
          hadRecentInput: false,
          entryType: "dom-rect-fallback",
          sources: [
            {
              node: "div#cls-target-card.cls-target-card",
              deltaY: deltaPx,
            },
          ],
        },
      });
    }

    setStatus(
      `Inserted unreserved banner #${clsInjectionCount} (+${deltaPx}px vertical displacement).`
    );
  }, 560);
}

async function triggerHttp500Fault() {
  setStatus("Requesting GET /api/fault/500...");
  try {
    const response = await fetch("/api/fault/500", { cache: "no-store" });
    const data = await response.json().catch(() => null);
    const reqId = data?.requestId ? ` (requestId: ${data.requestId})` : "";
    setStatus(`Received HTTP ${response.status} from /api/fault/500${reqId}.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(`Fetch to /api/fault/500 threw: ${msg}`);
  }
}

async function triggerCspViolation() {
  const probeUrl = "https://csp-probe.invalid/blocked-telemetry";
  setStatus(`Attempting blocked cross-origin fetch to ${probeUrl}...`);
  try {
    await fetch(probeUrl, { mode: "cors", cache: "no-store" });
    setStatus("Cross-origin probe unexpectedly succeeded.");
  } catch {
    setStatus(
      `Blocked fetch to ${probeUrl} under connect-src 'self'; CSP violation recorded.`
    );
  }
}

async function triggerCrossOriginOpaqueFault() {
  setStatus(
    "Running cross-origin opaque probe: comparing same-origin /api/fault/opaque-resource vs sandboxed opaque iframe (origin='null')..."
  );

  // 1. Same-origin baseline via nativeFetch so we do not double-push a same-origin fault.
  /** @type {number | null} */
  let sameOriginStatus = null;
  let sameOriginResponseType = "basic";
  /** @type {string | null} */
  let sameOriginRequestId = null;

  try {
    const baselineRes = await nativeFetch("/api/fault/opaque-resource", {
      cache: "no-store",
    });
    sameOriginStatus = baselineRes.status;
    sameOriginResponseType = baselineRes.type;
    const baselineJson = await baselineRes.json().catch(() => null);
    if (baselineJson && typeof baselineJson.requestId === "string") {
      sameOriginRequestId = baselineJson.requestId;
    }
    appendWireLog(
      `[OPAQUE-PROBE] same-origin /api/fault/opaque-resource -> HTTP ${sameOriginStatus} (type=${sameOriginResponseType}, requestId=${sameOriginRequestId ?? "none"})`
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    appendWireLog(`[OPAQUE-PROBE] same-origin baseline failed: ${msg}`);
  }

  // 2. Mount an opaque-origin sandboxed iframe (sandbox="allow-scripts", no allow-same-origin).
  const probeIframe = document.createElement("iframe");
  probeIframe.className = "visually-hidden";
  probeIframe.sandbox.add("allow-scripts");
  probeIframe.title = "Cross-origin opaque telemetry probe";
  probeIframe.src = "/api/fault/opaque-frame";

  /** @type {string | null} */
  let parentInspectionError = null;

  const probeResult = await new Promise((resolve) => {
    let settled = false;
    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      probeIframe.remove();
    };
    const finish = (/** @type {Record<string, unknown>} */ payload) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      cleanup();
      resolve(payload);
    };

    const timer = setTimeout(() => {
      finish({
        frameOrigin: "null",
        targetUrl: `${window.location.origin}/api/fault/opaque-resource`,
        durationMs: 0,
        responseType: "opaque",
        responseStatus: 0,
        visibleHeaderCount: 0,
        bodyLength: 0,
        redactedTimingFields: [
          "domainLookupStart",
          "connectStart",
          "requestStart",
          "responseStart",
          "transferSize",
          "encodedBodySize",
          "decodedBodySize",
          "responseStatus",
        ],
        parentAccessError: parentInspectionError || "Timed out waiting for opaque probe message",
      });
    }, 3500);

    /** @param {MessageEvent} event */
    const onMessage = (event) => {
      if (event.source !== probeIframe.contentWindow) {
        return;
      }
      if (
        !event.data ||
        typeof event.data !== "object" ||
        event.data.type !== "self-observing-web:opaque-probe-result"
      ) {
        return;
      }
      try {
        void probeIframe.contentWindow?.document.title;
      } catch (err) {
        parentInspectionError =
          err instanceof Error ? `${err.name}: ${err.message}` : String(err);
      }
      finish(event.data);
    };

    window.addEventListener("message", onMessage);
    document.body.appendChild(probeIframe);
  });

  const data = /** @type {Record<string, unknown>} */ (probeResult);
  const redactedFields = Array.isArray(data.redactedTimingFields)
    ? data.redactedTimingFields.map(String)
    : [];
  const crossOriginStatus =
    typeof data.responseStatus === "number" ? data.responseStatus : 0;
  const crossOriginResponseType = String(data.responseType || "opaque");
  const accessErr =
    parentInspectionError ||
    (typeof data.parentAccessError === "string" ? data.parentAccessError : null);

  appendWireLog(
    `[OPAQUE-PROBE] cross-origin iframe (origin=${String(data.frameOrigin || "null")}) -> status=${crossOriginStatus}, type=${crossOriginResponseType}, redactedTiming=[${redactedFields.join(", ")}]`
  );
  if (accessErr) {
    appendWireLog(`[OPAQUE-PROBE] parent cross-origin DOM check -> ${accessErr}`);
  }

  recordTelemetry(
    classifyOpaqueFault({
      targetUrl: String(data.targetUrl || `${window.location.origin}/api/fault/opaque-resource`),
      frameOrigin: String(data.frameOrigin || "null"),
      durationMs: Number(data.durationMs ?? 0),
      crossOriginResponseType,
      crossOriginStatus,
      visibleHeaderCount: Number(data.visibleHeaderCount ?? 0),
      bodyLength: Number(data.bodyLength ?? 0),
      redactedTimingFields: redactedFields,
      parentAccessError: accessErr,
      sameOriginStatus,
      sameOriginResponseType,
      sameOriginRequestId,
      atMs: performance.now(),
    })
  );

  setStatus(
    `Cross-origin opaque probe complete: same-origin saw HTTP ${sameOriginStatus ?? 502} (requestId visible), while opaque iframe received status=${crossOriginStatus}, type=${crossOriginResponseType}, and ${redactedFields.length} zeroed ResourceTiming field(s).`
  );
}

function triggerConsoleErrorFault() {
  const err = new Error(
    "Simulated console.error fault: runtime observer captured message and stack"
  );
  console.error(err);
  setStatus("Dispatched real console.error(Error) into the re-entrancy-guarded telemetry pipeline.");
}

function triggerUnhandledRejectionFault() {
  setStatus("Dispatching unawaited Promise.reject(...) to trigger native unhandledrejection event...");
  setTimeout(() => {
    void Promise.reject(
      new Error("Simulated unhandledrejection: async boundary failure without .catch()")
    );
  }, 0);
}

async function triggerSlowResource() {
  setStatus("Requesting delayed GET /api/fault/slow (~250ms)...");
  try {
    const response = await fetch("/api/fault/slow", { cache: "no-store" });
    const data = await response.json().catch(() => null);
    setStatus(
      `Received HTTP ${response.status} from /api/fault/slow (${data?.delayMs ?? 250}ms server delay) for resource timing.`
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(`Fetch to /api/fault/slow threw: ${msg}`);
  }
}

function triggerNoiseFlood() {
  noiseBatchCounter += 1;
  const beforeDropped = ringBuffer.droppedCount;
  const beforeDroppedHigh = ringBuffer.droppedHighSeverityCount;
  const beforeDeduped = ringBuffer.deduplicatedCount;
  const baseMs = performance.now();

  // 5 repeated low-severity keepalive pings (identical signature) +
  // 5 distinct low-severity beacon pings (unique paths) = 10 total noisy events.
  for (let i = 1; i <= 10; i += 1) {
    const isRepeated = i <= 5;
    const urlPath = isRepeated
      ? "/api/telemetry/keepalive?channel=poll"
      : `/api/telemetry/beacon/${noiseBatchCounter}/${i - 5}`;
    const classified = classifyPerformanceEntry({
      entryType: "resource",
      name: `${window.location.origin}${urlPath}`,
      initiatorType: "fetch",
      duration: 215 + i * 3,
      transferSize: 128,
      responseStatus: 200,
      startTime: baseMs + i,
    });
    if (classified) {
      ringBuffer.push(classified);
    }
  }

  const deltaDropped = ringBuffer.droppedCount - beforeDropped;
  const deltaDroppedHigh = ringBuffer.droppedHighSeverityCount - beforeDroppedHigh;
  const deltaDeduped = ringBuffer.deduplicatedCount - beforeDeduped;
  const policy = ringBuffer.policy;

  appendWireLog(
    `[NOISE-FLOOD #${noiseBatchCounter}] pushed 10 low-severity resource-timing events (mode=${policy.pinHighSeverity ? "severity-pinning-dedup" : "fifo"}, overwritten=+${deltaDropped}, severeEvicted=+${deltaDroppedHigh}, deduped=+${deltaDeduped})`
  );
  renderWorkbench();

  if (policy.pinHighSeverity) {
    setStatus(
      `Flooded 10 noisy events with Severity-Pinning Deduplicator ON: ${deltaDeduped} collapsed by signature, ${deltaDropped} low-severity overwritten, ${deltaDroppedHigh} severe fault(s) evicted.`
    );
  } else {
    setStatus(
      `Flooded 10 noisy events in FIFO mode (${ringBuffer.maxSize}-slot capacity): ${deltaDropped} event(s) overwritten (${deltaDroppedHigh} severe fault(s) evicted). Toggle Severity-Pinning Deduplicator to compare.`
    );
  }
}

async function inspectEdgeReportCollector() {
  setStatus("Querying GET /api/report-collector/recent...");
  try {
    const response = await nativeFetch("/api/report-collector/recent", {
      cache: "no-store",
    });
    const data = await response.json();
    const count = Number(data?.count ?? 0);
    const batches = Array.isArray(data?.batches) ? data.batches : [];
    appendWireLog(
      `[EDGE-COLLECTOR] GET /api/report-collector/recent -> HTTP ${response.status} (${count} batch(es) in ephemeral isolate)`
    );
    for (const batch of batches.slice(0, 3)) {
      appendWireLog(
        `[EDGE-COLLECTOR] batch=${batch.id} receivedAt=${batch.receivedAt} reports=${batch.reportCount} bytes=${batch.byteLength}`
      );
    }
    setStatus(
      count > 0
        ? `Edge collector holds ${count} recent report batch(es) in this Worker isolate (details added to HTTP Wire Log).`
        : "Edge collector currently holds 0 report batches in this Worker isolate (browsers batch Reporting-Endpoints POSTs asynchronously after CSP violations)."
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setStatus(`Failed to query /api/report-collector/recent: ${msg}`);
  }
}

function downloadFaultBundle() {
  const bundle = compileCurrentBundle();
  const payload = JSON.stringify(bundle, null, 2);
  const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = "self-observing-web-fault-bundle.json";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  setStatus(
    `Exported fault bundle JSON (${bundle.buffer.retained} event(s), health ${bundle.health.score}/100).`
  );
}

async function copyBundleJson() {
  const bundle = compileCurrentBundle();
  const payload = JSON.stringify(bundle, null, 2);
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(payload);
      setStatus("Copied live JSON fault bundle to clipboard.");
      return;
    } catch {
      // Fallback handled below.
    }
  }
  setStatus("Clipboard API unavailable in this context; use Download Fault Bundle JSON.");
}

function resetWorkbench() {
  if (pendingClsTimer !== null) {
    clearTimeout(pendingClsTimer);
    pendingClsTimer = null;
  }
  clsInjectionCount = 0;
  frameCounter = 0;
  noiseBatchCounter = 0;
  if (els.clsBannerSlot) {
    els.clsBannerSlot.replaceChildren();
  }
  if (els.loafWorkReadout) {
    els.loafWorkReadout.textContent = "frame-counter: 0";
  }
  ringBuffer.clear();
  wireLogs.length = 0;
  recentCspByKey.clear();
  recentCspBlockedUrls.clear();
  recentZeroStatusFetches.length = 0;
  renderWireLog();
  renderWorkbench();
  setStatus("Cleared ring buffer, wire log, and injected layout shift banners.");
}

/**
 * @param {string | number} nextCapacity
 */
function resizeRingBuffer(nextCapacity) {
  const capacity = Number(nextCapacity);
  if (!Number.isInteger(capacity) || capacity < 1) {
    return;
  }
  ringBuffer.resize(capacity);
  appendWireLog(
    `[BUFFER-RESIZE] capacity set to ${capacity} slots (${ringBuffer.size} retained, ${ringBuffer.droppedCount} dropped, ${ringBuffer.droppedHighSeverityCount} severe dropped; seq preserved)`
  );
  renderWorkbench();
  setStatus(
    `Ring buffer resized to ${capacity} slots preserving original seq IDs (${ringBuffer.size} retained, ${ringBuffer.droppedCount} overwritten).`
  );
}

/**
 * @param {boolean} enabled
 */
function toggleSeverityPinningDeduplicator(enabled) {
  const policy = ringBuffer.setPolicy({
    deduplicate: enabled,
    pinHighSeverity: enabled,
  });
  appendWireLog(
    `[BUFFER-POLICY] deduplicate=${policy.deduplicate} pinHighSeverity=${policy.pinHighSeverity}`
  );
  renderWorkbench();
  setStatus(
    enabled
      ? "Severity-Pinning Deduplicator enabled: repeated identical signatures collapse (occurrences++) and high-severity faults are pinned against low-severity noise floods."
      : "Switched back to standard FIFO overwrite mode."
  );
}

function highlightStaticCodeBlocks() {
  document.querySelectorAll(".blueprint-code code").forEach((codeEl) => {
    if (codeEl instanceof HTMLElement) {
      highlightElement(codeEl);
    }
  });
}

function init() {
  setupEmbedBridge();
  highlightStaticCodeBlocks();
  instrumentFetch();
  attachObservers();
  renderFeatureSupport();
  renderPolicyConfig();
  renderWireLog();
  renderWorkbench();
  void fetchLivePolicyHeaders();

  els.btnTriggerLoaf?.addEventListener("click", triggerLongFrame);
  els.btnTriggerCls?.addEventListener("click", triggerLayoutShift);
  els.btnTrigger500?.addEventListener("click", triggerHttp500Fault);
  els.btnTriggerCsp?.addEventListener("click", triggerCspViolation);
  els.btnTriggerOpaque?.addEventListener("click", triggerCrossOriginOpaqueFault);
  els.btnTriggerConsoleError?.addEventListener("click", triggerConsoleErrorFault);
  els.btnTriggerRejection?.addEventListener("click", triggerUnhandledRejectionFault);
  els.btnTriggerSlow?.addEventListener("click", triggerSlowResource);
  els.btnTriggerNoiseFlood?.addEventListener("click", triggerNoiseFlood);
  els.btnCheckCollector?.addEventListener("click", inspectEdgeReportCollector);
  els.btnDownloadBundle?.addEventListener("click", downloadFaultBundle);
  els.btnCopyJson?.addEventListener("click", copyBundleJson);
  els.btnResetAll?.addEventListener("click", resetWorkbench);
  els.bufferCapacitySelect?.addEventListener("change", (event) => {
    const target = event.target;
    if (target instanceof HTMLSelectElement) {
      resizeRingBuffer(target.value);
    }
  });
  els.dedupPinToggle?.addEventListener("change", (event) => {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      toggleSeverityPinningDeduplicator(target.checked);
    }
  });
}

init();
