import {
  buildFaultBundle,
  classifyConsoleError,
  classifyCspReport,
  classifyFetchOutcome,
  classifyPerformanceEntry,
  createRingBuffer,
} from "/lib/fault-bundle.js";
import { highlightElement } from "/lib/syntax-highlight.js";

let ringBuffer = createRingBuffer(64);
const wireLogs = [];
const MAX_WIRE_LOGS = 40;

const recentCspByKey = new Map();
const recentCspBlockedUrls = new Map();

let frameCounter = 0;
let clsInjectionCount = 0;
let pendingClsTimer = null;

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
    reportingObserver: typeof ReportingObserver === "function",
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
  bufferCapacitySelect: document.getElementById("buffer-capacity-select"),
  metricLoaf: document.getElementById("metric-loaf"),
  metricLoafSub: document.getElementById("metric-loaf-sub"),
  metricCls: document.getElementById("metric-cls"),
  metricClsSub: document.getElementById("metric-cls-sub"),
  metricNetwork: document.getElementById("metric-network"),
  metricNetworkSub: document.getElementById("metric-network-sub"),
  metricCsp: document.getElementById("metric-csp"),
  metricCspSub: document.getElementById("metric-csp-sub"),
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
  btnTriggerSlow: document.getElementById("btn-trigger-slow"),
  btnDownloadBundle: document.getElementById("btn-download-bundle"),
  btnResetAll: document.getElementById("btn-reset-all"),
  btnCopyJson: document.getElementById("btn-copy-json"),
};

function appendWireLog(line) {
  const stamp = new Date().toISOString().slice(11, 23);
  wireLogs.push(`[${stamp}] ${line}`);
  if (wireLogs.length > MAX_WIRE_LOGS) {
    wireLogs.shift();
  }
  renderWireLog();
}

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
  const lines = [
    "# HTTP Response Headers emitted on GET / by src/worker.ts",
    "Content-Security-Policy:",
    "  default-src 'self';",
    "  script-src 'self';",
    "  style-src 'self';",
    "  font-src 'self';",
    "  connect-src 'self';",
    "  img-src 'self' data:;",
    "  object-src 'none';",
    "  base-uri 'self';",
    "  frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*;",
    "  report-to csp-endpoint;",
    "",
    'Reporting-Endpoints: csp-endpoint="/api/report-collector"',
    "Cache-Control: no-cache",
    "",
    "# Browser Observers Registered in public/app.js",
    `- PerformanceObserver("long-animation-frame"): ${featureSupport.longAnimationFrame ? "active" : "unsupported -> fallback active"}`,
    `- PerformanceObserver("layout-shift"):         ${featureSupport.layoutShift ? "active" : "unsupported -> fallback active"}`,
    `- PerformanceObserver("resource"):             ${featureSupport.resourceTiming ? "active" : "unsupported"}`,
    `- ReportingObserver(["csp-violation", ...]):   ${featureSupport.reportingObserver ? "active" : "unsupported"}`,
    `- window.addEventListener("securitypolicyviolation"): active`,
    `- window.fetch instrumentation wrapper:        active`,
  ];
  highlightElement(els.policyConfigView, lines.join("\n"), "wire");
}

function renderWorkbench() {
  const bundle = compileCurrentBundle();
  const { health, buffer } = bundle;
  const serialized = JSON.stringify(bundle, null, 2);
  const byteSize = new TextEncoder().encode(serialized).byteLength;

  if (els.healthBadge) {
    els.healthBadge.textContent = `Health: ${health.score} / 100 · ${health.status}`;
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
    const droppedNote = buffer.dropped > 0 ? ` (${buffer.dropped} overwritten)` : "";
    els.bufferUsage.textContent = `Buffer: ${buffer.retained} / ${buffer.capacity} slots${droppedNote}`;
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
    els.metricClsSub.textContent = `${health.counts.cls} un-buffered shift(s)`;
  }

  if (els.metricNetwork) {
    els.metricNetwork.textContent = String(health.counts["network-error"]);
  }
  if (els.metricCsp) {
    els.metricCsp.textContent = String(health.counts["csp-violation"]);
  }

  if (els.bundleJsonView) {
    highlightElement(els.bundleJsonView, serialized, "json");
  }
}

function recordTelemetry(event) {
  if (!event) {
    return null;
  }
  const stored = ringBuffer.push(event);
  appendWireLog(`[BUFFER #${stored.seq}] ${stored.category} (${stored.severity}): ${stored.summary}`);
  renderWorkbench();
  return stored;
}

function pruneStaleCspMaps(now) {
  for (const [k, ts] of recentCspByKey.entries()) {
    if (now - ts > 1500) {
      recentCspByKey.delete(k);
    }
  }
  for (const [u, ts] of recentCspBlockedUrls.entries()) {
    if (now - ts > 1500) {
      recentCspBlockedUrls.delete(u);
    }
  }
}

function normalizeCspDedupTarget(uri) {
  if (!uri) {
    return "inline";
  }
  try {
    const parsed = new URL(uri, window.location.href);
    return parsed.origin;
  } catch {
    return String(uri);
  }
}

function wasUrlBlockedByCsp(targetUrl) {
  const now = performance.now();
  pruneStaleCspMaps(now);
  const normalizedTarget = normalizeCspDedupTarget(targetUrl);
  for (const [blockedUri, ts] of recentCspBlockedUrls.entries()) {
    if (
      now - ts <= 500 &&
      (blockedUri === targetUrl ||
        targetUrl.startsWith(blockedUri) ||
        normalizeCspDedupTarget(blockedUri) === normalizedTarget)
    ) {
      return true;
    }
  }
  return false;
}

function handleCspViolationEvent(event) {
  const now = performance.now();
  pruneStaleCspMaps(now);

  const directive = String(event.effectiveDirective || event.violatedDirective || "unknown");
  const blockedURI = String(event.blockedURI || "");
  const dedupKey = `${directive}|${normalizeCspDedupTarget(blockedURI)}`;

  recentCspByKey.set(dedupKey, now);
  if (blockedURI) {
    recentCspBlockedUrls.set(blockedURI, now);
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
      const dedupTarget = normalizeCspDedupTarget(blockedURI);
      const dedupKey = `${directive}|${dedupTarget}`;
      const existingAt = recentCspByKey.get(dedupKey);

      if (existingAt !== undefined && now - existingAt <= 1000) {
        ringBuffer.updateLatest(
          (entry) =>
            entry.category === "csp-violation" &&
            entry.detail?.effectiveDirective === directive &&
            normalizeCspDedupTarget(String(entry.detail?.blockedURI || "")) === dedupTarget,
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
          `[REPORTING-OBSERVER] confirmed csp-violation report queued to /api/report-collector`
        );
        renderWorkbench();
      } else {
        recentCspByKey.set(dedupKey, now);
        if (blockedURI) {
          recentCspBlockedUrls.set(blockedURI, now);
        }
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
          const classified = classifyPerformanceEntry(entry);
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      loafObserver.observe({ type: "long-animation-frame", buffered: true });
    } catch (err) {
      appendWireLog(`[OBSERVER-WARN] long-animation-frame attach failed: ${err?.message || err}`);
    }
  } else if (featureSupport.longTask) {
    try {
      const longTaskObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(entry);
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      longTaskObserver.observe({ type: "longtask", buffered: true });
    } catch (err) {
      appendWireLog(`[OBSERVER-WARN] longtask attach failed: ${err?.message || err}`);
    }
  }

  if (featureSupport.layoutShift) {
    try {
      const clsObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(entry);
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      clsObserver.observe({ type: "layout-shift", buffered: true });
    } catch (err) {
      appendWireLog(`[OBSERVER-WARN] layout-shift attach failed: ${err?.message || err}`);
    }
  }

  if (featureSupport.resourceTiming) {
    try {
      const resourceObserver = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const classified = classifyPerformanceEntry(entry);
          if (classified) {
            recordTelemetry(classified);
          }
        }
      });
      resourceObserver.observe({ type: "resource", buffered: true });
    } catch (err) {
      appendWireLog(`[OBSERVER-WARN] resource attach failed: ${err?.message || err}`);
    }
  }

  if (featureSupport.reportingObserver) {
    try {
      const reportingObserver = new ReportingObserver(
        (reports) => handleReportingObserverBatch(reports),
        { types: ["csp-violation", "deprecation", "intervention"], buffered: true }
      );
      reportingObserver.observe();
    } catch (err) {
      appendWireLog(`[OBSERVER-WARN] ReportingObserver attach failed: ${err?.message || err}`);
    }
  }

  window.addEventListener("securitypolicyviolation", handleCspViolationEvent);

  const originalConsoleError = console.error.bind(console);
  console.error = (...args) => {
    originalConsoleError(...args);
    const text = args
      .map((arg) => {
        if (arg instanceof Error) {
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
        atMs: performance.now(),
      })
    );
  };

  window.addEventListener("error", (event) => {
    recordTelemetry(
      classifyConsoleError({
        message: event.message || "Uncaught error",
        source: event.filename ? `${event.filename}:${event.lineno}:${event.colno}` : "window.error",
        stack: event.error?.stack || null,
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
  const nativeFetch = window.fetch.bind(window);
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
      setTimeout(() => {
        if (wasUrlBlockedByCsp(requestUrl)) {
          appendWireLog(
            `[HTTP-CSP-DROP] ${String(method).toUpperCase()} ${requestUrl} rejected by CSP (${durationMs.toFixed(1)}ms)`
          );
          return;
        }
        appendWireLog(
          `[HTTP-ERROR] ${String(method).toUpperCase()} ${requestUrl} threw ${err?.message || err}`
        );
        recordTelemetry(
          classifyFetchOutcome({
            url: requestUrl,
            method,
            status: 0,
            durationMs,
            error: err,
            atMs: startedAt,
          })
        );
      }, 45);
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
    "Waiting 560ms to clear Chrome's 500ms hadRecentInput window before inserting an unreserved CLS box..."
  );

  pendingClsTimer = setTimeout(() => {
    pendingClsTimer = null;
    if (!els.clsBannerSlot || !els.clsTargetCard) {
      return;
    }

    clsInjectionCount += 1;
    const beforeTop = els.clsTargetCard.getBoundingClientRect().top;

    const banner = document.createElement("div");
    banner.className = "cls-injected-banner";
    banner.id = `cls-injected-banner-${clsInjectionCount}`;
    banner.textContent = `Injected Banner #${clsInjectionCount}: unreserved DOM insertion pushing Observed Viewport Card downward.`;
    els.clsBannerSlot.appendChild(banner);

    const afterTop = els.clsTargetCard.getBoundingClientRect().top;
    const deltaPx = Math.round((afterTop - beforeTop) * 10) / 10;

    appendWireLog(
      `[TRIGGER-CLS] inserted #${banner.id} after 560ms input clear; target shifted +${deltaPx}px`
    );

    if (!featureSupport.layoutShift) {
      const viewportHeight = Math.max(1, window.innerHeight);
      const impactRatio = Math.min(1, Math.round((Math.abs(deltaPx) / viewportHeight) * 10000) / 10000);
      recordTelemetry({
        category: "cls",
        severity: impactRatio >= 0.1 ? "high" : "medium",
        atMs: performance.now(),
        summary: `Layout shift ${impactRatio} (DOM rect fallback: +${deltaPx}px)`,
        detail: {
          value: impactRatio,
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
    setStatus(`Fetch to /api/fault/500 threw: ${err?.message || err}`);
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

async function triggerSlowResource() {
  setStatus("Requesting delayed GET /api/fault/slow (~250ms)...");
  try {
    const response = await fetch("/api/fault/slow", { cache: "no-store" });
    const data = await response.json().catch(() => null);
    setStatus(
      `Received HTTP ${response.status} from /api/fault/slow (${data?.delayMs ?? 250}ms server delay) for resource timing.`
    );
  } catch (err) {
    setStatus(`Fetch to /api/fault/slow threw: ${err?.message || err}`);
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
  renderWireLog();
  renderWorkbench();
  setStatus("Cleared ring buffer, wire log, and injected layout shift banners.");
}

function resizeRingBuffer(nextCapacity) {
  const capacity = Number(nextCapacity);
  if (!Number.isInteger(capacity) || capacity < 1) {
    return;
  }
  const existing = ringBuffer.toArray();
  const nextBuffer = createRingBuffer(capacity);
  for (const entry of existing) {
    nextBuffer.push({
      category: entry.category,
      severity: entry.severity,
      atMs: entry.atMs,
      timestamp: entry.timestamp,
      summary: entry.summary,
      detail: entry.detail,
    });
  }
  ringBuffer = nextBuffer;
  appendWireLog(
    `[BUFFER-RESIZE] capacity set to ${capacity} slots (${ringBuffer.size} retained, ${ringBuffer.droppedCount} dropped)`
  );
  renderWorkbench();
  setStatus(
    `Ring buffer capacity set to ${capacity} slots (${ringBuffer.size} retained, ${ringBuffer.droppedCount} overwritten).`
  );
}

function highlightStaticCodeBlocks() {
  document.querySelectorAll(".blueprint-code code").forEach((codeEl) => {
    highlightElement(codeEl);
  });
}

function init() {
  highlightStaticCodeBlocks();
  instrumentFetch();
  attachObservers();
  renderFeatureSupport();
  renderPolicyConfig();
  renderWireLog();
  renderWorkbench();

  els.btnTriggerLoaf?.addEventListener("click", triggerLongFrame);
  els.btnTriggerCls?.addEventListener("click", triggerLayoutShift);
  els.btnTrigger500?.addEventListener("click", triggerHttp500Fault);
  els.btnTriggerCsp?.addEventListener("click", triggerCspViolation);
  els.btnTriggerSlow?.addEventListener("click", triggerSlowResource);
  els.btnDownloadBundle?.addEventListener("click", downloadFaultBundle);
  els.btnCopyJson?.addEventListener("click", copyBundleJson);
  els.btnResetAll?.addEventListener("click", resetWorkbench);
  els.bufferCapacitySelect?.addEventListener("change", (event) => {
    const target = event.target;
    if (target && "value" in target) {
      resizeRingBuffer(target.value);
    }
  });
}

init();
