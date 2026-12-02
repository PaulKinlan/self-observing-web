import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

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
} from "../public/lib/fault-bundle.js";
import {
  CONTENT_SECURITY_POLICY,
  buildReportingEndpoints,
  clearRecentReportBatches,
  handleWorkerRequest,
} from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

test("createRingBuffer enforces bounded capacity, O(1) wrap-around, and countsByCategory", () => {
  assert.throws(() => createRingBuffer(0), RangeError);
  assert.throws(() => createRingBuffer(-5), RangeError);

  const buffer = createRingBuffer(4);
  assert.equal(buffer.maxSize, 4);
  assert.equal(buffer.size, 0);

  for (let i = 1; i <= 6; i += 1) {
    buffer.push({
      category: "loaf",
      severity: "high",
      atMs: i * 100,
      timestamp: `2026-12-01T20:00:0${i}.000Z`,
      summary: `Frame #${i}`,
      detail: { durationMs: 110 + i },
    });
  }

  assert.equal(buffer.size, 4);
  assert.equal(buffer.totalSeen, 6);
  assert.equal(buffer.droppedCount, 2);
  assert.equal(buffer.droppedHighSeverityCount, 2);
  assert.equal(buffer.countsByCategory().loaf, 4);
  assert.equal(buffer.countsByCategory().cls, 0);

  const retained = buffer.toArray();
  assert.equal(retained.length, 4);
  assert.deepEqual(
    retained.map((entry) => entry.seq),
    [3, 4, 5, 6]
  );
  assert.deepEqual(
    retained.map((entry) => entry.summary),
    ["Frame #3", "Frame #4", "Frame #5", "Frame #6"]
  );

  assert.throws(() => buffer.push({ category: "unknown-category" }), TypeError);

  buffer.clear();
  assert.equal(buffer.size, 0);
  assert.equal(buffer.totalSeen, 0);
  assert.equal(buffer.droppedCount, 0);
  assert.equal(buffer.droppedHighSeverityCount, 0);
  assert.deepEqual(buffer.toArray(), []);
});

test("RingBuffer.resize preserves original seq, totalSeen, and droppedCount across shrink and grow", () => {
  const buffer = createRingBuffer(8);
  assert.throws(() => buffer.resize(0), RangeError);
  assert.throws(() => buffer.resize(-2), RangeError);

  for (let i = 1; i <= 6; i += 1) {
    buffer.push({
      category: i <= 2 ? "network-error" : "resource-timing",
      severity: i <= 2 ? "high" : "low",
      summary: `Event #${i}`,
      detail: { index: i },
    });
  }

  buffer.resize(4);
  assert.equal(buffer.maxSize, 4);
  assert.equal(buffer.size, 4);
  assert.equal(buffer.totalSeen, 6);
  assert.equal(buffer.droppedCount, 2);
  assert.equal(buffer.droppedHighSeverityCount, 2);
  assert.deepEqual(
    buffer.toArray().map((e) => e.seq),
    [3, 4, 5, 6]
  );

  // Growing preserves seq IDs and historical drop counts without resetting them.
  buffer.resize(10);
  assert.equal(buffer.maxSize, 10);
  assert.equal(buffer.size, 4);
  assert.equal(buffer.totalSeen, 6);
  assert.equal(buffer.droppedCount, 2);

  buffer.push({
    category: "cls",
    severity: "medium",
    summary: "Event #7",
    detail: { value: 0.05 },
  });
  assert.deepEqual(
    buffer.toArray().map((e) => e.seq),
    [3, 4, 5, 6, 7]
  );
  assert.equal(buffer.totalSeen, 7);
  assert.equal(buffer.droppedCount, 2);
});

test("FIFO wrap-around caps health.score while Severity-Pinning Deduplicator preserves root faults", () => {
  // 1. Standard FIFO mode: 10 low-severity resource-timing events flush 8-slot buffer,
  // evicting earlier HTTP 500 + CSP violations. Health score must NOT falsely climb to healthy.
  const fifoBuf = createRingBuffer(8);
  fifoBuf.push(
    classifyFetchOutcome({
      url: "/api/fault/500",
      status: 500,
      requestId: "req-root-500",
      durationMs: 22,
    })
  );
  fifoBuf.push(
    classifyCspReport({
      blockedURI: "https://csp-probe.invalid/blocked",
      effectiveDirective: "connect-src",
      disposition: "enforce",
    })
  );

  const preFloodBundle = buildFaultBundle({ buffer: fifoBuf, generatedAt: "2026-12-02T00:00:00.000Z" });
  assert.equal(preFloodBundle.health.score, 73);
  assert.equal(preFloodBundle.health.status, "degraded");

  for (let i = 1; i <= 10; i += 1) {
    fifoBuf.push(
      classifyPerformanceEntry({
        entryType: "resource",
        name: `https://self-observing-web.test/api/telemetry/beacon?i=${i}`,
        initiatorType: "fetch",
        duration: 220 + i,
        responseStatus: 200,
      })
    );
  }

  const postFloodFifo = buildFaultBundle({ buffer: fifoBuf, generatedAt: "2026-12-02T00:00:05.000Z" });
  assert.equal(postFloodFifo.buffer.dropped, 4);
  assert.equal(postFloodFifo.buffer.droppedHighSeverity, 2);
  assert.equal(postFloodFifo.health.droppedHighSeverityCount, 2);
  assert.ok(postFloodFifo.health.evictionWarning);
  assert.ok(
    postFloodFifo.health.score <= 73,
    `Expected FIFO eviction cap <= 73, got ${postFloodFifo.health.score}`
  );
  assert.notEqual(postFloodFifo.health.status, "healthy");
  const ringDiag = postFloodFifo.diagnostics.find((d) => d.category === "ring-buffer");
  assert.equal(ringDiag?.severity, "high");

  // 2. Severity-Pinning Deduplicator mode: collapses repeated noise signatures (occurrences++)
  // and pins high-severity root faults against distinct low-severity noise floods.
  const pinnedBuf = createRingBuffer(8, { deduplicate: true, pinHighSeverity: true });
  pinnedBuf.push(
    classifyFetchOutcome({
      url: "/api/fault/500",
      status: 500,
      requestId: "req-pinned-500",
      durationMs: 22,
    })
  );
  pinnedBuf.push(
    classifyCspReport({
      blockedURI: "https://csp-probe.invalid/blocked",
      effectiveDirective: "connect-src",
      disposition: "enforce",
    })
  );

  for (let i = 1; i <= 10; i += 1) {
    const url =
      i <= 5
        ? "https://self-observing-web.test/api/telemetry/keepalive?channel=poll"
        : `https://self-observing-web.test/api/telemetry/beacon/${i}`;
    pinnedBuf.push(
      classifyPerformanceEntry({
        entryType: "resource",
        name: url,
        initiatorType: "fetch",
        duration: 225,
        responseStatus: 200,
      })
    );
  }

  const postFloodPinned = buildFaultBundle({ buffer: pinnedBuf, generatedAt: "2026-12-02T00:00:10.000Z" });
  assert.equal(postFloodPinned.buffer.deduplicated, 4);
  assert.equal(postFloodPinned.buffer.droppedHighSeverity, 0);
  assert.equal(postFloodPinned.health.counts["network-error"], 1);
  assert.equal(postFloodPinned.health.counts["csp-violation"], 1);
  assert.equal(postFloodPinned.health.evictionWarning, null);

  const keepaliveEntry = postFloodPinned.timeline.find(
    (entry) =>
      entry.category === "resource-timing" &&
      String(entry.detail.name).includes("/api/telemetry/keepalive")
  );
  assert.equal(keepaliveEntry?.occurrences, 5);

  // 3. When all slots are pinned high-severity, incoming low-severity noise is dropped without evicting high faults.
  const allHighBuf = createRingBuffer(2, { deduplicate: false, pinHighSeverity: true });
  allHighBuf.push({ category: "network-error", severity: "high", summary: "Err A", detail: { status: 500 } });
  allHighBuf.push({ category: "csp-violation", severity: "high", summary: "Err B", detail: {} });
  allHighBuf.push({ category: "resource-timing", severity: "low", summary: "Noise C", detail: {} });
  assert.equal(allHighBuf.droppedCount, 1);
  assert.equal(allHighBuf.droppedHighSeverityCount, 0);
  assert.deepEqual(
    allHighBuf.toArray().map((e) => e.summary),
    ["Err A", "Err B"]
  );
});

test("classifyPerformanceEntry classifies LoAF, longtask fallback, CLS, and slow resources accurately", () => {
  assert.equal(
    classifyPerformanceEntry({
      entryType: "long-animation-frame",
      duration: 42.5,
      startTime: 100,
    }),
    null
  );

  const loaf = classifyPerformanceEntry({
    entryType: "long-animation-frame",
    duration: 124.8,
    blockingDuration: 74.8,
    startTime: 220.4,
    renderStart: 230.1,
    styleAndLayoutStart: 231.2,
    scripts: [
      {
        invoker: "HTMLButtonElement.onclick",
        invokerType: "event-listener",
        sourceURL: "https://example.test/app.js",
        sourceFunctionName: "triggerLongFrame",
        duration: 120.2,
        executionStart: 221.0,
      },
    ],
  });

  assert.ok(loaf);
  assert.equal(loaf.category, "loaf");
  assert.equal(loaf.severity, "high");
  assert.equal(loaf.detail.durationMs, 124.8);
  assert.equal(loaf.detail.scripts.length, 1);
  assert.equal(loaf.detail.scripts[0].sourceFunctionName, "triggerLongFrame");

  // longtask fallback below threshold -> null; >= 50ms -> loaf
  assert.equal(
    classifyPerformanceEntry({
      entryType: "longtask",
      duration: 49.9,
      startTime: 100,
    }),
    null
  );
  const longTask = classifyPerformanceEntry({
    entryType: "longtask",
    duration: 112.4,
    startTime: 300,
  });
  assert.ok(longTask);
  assert.equal(longTask.category, "loaf");
  assert.equal(longTask.severity, "high");
  assert.equal(longTask.detail.entryType, "longtask");
  assert.equal(longTask.detail.blockingDurationMs, 62.4);

  assert.equal(
    classifyPerformanceEntry({
      entryType: "layout-shift",
      hadRecentInput: true,
      value: 0.25,
    }),
    null
  );

  const cls = classifyPerformanceEntry({
    entryType: "layout-shift",
    hadRecentInput: false,
    value: 0.1423,
    startTime: 850.5,
    sources: [
      {
        node: { nodeName: "DIV", id: "cls-target-card", className: "cls-target-card card" },
        previousRect: { x: 0, y: 100, width: 320, height: 120 },
        currentRect: { x: 0, y: 180, width: 320, height: 120 },
      },
    ],
  });

  assert.ok(cls);
  assert.equal(cls.category, "cls");
  assert.equal(cls.severity, "high");
  assert.equal(cls.detail.value, 0.1423);
  assert.equal(cls.detail.sources[0].node, "div#cls-target-card.cls-target-card.card");

  const slowRes = classifyPerformanceEntry({
    entryType: "resource",
    name: "https://example.test/api/fault/slow",
    initiatorType: "fetch",
    duration: 258.4,
    transferSize: 412,
    responseStatus: 200,
  });
  assert.ok(slowRes);
  assert.equal(slowRes.category, "resource-timing");
  assert.equal(slowRes.detail.durationMs, 258.4);

  // Resource entries with responseStatus >= 400 are suppressed to avoid duplicating fetch network-error.
  assert.equal(
    classifyPerformanceEntry({
      entryType: "resource",
      name: "https://example.test/api/fault/500",
      initiatorType: "fetch",
      duration: 310,
      responseStatus: 500,
    }),
    null
  );
  assert.equal(
    classifyPerformanceEntry({
      entryType: "resource",
      name: "https://example.test/api/missing",
      initiatorType: "fetch",
      duration: 240,
      responseStatus: 404,
    }),
    null
  );
});

test("computeFallbackClsScore combines impact fraction and distance fraction", () => {
  const beforeRect = { left: 20, top: 100, width: 400, height: 150 };
  const afterRect = { left: 20, top: 180, width: 400, height: 150 };
  const viewport = { width: 1000, height: 800 };

  const result = computeFallbackClsScore(beforeRect, afterRect, viewport);
  // Union rect: width 400, height (330 - 100) = 230 -> area 92000 / 800000 = 0.115
  // Distance fraction: 80 / max(1000, 800) = 0.08
  // CLS value: 0.115 * 0.08 = 0.0092
  assert.equal(result.impactFraction, 0.115);
  assert.equal(result.distanceFraction, 0.08);
  assert.equal(result.value, 0.0092);
});

test("classifyFetchOutcome, classifyConsoleError, classifyOpaqueFault, and CSP dedup matching", () => {
  assert.equal(
    classifyFetchOutcome({ url: "/api/health", status: 200, durationMs: 12 }),
    null
  );

  const longSnippet = "x".repeat(450);
  const netErr = classifyFetchOutcome({
    url: "https://self-observing-web.test/api/fault/500",
    method: "get",
    status: 500,
    statusText: "Internal Server Error",
    durationMs: 18.7,
    requestId: "req-123",
    responseBodySnippet: longSnippet,
  });
  assert.ok(netErr);
  assert.equal(netErr.category, "network-error");
  assert.equal(netErr.severity, "high");
  assert.equal(netErr.detail.status, 500);
  assert.equal(netErr.detail.requestId, "req-123");
  assert.equal(netErr.detail.responseBodySnippet.length, 300);

  const longMessage = "m".repeat(220);
  const longStack = "s".repeat(900);
  const consoleErr = classifyConsoleError({
    message: longMessage,
    source: "unhandledrejection",
    stack: longStack,
  });
  assert.ok(consoleErr);
  assert.equal(consoleErr.summary.length, 160);
  assert.equal(consoleErr.detail.stack.length, 600);

  const opaqueErr = classifyOpaqueFault({
    targetUrl: "https://self-observing-web.test/api/fault/opaque-resource",
    frameOrigin: "null",
    crossOriginResponseType: "opaque",
    crossOriginStatus: 0,
    redactedTimingFields: ["responseStart", "transferSize", "responseStatus"],
    parentAccessError: "SecurityError: Blocked a frame with origin",
    sameOriginStatus: 502,
    sameOriginRequestId: "req-opaque-1",
  });
  assert.ok(opaqueErr);
  assert.equal(opaqueErr.category, "network-error");
  assert.equal(opaqueErr.severity, "high");
  assert.equal(opaqueErr.detail.status, 0);
  assert.equal(opaqueErr.detail.opaqueBoundary.sameOriginBaseline.status, 502);

  // Path-scoped CSP target matching prevents origin-wide suppression
  assert.equal(
    normalizeCspDedupTarget("https://example.test/blocked?foo=1"),
    "https://example.test/blocked"
  );
  assert.equal(
    cspTargetMatches(
      "https://example.test/blocked",
      "https://example.test/other",
      "https://self-observing-web.test"
    ),
    false
  );
  assert.equal(
    cspTargetMatches(
      "https://example.test/blocked",
      "https://example.test/blocked?cachebust=2",
      "https://self-observing-web.test"
    ),
    true
  );
  // Pathless cross-origin CSP3 report matches fetches to that blocked cross-origin
  assert.equal(
    cspTargetMatches(
      "https://csp-probe.invalid",
      "https://csp-probe.invalid/blocked-telemetry",
      "https://self-observing-web.test"
    ),
    true
  );
  // Pathless same-origin must NOT suppress arbitrary same-origin API paths
  assert.equal(
    cspTargetMatches(
      "https://self-observing-web.test/",
      "https://self-observing-web.test/api/fault/500",
      "https://self-observing-web.test"
    ),
    false
  );

  // CSP event and ReportingObserver classification
  const cspFromEvent = classifyCspReport({
    blockedURI: "https://csp-probe.invalid/blocked-telemetry",
    effectiveDirective: "connect-src",
    violatedDirective: "connect-src",
    disposition: "enforce",
    originalPolicy: "default-src 'self'; connect-src 'self'",
    sourceFile: "https://self-observing-web.test/app.js",
    lineNumber: 412,
    columnNumber: 11,
  });
  assert.ok(cspFromEvent);
  assert.equal(cspFromEvent.category, "csp-violation");
  assert.equal(cspFromEvent.severity, "high");
  assert.equal(cspFromEvent.detail.source, "securitypolicyviolation");

  const cspFromReporting = classifyCspReport({
    type: "csp-violation",
    url: "https://self-observing-web.test/",
    body: {
      blockedURL: "https://csp-probe.invalid/blocked-telemetry",
      effectiveDirective: "connect-src",
      disposition: "enforce",
      statusCode: 200,
    },
  });
  assert.ok(cspFromReporting);
  assert.equal(cspFromReporting.category, "csp-violation");
  assert.equal(cspFromReporting.detail.source, "reporting-observer");
});

test("buildFaultBundle computes deterministic health score, counts, diagnostic hints, and removeLatest reconciliation", () => {
  const emptyBuffer = createRingBuffer(8);
  const healthyBundle = buildFaultBundle({
    buffer: emptyBuffer,
    url: "https://self-observing-web.test/",
    userAgent: "node-test",
    viewport: { width: 1280, height: 800, devicePixelRatio: 1 },
    featureSupport: { longAnimationFrame: true, layoutShift: true },
    generatedAt: "2026-12-01T20:10:00.000Z",
  });

  assert.equal(healthyBundle.health.score, 100);
  assert.equal(healthyBundle.health.status, "healthy");
  assert.equal(healthyBundle.health.severeFaultCount, 0);
  assert.equal(healthyBundle.diagnostics[0].category, "healthy");

  const buffer = createRingBuffer(3);
  buffer.push(
    classifyPerformanceEntry({
      entryType: "long-animation-frame",
      duration: 125,
      blockingDuration: 75,
      startTime: 100,
    })
  );
  buffer.push(
    classifyPerformanceEntry({
      entryType: "layout-shift",
      hadRecentInput: false,
      value: 0.14,
      startTime: 250,
    })
  );
  buffer.push(
    classifyFetchOutcome({
      url: "/api/fault/500",
      status: 500,
      requestId: "abc-1",
      durationMs: 14,
    })
  );
  buffer.push(
    classifyCspReport({
      blockedURI: "https://csp-probe.invalid/x",
      effectiveDirective: "connect-src",
      disposition: "enforce",
    })
  );

  // Buffer capacity 3 with 4 pushes dropped oldest item (LoAF #1)
  const degradedBundle = buildFaultBundle({
    buffer,
    url: "https://self-observing-web.test/",
    userAgent: "node-test",
    generatedAt: "2026-12-01T20:10:05.000Z",
  });

  assert.equal(degradedBundle.generatedAt, "2026-12-01T20:10:05.000Z");
  assert.equal(degradedBundle.buffer.capacity, 3);
  assert.equal(degradedBundle.buffer.retained, 3);
  assert.equal(degradedBundle.buffer.totalObserved, 4);
  assert.equal(degradedBundle.buffer.dropped, 1);
  assert.equal(degradedBundle.health.droppedHighSeverityCount, 1);

  assert.equal(degradedBundle.health.counts.cls, 1);
  assert.equal(degradedBundle.health.counts["network-error"], 1);
  assert.equal(degradedBundle.health.counts["csp-violation"], 1);
  assert.equal(degradedBundle.health.clsScore, 0.14);
  // Deductions: cls 0.14*150=21, network 500=15, csp=12 -> 100 - 48 = 52 (critical)
  assert.equal(degradedBundle.health.score, 52);
  assert.equal(degradedBundle.health.status, "critical");
  assert.equal(degradedBundle.health.severeFaultCount, 3);

  const clsDiag = degradedBundle.diagnostics.find((d) => d.category === "cls");
  assert.ok(clsDiag);
  assert.match(clsDiag.observation, /unexpected layout shift\(s\) \(!hadRecentInput\)/);
  assert.equal(clsDiag.observation.includes("un-buffered"), false);

  // Verify updateLatest merges reporting observer confirmation in-place
  const updated = buffer.updateLatest(
    (entry) => entry.category === "csp-violation",
    (entry) => ({
      detail: { ...entry.detail, reportingObserverConfirmed: true },
    })
  );
  assert.equal(updated.detail.reportingObserverConfirmed, true);
  assert.equal(buffer.size, 3);

  // Verify removeLatest removes a matching entry cleanly (used for late CSP reconciliation)
  const removed = buffer.removeLatest((entry) => entry.category === "network-error");
  assert.ok(removed);
  assert.equal(removed.category, "network-error");
  assert.equal(buffer.size, 2);
});

test("Worker handles routes, live headers, HEAD /api/fault/slow, opaque probe, and bounded report collector", async () => {
  clearRecentReportBatches();

  const mockEnv = {
    ASSETS: {
      async fetch() {
        return new Response("<!doctype html><html><body>ok</body></html>", {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Frame-Options": "DENY",
          },
        });
      },
    },
  };

  // GET /, HEAD /, and /index.html get live CSP and absolute Reporting-Endpoints
  for (const [method, docPath] of [
    ["GET", "/"],
    ["HEAD", "/"],
    ["GET", "/index.html"],
  ]) {
    const docRes = await handleWorkerRequest(
      new Request(`https://self-observing-web.test${docPath}`, { method }),
      mockEnv
    );
    assert.equal(docRes.status, 200);
    const csp = docRes.headers.get("content-security-policy") || "";
    assert.equal(csp, CONTENT_SECURITY_POLICY);
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /img-src 'self' data:/);
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(
      docRes.headers.get("reporting-endpoints"),
      buildReportingEndpoints("https://self-observing-web.test")
    );
    assert.equal(docRes.headers.get("cache-control"), "no-cache");
    assert.equal(docRes.headers.get("x-frame-options"), null);
  }

  for (const assetPath of [
    "/styles.css",
    "/app.js",
    "/opaque-probe.js",
    "/lib/fault-bundle.js",
    "/lib/syntax-highlight.js",
  ]) {
    const assetRes = await handleWorkerRequest(
      new Request(`https://self-observing-web.test${assetPath}`),
      mockEnv
    );
    assert.equal(assetRes.status, 200);
    assert.equal(assetRes.headers.get("cache-control"), "no-cache");
    assert.equal(assetRes.headers.get("x-frame-options"), null);
    assert.equal(assetRes.headers.get("x-content-type-options"), "nosniff");
  }

  // GET /api/fault/500
  const fault500Res = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/500"),
    mockEnv
  );
  assert.equal(fault500Res.status, 500);
  const fault500Body = await fault500Res.json();
  assert.equal(fault500Body.ok, false);
  assert.equal(fault500Body.fault, "simulated_upstream_500");
  assert.equal(typeof fault500Body.requestId, "string");
  assert.ok(fault500Body.requestId.length > 0);

  // HEAD /api/fault/slow must NOT sleep 250ms
  const headSlowStart = Date.now();
  const headSlowRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/slow", { method: "HEAD" }),
    mockEnv
  );
  const headSlowElapsed = Date.now() - headSlowStart;
  assert.equal(headSlowRes.status, 200);
  assert.equal(headSlowRes.headers.get("timing-allow-origin"), "*");
  assert.equal(await headSlowRes.text(), "");
  assert.ok(headSlowElapsed < 100, `Expected HEAD /api/fault/slow fast path, got ${headSlowElapsed}ms`);

  // GET /api/fault/slow sleeps ~250ms
  const slowStart = Date.now();
  const slowRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/slow"),
    mockEnv
  );
  const slowElapsed = Date.now() - slowStart;
  assert.equal(slowRes.status, 200);
  assert.ok(slowElapsed >= 200, `Expected slow route delay >= 200ms, got ${slowElapsed}ms`);
  const slowBody = await slowRes.json();
  assert.equal(slowBody.ok, true);
  assert.equal(slowBody.delayMs, 250);

  // Cross-origin opaque probe routes
  const opaqueFrameRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/opaque-frame"),
    mockEnv
  );
  assert.equal(opaqueFrameRes.status, 200);
  assert.match(opaqueFrameRes.headers.get("content-type") || "", /text\/html/);
  const opaqueFrameCsp = opaqueFrameRes.headers.get("content-security-policy") || "";
  assert.match(opaqueFrameCsp, /script-src https:\/\/self-observing-web\.test/);
  assert.match(opaqueFrameCsp, /frame-ancestors 'self'/);
  const opaqueFrameHtml = await opaqueFrameRes.text();
  assert.match(opaqueFrameHtml, /src="https:\/\/self-observing-web\.test\/opaque-probe\.js"/);

  const opaqueResourceRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/opaque-resource"),
    mockEnv
  );
  assert.equal(opaqueResourceRes.status, 502);
  assert.equal(opaqueResourceRes.headers.get("timing-allow-origin"), null);
  assert.equal(opaqueResourceRes.headers.get("access-control-allow-origin"), null);
  const opaqueResourceBody = await opaqueResourceRes.json();
  assert.equal(opaqueResourceBody.fault, "cross_origin_opaque_target");
  assert.ok(opaqueResourceBody.requestId);

  // POST /api/report-collector stores and echoes recent batches
  const sampleBatch = [
    {
      type: "csp-violation",
      body: {
        effectiveDirective: "connect-src",
        blockedURL: "https://csp-probe.invalid/blocked-telemetry",
      },
    },
  ];
  const reportRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/report-collector", {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify(sampleBatch),
    }),
    mockEnv
  );
  assert.equal(reportRes.status, 204);
  assert.ok(reportRes.headers.get("x-report-batch-id"));
  assert.equal(reportRes.headers.get("x-report-count"), "1");

  const recentRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/report-collector/recent"),
    mockEnv
  );
  assert.equal(recentRes.status, 200);
  const recentData = await recentRes.json();
  assert.equal(recentData.ok, true);
  assert.equal(recentData.storage, "ephemeral-worker-isolate");
  assert.equal(recentData.count, 1);
  assert.equal(recentData.batches[0].reportCount, 1);
  assert.equal(recentData.batches[0].reports[0].type, "csp-violation");

  // 413 Payload Too Large via declared Content-Length > 64 KiB
  const declaredTooLargeRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/report-collector", {
      method: "POST",
      headers: {
        "Content-Type": "application/reports+json",
        "Content-Length": String(70 * 1024),
      },
      body: "[]",
    }),
    mockEnv
  );
  assert.equal(declaredTooLargeRes.status, 413);

  // 413 Payload Too Large via streamed body > 64 KiB without Content-Length header
  const chunk = new Uint8Array(16 * 1024).fill(65);
  const oversizedStream = new ReadableStream({
    start(controller) {
      for (let i = 0; i < 5; i += 1) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  const streamedTooLargeRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/report-collector", {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: oversizedStream,
      duplex: "half",
    }),
    mockEnv
  );
  assert.equal(streamedTooLargeRes.status, 413);

  // Method not allowed and unknown API path
  const methodRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/fault/500", { method: "POST" }),
    mockEnv
  );
  assert.equal(methodRes.status, 405);

  const notFoundRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/missing"),
    mockEnv
  );
  assert.equal(notFoundRes.status, 404);
});

test("Public HTML, CSS, and app.js enforce diagram, header reflection, terminology, and link invariants", () => {
  const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
  const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
  const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");

  // No <text> inside any <svg> (responsive @container arch-diagram replaces fixed SVG)
  assert.equal(/<svg[\s\S]*?<text\b/i.test(html), false, "index.html must not contain <text> inside <svg>");
  assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
  assert.match(css, /@container\s+arch-diagram\b/);

  // Dark mode + embed mode CSS rules present
  assert.match(css, /color-scheme:\s*light dark/);
  assert.match(css, /#1c1a17/);
  assert.match(css, /:root\[data-embed="1"\]/);

  // Accurate CLS terminology (zero "un-buffered")
  assert.equal(/un-buffered/i.test(html), false);
  assert.equal(/un-buffered/i.test(appJs), false);

  // Live header reflection via HEAD / instead of hardcoded CSP directives in app.js
  assert.match(appJs, /nativeFetch\("\/",\s*\{\s*method:\s*"HEAD"/);
  assert.equal(appJs.includes('frame-ancestors \'self\' https://aifoc.us'), false);

  // Every external <a target="_blank"> has rel="noopener noreferrer"
  const blankLinks = html.match(/<a\b[^>]*\btarget="_blank"[^>]*>/gi) || [];
  assert.ok(blankLinks.length > 0);
  for (const tag of blankLinks) {
    assert.match(tag, /\brel="noopener noreferrer"/i, `Missing rel="noopener noreferrer" on ${tag}`);
  }
});
