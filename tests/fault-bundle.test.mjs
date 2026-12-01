import assert from "node:assert/strict";
import test from "node:test";

import {
  buildFaultBundle,
  classifyConsoleError,
  classifyCspReport,
  classifyFetchOutcome,
  classifyPerformanceEntry,
  createRingBuffer,
} from "../public/lib/fault-bundle.js";
import {
  CONTENT_SECURITY_POLICY,
  handleWorkerRequest,
} from "../src/worker.ts";

test("createRingBuffer enforces bounded capacity and O(1) chronological wrap-around", () => {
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
  assert.deepEqual(buffer.toArray(), []);
});

test("classifyPerformanceEntry classifies LoAF, CLS, and slow resources accurately", () => {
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
});

test("classifyFetchOutcome and classifyCspReport capture HTTP and CSP violations", () => {
  assert.equal(
    classifyFetchOutcome({ url: "/api/health", status: 200, durationMs: 12 }),
    null
  );

  const netErr = classifyFetchOutcome({
    url: "https://self-observing-web.test/api/fault/500",
    method: "get",
    status: 500,
    statusText: "Internal Server Error",
    durationMs: 18.7,
    requestId: "req-123",
    responseBodySnippet: '{"ok":false,"fault":"simulated_upstream_500"}',
  });
  assert.ok(netErr);
  assert.equal(netErr.category, "network-error");
  assert.equal(netErr.severity, "high");
  assert.equal(netErr.detail.status, 500);
  assert.equal(netErr.detail.requestId, "req-123");

  const thrownErr = classifyFetchOutcome({
    url: "/api/fault/500",
    method: "POST",
    error: new Error("Network disconnected"),
  });
  assert.ok(thrownErr);
  assert.equal(thrownErr.category, "network-error");
  assert.equal(thrownErr.detail.error, "Network disconnected");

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

test("buildFaultBundle computes deterministic health score, counts, and diagnostic hints", () => {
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
  // Also ensure console error classification works
  const consoleEvt = classifyConsoleError({ message: "Simulated console fault" });
  assert.equal(consoleEvt.category, "console-error");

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

  assert.equal(degradedBundle.health.counts.cls, 1);
  assert.equal(degradedBundle.health.counts["network-error"], 1);
  assert.equal(degradedBundle.health.counts["csp-violation"], 1);
  assert.equal(degradedBundle.health.clsScore, 0.14);
  // Deductions: cls 0.14*150=21, network 500=15, csp=12 -> 100 - 48 = 52 (critical)
  assert.equal(degradedBundle.health.score, 52);
  assert.equal(degradedBundle.health.status, "critical");
  assert.equal(degradedBundle.health.severeFaultCount, 3);

  const diagCategories = degradedBundle.diagnostics.map((d) => d.category);
  assert.ok(diagCategories.includes("network-error"));
  assert.ok(diagCategories.includes("csp-violation"));
  assert.ok(diagCategories.includes("cls"));
  assert.ok(diagCategories.includes("ring-buffer"));

  // Verify updateLatest merges reporting observer confirmation in-place
  const updated = buffer.updateLatest(
    (entry) => entry.category === "csp-violation",
    (entry) => ({
      detail: { ...entry.detail, reportingObserverConfirmed: true },
    })
  );
  assert.equal(updated.detail.reportingObserverConfirmed, true);
  assert.equal(buffer.size, 3);
});

test("Worker handles GET /, GET /api/fault/500, GET /api/fault/slow, and POST /api/report-collector", async () => {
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

  // GET / and /index.html both get CSP, Reporting-Endpoints, no-cache, and no X-Frame-Options
  for (const docPath of ["/", "/index.html"]) {
    const docRes = await handleWorkerRequest(
      new Request(`https://self-observing-web.test${docPath}`),
      mockEnv
    );
    assert.equal(docRes.status, 200);
    const csp = docRes.headers.get("content-security-policy") || "";
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /img-src 'self' data:/);
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(
      docRes.headers.get("reporting-endpoints"),
      'csp-endpoint="/api/report-collector"'
    );
    assert.equal(docRes.headers.get("cache-control"), "no-cache");
    assert.equal(docRes.headers.get("x-frame-options"), null);
  }

  for (const assetPath of [
    "/styles.css",
    "/app.js",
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

  // GET /api/fault/slow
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

  // POST /api/report-collector
  const reportRes = await handleWorkerRequest(
    new Request("https://self-observing-web.test/api/report-collector", {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify([{ type: "csp-violation", body: { effectiveDirective: "connect-src" } }]),
    }),
    mockEnv
  );
  assert.equal(reportRes.status, 204);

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
