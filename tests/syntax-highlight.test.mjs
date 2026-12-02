import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter", () => {
  it("tokenizes JS + HTML setup snippets losslessly without misreading comparisons", () => {
    const sample = [
      "<!-- 1. Page HTML Setup (public/index.html) -->",
      '<span id="health-badge" class="status-pill status-ok">Health: 100 / 100</span>',
      "// Comparison must stay plain, not become an HTML tag",
      "if (count < maxSize && res.status >= 400) {",
      '  ringBuffer.push({ category: "network-error", severity: "high" });',
      "}",
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"));
    assert.ok(types.has("tag"));
    assert.ok(types.has("attr"));
    assert.ok(types.has("str"));
    assert.ok(types.has("kw"));
    assert.ok(types.has("num"));
    assert.ok(types.has("fn"));

    const maxSizeTok = tokens.find((t) => t.value.includes("maxSize"));
    assert.equal(maxSizeTok?.type, "plain");
  });

  it("tokenizes fault bundle JSON losslessly with health and severity tokens", () => {
    const sample = JSON.stringify(
      {
        schemaVersion: "1.0.0",
        health: { score: 52, status: "critical" },
        baseline: "healthy",
        severity: "high",
        dropped: 0,
        buffered: true,
      },
      null,
      2
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"schemaVersion"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "52"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"critical"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"healthy"'));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "true"));
  });

  it("tokenizes HTTP wire logs and CSP header configurations losslessly", () => {
    const wireSample = [
      "[23:10:01.123] [HTTP] GET /api/fault/500 -> 500 (12.4ms)",
      "[23:10:01.125] [BUFFER #1] network-error (high): HTTP 500 on GET /api/fault/500",
      "[23:10:02.010] [CSP-EVENT] effectiveDirective=connect-src blockedURI=https://csp-probe.invalid/blocked-telemetry",
    ].join("\n");

    assert.equal(detectLanguage(wireSample), "wire");
    const wireTokens = tokenizeCode(wireSample, "wire");
    assert.equal(wireTokens.map((t) => t.value).join(""), wireSample);
    assert.ok(wireTokens.some((t) => t.type === "hdr" && t.value === "[BUFFER #1]"));
    assert.ok(wireTokens.some((t) => t.type === "deny" && t.value === "500"));
    assert.ok(wireTokens.some((t) => t.type === "str" && t.value === "/api/fault/500"));

    const policySample = [
      "# HTTP Response Headers emitted on GET / by src/worker.ts",
      "Content-Security-Policy:",
      "  connect-src 'self';",
      'Reporting-Endpoints: csp-endpoint="/api/report-collector"',
      '- PerformanceObserver("long-animation-frame"): active',
    ].join("\n");

    assert.equal(detectLanguage(policySample), "wire");
    const policyTokens = tokenizeCode(policySample, "wire");
    assert.equal(policyTokens.map((t) => t.value).join(""), policySample);
    assert.ok(policyTokens.some((t) => t.type === "cm" && t.value.startsWith("# HTTP")));
    assert.ok(policyTokens.some((t) => t.type === "hdr" && t.value === "Content-Security-Policy:"));
    assert.ok(policyTokens.some((t) => t.type === "ok" && t.value === "active"));
  });

  it("keeps public client scripts and HTML free of unsafe HTML/script sinks", () => {
    const files = [
      "public/app.js",
      "public/opaque-probe.js",
      "public/lib/fault-bundle.js",
      "public/lib/syntax-highlight.js",
    ];
    const jsSinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b/;
    for (const rel of files) {
      const src = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(jsSinkRe.test(src), false, `${rel} must not contain unsafe sinks`);
    }

    const htmlSrc = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/\bon[a-z]+\s*=/i.test(htmlSrc), false, "index.html must not contain inline on* handlers");
    assert.equal(/\bsrcdoc\s*=/i.test(htmlSrc), false, "index.html must not use srcdoc");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(htmlSrc), false, "index.html must not contain inline <script>");
    assert.equal(/\bstyle\s*=/i.test(htmlSrc), false, "index.html must not contain inline style attributes under style-src 'self'");
  });
});
