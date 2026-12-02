export const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  "report-to csp-endpoint",
].join("; ") + ";";

export const REPORTING_ENDPOINT_PATH = "/api/report-collector";

export function buildReportingEndpoints(origin: string): string {
  return `csp-endpoint="${origin}${REPORTING_ENDPOINT_PATH}"`;
}

const MAX_REPORT_BODY_BYTES = 64 * 1024;
const MAX_STORED_REPORT_BATCHES = 20;
const MAX_STORED_REPORTS_PER_BATCH = 20;

export interface StoredReportBatch {
  id: string;
  receivedAt: string;
  contentType: string;
  byteLength: number;
  reportCount: number;
  reports: unknown[];
  rawSnippet: string | null;
}

const recentReportBatches: StoredReportBatch[] = [];

export function clearRecentReportBatches(): void {
  recentReportBatches.length = 0;
}

function recordReportBatch(
  contentType: string,
  byteLength: number,
  bodyText: string
): StoredReportBatch {
  let reports: unknown[] = [];
  let rawSnippet: string | null = null;
  const trimmed = bodyText.trim();

  if (trimmed.length > 0) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        reports = parsed.slice(0, MAX_STORED_REPORTS_PER_BATCH);
      } else if (parsed && typeof parsed === "object") {
        reports = [parsed];
      } else {
        rawSnippet = trimmed.slice(0, 512);
      }
    } catch {
      rawSnippet = trimmed.slice(0, 512);
    }
  }

  const batch: StoredReportBatch = {
    id: crypto.randomUUID(),
    receivedAt: new Date().toISOString(),
    contentType,
    byteLength,
    reportCount: reports.length,
    reports,
    rawSnippet,
  };

  recentReportBatches.push(batch);
  if (recentReportBatches.length > MAX_STORED_REPORT_BATCHES) {
    recentReportBatches.shift();
  }
  return batch;
}

function jsonResponse(
  data: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  headOnly = false
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(headOnly ? null : JSON.stringify(data), { status, headers });
}

async function readBoundedBody(
  request: Request,
  maxBytes: number
): Promise<
  | { ok: true; byteLength: number; text: string }
  | { ok: false; status: number }
> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413 };
    }
  }

  if (!request.body) {
    return { ok: true, byteLength: 0, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const text = new TextDecoder().decode(merged);
    return { ok: true, byteLength: total, text };
  } finally {
    reader.releaseLock();
  }
}

async function handleDocumentRequest(
  request: Request,
  env: Partial<Env>,
  origin: string
): Promise<Response> {
  if (!env?.ASSETS) {
    return jsonResponse(
      { ok: false, error: "assets_binding_unavailable" },
      500
    );
  }

  const assetResponse = await env.ASSETS.fetch(request);
  const headers = new Headers(assetResponse.headers);
  headers.delete("X-Frame-Options");
  headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
  headers.set("Reporting-Endpoints", buildReportingEndpoints(origin));
  headers.set("Cache-Control", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");

  return new Response(request.method.toUpperCase() === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}

function handleOpaqueProbeFrame(origin: string, headOnly: boolean): Response {
  const frameCsp = [
    "default-src 'none'",
    `script-src ${origin}`,
    `connect-src ${origin}`,
    "style-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  ].join("; ") + ";";

  const html = [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    "  <title>Cross-Origin Opaque Telemetry Probe</title>",
    "</head>",
    "<body>",
    `  <script type="module" src="${origin}/opaque-probe.js"></script>`,
    "</body>",
    "</html>",
  ].join("\n");

  return new Response(headOnly ? null : html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": frameCsp,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

export async function handleWorkerRequest(
  request: Request,
  env: Partial<Env>
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname, origin } = url;
  const method = request.method.toUpperCase();
  const isHead = method === "HEAD";

  if (pathname === "/" || pathname === "/index.html") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    return handleDocumentRequest(request, env, origin);
  }

  if (pathname === "/api/fault/500") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    const requestId = crypto.randomUUID();
    return jsonResponse(
      {
        ok: false,
        fault: "simulated_upstream_500",
        requestId,
      },
      500,
      {},
      isHead
    );
  }

  if (pathname === "/api/fault/slow") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    if (isHead) {
      return jsonResponse(null, 200, { "Timing-Allow-Origin": "*" }, true);
    }
    const delayMs = 250;
    await new Promise<void>((resolve) => {
      setTimeout(resolve, delayMs);
    });
    const requestId = crypto.randomUUID();
    return jsonResponse(
      {
        ok: true,
        delayMs,
        requestId,
        observedAt: new Date().toISOString(),
      },
      200,
      { "Timing-Allow-Origin": "*" }
    );
  }

  if (pathname === "/api/fault/opaque-frame") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    return handleOpaqueProbeFrame(origin, isHead);
  }

  if (pathname === "/api/fault/opaque-resource") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    const requestId = crypto.randomUUID();
    // Deliberately omits Timing-Allow-Origin and Access-Control-Allow-Origin so
    // an opaque-origin sandboxed frame receives a redacted opaque response (status=0)
    // and zeroed ResourceTiming sub-phase timestamps while same-origin reads full 502 detail.
    return jsonResponse(
      {
        ok: false,
        fault: "cross_origin_opaque_target",
        requestId,
        observedAt: new Date().toISOString(),
      },
      502,
      { "X-Request-Id": requestId },
      isHead
    );
  }

  if (
    pathname === "/api/report-collector" ||
    pathname === "/api/report-collector/recent"
  ) {
    if (pathname === "/api/report-collector/recent") {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "method_not_allowed" },
          405,
          { Allow: "GET, HEAD" }
        );
      }
      return jsonResponse(
        {
          ok: true,
          storage: "ephemeral-worker-isolate",
          capacity: MAX_STORED_REPORT_BATCHES,
          count: recentReportBatches.length,
          batches: recentReportBatches.slice().reverse(),
        },
        200,
        {},
        isHead
      );
    }

    if (method === "GET" || method === "HEAD") {
      return jsonResponse(
        {
          ok: true,
          storage: "ephemeral-worker-isolate",
          capacity: MAX_STORED_REPORT_BATCHES,
          count: recentReportBatches.length,
          batches: recentReportBatches.slice().reverse(),
        },
        200,
        {},
        isHead
      );
    }

    if (method !== "POST") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD, POST" }
      );
    }

    const bodyCheck = await readBoundedBody(request, MAX_REPORT_BODY_BYTES);
    if (!bodyCheck.ok) {
      return jsonResponse(
        { ok: false, error: "payload_too_large" },
        bodyCheck.status
      );
    }

    const batch = recordReportBatch(
      request.headers.get("content-type") || "application/octet-stream",
      bodyCheck.byteLength,
      bodyCheck.text
    );

    return new Response(null, {
      status: 204,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Report-Batch-Id": batch.id,
        "X-Report-Count": String(batch.reportCount),
      },
    });
  }

  if (pathname === "/api/health") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    return jsonResponse({ ok: true, service: "self-observing-web" }, 200, {}, isHead);
  }

  if (pathname.startsWith("/api/")) {
    return jsonResponse({ ok: false, error: "not_found", path: pathname }, 404);
  }

  if (env?.ASSETS) {
    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);
    headers.delete("X-Frame-Options");
    headers.set("X-Content-Type-Options", "nosniff");
    if (
      pathname === "/styles.css" ||
      pathname === "/app.js" ||
      pathname === "/opaque-probe.js" ||
      pathname.startsWith("/lib/")
    ) {
      headers.set("Cache-Control", "no-cache");
    }
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  }

  return jsonResponse({ ok: false, error: "not_found", path: pathname }, 404);
}

const worker: ExportedHandler<Env> = {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleWorkerRequest(request, env);
  },
};

export default worker;
