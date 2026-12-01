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

export const REPORTING_ENDPOINTS = 'csp-endpoint="/api/report-collector"';

const MAX_REPORT_BODY_BYTES = 64 * 1024;

export interface WorkerEnv {
  ASSETS?: {
    fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  };
}

function jsonResponse(
  data: unknown,
  status: number,
  extraHeaders: Record<string, string> = {}
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(JSON.stringify(data), { status, headers });
}

async function readBoundedBody(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; byteLength: number } | { ok: false; status: number }> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413 };
    }
  }

  if (!request.body) {
    return { ok: true, byteLength: 0 };
  }

  const reader = request.body.getReader();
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
    }
    return { ok: true, byteLength: total };
  } finally {
    reader.releaseLock();
  }
}

async function handleDocumentRequest(
  request: Request,
  env: WorkerEnv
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
  headers.set("Reporting-Endpoints", REPORTING_ENDPOINTS);
  headers.set("Cache-Control", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");

  return new Response(assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}

export async function handleWorkerRequest(
  request: Request,
  env: WorkerEnv
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method.toUpperCase();

  if (pathname === "/" || pathname === "/index.html") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }
    return handleDocumentRequest(request, env);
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
      500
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

  if (pathname === "/api/report-collector") {
    if (method !== "POST") {
      return jsonResponse(
        { ok: false, error: "method_not_allowed" },
        405,
        { Allow: "POST" }
      );
    }
    const bodyCheck = await readBoundedBody(request, MAX_REPORT_BODY_BYTES);
    if (!bodyCheck.ok) {
      return jsonResponse(
        { ok: false, error: "payload_too_large" },
        bodyCheck.status
      );
    }
    return new Response(null, {
      status: 204,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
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
    return jsonResponse({ ok: true, service: "self-observing-web" }, 200);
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
