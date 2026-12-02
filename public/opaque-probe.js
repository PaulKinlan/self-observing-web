// Runs inside <iframe sandbox="allow-scripts" src="/api/fault/opaque-frame"> (opaque origin "null").
// Measures real cross-origin Fetch and ResourceTiming redaction without Timing-Allow-Origin.

async function runOpaqueProbe() {
  const scriptSrc = document.currentScript instanceof HTMLScriptElement
    ? document.currentScript.src
    : import.meta.url;
  const hostOrigin = new URL(scriptSrc).origin;
  const targetUrl = `${hostOrigin}/api/fault/opaque-resource`;

  /** @type {string | null} */
  let parentAccessError = null;
  try {
    void window.parent.document.title;
  } catch (err) {
    parentAccessError = err instanceof Error
      ? `${err.name}: ${err.message}`
      : String(err);
  }

  let responseType = "unknown";
  let responseStatus = -1;
  let responseStatusText = "";
  let visibleHeaderCount = 0;
  let bodyLength = 0;
  /** @type {string | null} */
  let fetchError = null;

  const startedAt = performance.now();
  try {
    const response = await fetch(targetUrl, {
      mode: "no-cors",
      cache: "no-store",
    });
    responseType = response.type;
    responseStatus = response.status;
    responseStatusText = response.statusText;
    visibleHeaderCount = Array.from(response.headers.keys()).length;
    const text = await response.text();
    bodyLength = text.length;
  } catch (err) {
    fetchError = err instanceof Error ? err.message : String(err);
  }
  const durationMs = Math.round((performance.now() - startedAt) * 100) / 100;

  // Give ResourceTiming buffer a brief tick to finalize the entry.
  await new Promise((resolve) => setTimeout(resolve, 25));

  const entries = performance.getEntriesByType("resource");
  let matchedEntry = null;
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (entries[i].name === targetUrl) {
      matchedEntry = /** @type {PerformanceResourceTiming} */ (entries[i]);
      break;
    }
  }

  const timingSnapshot = matchedEntry
    ? {
        durationMs: Math.round(matchedEntry.duration * 100) / 100,
        domainLookupStart: matchedEntry.domainLookupStart,
        connectStart: matchedEntry.connectStart,
        requestStart: matchedEntry.requestStart,
        responseStart: matchedEntry.responseStart,
        transferSize: matchedEntry.transferSize,
        encodedBodySize: matchedEntry.encodedBodySize,
        decodedBodySize: matchedEntry.decodedBodySize,
        responseStatus:
          "responseStatus" in matchedEntry && typeof matchedEntry.responseStatus === "number"
            ? matchedEntry.responseStatus
            : 0,
      }
    : null;

  const redactedTimingFields = timingSnapshot
    ? Object.entries(timingSnapshot)
        .filter(([key, value]) => key !== "durationMs" && value === 0)
        .map(([key]) => key)
    : [];

  window.parent.postMessage(
    {
      type: "self-observing-web:opaque-probe-result",
      frameOrigin: window.origin,
      targetUrl,
      durationMs,
      responseType,
      responseStatus,
      responseStatusText,
      visibleHeaderCount,
      bodyLength,
      fetchError,
      parentAccessError,
      timingSnapshot,
      redactedTimingFields,
    },
    "*"
  );
}

void runOpaqueProbe();
