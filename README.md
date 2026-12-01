# Self-Observing Web

A Cloudflare Workers + browser runtime telemetry prototype that records client-side faults into a bounded circular ring buffer and compiles deterministic JSON bug-reproduction bundles for automated debugging.

Motivating essays:
- [please-mind-the-model-gap](https://aifoc.us/please-mind-the-model-gap/)
- [the-browser-is-the-sandbox](https://aifoc.us/the-browser-is-the-sandbox/)

## Components

- `public/lib/fault-bundle.js` (+ `public/lib/fault-bundle.d.ts`): Pure ring buffer (`createRingBuffer(maxSize = 64)`), event classifiers (`classifyPerformanceEntry`, `classifyFetchOutcome`, `classifyCspReport`, `classifyConsoleError`), and deterministic bundle compiler (`buildFaultBundle()`).
- `src/worker.ts`: Edge Worker serving `GET /` with `Content-Security-Policy` (`connect-src 'self'`, `img-src 'self' data:`, `frame-ancestors`, `report-to csp-endpoint`) plus fault endpoints:
  - `GET /api/fault/500` — deterministic HTTP `500` JSON `{ ok: false, fault: "simulated_upstream_500", requestId }`
  - `GET /api/fault/slow` — delayed ~250ms HTTP `200` JSON response for `PerformanceObserver` resource timing
  - `POST /api/report-collector` — bounded-body `application/reports+json` collector returning `204 No Content`
- `public/index.html`, `public/styles.css`, `public/app.js`: Swiss-editorial instrumentation workbench using `PerformanceObserver`, `ReportingObserver`, `securitypolicyviolation`, wrapped `fetch()`, safe intentional fault triggers, live metrics, and an exportable JSON Fault Bundle Inspector.

## Verification

```sh
npm install
npm run types
npm run check
```
