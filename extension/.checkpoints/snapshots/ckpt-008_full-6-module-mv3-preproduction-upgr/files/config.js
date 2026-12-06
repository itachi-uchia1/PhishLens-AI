/**
 * PhishLens AI — Single-Source Environment & Endpoint Configuration.
 *
 * DEPLOYMENT CONTRACT:
 * This is the ONLY file inside the extension that needs URL edits when
 * switching between local mock servers and production ML / Backend services.
 */

export const CONFIG = Object.freeze({
  ENVIRONMENT: "development",

  // Change ONLY these URLs for production deployment.
  ML_API_URL: "http://127.0.0.1:8001/predict",
  BACKEND_API_URL: "http://127.0.0.1:8000/api/feedback",

  // Network & cache invariants.
  REQUEST_TIMEOUT_MS: 4500,
  CACHE_TTL_MS: 15000,
  MAX_QR_IMAGE_BYTES: 10 * 1024 * 1024,

  // Risk score thresholds (0-100 inclusive).
  THRESHOLDS: Object.freeze({
    SUSPICIOUS_MIN: 40,
    CRITICAL_MIN: 75,
  }),

  // Automatically score decoded QR URLs against ML_API_URL before alerting.
  QR_SCAN_AUTO_ANALYZE_URL: true,
});

// What we have coded so far: Single-source-of-truth config.js defining ML/Backend endpoints, timeouts, and risk thresholds for dev/prod switching.
