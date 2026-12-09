/**
 * PhishLens AI — Single-Source Environment & Endpoint Configuration.
 *
 * DEPLOYMENT CONTRACT:
 * This is the ONLY file inside the extension that needs URL edits when
 * switching between local mock servers and production ML / Backend services.
 */

export const CONFIG = Object.freeze({
  ENVIRONMENT: "development",

  // Central PhishLens Integration Gateway configuration (non-secret defaults only).
  GATEWAY_BASE_URL: "http://127.0.0.1:8000",
  LOOPBACK_HOSTS: Object.freeze(["127.0.0.1", "localhost", "[::1]"]),
  INTEGRATION_API_VERSION: "1.0",
  CLIENT_ID: "phishlens-chrome-extension",
  SOURCE_CHANNEL: "browser_extension",
  ENDPOINTS: Object.freeze({
    SCANS: "/api/v1/integrations/scans",
    SCAN_STATUS_PREFIX: "/api/v1/integrations/scans/",
    FEEDBACK: "/api/v1/integrations/feedback",
    HEALTH: "/api/v1/integrations/health",
    CAPABILITIES: "/api/v1/integrations/capabilities",
  }),

  // Network, payload, & cache invariants.
  // Scan timeout (25s) exceeds default backend orchestration max (11.5s threat-intel + 9.5s LLM = 21s).
  REQUEST_TIMEOUT_MS: 25000,
  HEALTH_CHECK_TIMEOUT_MS: 4500,
  CACHE_TTL_MS: 15000,
  MAX_QR_IMAGE_BYTES: 10 * 1024 * 1024,
  MAX_REQUEST_BYTES: 550000,
  MAX_URL_LENGTH: 2048,
  MAX_TEXT_EXCERPT_LENGTH: 4000,
  MAX_HTML_EXCERPT_LENGTH: 4000,
  MAX_FORMS: 32,
  MAX_QR_PAYLOADS: 8,

  // Risk score thresholds (0-100 inclusive).
  THRESHOLDS: Object.freeze({
    SUSPICIOUS_MIN: 40,
    CRITICAL_MIN: 75,
  }),

  // Automatically analyze decoded QR URLs through the central gateway before alerting.
  QR_SCAN_AUTO_ANALYZE_URL: true,
});

// What we have coded so far: Single-source-of-truth config.js defining Central Gateway endpoints, payload bounds, timeouts, and risk thresholds without secrets.
