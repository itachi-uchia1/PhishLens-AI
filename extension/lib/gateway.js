/**
 * Central PhishLens Gateway client for Chrome MV3 extension.
 * Enforces versioned v1 schemas, fail-closed status mapping, request size caps,
 * secret redaction, and strict Policy Guard authority without embedded credentials.
 */

import { CONFIG } from "../config.js";
import {
  BACKEND_STATES,
  RISK_LEVELS,
  VERDICT_LEVELS,
  clampScore,
  extractDomain,
  parseUpiPayload,
  resolveRiskLevel,
} from "./analyzer.js";

const VALID_POLICY_DECISIONS = new Set(["ALLOW", "WARN", "BLOCK"]);
const FEEDBACK_CATEGORY_MAP = Object.freeze({
  override: "user_override",
  confirm_scam: "threat_confirmation",
  false_alarm: "false_positive",
});

/**
 * Generate a bounded unique identifier suitable for `request_id` and `idempotency_key`.
 *
 * @param {string} [prefix]
 * @returns {string}
 */
export function createGatewayId(prefix = "ext") {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return `${prefix}-${globalThis.crypto.randomUUID()}`.slice(0, 128);
  }
  const rand = Math.random().toString(16).slice(2, 14);
  return `${prefix}-${Date.now().toString(36)}-${rand}`.slice(0, 128);
}

/**
 * Redact bearer tokens, session credentials, and URL secrets from logs or UI messages.
 *
 * @param {unknown} rawMessage
 * @param {string[]} [secrets]
 * @returns {string}
 */
export function redactSecretMaterial(rawMessage, secrets = []) {
  let msg = typeof rawMessage === "string" ? rawMessage : String(rawMessage || "Unknown error.");
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.trim().length >= 4) {
      msg = msg.split(secret.trim()).join("[REDACTED]");
    }
  }
  msg = msg.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
  msg = msg.replace(
    /([?&](?:token|api_key|apikey|key|secret|auth|authorization)=)[^&\s]+/gi,
    "$1[REDACTED]"
  );
  msg = msg.replace(/(Authorization["']?\s*[:=]\s*["']?)[^\s"',}]+/gi, "$1[REDACTED]");
  return msg.slice(0, 300);
}

/**
 * Validate and normalize the gateway base URL (`https://...` or loopback `http://`).
 *
 * @param {unknown} rawBaseUrl
 * @param {string} [fallbackBaseUrl]
 * @returns {{ valid: boolean, baseUrl: string, error: string }}
 */
export function normalizeGatewayBaseUrl(rawBaseUrl, fallbackBaseUrl = CONFIG.GATEWAY_BASE_URL) {
  const candidate =
    typeof rawBaseUrl === "string" && rawBaseUrl.trim() ? rawBaseUrl.trim() : fallbackBaseUrl;
  try {
    const parsed = new URL(candidate);
    const protocol = parsed.protocol.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    if (parsed.username || parsed.password) {
      return { valid: false, baseUrl: "", error: "Gateway URL must not contain credentials." };
    }
    if (parsed.search || parsed.hash) {
      return { valid: false, baseUrl: "", error: "Gateway URL must not contain query or hash fragments." };
    }
    const isLoopback = Array.isArray(CONFIG.LOOPBACK_HOSTS) && CONFIG.LOOPBACK_HOSTS.includes(host);
    if (protocol !== "https:" && !(protocol === "http:" && isLoopback)) {
      return {
        valid: false,
        baseUrl: "",
        error: "Gateway URL must use https:// or a loopback host over http://.",
      };
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    if (cleanPath && cleanPath !== "") {
      return {
        valid: false,
        baseUrl: "",
        error: "Gateway base URL must be an origin without extra path segments.",
      };
    }
    return { valid: true, baseUrl: parsed.origin, error: "" };
  } catch {
    return { valid: false, baseUrl: "", error: "Invalid gateway base URL syntax." };
  }
}

/**
 * Normalize bounded client identifier matching backend `INTEGRATION_CLIENT_ID` contract.
 *
 * @param {unknown} rawClientId
 * @param {string} [fallbackClientId]
 * @returns {string}
 */
export function normalizeClientId(rawClientId, fallbackClientId = CONFIG.CLIENT_ID) {
  const val = typeof rawClientId === "string" ? rawClientId.trim() : "";
  return (val || fallbackClientId).slice(0, 64);
}

/**
 * Truncate strings cleanly within backend limits.
 *
 * @param {unknown} value
 * @param {number} maxLen
 * @returns {string|null}
 */
function boundedOptionalString(value, maxLen) {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  return trimmed.slice(0, maxLen);
}

/**
 * Build bounded `BrowserExtensionFormSignal[]` matching `extra="forbid"` backend contract.
 *
 * @param {unknown} rawForms
 * @param {number} [maxForms]
 * @returns {Array<object>}
 */
function buildBoundedForms(rawForms, maxForms = CONFIG.MAX_FORMS) {
  if (!Array.isArray(rawForms)) {
    return [];
  }
  return rawForms.slice(0, maxForms).map((f) => {
    const src = f && typeof f === "object" ? f : {};
    const methodRaw = typeof src.method === "string" ? src.method.trim().toUpperCase() : "UNKNOWN";
    const method = methodRaw === "GET" || methodRaw === "POST" ? methodRaw : "UNKNOWN";
    const sensitive = Array.isArray(src.sensitive_fields)
      ? src.sensitive_fields.map((s) => String(s).toLowerCase())
      : [];
    return {
      action_domain: boundedOptionalString(src.action_domain, 255),
      method,
      cross_origin: Boolean(src.cross_origin),
      has_password: Boolean(src.has_password || sensitive.includes("password")),
      has_pin: Boolean(src.has_pin || sensitive.includes("pin") || sensitive.includes("otp")),
      has_upi: Boolean(src.has_upi || sensitive.includes("upi")),
    };
  });
}

/**
 * Build bounded `BrowserExtensionQrSignal[]` matching `extra="forbid"` backend contract.
 *
 * @param {unknown} rawQrPayloads
 * @param {string} pageUrl
 * @param {number} [maxQr]
 * @returns {Array<object>}
 */
function buildBoundedQrSignals(rawQrPayloads, pageUrl, maxQr = CONFIG.MAX_QR_PAYLOADS) {
  if (!Array.isArray(rawQrPayloads)) {
    return [];
  }
  return rawQrPayloads.slice(0, maxQr).map((item) => {
    if (item && typeof item === "object" && typeof item.is_url === "boolean" && "scheme" in item) {
      return {
        is_url: Boolean(item.is_url),
        scheme: String(item.scheme || "").slice(0, 32),
        decoded_url: boundedOptionalString(item.decoded_url, CONFIG.MAX_URL_LENGTH),
        is_upi: Boolean(item.is_upi),
        upi_amount:
          Number.isFinite(Number(item.upi_amount)) && Number(item.upi_amount) >= 0
            ? Math.min(Number(item.upi_amount), 10_000_000)
            : null,
        payee_domain_match:
          typeof item.payee_domain_match === "boolean" ? item.payee_domain_match : null,
      };
    }

    const decoded =
      typeof item === "string"
        ? item.trim()
        : item && typeof item === "object" && typeof item.content === "string"
          ? item.content.trim()
          : "";
    let isUrl = false;
    let scheme = "";
    try {
      const parsed = new URL(decoded);
      scheme = parsed.protocol.replace(/:$/, "").toLowerCase().slice(0, 32);
      isUrl = scheme === "http" || scheme === "https";
    } catch {
      scheme = "";
    }
    const upi = parseUpiPayload(decoded, pageUrl);
    return {
      is_url: isUrl,
      scheme,
      decoded_url: isUrl ? decoded.slice(0, CONFIG.MAX_URL_LENGTH) : null,
      is_upi: Boolean(upi.is_upi),
      upi_amount:
        upi.is_upi && Number.isFinite(Number(upi.amount)) && Number(upi.amount) >= 0
          ? Math.min(Number(upi.amount), 10_000_000)
          : null,
      payee_domain_match:
        upi.is_upi && typeof upi.payee_domain_match === "number"
          ? upi.payee_domain_match === 1
          : null,
    };
  });
}

/**
 * Build a schema-strict `IntegrationScanRequest` envelope for `CONFIG.ENDPOINTS.SCANS`.
 * Client advisory fields are informational only and never grant ALLOW authority.
 *
 * @param {object} payload
 * @param {{ clientId?: string, scanType?: string, requestId?: string, eventId?: string, idempotencyKey?: string, correlationId?: string, requireLlm?: boolean, apiVersion?: string, maxRequestBytes?: number }} [options]
 * @returns {{ envelope: object, byteLength: number }}
 */
export function buildGatewayScanRequest(payload, options = {}) {
  const src = payload && typeof payload === "object" ? payload : {};
  const rawUrl = typeof src.url === "string" ? src.url.trim() : "";
  if (!rawUrl) {
    throw new Error("Scan target URL is required for central gateway submission.");
  }

  const clientId = normalizeClientId(options.clientId);
  const requestId = boundedOptionalString(options.requestId || src.request_id, 128) || createGatewayId("req");
  const eventId = boundedOptionalString(options.eventId, 128) || requestId;
  const idempotencyKey = boundedOptionalString(options.idempotencyKey, 128) || requestId;
  const correlationId = boundedOptionalString(options.correlationId, 128) || createGatewayId("corr");

  const scanTypeRaw = typeof options.scanType === "string" ? options.scanType : "page";
  const scanType = ["url", "page", "html", "text", "qr_code"].includes(scanTypeRaw)
    ? scanTypeRaw
    : "page";

  const htmlExcerpt = boundedOptionalString(src.html_excerpt, CONFIG.MAX_HTML_EXCERPT_LENGTH);
  const textExcerpt = boundedOptionalString(
    src.text_excerpt ?? src.dom_signals?.text_sample,
    CONFIG.MAX_TEXT_EXCERPT_LENGTH
  );
  const pageTitle = boundedOptionalString(src.title ?? src.page_title, 512);
  const redirectCountRaw = Number(src.redirect_count ?? 0);
  const redirectCount = Number.isFinite(redirectCountRaw)
    ? Math.max(0, Math.min(50, Math.floor(redirectCountRaw)))
    : 0;

  const inputType =
    src.input_type === "html" && htmlExcerpt
      ? "html"
      : src.input_type === "text" && textExcerpt
        ? "text"
        : "url";

  const advisoryScoreRaw = src.client_advisory_score;
  const advisoryScore =
    advisoryScoreRaw !== null &&
    advisoryScoreRaw !== undefined &&
    advisoryScoreRaw !== "" &&
    Number.isFinite(Number(advisoryScoreRaw))
      ? clampScore(advisoryScoreRaw)
      : null;

  const browserPayload = {
    url: rawUrl.slice(0, CONFIG.MAX_URL_LENGTH),
    input_type: inputType,
    html_excerpt: htmlExcerpt,
    text_excerpt: textExcerpt,
    page_title: pageTitle,
    redirect_count: redirectCount,
    forms: buildBoundedForms(src.forms_extracted ?? src.forms),
    qr_payloads: buildBoundedQrSignals(src.qr_payloads ?? src.qrCandidates, rawUrl),
    client_advisory_verdict: boundedOptionalString(src.client_advisory_verdict, 32),
    client_advisory_score: advisoryScore,
  };

  const envelope = {
    api_version: boundedOptionalString(options.apiVersion, 16) || CONFIG.INTEGRATION_API_VERSION,
    client_id: clientId,
    request_id: requestId,
    event_id: eventId,
    idempotency_key: idempotencyKey,
    correlation_id: correlationId,
    source_channel: CONFIG.SOURCE_CHANNEL,
    scan_type: scanType,
    timestamp: new Date().toISOString(),
    require_llm: Boolean(options.requireLlm),
    browser_payload: browserPayload,
  };

  const maxBytes = Number(options.maxRequestBytes || CONFIG.MAX_REQUEST_BYTES);
  let encoded = JSON.stringify(envelope);
  if (encoded.length > maxBytes && envelope.browser_payload.html_excerpt) {
    envelope.browser_payload.html_excerpt = envelope.browser_payload.html_excerpt.slice(0, 1024);
    encoded = JSON.stringify(envelope);
  }
  if (encoded.length > maxBytes && envelope.browser_payload.text_excerpt) {
    envelope.browser_payload.text_excerpt = envelope.browser_payload.text_excerpt.slice(0, 1024);
    encoded = JSON.stringify(envelope);
  }
  if (encoded.length > maxBytes) {
    throw new Error("Integration scan request exceeds maximum byte size limit.");
  }

  return { envelope, byteLength: encoded.length };
}

/**
 * Build a schema-strict `IntegrationFeedbackRequest` envelope for `CONFIG.ENDPOINTS.FEEDBACK`.
 *
 * @param {object} feedbackInput
 * @param {{ clientId?: string, apiVersion?: string }} [options]
 * @returns {object}
 */
export function buildGatewayFeedbackRequest(feedbackInput, options = {}) {
  const src = feedbackInput && typeof feedbackInput === "object" ? feedbackInput : {};
  const userAction = typeof src.user_action === "string" ? src.user_action.trim() : "";
  if (!["override", "confirm_scam", "false_alarm", "analyst_note"].includes(userAction)) {
    throw new Error("Unsupported feedback user_action.");
  }
  const requestId = boundedOptionalString(src.request_id, 128) || createGatewayId("fb");
  const eventId = boundedOptionalString(src.event_id, 128) || requestId;
  const idempotencyKey = boundedOptionalString(src.idempotency_key, 128) || eventId;
  const rawScanId = Number(src.scan_id);
  const scanId = Number.isInteger(rawScanId) && rawScanId >= 1 ? rawScanId : null;
  const rawScore = src.client_reported_score ?? src.risk_score;
  const reportedScore =
    rawScore !== null && rawScore !== undefined && rawScore !== "" && Number.isFinite(Number(rawScore))
      ? clampScore(rawScore)
      : null;

  return {
    api_version: boundedOptionalString(options.apiVersion, 16) || CONFIG.INTEGRATION_API_VERSION,
    client_id: normalizeClientId(options.clientId),
    request_id: requestId,
    event_id: eventId,
    idempotency_key: idempotencyKey,
    correlation_id: boundedOptionalString(src.correlation_id, 128) || createGatewayId("corr"),
    source_channel: CONFIG.SOURCE_CHANNEL,
    scan_id: scanId,
    user_action: userAction,
    feedback_category: FEEDBACK_CATEGORY_MAP[userAction] || "telemetry",
    notes: boundedOptionalString(src.notes, 500),
    target_url: boundedOptionalString(src.target_url ?? src.url, CONFIG.MAX_URL_LENGTH),
    client_reported_verdict: boundedOptionalString(src.client_reported_verdict ?? src.verdict, 32),
    client_reported_score: reportedScore,
    timestamp: new Date().toISOString(),
  };
}

/**
 * Construct an explicit fail-closed assessment when the backend is unauthenticated,
 * unreachable, errored, or returned invalid/incomplete data. NEVER returns `"safe"`.
 *
 * @param {"UNAVAILABLE"|"AUTHENTICATION_REQUIRED"|"INVALID_RESPONSE"} backendState
 * @param {string} targetUrl
 * @param {string} summary
 * @param {{ httpStatus?: number|null, errorCode?: string|null, incomplete?: boolean }} [meta]
 * @returns {object}
 */
export function buildFailClosedAssessment(backendState, targetUrl, summary, meta = {}) {
  const resolvedState =
    backendState === BACKEND_STATES.AUTHENTICATION_REQUIRED ||
    backendState === BACKEND_STATES.INVALID_RESPONSE
      ? backendState
      : BACKEND_STATES.UNAVAILABLE;

  const cleanSummary = redactSecretMaterial(
    summary ||
      (resolvedState === BACKEND_STATES.AUTHENTICATION_REQUIRED
        ? "Gateway session authentication is missing or rejected. Open Gateway settings to configure a session token."
        : resolvedState === BACKEND_STATES.INVALID_RESPONSE
          ? "Gateway returned an invalid or non-authoritative response. Page remains unverified."
          : "Central PhishLens backend is unavailable. Page safety could not be verified.")
  );

  return {
    ok: false,
    authoritative: false,
    scan_id: null,
    final_decision: null,
    backend_state: resolvedState,
    analysis_status: "incomplete",
    incomplete_analysis: true,
    url: targetUrl,
    domain: extractDomain(targetUrl),
    risk_score: null,
    risk_level: RISK_LEVELS.UNKNOWN,
    verdict: VERDICT_LEVELS.UNVERIFIED,
    flags: [
      {
        id: resolvedState.toLowerCase(),
        severity: "suspicious",
        title:
          resolvedState === BACKEND_STATES.AUTHENTICATION_REQUIRED
            ? "Authentication Required"
            : resolvedState === BACKEND_STATES.INVALID_RESPONSE
              ? "Invalid Gateway Response"
              : "Backend Scan Unavailable",
        detail: cleanSummary,
        points: 0,
      },
    ],
    reasons: [cleanSummary],
    summary: cleanSummary,
    error_code: meta.errorCode ? String(meta.errorCode).slice(0, 64) : resolvedState.toLowerCase(),
    http_status: Number.isInteger(meta.httpStatus) ? meta.httpStatus : null,
    model_version: "unverified-fail-closed",
    source: "gateway",
    ml_status: "unavailable",
    analyzed_at: new Date().toISOString(),
  };
}

/**
 * Strictly validate an `IntegrationScanResponse` from the central gateway and translate
 * `ALLOW` -> `safe`, `WARN` -> `suspicious`, `BLOCK` -> `critical`.
 * Rejects missing required fields or malformed values into `INVALID_RESPONSE`.
 *
 * @param {unknown} rawResponse
 * @param {string} targetUrl
 * @param {object} [contextMeta]
 * @returns {object}
 */
export function mapGatewayResponseToAssessment(rawResponse, targetUrl, contextMeta = {}) {
  if (!rawResponse || typeof rawResponse !== "object" || Array.isArray(rawResponse)) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response must be a JSON object."
    );
  }

  const decision = rawResponse.final_decision;
  const scanId = rawResponse.scan_id;
  const scoreRaw = rawResponse.risk_score;
  const analysisStatus = rawResponse.analysis_status;
  const explanation = rawResponse.decision_explanation;
  const reasonsRaw = rawResponse.reasons;

  if (!VALID_POLICY_DECISIONS.has(decision)) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response contained an unrecognized Policy Guard decision."
    );
  }
  if (!Number.isInteger(scanId) || scanId < 1) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response did not include a valid positive scan_id."
    );
  }
  if (
    typeof scoreRaw !== "number" ||
    !Number.isFinite(scoreRaw) ||
    scoreRaw < 0 ||
    scoreRaw > 100
  ) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response contained an invalid numeric risk_score."
    );
  }
  if (typeof analysisStatus !== "string" || !analysisStatus.trim()) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response missing analysis_status."
    );
  }
  if (!Array.isArray(reasonsRaw) || reasonsRaw.length === 0) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response missing authoritative Policy Guard reasons."
    );
  }
  if (typeof explanation !== "string" || !explanation.trim()) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response missing decision_explanation."
    );
  }

  const verdict =
    decision === "BLOCK"
      ? VERDICT_LEVELS.CRITICAL
      : decision === "WARN"
        ? VERDICT_LEVELS.SUSPICIOUS
        : VERDICT_LEVELS.SAFE;
  const riskScore = clampScore(scoreRaw);
  const riskLevel = resolveRiskLevel(verdict);
  const normalizedReasons = reasonsRaw
    .map((item) => {
      if (item && typeof item === "object") {
        return {
          code: String(item.code || "policy_reason"),
          message: String(item.message || item.code || "Policy Guard rule"),
          severity: String(item.severity || "info"),
        };
      }
      return null;
    })
    .filter(Boolean);

  if (normalizedReasons.length === 0) {
    return buildFailClosedAssessment(
      BACKEND_STATES.INVALID_RESPONSE,
      targetUrl,
      "Gateway response contained malformed Policy Guard reason entries."
    );
  }

  const flags = normalizedReasons.map((reason, idx) => ({
    id: reason.code || `policy_${idx}`,
    severity:
      reason.severity === "high" || reason.severity === "critical" || decision === "BLOCK"
        ? "critical"
        : decision === "WARN" || reason.severity === "medium" || reason.severity === "warning"
          ? "suspicious"
          : "info",
    title: reason.code,
    detail: reason.message,
    points: 0,
  }));

  const mlSummary =
    rawResponse.ml_summary && typeof rawResponse.ml_summary === "object"
      ? rawResponse.ml_summary
      : {};
  const threatIntelSummary =
    rawResponse.threat_intel_summary && typeof rawResponse.threat_intel_summary === "object"
      ? rawResponse.threat_intel_summary
      : {};

  return {
    ok: true,
    authoritative: true,
    api_version: String(rawResponse.api_version || CONFIG.INTEGRATION_API_VERSION),
    scan_id: scanId,
    request_id: String(rawResponse.request_id || ""),
    idempotency_key: rawResponse.idempotency_key ? String(rawResponse.idempotency_key) : null,
    idempotent_replay: Boolean(rawResponse.idempotent_replay),
    final_decision: decision,
    backend_state:
      decision === "BLOCK"
        ? BACKEND_STATES.BLOCK
        : decision === "WARN"
          ? BACKEND_STATES.WARN
          : BACKEND_STATES.SAFE,
    analysis_status: analysisStatus.trim(),
    incomplete_analysis: Boolean(rawResponse.incomplete_analysis),
    trusted_domain_matched: Boolean(rawResponse.trusted_domain_matched),
    confirmed_threat_hit: Boolean(rawResponse.confirmed_threat_hit),
    normalized_target: rawResponse.normalized_target || null,
    adapter_status: String(rawResponse.adapter_status || "operational"),
    warnings: Array.isArray(rawResponse.warnings) ? rawResponse.warnings.map(String) : [],
    client_observation_ignored_for_authority: rawResponse.client_observation_ignored_for_authority !== false,
    url: targetUrl,
    domain: extractDomain(targetUrl),
    risk_score: riskScore,
    risk_level: riskLevel,
    verdict,
    flags,
    reasons: normalizedReasons.map((r) => r.message),
    forms_extracted: Array.isArray(contextMeta.forms_extracted) ? contextMeta.forms_extracted : [],
    query_params: contextMeta.query_params && typeof contextMeta.query_params === "object" ? contextMeta.query_params : {},
    dom_signals: contextMeta.dom_signals && typeof contextMeta.dom_signals === "object" ? contextMeta.dom_signals : {},
    threat_intel_summary: threatIntelSummary,
    ml_summary: mlSummary,
    llm_advisory: rawResponse.llm_advisory || null,
    summary: explanation.trim(),
    model_version: String(mlSummary.model_version || "phishlens-policy-guard"),
    source: "gateway",
    ml_status: mlSummary.available ? "online" : "unavailable",
    analyzed_at:
      typeof rawResponse.created_at === "string" && rawResponse.created_at.trim()
        ? rawResponse.created_at.trim()
        : new Date().toISOString(),
  };
}

/**
 * Perform one bounded HTTP request without retries using explicit `AbortController` timeout.
 *
 * @param {string} url
 * @param {RequestInit} init
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number, secretValues?: string[] }} [opts]
 * @returns {Promise<{ ok: boolean, status: number, data: any, errorCode?: string, errorDetail?: string, networkError?: boolean }>}
 */
async function executeGatewayFetch(url, init, opts = {}) {
  const fetchFn = opts.fetchImpl || globalThis.fetch;
  const timeoutMs = Number(opts.timeoutMs || CONFIG.REQUEST_TIMEOUT_MS);
  const secrets = Array.isArray(opts.secretValues) ? opts.secretValues : [];
  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(url, {
      ...init,
      signal: controller.signal,
    });
    const text = await response.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        return {
          ok: false,
          status: response.status,
          data: null,
          errorCode: "invalid_json_response",
          errorDetail: `Gateway returned non-JSON body (HTTP ${response.status}).`,
        };
      }
    }

    if (!response.ok) {
      const errorCode =
        parsed && typeof parsed === "object" && typeof parsed.error_code === "string"
          ? parsed.error_code
          : `http_${response.status}`;
      const errorDetail =
        parsed && typeof parsed === "object" && typeof parsed.detail === "string"
          ? redactSecretMaterial(parsed.detail, secrets)
          : `Gateway rejected request with HTTP ${response.status}.`;
      return {
        ok: false,
        status: response.status,
        data: parsed,
        errorCode,
        errorDetail,
      };
    }

    return {
      ok: true,
      status: response.status,
      data: parsed,
    };
  } catch (err) {
    const timedOut = err && typeof err === "object" && err.name === "AbortError";
    return {
      ok: false,
      status: 0,
      data: null,
      networkError: true,
      errorCode: timedOut ? "gateway_timeout" : "gateway_network_error",
      errorDetail: timedOut
        ? `Gateway request timed out after ${timeoutMs}ms.`
        : redactSecretMaterial(err?.message || "Failed to connect to gateway.", secrets),
    };
  } finally {
    clearTimeout(timerId);
  }
}

/**
 * Submit one scan to `CONFIG.ENDPOINTS.SCANS` and map to fail-closed assessment.
 * Missing tokens reject locally before sending any network traffic.
 */
export async function submitGatewayScan(
  payload,
  { baseUrl, clientId, token, scanType = "page", idempotencyKey, requestId, correlationId, fetchImpl, timeoutMs } = {}
) {
  const targetUrl = typeof payload?.url === "string" ? payload.url.trim() : "";
  const urlCheck = normalizeGatewayBaseUrl(baseUrl);
  if (!urlCheck.valid) {
    return buildFailClosedAssessment(BACKEND_STATES.UNAVAILABLE, targetUrl, urlCheck.error);
  }
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return buildFailClosedAssessment(
      BACKEND_STATES.AUTHENTICATION_REQUIRED,
      targetUrl,
      "No active gateway session token configured. Open Gateway settings in popup to authenticate."
    );
  }

  let built;
  try {
    built = buildGatewayScanRequest(payload, {
      clientId,
      scanType,
      requestId,
      idempotencyKey,
      correlationId,
    });
  } catch (err) {
    return buildFailClosedAssessment(
      BACKEND_STATES.UNAVAILABLE,
      targetUrl,
      redactSecretMaterial(err?.message || "Failed to construct gateway scan payload.", [cleanToken])
    );
  }

  const endpoint = `${urlCheck.baseUrl}${CONFIG.ENDPOINTS.SCANS}`;
  const res = await executeGatewayFetch(
    endpoint,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-PhishLens-Client-Id": built.envelope.client_id,
        Authorization: `Bearer ${cleanToken}`,
      },
      body: JSON.stringify(built.envelope),
    },
    { fetchImpl, timeoutMs, secretValues: [cleanToken] }
  );

  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      return buildFailClosedAssessment(
        BACKEND_STATES.AUTHENTICATION_REQUIRED,
        targetUrl,
        res.errorDetail || "Gateway authentication or extension origin check rejected request.",
        { httpStatus: res.status, errorCode: res.errorCode }
      );
    }
    if (res.errorCode === "invalid_json_response") {
      return buildFailClosedAssessment(
        BACKEND_STATES.INVALID_RESPONSE,
        targetUrl,
        res.errorDetail,
        { httpStatus: res.status, errorCode: res.errorCode }
      );
    }
    return buildFailClosedAssessment(
      BACKEND_STATES.UNAVAILABLE,
      targetUrl,
      res.errorDetail || "Central gateway scan unavailable.",
      { httpStatus: res.status || null, errorCode: res.errorCode }
    );
  }

  return mapGatewayResponseToAssessment(res.data, targetUrl, {
    forms_extracted: payload?.forms_extracted,
    query_params: payload?.query_params,
    dom_signals: payload?.dom_signals,
  });
}

/**
 * Retrieve an existing scan status via `CONFIG.ENDPOINTS.SCAN_STATUS_PREFIX` safely.
 */
export async function fetchGatewayScanById(
  scanId,
  targetUrl,
  { baseUrl, clientId, token, fetchImpl, timeoutMs } = {}
) {
  if (!Number.isInteger(Number(scanId)) || Number(scanId) < 1) {
    return buildFailClosedAssessment(BACKEND_STATES.INVALID_RESPONSE, targetUrl, "Invalid scan_id.");
  }
  const urlCheck = normalizeGatewayBaseUrl(baseUrl);
  if (!urlCheck.valid) {
    return buildFailClosedAssessment(BACKEND_STATES.UNAVAILABLE, targetUrl, urlCheck.error);
  }
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return buildFailClosedAssessment(
      BACKEND_STATES.AUTHENTICATION_REQUIRED,
      targetUrl,
      "Gateway session token required to query scan status."
    );
  }
  const normalizedClientId = normalizeClientId(clientId);
  const endpoint = `${urlCheck.baseUrl}${CONFIG.ENDPOINTS.SCAN_STATUS_PREFIX}${Number(scanId)}`;
  const res = await executeGatewayFetch(
    endpoint,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        "X-PhishLens-Client-Id": normalizedClientId,
        Authorization: `Bearer ${cleanToken}`,
      },
    },
    { fetchImpl, timeoutMs, secretValues: [cleanToken] }
  );

  if (!res.ok) {
    const state =
      res.status === 401 || res.status === 403
        ? BACKEND_STATES.AUTHENTICATION_REQUIRED
        : res.errorCode === "invalid_json_response"
          ? BACKEND_STATES.INVALID_RESPONSE
          : BACKEND_STATES.UNAVAILABLE;
    return buildFailClosedAssessment(state, targetUrl, res.errorDetail || "Scan lookup failed.", {
      httpStatus: res.status || null,
      errorCode: res.errorCode,
    });
  }

  return mapGatewayResponseToAssessment(res.data, targetUrl);
}

/**
 * Submit feedback to `CONFIG.ENDPOINTS.FEEDBACK` using versioned envelope + session token.
 */
export async function submitGatewayFeedback(
  feedbackInput,
  { baseUrl, clientId, token, fetchImpl, timeoutMs } = {}
) {
  const urlCheck = normalizeGatewayBaseUrl(baseUrl);
  if (!urlCheck.valid) {
    return { ok: false, errorCode: "invalid_gateway_url", error: urlCheck.error };
  }
  const cleanToken = typeof token === "string" ? token.trim() : "";
  if (!cleanToken) {
    return {
      ok: false,
      authRequired: true,
      errorCode: "authentication_required",
      error: "Gateway session token is required to submit feedback.",
    };
  }

  let bodyObj;
  try {
    bodyObj = buildGatewayFeedbackRequest(feedbackInput, { clientId });
  } catch (err) {
    return {
      ok: false,
      errorCode: "invalid_feedback_payload",
      error: redactSecretMaterial(err?.message || "Invalid feedback payload.", [cleanToken]),
    };
  }

  const endpoint = `${urlCheck.baseUrl}${CONFIG.ENDPOINTS.FEEDBACK}`;
  const res = await executeGatewayFetch(
    endpoint,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-PhishLens-Client-Id": bodyObj.client_id,
        Authorization: `Bearer ${cleanToken}`,
      },
      body: JSON.stringify(bodyObj),
    },
    { fetchImpl, timeoutMs, secretValues: [cleanToken] }
  );

  if (!res.ok) {
    return {
      ok: false,
      httpStatus: res.status || null,
      authRequired: res.status === 401 || res.status === 403,
      errorCode: res.errorCode || "feedback_failed",
      error: res.errorDetail || "Feedback submission rejected by gateway.",
    };
  }

  if (!res.data || typeof res.data !== "object" || res.data.ok !== true) {
    return {
      ok: false,
      errorCode: "invalid_feedback_response",
      error: "Gateway returned invalid feedback confirmation.",
    };
  }

  return {
    ok: true,
    data: res.data,
  };
}

/**
 * Probe unauthenticated gateway health & capabilities routes for connection verification.
 */
export async function fetchGatewayDiagnostics({ baseUrl, fetchImpl, timeoutMs } = {}) {
  const effectiveTimeoutMs = Number(timeoutMs || CONFIG.HEALTH_CHECK_TIMEOUT_MS);
  const urlCheck = normalizeGatewayBaseUrl(baseUrl);
  if (!urlCheck.valid) {
    return { ok: false, error: urlCheck.error };
  }
  const healthRes = await executeGatewayFetch(
    `${urlCheck.baseUrl}${CONFIG.ENDPOINTS.HEALTH}`,
    { method: "GET", headers: { Accept: "application/json" } },
    { fetchImpl, timeoutMs: effectiveTimeoutMs }
  );
  if (!healthRes.ok) {
    return {
      ok: false,
      httpStatus: healthRes.status || null,
      error: healthRes.errorDetail || "Gateway health check failed.",
    };
  }

  const capRes = await executeGatewayFetch(
    `${urlCheck.baseUrl}${CONFIG.ENDPOINTS.CAPABILITIES}`,
    { method: "GET", headers: { Accept: "application/json" } },
    { fetchImpl, timeoutMs: effectiveTimeoutMs }
  );

  return {
    ok: true,
    baseUrl: urlCheck.baseUrl,
    health: healthRes.data,
    capabilities: capRes.ok ? capRes.data : null,
  };
}

// What we have coded so far: Implemented lib/gateway.js providing versioned Central Gateway v1 scan, feedback, status, and health clients with fail-closed validation and secret redaction.
