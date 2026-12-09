/**
 * PhishLens AI — Background Service Worker (Manifest V3).
 *
 * Message-Passing Contracts:
 * - content.js -> background.js (`PHISHLENS_ANALYZE_PAGE`):
 *     Sends extracted URL, query_params, DOM signals, forms_extracted, and qrCandidates.
 *     background.js runs `analyzeThreat(payload)` and responds with normalized assessment
 *     AND pushes `PHISHLENS_APPLY_ASSESSMENT` to the tab.
 * - content.js / warning.js -> background.js (`PHISHLENS_SUBMIT_FEEDBACK` with `user_action: "override"`):
 *     Logs bypass in `chrome.storage.session` for that tabId and POSTs via Central Gateway feedback API.
 * - warning.js -> background.js (`PHISHLENS_CLOSE_UNSAFE_TAB`):
 *     Navigates back/closes tab when user clicks "Go Back to Safety" on a single-entry tab.
 * - popup.js -> background.js:
 *     `PHISHLENS_GET_POPUP_STATE`        -> returns active tab assessment, bypass state, protection toggle, defense mode/stats, page QRs, last QR, and non-secret gatewayConfig.
 *     `PHISHLENS_GET_GATEWAY_CONFIG`     -> returns non-secret gateway baseUrl, clientId, hasToken boolean, and extensionId (never raw token).
 *     `PHISHLENS_SET_GATEWAY_CONFIG`     -> stores non-secret gateway config in local storage and session token strictly in `chrome.storage.session` (`TRUSTED_CONTEXTS`).
 *     `PHISHLENS_CLEAR_GATEWAY_TOKEN`    -> clears active session token from memory and `chrome.storage.session`.
 *     `PHISHLENS_TEST_GATEWAY_CONNECTION`-> checks gateway health & capabilities endpoints cleanly without exposing tokens.
 *     `PHISHLENS_FETCH_SCAN_STATUS`      -> fetches persisted scan verdict by scan_id via Central Gateway.
 *     `PHISHLENS_SET_PROTECTION`         -> persists active protection toggle in chrome.storage.local & updates tabs/badges.
 *     `PHISHLENS_SET_DEFENSE_MODE`       -> persists "balanced" vs "strict" defense posture and re-arms tabs immediately.
 *     `PHISHLENS_SET_MANUAL_LOCK`        -> locks/unlocks sensitive forms on the active tab on demand.
 *     `PHISHLENS_CAPTURE_VISIBLE_TAB_QR` -> captures visible tab screenshot (`captureVisibleTab`), decodes QR, runs `analyzeThreat`.
 *     `PHISHLENS_SCAN_QR_DATA_URL`       -> decodes uploaded/pasted QR image and runs `analyzeThreat`.
 *     `PHISHLENS_SCAN_PAGE_QRS`          -> sweeps active tab `<img>`/`<canvas>` candidates for QR payloads.
 *     `PHISHLENS_SUBMIT_FEEDBACK`        -> records `confirm_scam` or `false_alarm` via Central Gateway feedback API.
 * - content.js -> background.js (`PHISHLENS_RECORD_DEFENSE_EVENT`):
 *     Records blocked submits, clipboard pastes, and tamper attempts into chrome.storage.session.
 */

import { CONFIG } from "./config.js";
import {
  BACKEND_STATES,
  buildQrScanRecord,
  computeThreatVectorBreakdown,
  extractDomain,
  extractUrlFeatures,
  isAnalyzableUrl,
  isImageDataUrl,
  isValidUserAction,
  normalizeDefenseStats,
  parseUrlSafe,
  RISK_LEVELS,
  VERDICT_LEVELS,
} from "./lib/analyzer.js";
import {
  buildFailClosedAssessment,
  createGatewayId,
  fetchGatewayDiagnostics,
  fetchGatewayScanById,
  normalizeClientId,
  normalizeGatewayBaseUrl,
  redactSecretMaterial,
  submitGatewayFeedback,
  submitGatewayScan,
} from "./lib/gateway.js";
import { evaluatePhishingSignals } from "./lib/heuristics.js";
import { formatQrAlertMessage, inspectQrNavigationTarget } from "./utils/qr-scanner.js";

const QR_MENU_ID = "phishlens-scan-qr";
const OFFSCREEN_PATH = "offscreen.html";
const SESSION_TAB_PREFIX = "phishlens_tab_";
const SESSION_PAGE_QRS_PREFIX = "phishlens_page_qrs_";
const SESSION_BYPASS_PREFIX = "phishlens_bypass_";
const SESSION_DEFENSE_PREFIX = "phishlens_defense_";
const SESSION_QR_KEY = "phishlens_last_qr";
const SESSION_GATEWAY_TOKEN_KEY = "phishlens_gateway_session_token";
const LOCAL_PROTECTION_KEY = "phishlens_protection_enabled";
const LOCAL_DEFENSE_MODE_KEY = "phishlens_defense_mode";
const LOCAL_GATEWAY_CONFIG_KEY = "phishlens_gateway_config";

const memoryAssessments = new Map();
const memoryPageQrs = new Map();
const memoryBypasses = new Map();
const memoryDefenseStats = new Map();
const inFlightScans = new Map();
const inFlightQrScans = new Map();
let memoryGatewayConfig = {
  baseUrl: CONFIG.GATEWAY_BASE_URL,
  clientId: CONFIG.CLIENT_ID,
};
let memoryGatewayToken = "";
let offscreenCreatePromise = null;
let offscreenQueue = Promise.resolve();

async function ensureTrustedSessionAccessLevel() {
  try {
    if (
      typeof chrome !== "undefined" &&
      typeof chrome.storage?.session?.setAccessLevel === "function"
    ) {
      await chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
    }
  } catch {
    // Non-fatal in test/headless contexts without chrome.storage.session.setAccessLevel.
  }
}

void ensureTrustedSessionAccessLevel();

export async function getGatewayRuntimeConfig({ includeToken = false } = {}) {
  let baseUrl = memoryGatewayConfig.baseUrl || CONFIG.GATEWAY_BASE_URL;
  let clientId = memoryGatewayConfig.clientId || CONFIG.CLIENT_ID;
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      const localData = await chrome.storage.local.get(LOCAL_GATEWAY_CONFIG_KEY);
      const saved = localData?.[LOCAL_GATEWAY_CONFIG_KEY];
      if (saved && typeof saved === "object") {
        const urlCheck = normalizeGatewayBaseUrl(saved.baseUrl, CONFIG.GATEWAY_BASE_URL);
        if (urlCheck.valid) {
          baseUrl = urlCheck.baseUrl;
        }
        clientId = normalizeClientId(saved.clientId, CONFIG.CLIENT_ID);
        memoryGatewayConfig = { baseUrl, clientId };
      }
    }
  } catch {
    // Use memory/default non-secret config when chrome.storage.local is unavailable.
  }

  let token = memoryGatewayToken;
  try {
    await ensureTrustedSessionAccessLevel();
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      const sess = await chrome.storage.session.get(SESSION_GATEWAY_TOKEN_KEY);
      if (typeof sess?.[SESSION_GATEWAY_TOKEN_KEY] === "string") {
        token = sess[SESSION_GATEWAY_TOKEN_KEY].trim();
        memoryGatewayToken = token;
      }
    }
  } catch {
    // Keep memory session token fallback only.
  }

  return {
    baseUrl,
    clientId,
    hasToken: Boolean(token),
    ...(includeToken ? { token } : {}),
  };
}

export async function getGatewayStatusSummary() {
  const cfg = await getGatewayRuntimeConfig({ includeToken: false });
  return {
    baseUrl: cfg.baseUrl,
    clientId: cfg.clientId,
    hasToken: cfg.hasToken,
    extensionId: typeof chrome !== "undefined" && chrome.runtime?.id ? chrome.runtime.id : "",
    endpoints: CONFIG.ENDPOINTS,
  };
}

export async function setGatewaySessionConfig({ baseUrl, clientId, token } = {}) {
  const current = await getGatewayRuntimeConfig({ includeToken: true });
  let nextBaseUrl = current.baseUrl;
  if (baseUrl !== undefined) {
    const urlCheck = normalizeGatewayBaseUrl(baseUrl, CONFIG.GATEWAY_BASE_URL);
    if (!urlCheck.valid) {
      return { ok: false, error: urlCheck.error };
    }
    nextBaseUrl = urlCheck.baseUrl;
  }
  const nextClientId =
    clientId !== undefined ? normalizeClientId(clientId, CONFIG.CLIENT_ID) : current.clientId;
  memoryGatewayConfig = { baseUrl: nextBaseUrl, clientId: nextClientId };

  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      await chrome.storage.local.set({
        [LOCAL_GATEWAY_CONFIG_KEY]: { baseUrl: nextBaseUrl, clientId: nextClientId },
      });
    }
  } catch {
    // Non-fatal in unit tests without chrome.storage.local.
  }

  if (typeof token === "string" && token.trim()) {
    const cleanToken = token.trim();
    memoryGatewayToken = cleanToken;
    try {
      await ensureTrustedSessionAccessLevel();
      if (typeof chrome !== "undefined" && chrome.storage?.session) {
        await chrome.storage.session.set({ [SESSION_GATEWAY_TOKEN_KEY]: cleanToken });
      }
    } catch {
      // Session token stays in service worker memory only; never saved in chrome.storage.local.
    }
  }

  const summary = await getGatewayStatusSummary();
  return { ok: true, config: summary };
}

export async function clearGatewaySessionToken() {
  memoryGatewayToken = "";
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await chrome.storage.session.remove(SESSION_GATEWAY_TOKEN_KEY);
    }
  } catch {
    // Ignore storage cleanup errors.
  }
  const summary = await getGatewayStatusSummary();
  return { ok: true, config: summary };
}

function createRequestId(prefix = "pl") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

async function sessionSet(key, value) {
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await chrome.storage.session.set({ [key]: value });
    }
  } catch {
    // Non-fatal fallback to in-memory cache when session storage is unavailable.
  }
}

async function sessionGet(key) {
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      const data = await chrome.storage.session.get(key);
      return data?.[key] ?? null;
    }
  } catch {
    // Fall through to null.
  }
  return null;
}

async function getProtectionEnabled() {
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      const data = await chrome.storage.local.get(LOCAL_PROTECTION_KEY);
      if (typeof data?.[LOCAL_PROTECTION_KEY] === "boolean") {
        return data[LOCAL_PROTECTION_KEY];
      }
    }
  } catch {
    // Default enabled when storage is unavailable.
  }
  return true;
}

async function setProtectionEnabled(enabled) {
  const normalized = Boolean(enabled);
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      await chrome.storage.local.set({ [LOCAL_PROTECTION_KEY]: normalized });
    }
  } catch {
    // Ignore storage write failures.
  }
  return normalized;
}

async function getDefenseMode() {
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      const data = await chrome.storage.local.get(LOCAL_DEFENSE_MODE_KEY);
      if (data?.[LOCAL_DEFENSE_MODE_KEY] === "strict") {
        return "strict";
      }
    }
  } catch {
    // Default to balanced mode when storage is unavailable.
  }
  return "balanced";
}

async function setDefenseMode(mode) {
  const normalized = mode === "strict" ? "strict" : "balanced";
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      await chrome.storage.local.set({ [LOCAL_DEFENSE_MODE_KEY]: normalized });
    }
  } catch {
    // Ignore storage write failures.
  }
  return normalized;
}

async function getTabDefenseStats(tabId, currentUrl = "") {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return normalizeDefenseStats(null);
  }
  let entry = memoryDefenseStats.get(tabId);
  if (!entry) {
    entry = await sessionGet(`${SESSION_DEFENSE_PREFIX}${tabId}`);
    if (entry) {
      memoryDefenseStats.set(tabId, entry);
    }
  }
  if (currentUrl && entry?.url && entry.url !== currentUrl) {
    return { ...normalizeDefenseStats(null), url: currentUrl };
  }
  return { ...normalizeDefenseStats(entry), url: entry?.url || currentUrl || "" };
}

async function saveTabDefenseStats(tabId, stats, currentUrl = "") {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return normalizeDefenseStats(stats);
  }
  const normalized = {
    ...normalizeDefenseStats(stats),
    url: currentUrl || stats?.url || "",
  };
  memoryDefenseStats.set(tabId, normalized);
  await sessionSet(`${SESSION_DEFENSE_PREFIX}${tabId}`, normalized);
  return normalized;
}

async function recordTabDefenseEvent(tabId, eventType, count = 1, reason = "", currentUrl = "") {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return normalizeDefenseStats(null);
  }
  const current = await getTabDefenseStats(tabId, currentUrl);
  const delta = Math.max(1, Math.min(50, Math.floor(Number(count) || 1)));
  if (eventType === "submit") {
    current.blocked_submits += delta;
  } else if (eventType === "paste") {
    current.blocked_pastes += delta;
  } else if (eventType === "tamper") {
    current.blocked_tamper += delta;
  }
  current.total_blocked =
    current.blocked_submits + current.blocked_pastes + current.blocked_tamper;
  current.last_event_reason = typeof reason === "string" && reason.trim()
    ? reason.trim().slice(0, 80)
    : `Blocked ${eventType} interaction`;
  current.last_event_at = new Date().toISOString();
  return saveTabDefenseStats(tabId, current, currentUrl || current.url);
}

async function saveTabBypass(tabId, url) {
  if (!Number.isInteger(tabId) || tabId < 0 || !url) {
    return;
  }
  const entry = { url, bypassed_at: new Date().toISOString() };
  memoryBypasses.set(tabId, entry);
  await sessionSet(`${SESSION_BYPASS_PREFIX}${tabId}`, entry);
}

async function getTabBypass(tabId) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return null;
  }
  const inMem = memoryBypasses.get(tabId);
  if (inMem) {
    return inMem;
  }
  const stored = await sessionGet(`${SESSION_BYPASS_PREFIX}${tabId}`);
  if (stored) {
    memoryBypasses.set(tabId, stored);
  }
  return stored;
}

async function clearTabBypass(tabId) {
  memoryBypasses.delete(tabId);
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await chrome.storage.session.remove(`${SESSION_BYPASS_PREFIX}${tabId}`);
    }
  } catch {
    // Ignore cleanup errors.
  }
}

async function saveTabAssessment(tabId, assessment) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  const entry = { ...assessment, cached_at: Date.now() };
  memoryAssessments.set(tabId, entry);
  await sessionSet(`${SESSION_TAB_PREFIX}${tabId}`, entry);
}

async function getTabAssessment(tabId) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return null;
  }
  const inMem = memoryAssessments.get(tabId);
  if (inMem) {
    return inMem;
  }
  const stored = await sessionGet(`${SESSION_TAB_PREFIX}${tabId}`);
  if (stored) {
    memoryAssessments.set(tabId, stored);
  }
  return stored;
}

async function saveTabPageQrs(tabId, url, records) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  const entry = { url, records, scanned_at: Date.now() };
  memoryPageQrs.set(tabId, entry);
  await sessionSet(`${SESSION_PAGE_QRS_PREFIX}${tabId}`, entry);
}

async function getTabPageQrs(tabId) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return null;
  }
  const inMem = memoryPageQrs.get(tabId);
  if (inMem) {
    return inMem;
  }
  const stored = await sessionGet(`${SESSION_PAGE_QRS_PREFIX}${tabId}`);
  if (stored) {
    memoryPageQrs.set(tabId, stored);
  }
  return stored;
}

async function clearTabState(tabId) {
  memoryAssessments.delete(tabId);
  memoryPageQrs.delete(tabId);
  memoryBypasses.delete(tabId);
  memoryDefenseStats.delete(tabId);
  inFlightScans.delete(tabId);
  inFlightQrScans.delete(tabId);
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await chrome.storage.session.remove([
        `${SESSION_TAB_PREFIX}${tabId}`,
        `${SESSION_PAGE_QRS_PREFIX}${tabId}`,
        `${SESSION_BYPASS_PREFIX}${tabId}`,
        `${SESSION_DEFENSE_PREFIX}${tabId}`,
      ]);
    }
  } catch {
    // Ignore storage cleanup errors on closed tabs.
  }
}

async function updateBadge(
  tabId,
  verdict,
  qrCount = 0,
  protectionEnabled = true,
  backendState = ""
) {
  if (!Number.isInteger(tabId) || tabId < 0 || typeof chrome === "undefined" || !chrome.action) {
    return;
  }
  try {
    if (!protectionEnabled) {
      await chrome.action.setBadgeText({ tabId, text: "OFF" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#475569" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#F8FAFC" });
      }
      return;
    }

    if (verdict === VERDICT_LEVELS.CRITICAL) {
      await chrome.action.setBadgeText({ tabId, text: "!" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#EF4444" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
      }
    } else if (verdict === VERDICT_LEVELS.SUSPICIOUS) {
      await chrome.action.setBadgeText({ tabId, text: "?" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#F59E0B" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#0B1221" });
      }
    } else if (verdict === VERDICT_LEVELS.UNVERIFIED) {
      const badgeLabel = backendState === BACKEND_STATES.AUTHENTICATION_REQUIRED ? "AUTH" : "ERR";
      await chrome.action.setBadgeText({ tabId, text: badgeLabel });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#EA580C" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
      }
    } else if (qrCount > 0) {
      await chrome.action.setBadgeText({ tabId, text: "QR" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#06B6D4" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#060A13" });
      }
    } else {
      await chrome.action.setBadgeText({ tabId, text: "" });
    }
  } catch {
    // Tab may have closed before badge update completed.
  }
}

/**
 * Authoritative Central PhishLens Gateway evaluation entrypoint.
 * Routes page/URL/QR telemetry to `CONFIG.ENDPOINTS.SCANS` using
 * session-scoped credentials (`chrome.storage.session`), passing any local
 * advisory signals solely as non-authoritative metadata, and fails closed
 * (`unverified` / `UNAVAILABLE` / `AUTHENTICATION_REQUIRED` / `INVALID_RESPONSE`)
 * on missing auth, network errors, timeouts, or invalid responses. Never falls
 * back to `safe`.
 *
 * @param {object} payload
 * @param {{ fetchImpl?: typeof fetch, baseUrl?: string, clientId?: string, token?: string, timeoutMs?: number }} [options]
 * @returns {Promise<object>}
 */
export async function analyzeThreat(payload, options = {}) {
  const safePayload = payload && typeof payload === "object" ? payload : {};
  const targetUrl = typeof safePayload.url === "string" ? safePayload.url.trim() : "";
  const urlInfo = parseUrlSafe(targetUrl);

  const requestSignals = {
    request_id:
      safePayload.request_id ||
      createGatewayId(safePayload.scan_type === "qr_code" ? "qr" : "scan"),
    timestamp: safePayload.timestamp || new Date().toISOString(),
    scan_type: safePayload.scan_type || "page",
    url: targetUrl,
    domain: safePayload.domain || extractDomain(targetUrl),
    protocol: safePayload.protocol || urlInfo.protocol,
    title: typeof safePayload.title === "string" ? safePayload.title : "",
    url_features: safePayload.url_features || extractUrlFeatures(targetUrl),
    query_params:
      safePayload.query_params && typeof safePayload.query_params === "object"
        ? safePayload.query_params
        : {},
    forms_extracted: Array.isArray(safePayload.forms_extracted)
      ? safePayload.forms_extracted
      : [],
    dom_signals:
      safePayload.dom_signals && typeof safePayload.dom_signals === "object"
        ? safePayload.dom_signals
        : {},
    features:
      safePayload.features && typeof safePayload.features === "object"
        ? safePayload.features
        : {},
    ...(safePayload.source_page_url ? { source_page_url: safePayload.source_page_url } : {}),
  };

  if (!targetUrl) {
    const failed = buildFailClosedAssessment(
      BACKEND_STATES.UNAVAILABLE,
      targetUrl,
      "Cannot submit empty scan URL to gateway."
    );
    failed.url_features = requestSignals.url_features;
    failed.vector_breakdown = computeThreatVectorBreakdown(failed);
    return failed;
  }

  // Informational advisory hints only; Policy Guard exclusively determines authority.
  const localAdvisory = evaluatePhishingSignals(requestSignals, CONFIG.THRESHOLDS);

  const runtimeCfg = await getGatewayRuntimeConfig({ includeToken: true });
  const baseUrl = options.baseUrl ?? runtimeCfg.baseUrl;
  const clientId = options.clientId ?? runtimeCfg.clientId;
  const token = options.token ?? runtimeCfg.token;

  const gatewayAssessment = await submitGatewayScan(
    {
      ...requestSignals,
      input_type: safePayload.input_type || "url",
      html_excerpt: safePayload.html_excerpt,
      text_excerpt: safePayload.text_excerpt,
      redirect_count: safePayload.redirect_count,
      qr_payloads: safePayload.qr_payloads ?? safePayload.qrCandidates,
      client_advisory_verdict: localAdvisory.verdict,
      client_advisory_score: localAdvisory.risk_score,
    },
    {
      baseUrl,
      clientId,
      token,
      scanType: requestSignals.scan_type,
      requestId: requestSignals.request_id,
      idempotencyKey: safePayload.idempotency_key || requestSignals.request_id,
      correlationId: safePayload.correlation_id,
      fetchImpl: options.fetchImpl,
      timeoutMs: options.timeoutMs,
    }
  );

  gatewayAssessment.url_features = requestSignals.url_features;
  gatewayAssessment.vector_breakdown = computeThreatVectorBreakdown(gatewayAssessment);
  return gatewayAssessment;
}

async function sendTabMessageSafe(tabId, message, options = undefined) {
  if (!Number.isInteger(tabId) || tabId < 0 || typeof chrome === "undefined" || !chrome.tabs) {
    return null;
  }
  try {
    return await chrome.tabs.sendMessage(tabId, message, options);
  } catch {
    return null;
  }
}

function arrayBufferToDataUrl(buffer, mimeType = "image/png") {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return `data:${mimeType};base64,${btoa(binary)}`;
}

async function fetchImageAsDataUrl(srcUrl, tabId, frameId = 0) {
  if (!srcUrl || typeof srcUrl !== "string") {
    throw new Error("No image source URL provided.");
  }

  if (srcUrl.startsWith("data:")) {
    if (!isImageDataUrl(srcUrl)) {
      throw new Error("Unsupported non-image data URL.");
    }
    if (srcUrl.length > CONFIG.MAX_QR_IMAGE_BYTES * 1.4) {
      throw new Error("QR image exceeds maximum allowed size.");
    }
    return srcUrl;
  }

  if (srcUrl.startsWith("http://") || srcUrl.startsWith("https://")) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CONFIG.HEALTH_CHECK_TIMEOUT_MS);
    try {
      const response = await fetch(srcUrl, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} loading image`);
      }
      const contentLen = Number(response.headers.get("content-length") || 0);
      if (Number.isFinite(contentLen) && contentLen > CONFIG.MAX_QR_IMAGE_BYTES) {
        throw new Error("Image size exceeds maximum 10 MiB limit.");
      }
      const rawContentType =
        response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() || "";
      if (
        rawContentType &&
        !rawContentType.startsWith("image/") &&
        rawContentType !== "application/octet-stream"
      ) {
        throw new Error(`Unexpected non-image Content-Type: ${rawContentType}`);
      }
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength === 0 || buffer.byteLength > CONFIG.MAX_QR_IMAGE_BYTES) {
        throw new Error("Image size is empty or exceeds maximum 10 MiB limit.");
      }
      const safeMime = rawContentType.startsWith("image/") ? rawContentType : "image/png";
      return arrayBufferToDataUrl(buffer, safeMime);
    } catch {
      // Fallback to capturing rendered <img> from the active tab (covers session-gated images).
    } finally {
      clearTimeout(timer);
    }
  }

  if (Number.isInteger(tabId) && tabId >= 0) {
    const captured = await sendTabMessageSafe(
      tabId,
      { type: "PHISHLENS_CAPTURE_IMG_DATA_URL", srcUrl },
      { frameId }
    );
    if (captured?.ok && typeof captured.dataUrl === "string") {
      return captured.dataUrl;
    }
    if (captured?.error) {
      throw new Error(captured.error);
    }
  }

  throw new Error("Unable to access image pixels for QR scanning.");
}

async function ensureOffscreenDocument() {
  const existingContexts = await chrome.runtime.getContexts({
    contextTypes: ["OFFSCREEN_DOCUMENT"],
    documentUrls: [chrome.runtime.getURL(OFFSCREEN_PATH)],
  });
  if (existingContexts.length > 0) {
    return;
  }
  if (offscreenCreatePromise) {
    await offscreenCreatePromise;
    return;
  }
  offscreenCreatePromise = chrome.offscreen.createDocument({
    url: OFFSCREEN_PATH,
    reasons: ["DOM_SCRAPING"],
    justification: "Rasterize image pixels onto an offscreen canvas to decode QR codes offline.",
  });
  try {
    await offscreenCreatePromise;
  } finally {
    offscreenCreatePromise = null;
  }
}

function decodeViaOffscreenSerialized(dataUrl) {
  const task = offscreenQueue.then(async () => {
    await ensureOffscreenDocument();
    return chrome.runtime.sendMessage({
      target: "offscreen",
      type: "PHISHLENS_DECODE_QR",
      dataUrl,
    });
  });
  offscreenQueue = task.catch(() => {});
  return task;
}

async function decodeAndAssessQrDataUrl(dataUrl, meta = {}) {
  const decodeResult = await decodeViaOffscreenSerialized(dataUrl);
  if (!decodeResult?.ok || !decodeResult.content) {
    return {
      ok: false,
      error: decodeResult?.error || "No QR code detected in image.",
    };
  }

  const decodedContent = String(decodeResult.content).trim();
  const navCheck = inspectQrNavigationTarget(decodedContent);
  let qrAssessment = null;
  if (CONFIG.QR_SCAN_AUTO_ANALYZE_URL && navCheck.shouldAnalyze) {
    qrAssessment = await analyzeThreat({
      scan_type: "qr_code",
      url: navCheck.url,
      protocol: navCheck.protocol,
      source_page_url: meta.sourcePageUrl || "",
      title: "QR Code Payload",
      features: {},
    });
  }

  const record = buildQrScanRecord(decodedContent, qrAssessment, meta);
  return { ok: true, record };
}

async function scanCandidatesForTab(tabId, pageUrl, candidates) {
  if (!Array.isArray(candidates) || candidates.length === 0) {
    await saveTabPageQrs(tabId, pageUrl, []);
    return [];
  }

  const seenKeys = new Set();
  const seenPayloads = new Set();
  const records = [];

  for (const candidate of candidates.slice(0, 10)) {
    try {
      let dataUrl = typeof candidate.dataUrl === "string" ? candidate.dataUrl : "";
      const srcUrl = typeof candidate.srcUrl === "string" ? candidate.srcUrl : "";
      const dedupeKey = srcUrl || dataUrl.slice(0, 128);
      if (!dedupeKey || seenKeys.has(dedupeKey)) {
        continue;
      }
      seenKeys.add(dedupeKey);

      if (!dataUrl && srcUrl) {
        dataUrl = await fetchImageAsDataUrl(srcUrl, tabId, 0);
      }
      if (!dataUrl) {
        continue;
      }

      const decoded = await decodeAndAssessQrDataUrl(dataUrl, {
        sourcePageUrl: pageUrl,
        srcUrl: srcUrl || "(canvas)",
        sourceLabel: candidate.label || "page_element",
      });
      if (decoded.ok && decoded.record && !seenPayloads.has(decoded.record.content)) {
        seenPayloads.add(decoded.record.content);
        records.push(decoded.record);
      }
    } catch {
      // Non-QR or inaccessible images are skipped silently during page sweeps.
    }
  }

  await saveTabPageQrs(tabId, pageUrl, records);
  return records;
}

async function applyPageQrRecordsToAssessment(tabId, assessment, records) {
  if (!Number.isInteger(tabId) || tabId < 0 || !Array.isArray(records) || records.length === 0) {
    return;
  }

  const riskyQrs = records.filter(
    (rec) => rec.verdict === "critical" || rec.verdict === "suspicious"
  );
  const current = (await getTabAssessment(tabId)) || assessment;
  if (!current || current.url !== assessment.url) {
    return;
  }

  const existingFlags = Array.isArray(current.flags) ? current.flags : [];
  const nextFlags = [...existingFlags];
  let nextScore = current.risk_score;
  let nextVerdict = current.verdict;
  let nextLevel = current.risk_level;
  let nextSummary = current.summary;

  if (riskyQrs.length > 0 && !existingFlags.some((f) => f.id === "embedded_risky_qr")) {
    const worstQr = riskyQrs[0];
    nextFlags.unshift({
      id: "embedded_risky_qr",
      severity: worstQr.verdict === "critical" ? "critical" : "suspicious",
      title: `Embedded Risky QR Payload (${riskyQrs.length})`,
      detail: `Page contains a QR code targeting ${worstQr.domain || worstQr.upi?.payee_vpa || worstQr.content} (${worstQr.verdict.toUpperCase()} ${worstQr.risk_score ?? "--"}/100).`,
    });
    if (nextVerdict === VERDICT_LEVELS.SAFE && worstQr.authoritative) {
      nextVerdict = VERDICT_LEVELS.SUSPICIOUS;
      nextLevel = RISK_LEVELS.MEDIUM;
      nextScore = Math.max(nextScore ?? 0, Math.min(68, Math.max(48, (worstQr.risk_score ?? 60) - 15)));
      nextSummary =
        "Embedded QR payload flagged by Central Policy Guard. Inspect QR Scanner tab before scanning.";
    }
  }

  const updated = {
    ...current,
    risk_score: nextScore,
    risk_level: nextLevel,
    verdict: nextVerdict,
    flags: nextFlags,
    reasons: nextFlags.map((f) => f.title),
    summary: nextSummary,
    detected_qr_count: records.length,
  };
  updated.vector_breakdown = computeThreatVectorBreakdown(updated);
  const protectionEnabled = await getProtectionEnabled();
  updated.defense_mode = await getDefenseMode();
  updated.defense_stats = await getTabDefenseStats(tabId, updated.url);
  updated.manual_lock = Boolean(updated.defense_stats?.manual_lock);
  await saveTabAssessment(tabId, updated);
  await updateBadge(tabId, updated.verdict, records.length, protectionEnabled, updated.backend_state);
  if (protectionEnabled) {
    await sendTabMessageSafe(tabId, {
      type: "PHISHLENS_APPLY_ASSESSMENT",
      assessment: updated,
    });
  }
}

async function enrichAssessmentWithPageQrs(tabId, assessment, qrCandidates) {
  if (!Number.isInteger(tabId) || tabId < 0 || !Array.isArray(qrCandidates) || qrCandidates.length === 0) {
    return;
  }
  const job = (async () => {
    const records = await scanCandidatesForTab(tabId, assessment.url, qrCandidates);
    await applyPageQrRecordsToAssessment(tabId, assessment, records);
  })();
  inFlightQrScans.set(tabId, job);
  try {
    await job;
  } finally {
    if (inFlightQrScans.get(tabId) === job) {
      inFlightQrScans.delete(tabId);
    }
  }
}

async function analyzePagePayload(tabId, pagePayload, { forceRefresh = false } = {}) {
  const targetUrl = typeof pagePayload?.url === "string" ? pagePayload.url : "";
  const protectionEnabled = await getProtectionEnabled();
  const defenseMode = await getDefenseMode();

  if (!isAnalyzableUrl(targetUrl)) {
    await updateBadge(tabId, "", 0, protectionEnabled);
    return {
      ok: true,
      unsupported: true,
      protection_enabled: protectionEnabled,
      defense_mode: defenseMode,
      defense_stats: normalizeDefenseStats(null),
      vector_breakdown: { url_risk: 0, dom_traps: 0, form_exfil: 0, qr_risk: 0 },
      url: targetUrl,
      domain: extractDomain(targetUrl),
      verdict: "safe",
      risk_level: RISK_LEVELS.LOW,
      risk_score: 0,
      flags: [],
      reasons: [],
      forms_extracted: [],
      query_params: {},
      summary: "Internal browser pages are excluded from scanning.",
      ml_status: "idle",
      detected_qr_count: 0,
    };
  }

  if (!protectionEnabled) {
    const pausedAssessment = {
      ok: false,
      authoritative: false,
      protection_paused: true,
      protection_enabled: false,
      backend_state: BACKEND_STATES.UNAVAILABLE,
      incomplete_analysis: true,
      defense_mode: defenseMode,
      defense_stats: normalizeDefenseStats(null),
      vector_breakdown: { url_risk: 0, dom_traps: 0, form_exfil: 0, qr_risk: 0 },
      url: targetUrl,
      domain: extractDomain(targetUrl),
      verdict: VERDICT_LEVELS.UNVERIFIED,
      risk_level: RISK_LEVELS.UNKNOWN,
      risk_score: null,
      flags: [],
      reasons: [],
      forms_extracted: Array.isArray(pagePayload?.forms_extracted) ? pagePayload.forms_extracted : [],
      query_params: pagePayload?.query_params || {},
      dom_signals: pagePayload?.dom_signals || {},
      url_features: extractUrlFeatures(targetUrl),
      summary: "Active protection is paused. Page remains unverified until scanning is re-enabled.",
      ml_status: "idle",
      detected_qr_count: 0,
    };
    await updateBadge(tabId, VERDICT_LEVELS.UNVERIFIED, 0, false);
    if (Number.isInteger(tabId) && tabId >= 0) {
      await sendTabMessageSafe(tabId, {
        type: "PHISHLENS_APPLY_ASSESSMENT",
        assessment: pausedAssessment,
      });
    }
    return pausedAssessment;
  }

  if (!forceRefresh && Number.isInteger(tabId)) {
    const cached = await getTabAssessment(tabId);
    if (
      cached &&
      cached.url === targetUrl &&
      !cached.protection_paused &&
      cached.authoritative &&
      Date.now() - Number(cached.cached_at || 0) < CONFIG.CACHE_TTL_MS
    ) {
      const freshStats = await getTabDefenseStats(tabId, targetUrl);
      const bypass = await getTabBypass(tabId);
      const hydrated = {
        ...cached,
        defense_mode: defenseMode,
        defense_stats: freshStats,
        manual_lock: Boolean(freshStats.manual_lock),
        bypassed: Boolean(bypass && bypass.url === targetUrl),
      };
      await updateBadge(
        tabId,
        hydrated.verdict,
        hydrated.detected_qr_count || 0,
        true,
        hydrated.backend_state
      );
      return hydrated;
    }
  }

  const dedupeKey = `${tabId ?? "none"}:${targetUrl}`;
  if (!forceRefresh && inFlightScans.has(dedupeKey)) {
    return inFlightScans.get(dedupeKey);
  }

  const task = (async () => {
    const assessment = await analyzeThreat({
      scan_type: "page",
      url: targetUrl,
      title: typeof pagePayload?.title === "string" ? pagePayload.title : "",
      query_params: pagePayload?.query_params,
      forms_extracted: pagePayload?.forms_extracted,
      dom_signals: pagePayload?.dom_signals,
      features: pagePayload?.features,
    });
    assessment.protection_enabled = true;
    assessment.defense_mode = defenseMode;

    const defenseStats = Number.isInteger(tabId)
      ? await getTabDefenseStats(tabId, targetUrl)
      : normalizeDefenseStats(null);
    assessment.defense_stats = defenseStats;
    assessment.manual_lock = Boolean(defenseStats.manual_lock);

    const bypass = Number.isInteger(tabId) ? await getTabBypass(tabId) : null;
    if (bypass && bypass.url === targetUrl) {
      assessment.bypassed = true;
    }

    if (Number.isInteger(tabId) && tabId >= 0) {
      await saveTabAssessment(tabId, assessment);
      await updateBadge(tabId, assessment.verdict, 0, true, assessment.backend_state);
      await sendTabMessageSafe(tabId, {
        type: "PHISHLENS_APPLY_ASSESSMENT",
        assessment,
      });

      const qrCandidates = Array.isArray(pagePayload?.qrCandidates)
        ? pagePayload.qrCandidates
        : [];
      if (qrCandidates.length > 0) {
        void enrichAssessmentWithPageQrs(tabId, assessment, qrCandidates);
      }
    }
    return assessment;
  })();

  inFlightScans.set(dedupeKey, task);
  try {
    return await task;
  } finally {
    inFlightScans.delete(dedupeKey);
  }
}

export async function submitFeedbackToBackend(
  feedbackInput,
  senderTab = null,
  options = {}
) {
  const userAction = feedbackInput?.user_action;
  if (!isValidUserAction(userAction)) {
    return {
      ok: false,
      error: `Invalid user_action "${String(userAction)}". Expected override, confirm_scam, or false_alarm.`,
    };
  }

  const tabId = Number.isInteger(feedbackInput?.tabId)
    ? feedbackInput.tabId
    : senderTab?.id;
  const cached = Number.isInteger(tabId) ? await getTabAssessment(tabId) : null;
  const targetUrl =
    typeof feedbackInput?.url === "string" && feedbackInput.url.trim()
      ? feedbackInput.url.trim()
      : cached?.url || senderTab?.url || "";

  if (userAction === "override" && Number.isInteger(tabId) && tabId >= 0) {
    await saveTabBypass(tabId, targetUrl);
  }

  const runtimeCfg = await getGatewayRuntimeConfig({ includeToken: true });
  const baseUrl = options.baseUrl ?? runtimeCfg.baseUrl;
  const clientId = options.clientId ?? runtimeCfg.clientId;
  const token = options.token ?? runtimeCfg.token;

  return submitGatewayFeedback(
    {
      scan_id: feedbackInput?.scan_id ?? cached?.scan_id ?? null,
      user_action: userAction,
      notes: typeof feedbackInput?.notes === "string" ? feedbackInput.notes.trim() : "",
      target_url: targetUrl,
      client_reported_verdict: feedbackInput?.verdict || cached?.verdict || null,
      client_reported_score: Number.isFinite(Number(feedbackInput?.risk_score))
        ? Number(feedbackInput.risk_score)
        : cached?.risk_score ?? null,
    },
    {
      baseUrl,
      clientId,
      token,
      fetchImpl: options.fetchImpl,
      timeoutMs: options.timeoutMs,
    }
  );
}

async function alertUserInTab(tabId, messageText) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  const delivered = await sendTabMessageSafe(tabId, {
    type: "PHISHLENS_ALERT_QR",
    message: messageText,
  });
  if (delivered?.ok) {
    return;
  }
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: (text) => {
        window.alert(text);
      },
      args: [messageText],
    });
  } catch {
    // Restricted tabs cannot show scripted page alerts.
  }
}

async function handleQrContextClick(info, tab) {
  const tabId = tab?.id;
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  try {
    const dataUrl = await fetchImageAsDataUrl(info.srcUrl, tabId, info.frameId ?? 0);
    const decoded = await decodeAndAssessQrDataUrl(dataUrl, {
      sourcePageUrl: info.pageUrl || tab?.url || "",
      srcUrl: info.srcUrl,
      sourceLabel: "context_menu",
    });

    if (!decoded.ok || !decoded.record) {
      const reason = decoded.error || "No QR code detected in the selected image.";
      await alertUserInTab(tabId, `PhishLens QR Scanner\n\n${reason}`);
      return;
    }

    const record = decoded.record;
    await sessionSet(SESSION_QR_KEY, record);
    await alertUserInTab(tabId, formatQrAlertMessage(record));
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to scan QR image.";
    await alertUserInTab(tabId, `PhishLens QR Scanner Error\n\n${msg}`);
  }
}

function registerContextMenus() {
  if (typeof chrome === "undefined" || !chrome.contextMenus) {
    return;
  }
  chrome.contextMenus.removeAll(() => {
    void chrome.runtime.lastError;
    chrome.contextMenus.create(
      {
        id: QR_MENU_ID,
        title: "Scan QR with PhishLens",
        contexts: ["image"],
      },
      () => {
        void chrome.runtime.lastError;
      }
    );
  });
}

async function resolveTargetTab(requestedTabId) {
  if (Number.isInteger(requestedTabId) && requestedTabId >= 0) {
    try {
      return await chrome.tabs.get(requestedTabId);
    } catch {
      return null;
    }
  }
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return activeTab || null;
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  chrome.runtime.onInstalled?.addListener(() => {
    void ensureTrustedSessionAccessLevel();
    registerContextMenus();
  });

  chrome.runtime.onStartup?.addListener(() => {
    void ensureTrustedSessionAccessLevel();
    registerContextMenus();
  });

  chrome.contextMenus?.onClicked.addListener((info, tab) => {
    if (info.menuItemId === QR_MENU_ID) {
      void handleQrContextClick(info, tab);
    }
  });

  chrome.tabs?.onRemoved.addListener((tabId) => {
    void clearTabState(tabId);
  });

  chrome.tabs?.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "loading" && changeInfo.url) {
      void getProtectionEnabled().then((enabled) => updateBadge(tabId, "", 0, enabled));
    }
    if ((changeInfo.status === "complete" || changeInfo.url) && tab?.url && isAnalyzableUrl(tab.url)) {
      void sendTabMessageSafe(tabId, { type: "PHISHLENS_TRIGGER_RESCAN" });
    }
  });

  chrome.runtime.onMessage?.addListener((message, sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    if (sender?.id && sender.id !== chrome.runtime.id) {
      return false;
    }
    if (message.target === "offscreen") {
      return false;
    }

    const extensionOrigin = chrome.runtime.getURL("");
    const isExtensionPage = Boolean(
      (!sender?.tab && (!sender?.url || sender.url.startsWith(extensionOrigin))) ||
        (sender?.url && sender.url.startsWith(extensionOrigin))
    );

    if (message.type === "PHISHLENS_ANALYZE_PAGE") {
      const tabId = sender?.tab?.id;
      const rawPayload = message.payload && typeof message.payload === "object" ? message.payload : {};
      const boundPayload = sender?.tab?.url
        ? { ...rawPayload, url: sender.tab.url }
        : rawPayload;
      analyzePagePayload(tabId, boundPayload, { forceRefresh: Boolean(message.forceRefresh) })
        .then((assessment) => sendResponse({ ok: true, assessment }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : "Analysis failed",
          })
        );
      return true;
    }

    if (message.type === "PHISHLENS_SET_PROTECTION") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const enabled = await setProtectionEnabled(message.enabled);
        const targetTab = await resolveTargetTab(message.tabId);
        if (targetTab && Number.isInteger(targetTab.id) && isAnalyzableUrl(targetTab.url)) {
          if (enabled) {
            const freshDom = await sendTabMessageSafe(targetTab.id, {
              type: "PHISHLENS_COLLECT_FEATURES",
            });
            const assessment = await analyzePagePayload(
              targetTab.id,
              freshDom?.payload || { url: targetTab.url, title: targetTab.title || "", features: {} },
              { forceRefresh: true }
            );
            sendResponse({ ok: true, protectionEnabled: enabled, assessment });
            return;
          }
          const paused = await analyzePagePayload(
            targetTab.id,
            { url: targetTab.url, title: targetTab.title || "", features: {} },
            { forceRefresh: true }
          );
          sendResponse({ ok: true, protectionEnabled: enabled, assessment: paused });
          return;
        }
        sendResponse({ ok: true, protectionEnabled: enabled, assessment: null });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to toggle protection",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_SET_DEFENSE_MODE") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const defenseMode = await setDefenseMode(message.mode);
        const targetTab = await resolveTargetTab(message.tabId);
        if (targetTab && Number.isInteger(targetTab.id) && isAnalyzableUrl(targetTab.url)) {
          const freshDom = await sendTabMessageSafe(targetTab.id, {
            type: "PHISHLENS_COLLECT_FEATURES",
          });
          const assessment = await analyzePagePayload(
            targetTab.id,
            freshDom?.payload || { url: targetTab.url, title: targetTab.title || "", features: {} },
            { forceRefresh: true }
          );
          sendResponse({
            ok: true,
            defenseMode,
            defenseStats: assessment?.defense_stats || normalizeDefenseStats(null),
            assessment,
          });
          return;
        }
        sendResponse({ ok: true, defenseMode, defenseStats: normalizeDefenseStats(null), assessment: null });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to update defense mode",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_SET_MANUAL_LOCK") {
      (async () => {
        const targetTab = isExtensionPage
          ? await resolveTargetTab(message.tabId)
          : sender?.tab || null;
        if (!isExtensionPage && !Number.isInteger(sender?.tab?.id)) {
          sendResponse({ ok: false, error: "Unauthorized sender context." });
          return;
        }
        if (!targetTab || !Number.isInteger(targetTab.id)) {
          sendResponse({ ok: false, error: "No active web tab available to lock." });
          return;
        }
        const cached = await getTabAssessment(targetTab.id);
        const effectiveUrl = targetTab.url || cached?.url || "";
        if (!effectiveUrl || !isAnalyzableUrl(effectiveUrl)) {
          sendResponse({ ok: false, error: "Manual form locking applies only to web pages." });
          return;
        }
        const stats = await getTabDefenseStats(targetTab.id, effectiveUrl);
        stats.manual_lock = Boolean(message.locked);
        stats.last_event_reason = stats.manual_lock
          ? "Manual analyst form shield engaged"
          : "Manual form lock released";
        stats.last_event_at = new Date().toISOString();
        const savedStats = await saveTabDefenseStats(targetTab.id, stats, effectiveUrl);

        let assessment = cached;
        if (!assessment || assessment.url !== effectiveUrl) {
          const freshDom = await sendTabMessageSafe(targetTab.id, {
            type: "PHISHLENS_COLLECT_FEATURES",
          });
          assessment = await analyzePagePayload(
            targetTab.id,
            freshDom?.payload || { url: effectiveUrl, title: targetTab.title || "", features: {} },
            { forceRefresh: false }
          );
        }

        const updatedAssessment = {
          ...assessment,
          defense_mode: await getDefenseMode(),
          defense_stats: savedStats,
          manual_lock: savedStats.manual_lock,
        };
        await saveTabAssessment(targetTab.id, updatedAssessment);
        await sendTabMessageSafe(targetTab.id, {
          type: "PHISHLENS_APPLY_ASSESSMENT",
          assessment: updatedAssessment,
        });
        sendResponse({
          ok: true,
          defenseStats: savedStats,
          assessment: updatedAssessment,
        });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to toggle manual form lock",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_RECORD_DEFENSE_EVENT") {
      const tabId = sender?.tab?.id;
      const tabUrl = sender?.tab?.url || "";
      if (!Number.isInteger(tabId) || tabId < 0) {
        sendResponse({ ok: false, error: "Missing sender tab context." });
        return false;
      }
      const eventType = String(message.eventType || "").toLowerCase();
      if (!["submit", "paste", "tamper"].includes(eventType)) {
        sendResponse({ ok: false, error: "Invalid defense event type." });
        return false;
      }
      recordTabDefenseEvent(tabId, eventType, message.count ?? 1, message.reason || "", tabUrl)
        .then(async (defenseStats) => {
          const cached = await getTabAssessment(tabId);
          if (cached && (!tabUrl || cached.url === tabUrl)) {
            await saveTabAssessment(tabId, { ...cached, defense_stats: defenseStats });
          }
          sendResponse({ ok: true, defenseStats });
        })
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : "Failed to record defense event",
          })
        );
      return true;
    }

    if (message.type === "PHISHLENS_GET_POPUP_STATE") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const protectionEnabled = await getProtectionEnabled();
        const defenseMode = await getDefenseMode();
        const targetTab = await resolveTargetTab(message.tabId);
        const lastQr = await sessionGet(SESSION_QR_KEY);

        if (!targetTab || !Number.isInteger(targetTab.id)) {
          const gatewayConfig = await getGatewayStatusSummary();
          sendResponse({
            ok: true,
            unsupported: true,
            protectionEnabled,
            defenseMode,
            defenseStats: normalizeDefenseStats(null),
            gatewayConfig,
            assessment: null,
            pageQrs: [],
            lastQr,
          });
          return;
        }

        let assessment = await getTabAssessment(targetTab.id);
        const effectiveUrl = targetTab.url || assessment?.url || "";

        if (!effectiveUrl || !isAnalyzableUrl(effectiveUrl)) {
          const gatewayConfig = await getGatewayStatusSummary();
          sendResponse({
            ok: true,
            unsupported: true,
            protectionEnabled,
            defenseMode,
            defenseStats: normalizeDefenseStats(null),
            gatewayConfig,
            assessment: {
              url: effectiveUrl,
              domain: extractDomain(effectiveUrl),
              verdict: "safe",
              risk_level: RISK_LEVELS.LOW,
              risk_score: 0,
              flags: [],
              reasons: [],
              forms_extracted: [],
              vector_breakdown: { url_risk: 0, dom_traps: 0, form_exfil: 0, qr_risk: 0 },
              url_features: {},
              summary: "Internal browser pages are excluded from scanning.",
              ml_status: "idle",
            },
            pageQrs: [],
            lastQr,
          });
          return;
        }

        if (
          !assessment ||
          assessment.url !== effectiveUrl ||
          Boolean(assessment.protection_paused) === protectionEnabled ||
          message.forceRefresh
        ) {
          const freshDom = await sendTabMessageSafe(targetTab.id, {
            type: "PHISHLENS_COLLECT_FEATURES",
          });
          assessment = await analyzePagePayload(
            targetTab.id,
            freshDom?.payload || { url: effectiveUrl, title: targetTab.title || "", features: {} },
            { forceRefresh: Boolean(message.forceRefresh) }
          );
        }

        const pendingQrJob = inFlightQrScans.get(targetTab.id);
        if (pendingQrJob) {
          await pendingQrJob.catch(() => {});
          assessment = (await getTabAssessment(targetTab.id)) || assessment;
        }

        const bypass = await getTabBypass(targetTab.id);
        const defenseStats = await getTabDefenseStats(targetTab.id, effectiveUrl);
        if (assessment) {
          assessment = {
            ...assessment,
            defense_mode: defenseMode,
            defense_stats: defenseStats,
            manual_lock: Boolean(defenseStats.manual_lock),
            vector_breakdown:
              assessment.vector_breakdown || computeThreatVectorBreakdown(assessment),
          };
        }
        const cachedQrs = await getTabPageQrs(targetTab.id);
        const pageQrs =
          cachedQrs && cachedQrs.url === (assessment?.url || effectiveUrl)
            ? cachedQrs.records
            : [];
        const gatewayConfig = await getGatewayStatusSummary();

        sendResponse({
          ok: true,
          unsupported: false,
          protectionEnabled,
          defenseMode,
          defenseStats,
          bypassed: Boolean(bypass && bypass.url === effectiveUrl),
          tabId: targetTab.id,
          gatewayConfig,
          assessment,
          pageQrs,
          lastQr,
        });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: redactSecretMaterial(err instanceof Error ? err.message : "Failed to load popup telemetry"),
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_GET_GATEWAY_CONFIG") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      getGatewayStatusSummary()
        .then((config) => sendResponse({ ok: true, config }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: redactSecretMaterial(err instanceof Error ? err.message : "Failed to read gateway config."),
          })
        );
      return true;
    }

    if (message.type === "PHISHLENS_SET_GATEWAY_CONFIG") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const result = await setGatewaySessionConfig({
          baseUrl: message.baseUrl,
          clientId: message.clientId,
          token: message.token,
        });
        if (!result.ok) {
          sendResponse(result);
          return;
        }
        const targetTab = await resolveTargetTab(message.tabId);
        let refreshedAssessment = null;
        if (targetTab && Number.isInteger(targetTab.id) && isAnalyzableUrl(targetTab.url)) {
          const freshDom = await sendTabMessageSafe(targetTab.id, {
            type: "PHISHLENS_COLLECT_FEATURES",
          });
          refreshedAssessment = await analyzePagePayload(
            targetTab.id,
            freshDom?.payload || { url: targetTab.url, title: targetTab.title || "", features: {} },
            { forceRefresh: true }
          );
        }
        sendResponse({ ok: true, config: result.config, assessment: refreshedAssessment });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: redactSecretMaterial(err instanceof Error ? err.message : "Failed to save gateway configuration."),
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_CLEAR_GATEWAY_TOKEN") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const cleared = await clearGatewaySessionToken();
        memoryAssessments.clear();
        const targetTab = await resolveTargetTab(message.tabId);
        let refreshedAssessment = null;
        if (targetTab && Number.isInteger(targetTab.id) && isAnalyzableUrl(targetTab.url)) {
          const freshDom = await sendTabMessageSafe(targetTab.id, {
            type: "PHISHLENS_COLLECT_FEATURES",
          });
          refreshedAssessment = await analyzePagePayload(
            targetTab.id,
            freshDom?.payload || { url: targetTab.url, title: targetTab.title || "", features: {} },
            { forceRefresh: true }
          );
        }
        sendResponse({ ok: true, config: cleared.config, assessment: refreshedAssessment });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: redactSecretMaterial(err instanceof Error ? err.message : "Failed to clear session token."),
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_TEST_GATEWAY_CONNECTION") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const runtimeCfg = await getGatewayRuntimeConfig({ includeToken: false });
        const diag = await fetchGatewayDiagnostics({
          baseUrl: message.baseUrl ?? runtimeCfg.baseUrl,
        });
        sendResponse(diag);
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: redactSecretMaterial(err instanceof Error ? err.message : "Gateway probe failed."),
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_FETCH_SCAN_STATUS") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const runtimeCfg = await getGatewayRuntimeConfig({ includeToken: true });
        const assessment = await fetchGatewayScanById(
          message.scanId,
          message.url || "",
          runtimeCfg
        );
        sendResponse({ ok: assessment.ok, assessment });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: redactSecretMaterial(err instanceof Error ? err.message : "Failed to fetch scan status."),
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_CAPTURE_VISIBLE_TAB_QR") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const targetTab = await resolveTargetTab(message.tabId);
        if (!targetTab || !Number.isInteger(targetTab.windowId)) {
          sendResponse({ ok: false, error: "No active browser tab available to capture." });
          return;
        }
        const dataUrl = await chrome.tabs.captureVisibleTab(targetTab.windowId, {
          format: "png",
        });
        const decoded = await decodeAndAssessQrDataUrl(dataUrl, {
          sourcePageUrl: targetTab.url || "",
          srcUrl: targetTab.url || "visible-tab-screenshot",
          sourceLabel: "capture_visible_tab",
        });
        if (!decoded.ok || !decoded.record) {
          sendResponse({
            ok: false,
            error: decoded.error || "No QR code found in the visible tab screenshot.",
          });
          return;
        }
        await sessionSet(SESSION_QR_KEY, decoded.record);
        sendResponse({ ok: true, record: decoded.record });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Visible tab QR capture failed.",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_SCAN_QR_DATA_URL") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const dataUrl = typeof message.dataUrl === "string" ? message.dataUrl.trim() : "";
        if (!isImageDataUrl(dataUrl) || dataUrl.length > CONFIG.MAX_QR_IMAGE_BYTES * 1.4) {
          sendResponse({ ok: false, error: "Invalid or oversized image data URL." });
          return;
        }
        const decoded = await decodeAndAssessQrDataUrl(dataUrl, {
          sourcePageUrl: "",
          srcUrl: message.fileName || "uploaded-image",
          sourceLabel: message.sourceLabel || "popup_upload",
        });
        if (!decoded.ok || !decoded.record) {
          sendResponse({ ok: false, error: decoded.error || "No QR code detected." });
          return;
        }
        await sessionSet(SESSION_QR_KEY, decoded.record);
        sendResponse({ ok: true, record: decoded.record });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "QR scan failed.",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_SCAN_PAGE_QRS") {
      if (!isExtensionPage) {
        sendResponse({ ok: false, error: "Unauthorized sender context." });
        return false;
      }
      (async () => {
        const targetTab = await resolveTargetTab(message.tabId);
        const cachedAssessment =
          targetTab && Number.isInteger(targetTab.id) ? await getTabAssessment(targetTab.id) : null;
        const effectiveUrl = targetTab?.url || cachedAssessment?.url || "";
        if (!targetTab || !Number.isInteger(targetTab.id) || !isAnalyzableUrl(effectiveUrl)) {
          sendResponse({ ok: true, records: [] });
          return;
        }
        const collected = await sendTabMessageSafe(targetTab.id, {
          type: "PHISHLENS_COLLECT_QR_CANDIDATES",
          maxCount: 10,
        });
        const candidates = Array.isArray(collected?.candidates) ? collected.candidates : [];
        const records = await scanCandidatesForTab(targetTab.id, effectiveUrl, candidates);
        const assessment = (await getTabAssessment(targetTab.id)) || cachedAssessment;
        if (assessment) {
          await applyPageQrRecordsToAssessment(tabIdOrZero(targetTab.id), assessment, records);
        }
        sendResponse({ ok: true, records });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Page QR sweep failed.",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_CLOSE_UNSAFE_TAB") {
      const tabId = sender?.tab?.id;
      if (Number.isInteger(tabId) && tabId >= 0) {
        chrome.tabs
          .query({ currentWindow: true })
          .then(async (tabs) => {
            if (tabs.length > 1) {
              await chrome.tabs.remove(tabId);
            } else {
              await chrome.tabs.update(tabId, { url: "about:blank" });
            }
          })
          .catch(() => {});
      }
      sendResponse({ ok: true });
      return false;
    }

    if (message.type === "PHISHLENS_CLEAR_TAB_BYPASS") {
      (async () => {
        const targetTab = isExtensionPage
          ? await resolveTargetTab(message.tabId)
          : sender?.tab || null;
        if (!isExtensionPage && !Number.isInteger(sender?.tab?.id)) {
          sendResponse({ ok: false, error: "Unauthorized sender context." });
          return;
        }
        const tabId = targetTab?.id;
        if (Number.isInteger(tabId) && tabId >= 0) {
          await clearTabBypass(tabId);
          const cached = await getTabAssessment(tabId);
          if (cached) {
            const restored = {
              ...cached,
              bypassed: false,
              defense_mode: await getDefenseMode(),
              defense_stats: await getTabDefenseStats(tabId, cached.url),
            };
            await saveTabAssessment(tabId, restored);
            await sendTabMessageSafe(tabId, {
              type: "PHISHLENS_APPLY_ASSESSMENT",
              assessment: restored,
            });
          }
        }
        sendResponse({ ok: true });
      })().catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to restore shield",
        })
      );
      return true;
    }

    if (message.type === "PHISHLENS_SUBMIT_FEEDBACK") {
      if (!isExtensionPage) {
        if (message.payload?.user_action !== "override") {
          sendResponse({ ok: false, error: "Unauthorized feedback action from page context." });
          return false;
        }
      }
      const sanitizedFeedback =
        !isExtensionPage && sender?.tab?.url
          ? { ...(message.payload || {}), url: sender.tab.url, source: "overlay" }
          : message.payload;
      submitFeedbackToBackend(sanitizedFeedback, sender?.tab || null)
        .then((result) => sendResponse(result))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : "Feedback submission failed",
          })
        );
      return true;
    }

    return false;
  });
}

function tabIdOrZero(tabId) {
  return Number.isInteger(tabId) && tabId >= 0 ? tabId : 0;
}

// What we have coded so far: Implemented MV3 background.js broker with analyzeThreat(payload), protection & strict-defense modes, manual lock, live blocked-interaction counters, captureVisibleTab QR decoding, and session bypass persistence.
