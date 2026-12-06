/**
 * PhishLens AI — Manifest V3 Background Service Worker.
 *
 * Responsibilities:
 * - Coordinate page scans with CONFIG.ML_API_URL (with offline heuristic fallback).
 * - Persist per-tab risk assessments and latest QR scan results in session storage.
 * - Manage extension toolbar badge state across tab switches and navigations.
 * - Register and execute "Scan QR with PhishLens" context menu via offscreen decoder.
 * - Forward feedback actions ("override", "confirm_scam", "false_alarm") to CONFIG.BACKEND_API_URL.
 */

import { CONFIG } from "./config.js";
import {
  extractDomain,
  isAnalyzableUrl,
  isValidUserAction,
  normalizeAssessment,
  parseUrlSafe,
} from "./lib/analyzer.js";
import { evaluatePhishingSignals } from "./lib/heuristics.js";

const QR_MENU_ID = "phishlens-scan-qr";
const OFFSCREEN_PATH = "offscreen.html";
const SESSION_TAB_PREFIX = "phishlens_tab_";
const SESSION_QR_KEY = "phishlens_last_qr";

// In-memory cache + in-flight deduplication to avoid redundant POSTs on rapid events.
const memoryAssessments = new Map();
const inFlightScans = new Map();
let offscreenCreatePromise = null;

function createRequestId(prefix = "pl") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

async function sessionSet(key, value) {
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.set({ [key]: value });
    }
  } catch {
    // Non-fatal fallback to in-memory cache when session storage is unavailable.
  }
}

async function sessionGet(key) {
  try {
    if (chrome.storage?.session) {
      const data = await chrome.storage.session.get(key);
      return data?.[key] ?? null;
    }
  } catch {
    // Fall through to null.
  }
  return null;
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

async function clearTabAssessment(tabId) {
  memoryAssessments.delete(tabId);
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.remove(`${SESSION_TAB_PREFIX}${tabId}`);
    }
  } catch {
    // Ignore storage cleanup errors on closed tabs.
  }
}

async function updateBadge(tabId, verdict) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  try {
    if (verdict === "critical") {
      await chrome.action.setBadgeText({ tabId, text: "!" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#EF4444" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
      }
    } else if (verdict === "suspicious") {
      await chrome.action.setBadgeText({ tabId, text: "?" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#F59E0B" });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: "#0B1221" });
      }
    } else {
      await chrome.action.setBadgeText({ tabId, text: "" });
    }
  } catch {
    // Tab may have closed before badge update completed.
  }
}

async function postJsonWithTimeout(url, body, timeoutMs = CONFIG.REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    const text = await response.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { raw: text };
      }
    }

    if (!response.ok) {
      const errMsg =
        parsed && typeof parsed.error === "string"
          ? parsed.error
          : `HTTP ${response.status} from ${url}`;
      throw new Error(errMsg);
    }

    return parsed ?? {};
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Send a page or QR scan payload to CONFIG.ML_API_URL, falling back deterministically
 * to local heuristics if the ML service is unreachable so protection never fails open.
 */
async function evaluateWithMlOrFallback(scanPayload) {
  try {
    const mlResponse = await postJsonWithTimeout(CONFIG.ML_API_URL, scanPayload);
    return normalizeAssessment(
      mlResponse,
      scanPayload.url,
      CONFIG.THRESHOLDS,
      "ml_server"
    );
  } catch (err) {
    const fallbackRaw = evaluatePhishingSignals(scanPayload, CONFIG.THRESHOLDS);
    const normalized = normalizeAssessment(
      fallbackRaw,
      scanPayload.url,
      CONFIG.THRESHOLDS,
      "local_fallback"
    );
    normalized.ml_error = err instanceof Error ? err.message : "ML endpoint unavailable";
    return normalized;
  }
}

async function sendTabMessageSafe(tabId, message, options = undefined) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return null;
  }
  try {
    return await chrome.tabs.sendMessage(tabId, message, options);
  } catch {
    // Receiving content script may not exist on restricted or unloaded tabs.
    return null;
  }
}

async function analyzePagePayload(tabId, pagePayload, { forceRefresh = false } = {}) {
  const targetUrl = typeof pagePayload?.url === "string" ? pagePayload.url : "";
  if (!isAnalyzableUrl(targetUrl)) {
    await updateBadge(tabId, "safe");
    return {
      ok: true,
      unsupported: true,
      url: targetUrl,
      domain: extractDomain(targetUrl),
      verdict: "safe",
      risk_score: 0,
      flags: [],
      summary: "Internal browser pages are excluded from scanning.",
      ml_status: "idle",
    };
  }

  if (!forceRefresh && Number.isInteger(tabId)) {
    const cached = await getTabAssessment(tabId);
    if (
      cached &&
      cached.url === targetUrl &&
      Date.now() - Number(cached.cached_at || 0) < CONFIG.CACHE_TTL_MS
    ) {
      await updateBadge(tabId, cached.verdict);
      return cached;
    }
  }

  const dedupeKey = `${tabId ?? "none"}:${targetUrl}`;
  if (!forceRefresh && inFlightScans.has(dedupeKey)) {
    return inFlightScans.get(dedupeKey);
  }

  const task = (async () => {
    const urlInfo = parseUrlSafe(targetUrl);
    const mlRequestPayload = {
      request_id: createRequestId("scan"),
      timestamp: new Date().toISOString(),
      scan_type: "page",
      url: targetUrl,
      domain: extractDomain(targetUrl),
      protocol: urlInfo.protocol,
      title: typeof pagePayload?.title === "string" ? pagePayload.title : "",
      features:
        pagePayload?.features && typeof pagePayload.features === "object"
          ? pagePayload.features
          : {},
    };

    const assessment = await evaluateWithMlOrFallback(mlRequestPayload);
    if (Number.isInteger(tabId) && tabId >= 0) {
      await saveTabAssessment(tabId, assessment);
      await updateBadge(tabId, assessment.verdict);
      await sendTabMessageSafe(tabId, {
        type: "PHISHLENS_APPLY_ASSESSMENT",
        assessment,
      });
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

async function submitFeedbackToBackend(feedbackInput, senderTab = null) {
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

  const payload = {
    event_id: createRequestId("evt"),
    timestamp: new Date().toISOString(),
    user_action: userAction,
    source:
      typeof feedbackInput?.source === "string" && feedbackInput.source.trim()
        ? feedbackInput.source.trim()
        : "popup",
    url: targetUrl,
    domain: extractDomain(targetUrl),
    verdict: feedbackInput?.verdict || cached?.verdict || "unknown",
    risk_score: Number.isFinite(Number(feedbackInput?.risk_score))
      ? Number(feedbackInput.risk_score)
      : cached?.risk_score ?? 0,
    flags: Array.isArray(feedbackInput?.flags)
      ? feedbackInput.flags
      : (cached?.flags || []).map((f) => f.title),
    notes: typeof feedbackInput?.notes === "string" ? feedbackInput.notes.trim() : "",
  };

  try {
    const responseData = await postJsonWithTimeout(CONFIG.BACKEND_API_URL, payload);
    return { ok: true, payload, response: responseData };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Failed to reach backend feedback server.",
      payload,
    };
  }
}

/**
 * Convert an ArrayBuffer into a base64 Data URL in fixed-size chunks
 * so large images never overflow the JS call stack.
 */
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
    if (srcUrl.length > CONFIG.MAX_QR_IMAGE_BYTES * 1.4) {
      throw new Error("QR image exceeds maximum allowed size.");
    }
    return srcUrl;
  }

  if (srcUrl.startsWith("http://") || srcUrl.startsWith("https://")) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CONFIG.REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(srcUrl, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} loading image`);
      }
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength === 0 || buffer.byteLength > CONFIG.MAX_QR_IMAGE_BYTES) {
        throw new Error("Image size is empty or exceeds maximum 10 MiB limit.");
      }
      const contentType = response.headers.get("content-type")?.split(";")[0]?.trim() || "image/png";
      return arrayBufferToDataUrl(buffer, contentType);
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
    justification: "Rasterize right-clicked image onto a canvas to decode QR codes offline.",
  });
  try {
    await offscreenCreatePromise;
  } finally {
    offscreenCreatePromise = null;
  }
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
    // Restricted tabs (chrome://, Web Store) cannot show scripted page alerts.
  }
}

async function handleQrContextClick(info, tab) {
  const tabId = tab?.id;
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }
  try {
    const dataUrl = await fetchImageAsDataUrl(info.srcUrl, tabId, info.frameId ?? 0);
    await ensureOffscreenDocument();
    const decodeResult = await chrome.runtime.sendMessage({
      target: "offscreen",
      type: "PHISHLENS_DECODE_QR",
      dataUrl,
    });

    if (!decodeResult?.ok || !decodeResult.content) {
      const reason = decodeResult?.error || "No QR code detected in the selected image.";
      await alertUserInTab(tabId, `PhishLens QR Scanner\n\n${reason}`);
      return;
    }

    const decodedContent = String(decodeResult.content).trim();
    let qrAssessment = null;
    let alertText = `PhishLens QR Scan Result\n\nContent:\n${decodedContent}`;

    if (CONFIG.QR_SCAN_AUTO_ANALYZE_URL && isAnalyzableUrl(decodedContent)) {
      const parsed = parseUrlSafe(decodedContent);
      qrAssessment = await evaluateWithMlOrFallback({
        request_id: createRequestId("qr"),
        timestamp: new Date().toISOString(),
        scan_type: "qr_code",
        url: decodedContent,
        domain: extractDomain(decodedContent),
        protocol: parsed.protocol,
        source_page_url: info.pageUrl || tab?.url || "",
        title: "QR Code Payload",
        features: {},
      });
      alertText += `\n\nThreat Verdict: ${qrAssessment.verdict.toUpperCase()} (${qrAssessment.risk_score}/100)\n${qrAssessment.summary}`;
    }

    await sessionSet(SESSION_QR_KEY, {
      content: decodedContent,
      srcUrl: info.srcUrl,
      scanned_at: new Date().toISOString(),
      assessment: qrAssessment,
    });

    await alertUserInTab(tabId, alertText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to scan QR image.";
    await alertUserInTab(tabId, `PhishLens QR Scanner Error\n\n${msg}`);
  }
}

function registerContextMenus() {
  if (!chrome.contextMenus) {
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

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenus();
});

chrome.runtime.onStartup.addListener(() => {
  registerContextMenus();
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === QR_MENU_ID) {
    void handleQrContextClick(info, tab);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void clearTabAssessment(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    void updateBadge(tabId, "safe");
  }
  if (changeInfo.status === "complete" && tab?.url && isAnalyzableUrl(tab.url)) {
    void sendTabMessageSafe(tabId, { type: "PHISHLENS_TRIGGER_RESCAN" });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }
  if (message.target === "offscreen") {
    return false;
  }

  if (message.type === "PHISHLENS_ANALYZE_PAGE") {
    const tabId = sender?.tab?.id;
    analyzePagePayload(tabId, message.payload, { forceRefresh: Boolean(message.forceRefresh) })
      .then((assessment) => sendResponse({ ok: true, assessment }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Analysis failed",
        })
      );
    return true;
  }

  if (message.type === "PHISHLENS_GET_POPUP_STATE") {
    (async () => {
      const requestedTabId = message.tabId;
      let targetTab = null;
      if (Number.isInteger(requestedTabId) && requestedTabId >= 0) {
        try {
          targetTab = await chrome.tabs.get(requestedTabId);
        } catch {
          targetTab = null;
        }
      }
      if (!targetTab) {
        const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
        targetTab = activeTab || null;
      }

      const lastQr = await sessionGet(SESSION_QR_KEY);
      if (!targetTab || !Number.isInteger(targetTab.id)) {
        sendResponse({ ok: true, unsupported: true, assessment: null, lastQr });
        return;
      }

      if (!isAnalyzableUrl(targetTab.url)) {
        sendResponse({
          ok: true,
          unsupported: true,
          assessment: {
            url: targetTab.url || "",
            domain: extractDomain(targetTab.url || ""),
            verdict: "safe",
            risk_score: 0,
            flags: [],
            summary: "Internal browser pages are excluded from scanning.",
            ml_status: "idle",
          },
          lastQr,
        });
        return;
      }

      let assessment = await getTabAssessment(targetTab.id);
      if (!assessment || assessment.url !== targetTab.url || message.forceRefresh) {
        const freshDom = await sendTabMessageSafe(targetTab.id, {
          type: "PHISHLENS_COLLECT_FEATURES",
        });
        assessment = await analyzePagePayload(
          targetTab.id,
          freshDom?.payload || { url: targetTab.url, title: targetTab.title || "", features: {} },
          { forceRefresh: Boolean(message.forceRefresh) }
        );
      }

      sendResponse({
        ok: true,
        unsupported: false,
        tabId: targetTab.id,
        assessment,
        lastQr,
      });
    })().catch((err) =>
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : "Failed to load popup telemetry",
      })
    );
    return true;
  }

  if (message.type === "PHISHLENS_SUBMIT_FEEDBACK") {
    submitFeedbackToBackend(message.payload, sender?.tab || null)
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

// What we have coded so far: Implemented MV3 ES-module background.js handling ML scans, offline fallback, QR context menu decoding, badge sync, and backend feedback logging.
