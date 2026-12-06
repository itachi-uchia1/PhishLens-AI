/**
 * PhishLens AI — Manifest V3 Background Service Worker.
 *
 * Responsibilities:
 * - Coordinate page scans with CONFIG.ML_API_URL (with offline heuristic fallback).
 * - Persist per-tab risk assessments, detected page QR codes, and latest QR scans in session storage.
 * - Manage extension toolbar badge state across tab switches and navigations.
 * - Register and execute "Scan QR with PhishLens" context menu via offscreen decoder.
 * - Support Popup QR Lens upload/paste decoding and active-tab QR sweeps.
 * - Forward feedback actions ("override", "confirm_scam", "false_alarm") to CONFIG.BACKEND_API_URL.
 */

import { CONFIG } from "./config.js";
import {
  buildQrScanRecord,
  extractDomain,
  extractUrlFeatures,
  isAnalyzableUrl,
  isImageDataUrl,
  isValidUserAction,
  normalizeAssessment,
  parseUrlSafe,
} from "./lib/analyzer.js";
import { evaluatePhishingSignals } from "./lib/heuristics.js";

const QR_MENU_ID = "phishlens-scan-qr";
const OFFSCREEN_PATH = "offscreen.html";
const SESSION_TAB_PREFIX = "phishlens_tab_";
const SESSION_PAGE_QRS_PREFIX = "phishlens_page_qrs_";
const SESSION_QR_KEY = "phishlens_last_qr";

// In-memory cache + in-flight deduplication to avoid redundant POSTs on rapid events.
const memoryAssessments = new Map();
const memoryPageQrs = new Map();
const inFlightScans = new Map();
const inFlightQrScans = new Map();
let offscreenCreatePromise = null;
let offscreenQueue = Promise.resolve();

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
  inFlightQrScans.delete(tabId);
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.remove([
        `${SESSION_TAB_PREFIX}${tabId}`,
        `${SESSION_PAGE_QRS_PREFIX}${tabId}`,
      ]);
    }
  } catch {
    // Ignore storage cleanup errors on closed tabs.
  }
}

async function updateBadge(tabId, verdict, qrCount = 0) {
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
    const timer = setTimeout(() => controller.abort(), CONFIG.REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(srcUrl, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} loading image`);
      }
      const contentLen = Number(response.headers.get("content-length") || 0);
      if (Number.isFinite(contentLen) && contentLen > CONFIG.MAX_QR_IMAGE_BYTES) {
        throw new Error("Image size exceeds maximum 10 MiB limit.");
      }
      const rawContentType = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() || "";
      if (rawContentType && !rawContentType.startsWith("image/") && rawContentType !== "application/octet-stream") {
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
  let qrAssessment = null;
  if (CONFIG.QR_SCAN_AUTO_ANALYZE_URL && isAnalyzableUrl(decodedContent)) {
    const parsed = parseUrlSafe(decodedContent);
    qrAssessment = await evaluateWithMlOrFallback({
      request_id: createRequestId("qr"),
      timestamp: new Date().toISOString(),
      scan_type: "qr_code",
      url: decodedContent,
      domain: extractDomain(decodedContent),
      protocol: parsed.protocol,
      source_page_url: meta.sourcePageUrl || "",
      title: "QR Code Payload",
      features: {},
    });
  }

  const record = buildQrScanRecord(decodedContent, qrAssessment, meta);
  return { ok: true, record };
}

/**
 * Scan candidate <img> / <canvas> items from a tab for QR codes.
 * Silently ignores non-QR images so normal pages never emit errors.
 */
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
  let nextSummary = current.summary;

  if (riskyQrs.length > 0 && !existingFlags.some((f) => f.id === "embedded_risky_qr")) {
    const worstQr = riskyQrs[0];
    nextFlags.unshift({
      id: "embedded_risky_qr",
      severity: worstQr.verdict === "critical" ? "critical" : "suspicious",
      title: `Embedded Risky QR Payload (${riskyQrs.length})`,
      detail: `Page contains a QR code targeting ${worstQr.domain || worstQr.content} (${worstQr.verdict.toUpperCase()} ${worstQr.risk_score}/100).`,
    });
    // Raise non-critical page telemetry to suspicious so popup highlights quishing
    // without covering a QR gallery page in a full-screen red lock overlay.
    if (nextVerdict === "safe") {
      nextVerdict = "suspicious";
      nextScore = Math.max(nextScore, Math.min(68, Math.max(48, worstQr.risk_score - 15)));
      nextSummary =
        "Embedded QR payload points to a flagged phishing target. Inspect QR Lens tab before scanning.";
    }
  }

  const updated = {
    ...current,
    risk_score: nextScore,
    verdict: nextVerdict,
    flags: nextFlags,
    summary: nextSummary,
    detected_qr_count: records.length,
  };
  await saveTabAssessment(tabId, updated);
  await updateBadge(tabId, updated.verdict, records.length);
  await sendTabMessageSafe(tabId, {
    type: "PHISHLENS_APPLY_ASSESSMENT",
    assessment: updated,
  });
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
      detected_qr_count: 0,
    };
  }

  if (!forceRefresh && Number.isInteger(tabId)) {
    const cached = await getTabAssessment(tabId);
    if (
      cached &&
      cached.url === targetUrl &&
      Date.now() - Number(cached.cached_at || 0) < CONFIG.CACHE_TTL_MS
    ) {
      await updateBadge(tabId, cached.verdict, cached.detected_qr_count || 0);
      return cached;
    }
  }

  const dedupeKey = `${tabId ?? "none"}:${targetUrl}`;
  if (!forceRefresh && inFlightScans.has(dedupeKey)) {
    return inFlightScans.get(dedupeKey);
  }

  const task = (async () => {
    const urlInfo = parseUrlSafe(targetUrl);
    const featuresObj =
      pagePayload?.features && typeof pagePayload.features === "object"
        ? pagePayload.features
        : {};
    const mlRequestPayload = {
      request_id: createRequestId("scan"),
      timestamp: new Date().toISOString(),
      scan_type: "page",
      url: targetUrl,
      domain: extractDomain(targetUrl),
      protocol: urlInfo.protocol,
      title: typeof pagePayload?.title === "string" ? pagePayload.title : "",
      url_features: extractUrlFeatures(targetUrl),
      features: featuresObj,
    };

    const assessment = await evaluateWithMlOrFallback(mlRequestPayload);
    if (Number.isInteger(tabId) && tabId >= 0) {
      await saveTabAssessment(tabId, assessment);
      await updateBadge(tabId, assessment.verdict);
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

    let alertText = `PhishLens QR Scan Result\n\nContent:\n${record.content}`;
    if (record.upi) {
      alertText += `\n\nUPI Payee: ${record.upi.payee_vpa || "n/a"}\nAmount: ${record.upi.currency} ${record.upi.amount}`;
    }
    if (record.assessment || record.dangerous_scheme) {
      alertText += `\n\nThreat Verdict: ${record.verdict.toUpperCase()} (${record.risk_score}/100)\n${record.summary}`;
    }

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
  void clearTabState(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    void updateBadge(tabId, "safe");
  }
  if ((changeInfo.status === "complete" || changeInfo.url) && tab?.url && isAnalyzableUrl(tab.url)) {
    void sendTabMessageSafe(tabId, { type: "PHISHLENS_TRIGGER_RESCAN" });
  }
});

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

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }
  if (sender?.id && sender.id !== chrome.runtime.id) {
    return false;
  }
  if (message.target === "offscreen") {
    return false;
  }

  const extensionOrigin = new URL(chrome.runtime.getURL("")).origin;
  const senderUrlOrigin =
    typeof sender?.url === "string" ? parseUrlSafe(sender.url).parsed?.origin || "" : "";
  const senderOrigin = typeof sender?.origin === "string" ? sender.origin : senderUrlOrigin;
  const isExtensionPage =
    (!sender?.id || sender.id === chrome.runtime.id) && senderOrigin === extensionOrigin;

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

  if (message.type === "PHISHLENS_GET_POPUP_STATE") {
    if (!isExtensionPage) {
      sendResponse({ ok: false, error: "Unauthorized sender context." });
      return false;
    }
    (async () => {
      const targetTab = await resolveTargetTab(message.tabId);
      const lastQr = await sessionGet(SESSION_QR_KEY);

      if (!targetTab || !Number.isInteger(targetTab.id)) {
        sendResponse({ ok: true, unsupported: true, assessment: null, pageQrs: [], lastQr });
        return;
      }

      let assessment = await getTabAssessment(targetTab.id);
      const effectiveUrl = targetTab.url || assessment?.url || "";

      if (!effectiveUrl || !isAnalyzableUrl(effectiveUrl)) {
        sendResponse({
          ok: true,
          unsupported: true,
          assessment: {
            url: effectiveUrl,
            domain: extractDomain(effectiveUrl),
            verdict: "safe",
            risk_score: 0,
            flags: [],
            summary: "Internal browser pages are excluded from scanning.",
            ml_status: "idle",
          },
          pageQrs: [],
          lastQr,
        });
        return;
      }

      if (!assessment || assessment.url !== effectiveUrl || message.forceRefresh) {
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

      const cachedQrs = await getTabPageQrs(targetTab.id);
      const pageQrs = cachedQrs && cachedQrs.url === (assessment?.url || effectiveUrl) ? cachedQrs.records : [];

      sendResponse({
        ok: true,
        unsupported: false,
        tabId: targetTab.id,
        assessment,
        pageQrs,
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
      const cachedAssessment = targetTab && Number.isInteger(targetTab.id) ? await getTabAssessment(targetTab.id) : null;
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

  if (message.type === "PHISHLENS_SUBMIT_FEEDBACK") {
    if (!isExtensionPage) {
      if (message.payload?.user_action !== "override") {
        sendResponse({ ok: false, error: "Unauthorized feedback action from page context." });
        return false;
      }
    }
    const sanitizedFeedback = !isExtensionPage && sender?.tab?.url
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

function tabIdOrZero(tabId) {
  return Number.isInteger(tabId) && tabId >= 0 ? tabId : 0;
}

// What we have coded so far: Upgraded background.js with serialized offscreen QR decoding, automatic page QR detection, interactive popup QR upload/sweep handlers, and ML/Backend telemetry orchestration.
