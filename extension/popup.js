/**
 * PhishLens AI — Cyber-HUD Popup Controller.
 *
 * Manages:
 * - Animated 220-degree SVG risk gauge + glowing pointer tip + count-up score readout.
 * - Live Shield view (target strip, mini telemetry chips, signal flags, Confirm Scam / False Alarm).
 * - QR Scanner view (drag-and-drop / file picker / Ctrl+V paste QR decode + active-tab QR sweep).
 */

import { clampScore } from "./lib/analyzer.js";

const GAUGE_CX = 110;
const GAUGE_CY = 112;
const GAUGE_RADIUS = 80;
const GAUGE_SWEEP_DEG = 220;
const GAUGE_START_DEG = 160;
const GAUGE_ARC_LENGTH = (2 * Math.PI * GAUGE_RADIUS * GAUGE_SWEEP_DEG) / 360;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

const elements = {
  mlStatusPill: document.getElementById("ml-status-pill"),
  mlStatusText: document.getElementById("ml-status-text"),
  btnRescan: document.getElementById("btn-rescan"),
  tabBtnShield: document.getElementById("tab-btn-shield"),
  tabBtnQr: document.getElementById("tab-btn-qr"),
  tabQrCount: document.getElementById("tab-qr-count"),
  panelShield: document.getElementById("panel-shield"),
  panelQr: document.getElementById("panel-qr"),

  targetDomain: document.getElementById("target-domain"),
  targetUrl: document.getElementById("target-url"),
  gaugeArc: document.getElementById("gauge-arc"),
  gaugeTip: document.getElementById("gauge-tip"),
  riskScore: document.getElementById("risk-score"),
  verdictPill: document.getElementById("verdict-pill"),
  verdictSummary: document.getElementById("verdict-summary"),
  chipOrigin: document.getElementById("chip-origin"),
  chipForms: document.getElementById("chip-forms"),
  chipQrs: document.getElementById("chip-qrs"),
  chipQrBtn: document.getElementById("chip-qr-btn"),
  flagsCount: document.getElementById("flags-count"),
  flagsList: document.getElementById("flags-list"),
  btnConfirmScam: document.getElementById("btn-confirm-scam"),
  btnFalseAlarm: document.getElementById("btn-false-alarm"),
  feedbackStatus: document.getElementById("feedback-status"),

  qrDropzone: document.getElementById("qr-dropzone"),
  qrFileInput: document.getElementById("qr-file-input"),
  qrUploadStatus: document.getElementById("qr-upload-status"),
  qrLatestCard: document.getElementById("qr-latest-card"),
  qrLatestVerdict: document.getElementById("qr-latest-verdict"),
  qrLatestContent: document.getElementById("qr-latest-content"),
  qrLatestSummary: document.getElementById("qr-latest-summary"),
  btnCopyLatestQr: document.getElementById("btn-copy-latest-qr"),
  btnScanPageQrs: document.getElementById("btn-scan-page-qrs"),
  pageQrsList: document.getElementById("page-qrs-list"),
};

const popupState = {
  tabId: null,
  assessment: null,
  unsupported: false,
  submitting: false,
  displayedScore: 0,
  animFrameId: null,
  pageQrs: [],
  lastQr: null,
  autoSweptForTab: false,
};

function switchTab(mode) {
  const showQr = mode === "qr";
  elements.tabBtnShield.classList.toggle("is-active", !showQr);
  elements.tabBtnQr.classList.toggle("is-active", showQr);
  elements.tabBtnShield.setAttribute("aria-selected", String(!showQr));
  elements.tabBtnQr.setAttribute("aria-selected", String(showQr));
  elements.panelShield.hidden = showQr;
  elements.panelQr.hidden = !showQr;

  if (showQr && !popupState.unsupported && popupState.pageQrs.length === 0 && !popupState.autoSweptForTab) {
    popupState.autoSweptForTab = true;
    void triggerActivePageQrSweep();
  }
}

function initializeGaugeGeometry() {
  elements.gaugeArc.style.strokeDasharray = `${GAUGE_ARC_LENGTH} ${GAUGE_ARC_LENGTH}`;
  elements.gaugeArc.style.strokeDashoffset = `${GAUGE_ARC_LENGTH}`;
  positionGaugeTip(0);
}

function positionGaugeTip(score) {
  const bounded = clampScore(score);
  const angleRad = ((GAUGE_START_DEG + (bounded / 100) * GAUGE_SWEEP_DEG) * Math.PI) / 180;
  const cx = GAUGE_CX + GAUGE_RADIUS * Math.cos(angleRad);
  const cy = GAUGE_CY + GAUGE_RADIUS * Math.sin(angleRad);
  elements.gaugeTip.setAttribute("cx", cx.toFixed(2));
  elements.gaugeTip.setAttribute("cy", cy.toFixed(2));
}

function animateScoreValue(targetScore) {
  if (popupState.animFrameId !== null) {
    cancelAnimationFrame(popupState.animFrameId);
    popupState.animFrameId = null;
  }
  const from = popupState.displayedScore;
  const to = clampScore(targetScore);
  if (from === to) {
    elements.riskScore.textContent = String(to).padStart(2, "0");
    return;
  }
  const durationMs = 450;
  const startTs = performance.now();

  const tick = (now) => {
    const progress = Math.min(1, (now - startTs) / durationMs);
    const eased = 1 - Math.pow(1 - progress, 3);
    const current = Math.round(from + (to - from) * eased);
    popupState.displayedScore = current;
    elements.riskScore.textContent = String(current).padStart(2, "0");
    if (progress < 1) {
      popupState.animFrameId = requestAnimationFrame(tick);
    } else {
      popupState.displayedScore = to;
      popupState.animFrameId = null;
    }
  };
  popupState.animFrameId = requestAnimationFrame(tick);
}

function setGaugeScore(score) {
  const bounded = clampScore(score);
  const offset = GAUGE_ARC_LENGTH * (1 - bounded / 100);
  elements.gaugeArc.style.strokeDashoffset = `${offset}`;
  positionGaugeTip(bounded);
  animateScoreValue(bounded);
}

function setFeedbackStatus(text, tone = "neutral") {
  elements.feedbackStatus.textContent = text;
  elements.feedbackStatus.setAttribute("data-tone", tone);
}

function setQrUploadStatus(text, tone = "neutral") {
  elements.qrUploadStatus.textContent = text;
  elements.qrUploadStatus.setAttribute("data-tone", tone);
}

function createFlagCard(severity, tagLabel, titleText, detailText) {
  const li = document.createElement("li");
  li.className = "flag-card";
  li.setAttribute("data-severity", severity);

  const tag = document.createElement("span");
  tag.className = "sev-tag";
  tag.textContent = tagLabel;

  const body = document.createElement("div");
  body.className = "flag-body";

  const title = document.createElement("div");
  title.className = "flag-title";
  title.textContent = titleText;
  body.appendChild(title);

  if (detailText) {
    const detail = document.createElement("div");
    detail.className = "flag-detail";
    detail.textContent = detailText;
    body.appendChild(detail);
  }

  li.append(tag, body);
  return li;
}

function renderFlags(assessment, unsupported) {
  elements.flagsList.replaceChildren();
  const flags = Array.isArray(assessment?.flags) ? assessment.flags : [];

  if (unsupported) {
    elements.flagsCount.textContent = "EXCLUDED";
    elements.flagsList.appendChild(
      createFlagCard(
        "clear",
        "SYSTEM",
        "Browser Internal Tab",
        "Open any website or test-scam.html to inspect live risk flags."
      )
    );
    return;
  }

  if (flags.length === 0) {
    elements.flagsCount.textContent = "0 FLAGS";
    elements.flagsList.append(
      createFlagCard(
        "clear",
        "CLEAR",
        "No Credential / PIN Traps",
        "No risky password or PIN harvesting forms detected."
      ),
      createFlagCard(
        "clear",
        "CLEAR",
        "Origin & Urgency Clean",
        "No brand spoofing or social-engineering cues found."
      )
    );
    return;
  }

  elements.flagsCount.textContent = `${flags.length} ${flags.length === 1 ? "FLAG" : "FLAGS"}`;
  for (const flag of flags) {
    const sev = flag.severity === "critical" ? "critical" : "suspicious";
    const label = sev === "critical" ? "CRIT" : "WARN";
    elements.flagsList.appendChild(
      createFlagCard(sev, label, flag.title || "Suspicious Indicator", flag.detail || "")
    );
  }
}

function renderMiniTelemetry(assessment, pageQrs, unsupported) {
  if (unsupported) {
    elements.chipOrigin.textContent = "SYSTEM";
    elements.chipOrigin.setAttribute("data-tone", "info");
    elements.chipForms.textContent = "IDLE";
    elements.chipForms.setAttribute("data-tone", "info");
    elements.chipQrs.textContent = "0 FOUND";
    elements.chipQrs.setAttribute("data-tone", "info");
    return;
  }

  const verdict = assessment?.verdict || "safe";
  const flags = Array.isArray(assessment?.flags) ? assessment.flags : [];
  const hasFormLock = verdict === "critical";
  const hasOriginWarn = flags.some((f) =>
    ["punycode_homograph", "raw_ip_origin", "critical_phish_signature", "suspicious_url_lure"].includes(
      f.id
    )
  );

  elements.chipOrigin.textContent = hasOriginWarn ? "FLAGGED" : "VERIFIED";
  elements.chipOrigin.setAttribute("data-tone", hasOriginWarn ? "crit" : "safe");

  elements.chipForms.textContent = hasFormLock
    ? "LOCKED"
    : flags.some((f) => f.id?.includes("pin") || f.id?.includes("credential"))
      ? "CAUTION"
      : "CLEAR";
  elements.chipForms.setAttribute(
    "data-tone",
    hasFormLock ? "crit" : verdict === "suspicious" ? "warn" : "safe"
  );

  const qrTotal = Math.max(pageQrs.length, Number(assessment?.detected_qr_count) || 0);
  const hasRiskyQr = pageQrs.some(
    (q) => q.verdict === "critical" || q.verdict === "suspicious"
  );
  elements.chipQrs.textContent = qrTotal > 0 ? `${qrTotal} FOUND` : "0 FOUND";
  elements.chipQrs.setAttribute(
    "data-tone",
    hasRiskyQr ? "crit" : qrTotal > 0 ? "info" : "safe"
  );
}

function formatQrBadgeText(record) {
  if ((record.is_url || record.dangerous_scheme) && record.verdict) {
    return `${record.verdict.toUpperCase()} (${record.risk_score ?? 0})`;
  }
  return "PLAIN TEXT";
}

async function copyTextWithButtonFeedback(text, btn) {
  if (!text) {
    return;
  }
  const orig = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied!";
  } catch {
    btn.textContent = "Select text";
  }
  setTimeout(() => {
    btn.textContent = orig;
  }, 1200);
}

function renderLastQrCard(lastQr) {
  popupState.lastQr = lastQr || null;
  if (!lastQr || typeof lastQr.content !== "string" || !lastQr.content.trim()) {
    elements.qrLatestCard.hidden = true;
    return;
  }
  elements.qrLatestCard.hidden = false;
  elements.qrLatestCard.setAttribute("data-verdict", lastQr.verdict || "text");
  elements.qrLatestContent.textContent = lastQr.content;
  elements.qrLatestSummary.textContent = lastQr.summary || "Decoded QR payload.";
  elements.qrLatestVerdict.textContent = formatQrBadgeText(lastQr);
  elements.qrLatestVerdict.setAttribute("data-verdict", lastQr.verdict || "text");
}

function renderPageQrsList(records) {
  popupState.pageQrs = Array.isArray(records) ? records : [];
  elements.pageQrsList.replaceChildren();

  if (popupState.pageQrs.length > 0) {
    elements.tabQrCount.hidden = false;
    elements.tabQrCount.textContent = String(popupState.pageQrs.length);
  } else {
    elements.tabQrCount.hidden = true;
  }

  if (popupState.pageQrs.length === 0) {
    const empty = document.createElement("li");
    empty.className = "qr-empty-note";
    empty.textContent =
      "No embedded QR codes cached for this page yet. Click 'Scan Page Images' or drop an image above.";
    elements.pageQrsList.appendChild(empty);
    return;
  }

  for (const record of popupState.pageQrs) {
    const li = document.createElement("li");
    li.className = "qr-item-card";
    li.setAttribute("data-verdict", record.verdict || "text");

    const hdr = document.createElement("div");
    hdr.className = "section-header";

    const lbl = document.createElement("span");
    lbl.className = "section-title";
    lbl.textContent = record.is_url
      ? record.domain || "QR URL"
      : record.upi
        ? `UPI · ${record.upi.payee_vpa || "PAY"}`
        : record.dangerous_scheme
          ? "UNSAFE URI"
          : "QR PAYLOAD";

    const badge = document.createElement("span");
    badge.className = "qr-badge";
    badge.setAttribute("data-verdict", record.verdict || "text");
    badge.textContent = formatQrBadgeText(record);
    hdr.append(lbl, badge);

    const content = document.createElement("p");
    content.className = "qr-content";
    content.textContent = record.content;

    const meta = document.createElement("div");
    meta.className = "qr-card-meta";

    const summary = document.createElement("span");
    summary.className = "qr-summary-text";
    summary.textContent = record.summary || "";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "copy-btn";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", () => {
      void copyTextWithButtonFeedback(record.content, copyBtn);
    });

    meta.append(summary, copyBtn);
    li.append(hdr, content, meta);
    elements.pageQrsList.appendChild(li);
  }
}

function renderTelemetryState(response) {
  popupState.tabId = response?.tabId ?? null;
  popupState.assessment = response?.assessment ?? null;
  popupState.unsupported = Boolean(response?.unsupported);

  const assessment = popupState.assessment;
  const verdict = assessment?.verdict || "safe";
  document.body.setAttribute("data-verdict", verdict);

  const mlStatus = assessment?.ml_status || "idle";
  elements.mlStatusPill.setAttribute("data-state", mlStatus);
  elements.mlStatusText.textContent =
    mlStatus === "online"
      ? "ML ONLINE"
      : mlStatus === "offline"
        ? "LOCAL GUARD"
        : "STANDBY";

  elements.targetDomain.textContent = assessment?.domain || "unknown";
  elements.targetUrl.textContent = assessment?.url || "No active web URL";
  elements.targetUrl.title = assessment?.url || "";

  setGaugeScore(assessment?.risk_score ?? 0);
  elements.verdictPill.textContent = verdict.toUpperCase();
  elements.verdictSummary.textContent =
    assessment?.summary || "No phishing signals detected on this page.";

  const pageQrs = Array.isArray(response?.pageQrs) ? response.pageQrs : [];
  renderFlags(assessment, popupState.unsupported);
  renderPageQrsList(pageQrs);
  renderMiniTelemetry(assessment, pageQrs, popupState.unsupported);
  renderLastQrCard(response?.lastQr);

  const disableButtons = popupState.unsupported || !assessment?.url;
  elements.btnConfirmScam.disabled = disableButtons;
  elements.btnFalseAlarm.disabled = disableButtons;
}

async function loadPopupTelemetry(forceRefresh = false) {
  if (forceRefresh) {
    elements.btnRescan.classList.add("spinning");
  }
  try {
    const urlTabIdParam = new URLSearchParams(window.location.search).get("tabId");
    const explicitTabId = urlTabIdParam ? Number.parseInt(urlTabIdParam, 10) : null;
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_GET_POPUP_STATE",
      tabId: Number.isInteger(explicitTabId) && explicitTabId >= 0 ? explicitTabId : undefined,
      forceRefresh,
    });
    if (!response?.ok) {
      setFeedbackStatus(response?.error || "Failed to load scan telemetry.", "error");
      return;
    }
    renderTelemetryState(response);
  } catch (err) {
    setFeedbackStatus(
      err instanceof Error ? err.message : "Extension service worker unreachable.",
      "error"
    );
  } finally {
    elements.btnRescan.classList.remove("spinning");
  }
}

async function handleFeedbackClick(userAction, buttonEl) {
  if (popupState.submitting || !popupState.assessment?.url) {
    return;
  }
  popupState.submitting = true;
  elements.btnConfirmScam.disabled = true;
  elements.btnFalseAlarm.disabled = true;

  const labelSpan = buttonEl.querySelector("span");
  const originalLabel = labelSpan?.textContent || "";
  if (labelSpan) {
    labelSpan.textContent = "Sending...";
  }
  setFeedbackStatus(`Dispatching "${userAction}" to backend...`, "neutral");

  try {
    const result = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SUBMIT_FEEDBACK",
      payload: {
        tabId: popupState.tabId,
        user_action: userAction,
        source: "popup",
        url: popupState.assessment.url,
        verdict: popupState.assessment.verdict,
        risk_score: popupState.assessment.risk_score,
        flags: (popupState.assessment.flags || []).map((f) => f.title),
      },
    });

    if (result?.ok) {
      const total = result.response?.total_entries;
      const suffix = Number.isInteger(total) ? ` (entry #${total})` : "";
      setFeedbackStatus(`Logged "${userAction}"${suffix}.`, "ok");
    } else {
      setFeedbackStatus(
        `Backend error: ${result?.error || "Could not record feedback."}`,
        "error"
      );
    }
  } catch (err) {
    setFeedbackStatus(
      `Failed to send feedback: ${err instanceof Error ? err.message : "Unknown error"}`,
      "error"
    );
  } finally {
    if (labelSpan && originalLabel) {
      labelSpan.textContent = originalLabel;
    }
    popupState.submitting = false;
    const disableButtons = popupState.unsupported || !popupState.assessment?.url;
    elements.btnConfirmScam.disabled = disableButtons;
    elements.btnFalseAlarm.disabled = disableButtons;
  }
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    if (!file) {
      reject(new Error("No file selected."));
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      reject(new Error("Image exceeds 10 MiB limit."));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Could not read selected image file."));
    reader.readAsDataURL(file);
  });
}

async function scanQrImageFile(file, sourceLabel = "popup_upload") {
  if (!file) {
    return;
  }
  setQrUploadStatus(`Decoding ${file.name || "QR image"}...`, "neutral");
  try {
    const dataUrl = await readFileAsDataUrl(file);
    const result = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SCAN_QR_DATA_URL",
      dataUrl,
      fileName: file.name || "pasted-qr.png",
      sourceLabel,
    });
    if (!result?.ok || !result.record) {
      setQrUploadStatus(result?.error || "No QR code detected in this image.", "error");
      return;
    }
    renderLastQrCard(result.record);
    const badgeTag =
      result.record.is_url || result.record.dangerous_scheme
        ? result.record.verdict.toUpperCase()
        : "TEXT";
    setQrUploadStatus(
      `Decoded (${badgeTag}) from ${file.name || "image"}.`,
      "ok"
    );
  } catch (err) {
    setQrUploadStatus(err instanceof Error ? err.message : "QR scan failed.", "error");
  }
}

async function triggerActivePageQrSweep() {
  elements.btnScanPageQrs.disabled = true;
  elements.btnScanPageQrs.textContent = "Scanning...";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SCAN_PAGE_QRS",
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : undefined,
    });
    if (!result?.ok) {
      setQrUploadStatus(result?.error || "Failed to scan page images.", "error");
      return;
    }
    const records = Array.isArray(result.records) ? result.records : [];
    renderPageQrsList(records);
    renderMiniTelemetry(popupState.assessment, records, popupState.unsupported);
    setQrUploadStatus(
      records.length > 0
        ? `Detected ${records.length} QR ${records.length === 1 ? "code" : "codes"} on this page.`
        : "No QR codes found in visible page images.",
      records.length > 0 ? "ok" : "neutral"
    );
  } catch (err) {
    setQrUploadStatus(err instanceof Error ? err.message : "Page sweep failed.", "error");
  } finally {
    elements.btnScanPageQrs.disabled = false;
    elements.btnScanPageQrs.textContent = "Scan Page Images";
  }
}

initializeGaugeGeometry();

elements.tabBtnShield.addEventListener("click", () => switchTab("shield"));
elements.tabBtnQr.addEventListener("click", () => switchTab("qr"));
elements.chipQrBtn.addEventListener("click", () => switchTab("qr"));

elements.btnRescan.addEventListener("click", () => {
  void loadPopupTelemetry(true);
});

elements.btnConfirmScam.addEventListener("click", () => {
  void handleFeedbackClick("confirm_scam", elements.btnConfirmScam);
});

elements.btnFalseAlarm.addEventListener("click", () => {
  void handleFeedbackClick("false_alarm", elements.btnFalseAlarm);
});

elements.qrDropzone.addEventListener("click", () => {
  elements.qrFileInput.click();
});

elements.qrDropzone.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    elements.qrFileInput.click();
  }
});

elements.qrFileInput.addEventListener("change", () => {
  const file = elements.qrFileInput.files?.[0];
  if (file) {
    void scanQrImageFile(file, "popup_file_picker");
  }
  elements.qrFileInput.value = "";
});

elements.qrDropzone.addEventListener("dragover", (event) => {
  event.preventDefault();
  elements.qrDropzone.classList.add("is-dragover");
});

elements.qrDropzone.addEventListener("dragleave", () => {
  elements.qrDropzone.classList.remove("is-dragover");
});

elements.qrDropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  elements.qrDropzone.classList.remove("is-dragover");
  const file = event.dataTransfer?.files?.[0];
  if (file) {
    void scanQrImageFile(file, "popup_drag_drop");
  }
});

document.addEventListener("paste", (event) => {
  const items = Array.from(event.clipboardData?.items || []);
  const imgItem = items.find((item) => item.type.startsWith("image/"));
  if (imgItem) {
    const file = imgItem.getAsFile();
    if (file) {
      switchTab("qr");
      void scanQrImageFile(file, "popup_paste");
    }
  }
});

elements.btnCopyLatestQr.addEventListener("click", () => {
  if (popupState.lastQr?.content) {
    void copyTextWithButtonFeedback(popupState.lastQr.content, elements.btnCopyLatestQr);
  }
});

elements.btnScanPageQrs.addEventListener("click", () => {
  void triggerActivePageQrSweep();
});

void loadPopupTelemetry(false);

// What we have coded so far: Upgraded popup.js with count-up gauge + orbiting orb indicator, 3-cell telemetry strip, drag/drop/paste QR Lens scanner, and active-page QR sweep.
