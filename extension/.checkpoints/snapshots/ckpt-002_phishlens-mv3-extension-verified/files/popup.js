/**
 * PhishLens AI — Cyber-HUD Popup Controller.
 *
 * Renders the animated 220-degree risk gauge (safe/suspicious/critical),
 * signal breakdown cards, latest QR scan telemetry, and Confirm Scam / False Alarm
 * feedback actions routed through background.js to CONFIG.BACKEND_API_URL.
 */

import { clampScore } from "./lib/analyzer.js";

const GAUGE_RADIUS = 80;
const GAUGE_SWEEP_DEG = 220;
const GAUGE_ARC_LENGTH = (2 * Math.PI * GAUGE_RADIUS * GAUGE_SWEEP_DEG) / 360;

const elements = {
  mlStatusPill: document.getElementById("ml-status-pill"),
  mlStatusText: document.getElementById("ml-status-text"),
  btnRescan: document.getElementById("btn-rescan"),
  targetDomain: document.getElementById("target-domain"),
  targetUrl: document.getElementById("target-url"),
  gaugeArc: document.getElementById("gauge-arc"),
  riskScore: document.getElementById("risk-score"),
  verdictPill: document.getElementById("verdict-pill"),
  verdictSummary: document.getElementById("verdict-summary"),
  flagsCount: document.getElementById("flags-count"),
  flagsList: document.getElementById("flags-list"),
  qrCard: document.getElementById("qr-card"),
  qrVerdictBadge: document.getElementById("qr-verdict-badge"),
  qrContent: document.getElementById("qr-content"),
  btnConfirmScam: document.getElementById("btn-confirm-scam"),
  btnFalseAlarm: document.getElementById("btn-false-alarm"),
  feedbackStatus: document.getElementById("feedback-status"),
};

const popupState = {
  tabId: null,
  assessment: null,
  unsupported: false,
  submitting: false,
};

function initializeGaugeGeometry() {
  elements.gaugeArc.style.strokeDasharray = `${GAUGE_ARC_LENGTH} ${GAUGE_ARC_LENGTH}`;
  elements.gaugeArc.style.strokeDashoffset = `${GAUGE_ARC_LENGTH}`;
}

function setGaugeScore(score) {
  const bounded = clampScore(score);
  const offset = GAUGE_ARC_LENGTH * (1 - bounded / 100);
  elements.gaugeArc.style.strokeDashoffset = `${offset}`;
  elements.riskScore.textContent = String(bounded).padStart(2, "0");
}

function setFeedbackStatus(text, tone = "neutral") {
  elements.feedbackStatus.textContent = text;
  elements.feedbackStatus.setAttribute("data-tone", tone);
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
        "Open any website or test-scam.html to view live threat flags."
      )
    );
    return;
  }

  if (flags.length === 0) {
    elements.flagsCount.textContent = "0 FLAGS";
    elements.flagsList.append(
      createFlagCard("clear", "CLEAR", "No Credential / PIN Traps", "No risky password or PIN harvesting forms detected."),
      createFlagCard("clear", "CLEAR", "Origin & Urgency Clean", "No brand spoofing or social-engineering cues found.")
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

function renderLastQr(lastQr) {
  if (!lastQr || typeof lastQr.content !== "string" || !lastQr.content.trim()) {
    elements.qrCard.hidden = true;
    return;
  }
  elements.qrCard.hidden = false;
  elements.qrContent.textContent = lastQr.content;
  if (lastQr.assessment?.verdict) {
    elements.qrVerdictBadge.textContent = `${lastQr.assessment.verdict.toUpperCase()} (${lastQr.assessment.risk_score})`;
  } else {
    elements.qrVerdictBadge.textContent = "DECODED";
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

  renderFlags(assessment, popupState.unsupported);
  renderLastQr(response?.lastQr);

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

  const originalLabel = buttonEl.querySelector("span")?.textContent || "";
  const labelSpan = buttonEl.querySelector("span");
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
    elements.btnConfirmScam.disabled = popupState.unsupported;
    elements.btnFalseAlarm.disabled = popupState.unsupported;
  }
}

initializeGaugeGeometry();

elements.btnRescan.addEventListener("click", () => {
  void loadPopupTelemetry(true);
});

elements.btnConfirmScam.addEventListener("click", () => {
  void handleFeedbackClick("confirm_scam", elements.btnConfirmScam);
});

elements.btnFalseAlarm.addEventListener("click", () => {
  void handleFeedbackClick("false_alarm", elements.btnFalseAlarm);
});

void loadPopupTelemetry(false);

// What we have coded so far: Implemented popup.js animating the SVG risk gauge, displaying signal flags and QR scan results, and submitting Confirm Scam / False Alarm feedback.
