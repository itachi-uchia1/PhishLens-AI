/**
 * PhishLens AI — Cyber-HUD & Active Defense Popup Controller.
 *
 * Message-Passing Contracts (popup.js <-> background.js):
 * - `PHISHLENS_GET_POPUP_STATE`: Loads risk gauge, threat vectors, DOM flags & forms, defense mode/stats, and QR state.
 * - `PHISHLENS_SET_PROTECTION`: Enables/disables active protection toggle in chrome.storage.local.
 * - `PHISHLENS_SET_DEFENSE_MODE`: Switches Balanced vs. Strict Guard active defense posture.
 * - `PHISHLENS_SET_MANUAL_LOCK`: Manually locks/unlocks sensitive forms on the active tab.
 * - `PHISHLENS_CLEAR_TAB_BYPASS`: Clears active override bypass and re-locks the Shield overlay.
 * - `PHISHLENS_CAPTURE_VISIBLE_TAB_QR`: Captures visible active tab screenshot and decodes/analyzes any QR code.
 * - `PHISHLENS_SCAN_QR_DATA_URL`: Decodes uploaded, dropped, or pasted QR image and analyzes URL payloads.
 * - `PHISHLENS_SCAN_PAGE_QRS`: Sweeps embedded page `<img>` and `<canvas>` elements for QR codes.
 * - `PHISHLENS_SUBMIT_FEEDBACK`: Sends `confirm_scam` or `false_alarm` to CONFIG.BACKEND_API_URL.
 */

import { clampScore, computeThreatVectorBreakdown } from "./lib/analyzer.js";

const GAUGE_CX = 110;
const GAUGE_CY = 112;
const GAUGE_RADIUS = 80;
const GAUGE_SWEEP_DEG = 220;
const GAUGE_START_DEG = 160;
const GAUGE_ARC_LENGTH = (2 * Math.PI * GAUGE_RADIUS * GAUGE_SWEEP_DEG) / 360;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

const elements = {
  toggleProtection: document.getElementById("toggle-protection"),
  protectionLabel: document.getElementById("protection-label"),
  mlStatusPill: document.getElementById("ml-status-pill"),
  mlStatusText: document.getElementById("ml-status-text"),
  btnRescan: document.getElementById("btn-rescan"),
  tabBtnShield: document.getElementById("tab-btn-shield"),
  tabBtnQr: document.getElementById("tab-btn-qr"),
  tabBtnDefense: document.getElementById("tab-btn-defense"),
  tabQrCount: document.getElementById("tab-qr-count"),
  tabDefenseBadge: document.getElementById("tab-defense-badge"),
  panelShield: document.getElementById("panel-shield"),
  panelQr: document.getElementById("panel-qr"),
  panelDefense: document.getElementById("panel-defense"),

  targetProto: document.getElementById("target-proto"),
  targetDomain: document.getElementById("target-domain"),
  targetUrl: document.getElementById("target-url"),
  btnCopyUrl: document.getElementById("btn-copy-url"),
  gaugeArc: document.getElementById("gauge-arc"),
  gaugeTip: document.getElementById("gauge-tip"),
  riskScore: document.getElementById("risk-score"),
  verdictPill: document.getElementById("verdict-pill"),
  verdictSummary: document.getElementById("verdict-summary"),

  vecUrlVal: document.getElementById("vec-url-val"),
  vecUrlFill: document.getElementById("vec-url-fill"),
  vecDomVal: document.getElementById("vec-dom-val"),
  vecDomFill: document.getElementById("vec-dom-fill"),
  vecFormVal: document.getElementById("vec-form-val"),
  vecFormFill: document.getElementById("vec-form-fill"),
  vecQrVal: document.getElementById("vec-qr-val"),
  vecQrFill: document.getElementById("vec-qr-fill"),

  chipOrigin: document.getElementById("chip-origin"),
  chipForms: document.getElementById("chip-forms"),
  chipQrs: document.getElementById("chip-qrs"),
  chipQrBtn: document.getElementById("chip-qr-btn"),
  defenseQuickStrip: document.getElementById("defense-quick-strip"),
  quickDefenseLabel: document.getElementById("quick-defense-label"),
  btnQuickLock: document.getElementById("btn-quick-lock"),
  btnOpenDefenseTab: document.getElementById("btn-open-defense-tab"),

  flagsCount: document.getElementById("flags-count"),
  flagsList: document.getElementById("flags-list"),
  formsDetails: document.getElementById("forms-details"),
  formsCount: document.getElementById("forms-count"),
  formsList: document.getElementById("forms-list"),
  btnConfirmScam: document.getElementById("btn-confirm-scam"),
  btnFalseAlarm: document.getElementById("btn-false-alarm"),
  feedbackStatus: document.getElementById("feedback-status"),

  btnCaptureScreenQr: document.getElementById("btn-capture-screen-qr"),
  btnScanPageQrs: document.getElementById("btn-scan-page-qrs"),
  qrDropzone: document.getElementById("qr-dropzone"),
  qrFileInput: document.getElementById("qr-file-input"),
  qrUploadStatus: document.getElementById("qr-upload-status"),
  qrLatestCard: document.getElementById("qr-latest-card"),
  qrLatestVerdict: document.getElementById("qr-latest-verdict"),
  qrLatestContent: document.getElementById("qr-latest-content"),
  qrUpiGrid: document.getElementById("qr-upi-grid"),
  qrUpiVpa: document.getElementById("qr-upi-vpa"),
  qrUpiAmt: document.getElementById("qr-upi-amt"),
  qrUpiName: document.getElementById("qr-upi-name"),
  qrUpiMatch: document.getElementById("qr-upi-match"),
  qrLatestSummary: document.getElementById("qr-latest-summary"),
  btnCopyLatestQr: document.getElementById("btn-copy-latest-qr"),
  pageQrsList: document.getElementById("page-qrs-list"),

  defShieldState: document.getElementById("def-shield-state"),
  btnModeBalanced: document.getElementById("btn-mode-balanced"),
  btnModeStrict: document.getElementById("btn-mode-strict"),
  defBlockedSubmits: document.getElementById("def-blocked-submits"),
  defBlockedPastes: document.getElementById("def-blocked-pastes"),
  defBlockedTamper: document.getElementById("def-blocked-tamper"),
  btnManualLockTab: document.getElementById("btn-manual-lock-tab"),
  btnRelockBypass: document.getElementById("btn-relock-bypass"),
  defEntropyBadge: document.getElementById("def-entropy-badge"),
  defDomMatrix: document.getElementById("def-dom-matrix"),
  defQueryChips: document.getElementById("def-query-chips"),
  btnExportForensics: document.getElementById("btn-export-forensics"),
  defForensicsNote: document.getElementById("def-forensics-note"),
};

const popupState = {
  tabId: null,
  assessment: null,
  unsupported: false,
  bypassed: false,
  protectionEnabled: true,
  defenseMode: "balanced",
  defenseStats: {
    blocked_submits: 0,
    blocked_pastes: 0,
    blocked_tamper: 0,
    total_blocked: 0,
    manual_lock: false,
  },
  submitting: false,
  displayedScore: 0,
  animFrameId: null,
  pageQrs: [],
  lastQr: null,
  autoSweptForTab: false,
};

function getExplicitTabId() {
  const urlTabIdParam = new URLSearchParams(window.location.search).get("tabId");
  const parsed = urlTabIdParam ? Number.parseInt(urlTabIdParam, 10) : null;
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function switchTab(mode) {
  const showShield = mode === "shield";
  const showQr = mode === "qr";
  const showDefense = mode === "defense";

  elements.tabBtnShield.classList.toggle("is-active", showShield);
  elements.tabBtnQr.classList.toggle("is-active", showQr);
  elements.tabBtnDefense.classList.toggle("is-active", showDefense);

  elements.tabBtnShield.setAttribute("aria-selected", String(showShield));
  elements.tabBtnQr.setAttribute("aria-selected", String(showQr));
  elements.tabBtnDefense.setAttribute("aria-selected", String(showDefense));

  elements.panelShield.hidden = !showShield;
  elements.panelQr.hidden = !showQr;
  elements.panelDefense.hidden = !showDefense;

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
  const durationMs = 420;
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

function renderProtocolPill(rawUrl) {
  let protoLabel = "SYS";
  let protoAttr = "other";
  if (typeof rawUrl === "string") {
    const lower = rawUrl.trim().toLowerCase();
    if (lower.startsWith("https://")) {
      protoLabel = "HTTPS";
      protoAttr = "https";
    } else if (lower.startsWith("http://")) {
      protoLabel = "HTTP";
      protoAttr = "http";
    } else if (lower.startsWith("file://")) {
      protoLabel = "FILE";
      protoAttr = "file";
    }
  }
  elements.targetProto.textContent = protoLabel;
  elements.targetProto.setAttribute("data-proto", protoAttr);
}

function renderVectorBars(assessment) {
  const vec = assessment?.vector_breakdown || computeThreatVectorBreakdown(assessment);
  const setBar = (valEl, fillEl, pct) => {
    const bounded = clampScore(pct);
    valEl.textContent = `${bounded}%`;
    fillEl.style.width = `${bounded}%`;
    fillEl.setAttribute("data-tier", bounded >= 65 ? "crit" : bounded >= 30 ? "warn" : "safe");
  };
  setBar(elements.vecUrlVal, elements.vecUrlFill, vec.url_risk);
  setBar(elements.vecDomVal, elements.vecDomFill, vec.dom_traps);
  setBar(elements.vecFormVal, elements.vecFormFill, vec.form_exfil);
  setBar(elements.vecQrVal, elements.vecQrFill, vec.qr_risk);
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
        "Open any website or local phishing lab page to inspect live risk flags."
      )
    );
    return;
  }

  if (assessment?.protection_paused) {
    elements.flagsCount.textContent = "PAUSED";
    elements.flagsList.appendChild(
      createFlagCard(
        "clear",
        "OFF",
        "Active Protection Paused",
        "Flip the header toggle back ON to resume real-time DOM and URL scanning."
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
        "No Credential / Card Traps",
        "No risky password, PIN, or card harvesting forms detected."
      ),
      createFlagCard(
        "clear",
        "CLEAR",
        "DOM & Links Clean",
        "No hidden iframes, obfuscated scripts, or mismatched links found."
      )
    );
    return;
  }

  elements.flagsCount.textContent = `${flags.length} ${flags.length === 1 ? "FLAG" : "FLAGS"}`;
  for (const flag of flags) {
    const sev = flag.severity === "critical" ? "critical" : "suspicious";
    const label = sev === "critical" ? "HIGH" : "MED";
    elements.flagsList.appendChild(
      createFlagCard(sev, label, flag.title || "Suspicious Indicator", flag.detail || "")
    );
  }
}

function renderExtractedForms(assessment, unsupported) {
  elements.formsList.replaceChildren();
  const forms = Array.isArray(assessment?.forms_extracted) ? assessment.forms_extracted : [];
  elements.formsCount.textContent = `${forms.length} ${forms.length === 1 ? "FORM" : "FORMS"}`;

  if (unsupported || forms.length === 0) {
    const li = document.createElement("li");
    li.className = "form-card";
    const body = document.createElement("div");
    body.className = "flag-body";
    const title = document.createElement("div");
    title.className = "flag-detail";
    title.textContent = unsupported
      ? "Forms are not inspected on internal browser tabs."
      : "No HTML <form> elements extracted on this page.";
    body.appendChild(title);
    li.appendChild(body);
    elements.formsList.appendChild(li);
    return;
  }

  if (forms.some((f) => f.cross_origin || (f.sensitive_fields && f.sensitive_fields.length > 0))) {
    elements.formsDetails.open = true;
  }

  for (const form of forms) {
    const li = document.createElement("li");
    li.className = "form-card";
    li.setAttribute("data-cross-origin", String(Boolean(form.cross_origin)));

    const tag = document.createElement("span");
    tag.className = "sev-tag";
    tag.textContent = form.method || "GET";

    const body = document.createElement("div");
    body.className = "flag-body";

    const title = document.createElement("div");
    title.className = "flag-title";
    title.textContent = form.action || "(same-page action)";

    const fieldsText =
      Array.isArray(form.sensitive_fields) && form.sensitive_fields.length > 0
        ? `Sensitive fields: ${form.sensitive_fields.join(", ")}`
        : `Inputs: ${form.input_count ?? 0}`;
    const originNote = form.cross_origin ? " · CROSS-ORIGIN" : "";

    const detail = document.createElement("div");
    detail.className = "flag-detail";
    detail.textContent = `${fieldsText}${originNote}`;

    body.append(title, detail);

    const chips = document.createElement("div");
    chips.className = "field-chips";
    if (form.cross_origin) {
      const c = document.createElement("span");
      c.className = "field-chip";
      c.setAttribute("data-kind", "cross-origin");
      c.textContent = "CROSS-ORIGIN";
      chips.appendChild(c);
    }
    if (Array.isArray(form.sensitive_fields)) {
      for (const kind of form.sensitive_fields) {
        const c = document.createElement("span");
        c.className = "field-chip";
        c.setAttribute("data-kind", kind);
        c.textContent = kind;
        chips.appendChild(c);
      }
    }
    if (chips.childElementCount > 0) {
      body.appendChild(chips);
    }

    li.append(tag, body);
    elements.formsList.appendChild(li);
  }
}

function renderMiniTelemetry(assessment, pageQrs, unsupported) {
  if (unsupported || assessment?.protection_paused) {
    elements.chipOrigin.textContent = assessment?.protection_paused ? "PAUSED" : "SYSTEM";
    elements.chipOrigin.setAttribute("data-tone", "info");
    elements.chipForms.textContent = "IDLE";
    elements.chipForms.setAttribute("data-tone", "info");
    elements.chipQrs.textContent = "0 FOUND";
    elements.chipQrs.setAttribute("data-tone", "info");
    return;
  }

  const verdict = assessment?.verdict || "safe";
  const flags = Array.isArray(assessment?.flags) ? assessment.flags : [];
  const strictLock = popupState.defenseMode === "strict" && verdict === "suspicious";
  const hasFormLock = verdict === "critical" || Boolean(popupState.defenseStats.manual_lock) || strictLock;
  const hasOriginWarn = flags.some((f) =>
    [
      "punycode_homograph",
      "raw_ip_origin",
      "critical_phish_signature",
      "suspicious_url_lure",
      "url_userinfo_obfuscation",
    ].includes(f.id)
  );

  elements.chipOrigin.textContent = hasOriginWarn ? "FLAGGED" : "VERIFIED";
  elements.chipOrigin.setAttribute("data-tone", hasOriginWarn ? "crit" : "safe");

  const formCount = Array.isArray(assessment?.forms_extracted)
    ? assessment.forms_extracted.length
    : 0;
  elements.chipForms.textContent = hasFormLock
    ? "LOCKED"
    : formCount > 0
      ? `${formCount} FORM${formCount === 1 ? "" : "S"}`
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

function renderQuickDefenseStrip(assessment) {
  const verdict = assessment?.verdict || "safe";
  const totalBlocked = Number(popupState.defenseStats?.total_blocked) || 0;
  const manualLocked = Boolean(popupState.defenseStats?.manual_lock);

  if (popupState.unsupported || !popupState.protectionEnabled) {
    elements.defenseQuickStrip.hidden = true;
    return;
  }

  if (popupState.bypassed) {
    elements.defenseQuickStrip.hidden = false;
    elements.defenseQuickStrip.setAttribute("data-tone", "warn");
    elements.quickDefenseLabel.textContent = "Override Active · Forms Exposed";
    elements.btnQuickLock.textContent = "Re-Lock Shield";
    return;
  }

  if (verdict === "critical" || manualLocked || totalBlocked > 0 || verdict === "suspicious") {
    elements.defenseQuickStrip.hidden = false;
    elements.defenseQuickStrip.setAttribute(
      "data-tone",
      verdict === "critical" || manualLocked ? "crit" : "warn"
    );
    if (verdict === "critical") {
      elements.quickDefenseLabel.textContent =
        totalBlocked > 0
          ? `Critical Shield Locked · ${totalBlocked} Attempt${totalBlocked === 1 ? "" : "s"} Blocked`
          : "Critical Shield Active · Inputs Locked";
      elements.btnQuickLock.hidden = true;
    } else {
      elements.btnQuickLock.hidden = false;
      elements.quickDefenseLabel.textContent = manualLocked
        ? "Manual Form Lock Engaged"
        : popupState.defenseMode === "strict"
          ? "Strict Defense Engaged on Suspicious Page"
          : "Suspicious Page · Form Lock Available";
      elements.btnQuickLock.textContent = manualLocked ? "Unlock Forms" : "Lock Forms";
    }
    return;
  }

  elements.defenseQuickStrip.hidden = true;
}

function renderDefensePanel(assessment) {
  const stats = popupState.defenseStats;
  const totalBlocked = Number(stats.total_blocked) || 0;
  elements.defBlockedSubmits.textContent = String(stats.blocked_submits || 0);
  elements.defBlockedPastes.textContent = String(stats.blocked_pastes || 0);
  elements.defBlockedTamper.textContent = String(stats.blocked_tamper || 0);

  if (totalBlocked > 0) {
    elements.tabDefenseBadge.hidden = false;
    elements.tabDefenseBadge.textContent = String(totalBlocked);
  } else {
    elements.tabDefenseBadge.hidden = true;
  }

  const isBalanced = popupState.defenseMode !== "strict";
  elements.btnModeBalanced.classList.toggle("is-active", isBalanced);
  elements.btnModeStrict.classList.toggle("is-active", !isBalanced);

  const verdict = assessment?.verdict || "safe";
  if (!popupState.protectionEnabled) {
    elements.defShieldState.textContent = "PAUSED";
  } else if (popupState.bypassed) {
    elements.defShieldState.textContent = "BYPASSED";
  } else if (verdict === "critical") {
    elements.defShieldState.textContent = "ACTIVE LOCK";
  } else if (stats.manual_lock) {
    elements.defShieldState.textContent = "MANUAL LOCK";
  } else if (!isBalanced && verdict === "suspicious") {
    elements.defShieldState.textContent = "STRICT LOCK";
  } else if (verdict === "suspicious") {
    elements.defShieldState.textContent = "CAUTION";
  } else {
    elements.defShieldState.textContent = "MONITORING";
  }

  elements.btnManualLockTab.disabled = popupState.unsupported || !popupState.protectionEnabled;
  elements.btnManualLockTab.textContent = stats.manual_lock
    ? "Release Manual Form Lock"
    : "Lock Page Forms Now";
  elements.btnRelockBypass.hidden = !popupState.bypassed;

  const urlFeatures = assessment?.url_features || {};
  const domSignals = assessment?.dom_signals || {};
  const forms = Array.isArray(assessment?.forms_extracted) ? assessment.forms_extracted : [];
  const hiddenIframes = Array.isArray(domSignals.hidden_iframes) ? domSignals.hidden_iframes.length : 0;
  const obfuscatedScripts = Number(domSignals.obfuscated_script_count) || 0;
  const mismatchedLinks = Array.isArray(domSignals.mismatched_links) ? domSignals.mismatched_links.length : 0;
  const crossOriginForms = forms.filter((f) => f?.cross_origin).length;
  const subdomainCount = Number(urlFeatures.subdomain_count) || 0;
  const entropy = Number(urlFeatures.shannon_entropy) || 0;
  elements.defEntropyBadge.textContent = `ENTROPY ${entropy.toFixed(2)}`;

  const matrixCells = [
    ["HIDDEN IFRAMES", hiddenIframes, hiddenIframes > 0],
    ["OBFUS SCRIPTS", obfuscatedScripts, obfuscatedScripts > 0],
    ["SPOOFED LINKS", mismatchedLinks, mismatchedLinks > 0],
    ["X-ORIGIN FORMS", crossOriginForms, crossOriginForms > 0],
    ["SUBDOMAINS", subdomainCount, subdomainCount >= 3],
    ["IP LITERAL", urlFeatures.ip_literal ? "YES" : "NO", Boolean(urlFeatures.ip_literal)],
  ];
  elements.defDomMatrix.replaceChildren();
  for (const [label, val, hot] of matrixCells) {
    const cell = document.createElement("div");
    cell.className = "dom-cell";
    cell.setAttribute("data-hot", String(Boolean(hot)));
    const lbl = document.createElement("span");
    lbl.textContent = label;
    const strong = document.createElement("strong");
    strong.textContent = String(val);
    cell.append(lbl, strong);
    elements.defDomMatrix.appendChild(cell);
  }

  elements.defQueryChips.replaceChildren();
  const qParams = assessment?.query_params && typeof assessment.query_params === "object"
    ? Object.entries(assessment.query_params)
    : [];
  if (qParams.length === 0) {
    const chip = document.createElement("span");
    chip.className = "query-chip";
    chip.textContent = "Query Params: none";
    elements.defQueryChips.appendChild(chip);
  } else {
    for (const [k, v] of qParams.slice(0, 8)) {
      const chip = document.createElement("span");
      chip.className = "query-chip";
      chip.textContent = `${k}=${String(v).slice(0, 32)}`;
      elements.defQueryChips.appendChild(chip);
    }
  }
}

function formatVerdictBadgeLabel(verdict) {
  if (verdict === "critical") {
    return "DANGEROUS · HIGH";
  }
  if (verdict === "suspicious") {
    return "SUSPICIOUS · MEDIUM";
  }
  return "SAFE · LOW";
}

function formatQrBadgeText(record) {
  if ((record.is_url || record.dangerous_scheme) && record.verdict) {
    const lvl = record.risk_level || (record.verdict === "critical" ? "HIGH" : record.verdict === "suspicious" ? "MEDIUM" : "LOW");
    return `${lvl} · ${record.risk_score ?? 0}`;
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

  if (lastQr.upi && lastQr.upi.is_upi) {
    elements.qrUpiGrid.hidden = false;
    elements.qrUpiVpa.textContent = lastQr.upi.payee_vpa || "n/a";
    elements.qrUpiAmt.textContent = `${lastQr.upi.currency || "INR"} ${lastQr.upi.amount ?? 0}`;
    elements.qrUpiName.textContent = lastQr.upi.payee_name || "Unlisted";
    elements.qrUpiMatch.textContent = lastQr.upi.payee_domain_match ? "Verified Match" : "Mismatch / Unverified";
  } else {
    elements.qrUpiGrid.hidden = true;
  }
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
      "No embedded QR codes cached yet. Click 'Capture Visible Tab QR', 'Scan Page Images', or drop an image above.";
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
  popupState.bypassed = Boolean(response?.bypassed);
  popupState.protectionEnabled = response?.protectionEnabled !== false;
  popupState.defenseMode = response?.defenseMode === "strict" ? "strict" : "balanced";
  popupState.defenseStats = response?.defenseStats || {
    blocked_submits: 0,
    blocked_pastes: 0,
    blocked_tamper: 0,
    total_blocked: 0,
    manual_lock: false,
  };

  elements.toggleProtection.checked = popupState.protectionEnabled;
  elements.protectionLabel.textContent = popupState.protectionEnabled ? "ON" : "OFF";

  const assessment = popupState.assessment;
  const verdict = assessment?.verdict || "safe";
  document.body.setAttribute("data-verdict", verdict);

  const mlStatus = assessment?.ml_status || "idle";
  elements.mlStatusPill.setAttribute("data-state", mlStatus);
  elements.mlStatusText.textContent = !popupState.protectionEnabled
    ? "PAUSED"
    : mlStatus === "online"
      ? "ML ONLINE"
      : mlStatus === "offline"
        ? "LOCAL GUARD"
        : "STANDBY";

  renderProtocolPill(assessment?.url);
  elements.targetDomain.textContent = assessment?.domain || "unknown";
  elements.targetUrl.textContent = assessment?.url || "No active web URL";
  elements.targetUrl.title = assessment?.url || "";

  setGaugeScore(assessment?.risk_score ?? 0);
  elements.verdictPill.textContent = assessment?.protection_paused
    ? "PAUSED"
    : formatVerdictBadgeLabel(verdict);
  elements.verdictSummary.textContent =
    assessment?.summary || "No phishing signals detected on this page.";

  const pageQrs = Array.isArray(response?.pageQrs) ? response.pageQrs : [];
  renderVectorBars(assessment);
  renderFlags(assessment, popupState.unsupported);
  renderExtractedForms(assessment, popupState.unsupported);
  renderPageQrsList(pageQrs);
  renderMiniTelemetry(assessment, pageQrs, popupState.unsupported);
  renderQuickDefenseStrip(assessment);
  renderDefensePanel(assessment);
  renderLastQrCard(response?.lastQr);

  if (response?.bypassed) {
    setFeedbackStatus("Bypass logged for this tab in chrome.storage.session.", "neutral");
  }

  const disableButtons = popupState.unsupported || !assessment?.url;
  elements.btnConfirmScam.disabled = disableButtons;
  elements.btnFalseAlarm.disabled = disableButtons;
}

async function loadPopupTelemetry(forceRefresh = false) {
  if (forceRefresh) {
    elements.btnRescan.classList.add("spinning");
  }
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_GET_POPUP_STATE",
      tabId: getExplicitTabId(),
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

async function handleProtectionToggleChange() {
  const enabled = Boolean(elements.toggleProtection.checked);
  elements.toggleProtection.disabled = true;
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SET_PROTECTION",
      enabled,
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
    });
    if (response?.ok) {
      await loadPopupTelemetry(false);
    } else {
      setFeedbackStatus(response?.error || "Failed to update protection toggle.", "error");
    }
  } catch (err) {
    setFeedbackStatus(
      err instanceof Error ? err.message : "Failed to toggle protection.",
      "error"
    );
  } finally {
    elements.toggleProtection.disabled = false;
  }
}

async function handleDefenseModeChange(mode) {
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SET_DEFENSE_MODE",
      mode,
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
    });
    if (response?.ok) {
      await loadPopupTelemetry(false);
    }
  } catch {
    // Non-fatal UI refresh error.
  }
}

async function handleManualLockToggle(locked) {
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SET_MANUAL_LOCK",
      locked: Boolean(locked),
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
    });
    if (response?.ok) {
      await loadPopupTelemetry(false);
    }
  } catch {
    // Non-fatal toggle error.
  }
}

async function handleClearBypassRelock() {
  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHLENS_CLEAR_TAB_BYPASS",
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
    });
    if (response?.ok) {
      await loadPopupTelemetry(false);
    }
  } catch {
    // Ignore transient reload error.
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
        ? `${result.record.risk_level || result.record.verdict.toUpperCase()}`
        : "TEXT";
    setQrUploadStatus(
      `Decoded (${badgeTag}) from ${file.name || "image"}.`,
      "ok"
    );
  } catch (err) {
    setQrUploadStatus(err instanceof Error ? err.message : "QR scan failed.", "error");
  }
}

async function triggerVisibleTabQrCapture() {
  elements.btnCaptureScreenQr.disabled = true;
  elements.btnCaptureScreenQr.textContent = "Capturing...";
  setQrUploadStatus("Capturing visible tab screenshot for QR codes...", "neutral");
  try {
    const result = await chrome.runtime.sendMessage({
      type: "PHISHLENS_CAPTURE_VISIBLE_TAB_QR",
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
    });
    if (!result?.ok || !result.record) {
      setQrUploadStatus(result?.error || "No QR code detected on the visible screen.", "error");
      return;
    }
    renderLastQrCard(result.record);
    setQrUploadStatus(
      `Captured & decoded (${result.record.risk_level || "TEXT"}) from active tab!`,
      "ok"
    );
  } catch (err) {
    setQrUploadStatus(err instanceof Error ? err.message : "Visible tab capture failed.", "error");
  } finally {
    elements.btnCaptureScreenQr.disabled = false;
    elements.btnCaptureScreenQr.textContent = "Capture Visible Tab QR";
  }
}

async function triggerActivePageQrSweep() {
  elements.btnScanPageQrs.disabled = true;
  elements.btnScanPageQrs.textContent = "Scanning...";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "PHISHLENS_SCAN_PAGE_QRS",
      tabId: Number.isInteger(popupState.tabId) ? popupState.tabId : getExplicitTabId(),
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

elements.toggleProtection.addEventListener("change", () => {
  void handleProtectionToggleChange();
});

elements.tabBtnShield.addEventListener("click", () => switchTab("shield"));
elements.tabBtnQr.addEventListener("click", () => switchTab("qr"));
elements.tabBtnDefense.addEventListener("click", () => switchTab("defense"));
elements.chipQrBtn.addEventListener("click", () => switchTab("qr"));
elements.btnOpenDefenseTab.addEventListener("click", () => switchTab("defense"));

elements.btnCopyUrl.addEventListener("click", () => {
  if (popupState.assessment?.url) {
    void navigator.clipboard.writeText(popupState.assessment.url).catch(() => {});
    setFeedbackStatus("Copied target URL to clipboard.", "ok");
  }
});

elements.btnQuickLock.addEventListener("click", () => {
  if (popupState.bypassed) {
    void handleClearBypassRelock();
  } else {
    void handleManualLockToggle(!popupState.defenseStats.manual_lock);
  }
});

elements.btnManualLockTab.addEventListener("click", () => {
  void handleManualLockToggle(!popupState.defenseStats.manual_lock);
});

elements.btnRelockBypass.addEventListener("click", () => {
  void handleClearBypassRelock();
});

elements.btnModeBalanced.addEventListener("click", () => {
  void handleDefenseModeChange("balanced");
});

elements.btnModeStrict.addEventListener("click", () => {
  void handleDefenseModeChange("strict");
});

elements.btnExportForensics.addEventListener("click", () => {
  const snapshot = {
    url: popupState.assessment?.url || "",
    domain: popupState.assessment?.domain || "",
    verdict: popupState.assessment?.verdict || "safe",
    risk_score: popupState.assessment?.risk_score ?? 0,
    defense_mode: popupState.defenseMode,
    defense_stats: popupState.defenseStats,
    vector_breakdown: popupState.assessment?.vector_breakdown || {},
    dom_signals: popupState.assessment?.dom_signals || {},
    forms_extracted: popupState.assessment?.forms_extracted || [],
    flags: popupState.assessment?.flags || [],
    exported_at: new Date().toISOString(),
  };
  void copyTextWithButtonFeedback(JSON.stringify(snapshot, null, 2), elements.btnExportForensics);
  elements.defForensicsNote.textContent = "Copied sanitized forensic JSON snapshot to clipboard.";
});

elements.btnRescan.addEventListener("click", () => {
  void loadPopupTelemetry(true);
});

elements.btnConfirmScam.addEventListener("click", () => {
  void handleFeedbackClick("confirm_scam", elements.btnConfirmScam);
});

elements.btnFalseAlarm.addEventListener("click", () => {
  void handleFeedbackClick("false_alarm", elements.btnFalseAlarm);
});

elements.btnCaptureScreenQr.addEventListener("click", () => {
  void triggerVisibleTabQrCapture();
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

// What we have coded so far: Upgraded Cyber-HUD popup.js supporting Live Shield, Scan QR (UPI forensics + screen capture), and Active Defense posture/telemetry/manual-lock console.
