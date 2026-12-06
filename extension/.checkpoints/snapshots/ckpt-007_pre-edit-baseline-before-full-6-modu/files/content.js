/**
 * PhishLens AI — Content Shield, QR Candidate Collector & DOM Feature Extractor.
 *
 * Security & Clean-Site Invariants:
 * - Zero `fetch()` calls (all network I/O stays in background.js to honor strict site CSPs).
 * - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` (100% Trusted Types safe on google.com).
 * - Zero visible DOM mutations on safe or suspicious pages; only `critical` pages mount
 *   the isolated Shadow DOM shield and lock submit/PIN controls.
 */

(function initPhishLensContent() {
  if (window.__PHISHLENS_CONTENT_INITIALIZED__) {
    return;
  }
  window.__PHISHLENS_CONTENT_INITIALIZED__ = true;

  const SHIELD_HOST_ID = "phishlens-shield-host";
  const WARNING_BANNER_ID = "phishlens-suspicious-banner";
  const OVERRIDE_PILL_ID = "phishlens-override-pill";
  const LOCK_ATTR = "data-phishlens-locked";

  const SENSITIVE_FIELD_RE = /\b(pin|otp|passcode|cvv|cvc|ssn|secret|one\s*time\s*code|security\s*code|card\s*number)\b/i;
  const SUBMIT_TEXT_RE = /\b(submit|verify|confirm|unlock|continue|sign\s*in|log\s*in|authorize|proceed)\b/i;
  const QR_HINT_RE = /\b(qr|qrcode|barcode|scan|auth)\b/i;
  const UPI_TEXT_RE = /(?:upi:\/\/pay|\b(?:upi\s*id|vpa|virtual\s*payment\s*address|enter\s*upi|pay\s*via\s*upi)\b)/i;
  const UPI_FIELD_RE = /\b(upi|vpa|payee)\b/i;
  const URGENCY_TERMS = [
    "urgent",
    "suspended",
    "locked",
    "verify immediately",
    "unauthorized",
    "within 24 hours",
    "pin",
    "passcode",
    "one-time code",
    "otp",
    "confirm identity",
    "security alert",
    "account closure",
    "kyc",
    "upi",
    "refund",
    "cashback",
    "reward",
    "bonus",
    "action required",
    "unusual activity",
  ];

  const state = {
    locked: false,
    lockingInProgress: false,
    overriddenForUrl: null,
    dismissedWarningForUrl: null,
    lastAssessment: null,
    observer: null,
  };

  // Track original disabled state per control so "Override & Unlock" restores faithfully.
  const originalDisabledMap = new WeakMap();

  function isExtensionAlive() {
    return Boolean(typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id);
  }

  function safeSendMessage(message) {
    return new Promise((resolve) => {
      if (!isExtensionAlive()) {
        resolve(null);
        return;
      }
      try {
        chrome.runtime.sendMessage(message, (response) => {
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(response || null);
        });
      } catch {
        resolve(null);
      }
    });
  }

  function isInsidePhishLensUi(node) {
    let cur = node;
    while (cur) {
      if (cur instanceof Element) {
        if (
          cur.id === SHIELD_HOST_ID ||
          cur.id === WARNING_BANNER_ID ||
          cur.id === OVERRIDE_PILL_ID ||
          cur.closest?.(`#${SHIELD_HOST_ID}, #${WARNING_BANNER_ID}, #${OVERRIDE_PILL_ID}`)
        ) {
          return true;
        }
      }
      const root = cur.getRootNode?.();
      if (root && typeof ShadowRoot !== "undefined" && root instanceof ShadowRoot && root.host) {
        cur = root.host;
      } else {
        break;
      }
    }
    return false;
  }

  function normalizeFieldDescriptor(raw) {
    return String(raw || "")
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/[_-]+/g, " ");
  }

  function isSensitivePinOrPasswordInput(input) {
    if (!(input instanceof HTMLInputElement)) {
      return false;
    }
    const inputType = (input.getAttribute("type") || "text").toLowerCase();
    if (inputType === "password") {
      return true;
    }
    if (
      inputType === "hidden" ||
      inputType === "submit" ||
      inputType === "button" ||
      inputType === "checkbox" ||
      inputType === "radio"
    ) {
      return false;
    }
    const descriptor = normalizeFieldDescriptor(
      [
        input.name,
        input.id,
        input.placeholder,
        input.getAttribute("autocomplete"),
        input.getAttribute("aria-label"),
      ]
        .filter(Boolean)
        .join(" ")
    );

    if (SENSITIVE_FIELD_RE.test(descriptor)) {
      return true;
    }
    const maxLen = Number(input.getAttribute("maxlength"));
    const inputMode = (input.getAttribute("inputmode") || "").toLowerCase();
    return inputMode === "numeric" && Number.isFinite(maxLen) && maxLen >= 4 && maxLen <= 8;
  }

  function isSubmitControl(el) {
    if (!(el instanceof HTMLElement) || isInsidePhishLensUi(el)) {
      return false;
    }
    if (el instanceof HTMLInputElement) {
      const t = (el.getAttribute("type") || "").toLowerCase();
      return t === "submit" || t === "image";
    }
    if (el instanceof HTMLButtonElement) {
      const t = (el.getAttribute("type") || "").toLowerCase();
      const ownerForm = el.form || el.closest("form");
      if (t === "submit") {
        return true;
      }
      if (!t && ownerForm) {
        return true;
      }
      if (ownerForm && SUBMIT_TEXT_RE.test(el.textContent || "")) {
        return true;
      }
    }
    return false;
  }

  /**
   * Collect candidate <img> and <canvas> elements likely to contain QR codes without
   * mutating DOM or throwing cross-origin canvas SecurityErrors on clean websites.
   */
  function collectQrCandidates(maxCount = 4) {
    const scored = [];
    const seen = new Set();

    const imgs = Array.from(document.querySelectorAll("img"));
    for (const img of imgs) {
      const srcUrl = img.currentSrc || img.getAttribute("src") || "";
      if (!srcUrl || seen.has(srcUrl)) {
        continue;
      }
      const rect = img.getBoundingClientRect();
      const w = img.naturalWidth || rect.width || 0;
      const h = img.naturalHeight || rect.height || 0;
      if (w < 60 || h < 60 || w > 1400 || h > 1400) {
        continue;
      }
      const ratio = w / h;
      const descriptor = `${img.alt || ""} ${img.id || ""} ${img.className || ""} ${srcUrl}`;
      const hasHint = QR_HINT_RE.test(descriptor);
      if (!hasHint && (ratio < 0.78 || ratio > 1.28)) {
        continue;
      }

      seen.add(srcUrl);
      let dataUrl = "";
      if (srcUrl.startsWith("data:image/")) {
        dataUrl = srcUrl;
      } else if (srcUrl.startsWith("blob:")) {
        const captured = captureImgElementToDataUrl(img);
        if (captured.ok) {
          dataUrl = captured.dataUrl;
        }
      }

      scored.push({
        priority: hasHint ? 2 : 1,
        srcUrl,
        dataUrl,
        label: img.alt || img.id || "page_img",
      });
    }

    const canvases = Array.from(document.querySelectorAll("canvas"));
    for (const canvas of canvases) {
      if (isInsidePhishLensUi(canvas)) {
        continue;
      }
      const w = canvas.width || 0;
      const h = canvas.height || 0;
      if (w < 60 || h < 60 || w > 1200 || h > 1200) {
        continue;
      }
      const ratio = w / h;
      const descriptor = `${canvas.id || ""} ${canvas.className || ""}`;
      const hasHint = QR_HINT_RE.test(descriptor);
      if (!hasHint && (ratio < 0.78 || ratio > 1.28)) {
        continue;
      }
      try {
        const dataUrl = canvas.toDataURL("image/png");
        scored.push({
          priority: hasHint ? 2 : 1,
          srcUrl: "",
          dataUrl,
          label: canvas.id ? `canvas#${canvas.id}` : "page_canvas",
        });
      } catch {
        // Ignore tainted canvases silently.
      }
    }

    scored.sort((a, b) => b.priority - a.priority);
    return scored.slice(0, maxCount).map(({ srcUrl, dataUrl, label }) => ({
      srcUrl,
      dataUrl,
      label,
    }));
  }

  function extractPageFeatures() {
    const inputs = Array.from(document.querySelectorAll("input"));
    const forms = Array.from(document.querySelectorAll("form"));
    const buttons = Array.from(
      document.querySelectorAll("button, input[type='submit'], input[type='image']")
    );

    let hasPassword = false;
    let hasPin = false;
    let sensitiveCount = 0;
    let hiddenCount = 0;

    for (const input of inputs) {
      const t = (input.getAttribute("type") || "text").toLowerCase();
      if (t === "hidden") {
        hiddenCount += 1;
        continue;
      }
      if (t === "password") {
        hasPassword = true;
      }
      if (isSensitivePinOrPasswordInput(input)) {
        sensitiveCount += 1;
        if (t !== "password") {
          hasPin = true;
        }
      }
    }

    const externalFormActions = [];
    const seenExternalActions = new Set();
    const currentOrigin = window.location.origin;
    const recordActionUrl = (rawAction) => {
      const trimmed = (rawAction || "").trim();
      if (
        !trimmed ||
        trimmed.startsWith("#") ||
        trimmed.toLowerCase().startsWith("javascript:")
      ) {
        return;
      }
      try {
        const resolved = new URL(trimmed, window.location.href);
        if (
          resolved.origin !== currentOrigin &&
          (resolved.protocol === "http:" || resolved.protocol === "https:") &&
          !seenExternalActions.has(resolved.href)
        ) {
          seenExternalActions.add(resolved.href);
          externalFormActions.push(resolved.href);
        }
      } catch {
        // Ignore unparseable form action strings.
      }
    };

    for (const form of forms) {
      recordActionUrl(form.getAttribute("action"));
    }
    for (const actionEl of document.querySelectorAll("button[formaction], input[formaction]")) {
      recordActionUrl(actionEl.getAttribute("formaction"));
    }

    let externalIframeCount = 0;
    for (const frame of document.querySelectorAll("iframe[src]")) {
      const rawSrc = (frame.getAttribute("src") || "").trim();
      if (!rawSrc || rawSrc.startsWith("about:") || rawSrc.startsWith("javascript:")) {
        continue;
      }
      try {
        const resolved = new URL(rawSrc, window.location.href);
        if (
          resolved.origin !== currentOrigin &&
          (resolved.protocol === "http:" || resolved.protocol === "https:")
        ) {
          externalIframeCount += 1;
        }
      } catch {
        // Ignore unparseable iframe src.
      }
    }

    const bodyText =
      document.body && typeof document.body.innerText === "string"
        ? document.body.innerText.slice(0, 3000)
        : "";
    const combinedLower = `${document.title || ""} ${bodyText}`.toLowerCase();
    const matchedUrgency = URGENCY_TERMS.filter((term) => combinedLower.includes(term));

    const upiLinks = Array.from(document.querySelectorAll('a[href^="upi://"], form[action^="upi://"]'))
      .map((el) => el.getAttribute("href") || el.getAttribute("action") || "")
      .filter(Boolean)
      .slice(0, 5);
    const hasUpiInput = inputs.some((input) =>
      UPI_FIELD_RE.test(normalizeFieldDescriptor(`${input.name} ${input.id} ${input.placeholder}`))
    );
    const hasUpiForm = upiLinks.length > 0 || hasUpiInput || UPI_TEXT_RE.test(bodyText);

    return {
      url: window.location.href,
      title: document.title || "",
      features: {
        has_password_input: hasPassword,
        has_password_field: hasPassword ? 1 : 0,
        has_pin_input: hasPin,
        has_upi_form: hasUpiForm,
        upi_links: upiLinks,
        sensitive_input_count: sensitiveCount,
        form_count: forms.length,
        cross_origin_form_count: externalFormActions.length,
        submit_control_count: buttons.filter(isSubmitControl).length,
        external_form_actions: externalFormActions.slice(0, 5),
        external_iframe_count: externalIframeCount,
        suspicious_keywords: matchedUrgency,
        suspicious_keywords_count: matchedUrgency.length,
        urgency_score_hint: matchedUrgency.length,
        link_count: document.querySelectorAll("a[href]").length,
        hidden_input_count: hiddenCount,
        text_sample: bodyText.slice(0, 800),
      },
      qrCandidates: collectQrCandidates(4),
    };
  }

  function blockSubmitEvent(event) {
    if (!state.locked) {
      return;
    }
    const target = event.target;
    if (target instanceof Node && isInsidePhishLensUi(target)) {
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  function blockEnterKeySubmit(event) {
    if (!state.locked || event.key !== "Enter") {
      return;
    }
    const active = document.activeElement;
    if (active && active.closest && active.closest("form") && !isInsidePhishLensUi(active)) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }

  function lockSensitiveControls() {
    if (state.lockingInProgress) {
      return 0;
    }
    state.lockingInProgress = true;
    let count = 0;
    try {
      const candidates = document.querySelectorAll("input, button");
      for (const el of candidates) {
        if (isInsidePhishLensUi(el)) {
          continue;
        }
        if (isSubmitControl(el) || isSensitivePinOrPasswordInput(el)) {
          if (!originalDisabledMap.has(el)) {
            originalDisabledMap.set(el, Boolean(el.disabled));
          }
          if (!el.disabled) {
            el.disabled = true;
          }
          if (el.getAttribute(LOCK_ATTR) !== "1") {
            el.setAttribute(LOCK_ATTR, "1");
          }
          count += 1;
        }
      }
      if (state.observer) {
        state.observer.takeRecords();
      }
    } finally {
      state.lockingInProgress = false;
    }
    return count;
  }

  function unlockSensitiveControls() {
    const lockedEls = document.querySelectorAll(`[${LOCK_ATTR}="1"]`);
    for (const el of lockedEls) {
      const priorDisabled = originalDisabledMap.get(el);
      if ("disabled" in el) {
        el.disabled = Boolean(priorDisabled);
      }
      el.removeAttribute(LOCK_ATTR);
    }
  }

  function startMutationGuard() {
    if (state.observer || !document.documentElement) {
      return;
    }
    state.observer = new MutationObserver((mutations) => {
      if (!state.locked || state.lockingInProgress) {
        return;
      }
      const touchesPage = mutations.some((m) => !isInsidePhishLensUi(m.target));
      if (touchesPage) {
        lockSensitiveControls();
      }
    });
    state.observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled", "type"],
    });
  }

  function stopMutationGuard() {
    if (state.observer) {
      state.observer.disconnect();
      state.observer = null;
    }
  }

  function removeShieldOverlay() {
    const host = document.getElementById(SHIELD_HOST_ID);
    if (host) {
      host.remove();
    }
  }

  function removeSuspiciousBanner() {
    const banner = document.getElementById(WARNING_BANNER_ID);
    if (banner) {
      banner.remove();
    }
  }

  function removeOverridePill() {
    const pill = document.getElementById(OVERRIDE_PILL_ID);
    if (pill) {
      pill.remove();
    }
  }

  function mountSuspiciousBanner(assessment) {
    if (
      document.getElementById(WARNING_BANNER_ID) ||
      state.dismissedWarningForUrl === window.location.href
    ) {
      return;
    }
    const mountTarget = document.body || document.documentElement;
    if (!mountTarget) {
      return;
    }
    const host = document.createElement("div");
    host.id = WARNING_BANNER_ID;
    const shadow = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      .banner {
        position: fixed;
        top: 14px;
        right: 14px;
        z-index: 2147483645;
        width: min(360px, calc(100vw - 28px));
        padding: 12px 14px;
        border-radius: 13px;
        background: rgba(13, 18, 32, 0.96);
        border: 1px solid rgba(245, 158, 11, 0.65);
        box-shadow: 0 16px 40px rgba(0, 0, 0, 0.55);
        color: #F8FAFC;
        font: 500 12px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        backdrop-filter: blur(10px);
      }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 6px;
      }
      .badge {
        font: 800 10.5px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        letter-spacing: 0.06em;
        color: #FDE68A;
      }
      .close {
        background: none;
        border: none;
        color: #94A3B8;
        cursor: pointer;
        font-size: 16px;
        line-height: 1;
        padding: 0 2px;
      }
      .msg {
        margin: 0;
        color: #E2E8F0;
        font-size: 11.8px;
      }
    `;

    const banner = document.createElement("div");
    banner.className = "banner";
    banner.setAttribute("role", "status");

    const top = document.createElement("div");
    top.className = "top";

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = `PHISHLENS CAUTION · ${assessment.risk_score ?? 40}/100`;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close";
    closeBtn.setAttribute("aria-label", "Dismiss warning");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      state.dismissedWarningForUrl = window.location.href;
      host.remove();
    });

    const msg = document.createElement("p");
    msg.className = "msg";
    msg.textContent =
      assessment.summary ||
      "Suspicious signals detected. Open the PhishLens AI toolbar popup to inspect flags.";

    top.append(badge, closeBtn);
    banner.append(top, msg);
    shadow.append(style, banner);
    mountTarget.appendChild(host);
  }

  function mountOverrideStatusPill() {
    if (document.getElementById(OVERRIDE_PILL_ID) || !document.body) {
      return;
    }
    const pillHost = document.createElement("div");
    pillHost.id = OVERRIDE_PILL_ID;
    const shadow = pillHost.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      .pill {
        position: fixed;
        right: 16px;
        bottom: 16px;
        z-index: 2147483646;
        display: inline-flex;
        align-items: center;
        gap: 9px;
        padding: 8px 12px;
        border-radius: 999px;
        background: rgba(11, 17, 32, 0.96);
        border: 1px solid rgba(245, 158, 11, 0.55);
        color: #FDE68A;
        font: 600 12px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
        backdrop-filter: blur(8px);
      }
      .dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #F59E0B;
        box-shadow: 0 0 8px #F59E0B;
      }
      .relock {
        background: rgba(239, 68, 68, 0.22);
        border: 1px solid rgba(248, 113, 113, 0.5);
        color: #FECACA;
        border-radius: 999px;
        padding: 4px 9px;
        font-size: 11px;
        font-weight: 700;
        cursor: pointer;
      }
      .relock:hover {
        background: rgba(239, 68, 68, 0.36);
      }
      .close {
        background: none;
        border: none;
        color: #94A3B8;
        cursor: pointer;
        font-size: 15px;
        padding: 0 2px;
      }
    `;
    const pill = document.createElement("div");
    pill.className = "pill";

    const dot = document.createElement("span");
    dot.className = "dot";

    const label = document.createElement("span");
    label.textContent = "PhishLens Overridden · Unlocked";

    const relockBtn = document.createElement("button");
    relockBtn.className = "relock";
    relockBtn.type = "button";
    relockBtn.textContent = "Re-Lock";
    relockBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      state.overriddenForUrl = null;
      pillHost.remove();
      if (state.lastAssessment) {
        applyAssessment(state.lastAssessment);
      }
    });

    const closeBtn = document.createElement("button");
    closeBtn.className = "close";
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Dismiss status");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => pillHost.remove());

    pill.append(dot, label, relockBtn, closeBtn);
    shadow.append(style, pill);
    document.body.appendChild(pillHost);
  }

  function createSvgShieldIcon() {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "30");
    svg.setAttribute("height", "30");
    svg.setAttribute("fill", "none");

    const path = document.createElementNS(ns, "path");
    path.setAttribute(
      "d",
      "M12 2.5L4.5 5.6V11.4C4.5 16.3 7.7 20.8 12 22C16.3 20.8 19.5 16.3 19.5 11.4V5.6L12 2.5Z"
    );
    path.setAttribute("stroke", "#FCA5A5");
    path.setAttribute("stroke-width", "1.8");
    path.setAttribute("fill", "rgba(239, 68, 68, 0.24)");

    const line = document.createElementNS(ns, "path");
    line.setAttribute("d", "M12 8V12.5M12 15.8H12.01");
    line.setAttribute("stroke", "#FFFFFF");
    line.setAttribute("stroke-width", "2.1");
    line.setAttribute("stroke-linecap", "round");

    svg.append(path, line);
    return svg;
  }

  function mountCriticalOverlay(assessment, lockedCount) {
    removeShieldOverlay();
    removeSuspiciousBanner();
    removeOverridePill();
    const mountTarget = document.body || document.documentElement;
    if (!mountTarget) {
      return;
    }

    const host = document.createElement("div");
    host.id = SHIELD_HOST_ID;
    const shadow = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial;
      }
      .backdrop {
        position: fixed;
        inset: 0;
        z-index: 2147483647;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
        background:
          radial-gradient(circle at 50% 20%, rgba(220, 38, 38, 0.40), rgba(14, 4, 9, 0.95) 66%),
          repeating-linear-gradient(0deg, rgba(255,255,255,0.015) 0px, rgba(255,255,255,0.015) 1px, transparent 1px, transparent 4px);
        backdrop-filter: blur(14px);
        -webkit-backdrop-filter: blur(14px);
        font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
        color: #F8FAFC;
        box-sizing: border-box;
      }
      .card {
        position: relative;
        width: min(580px, 100%);
        max-height: calc(100vh - 32px);
        overflow-y: auto;
        background: linear-gradient(180deg, rgba(24, 12, 20, 0.97) 0%, rgba(11, 14, 24, 0.98) 100%);
        border: 1px solid rgba(239, 68, 68, 0.65);
        border-radius: 18px;
        padding: 24px;
        box-shadow: 0 28px 80px rgba(0, 0, 0, 0.78), 0 0 0 1px rgba(248, 113, 113, 0.2), 0 0 48px rgba(239, 68, 68, 0.24);
        box-sizing: border-box;
        overflow-x: hidden;
      }
      .card::before {
        content: "";
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 3px;
        background: linear-gradient(90deg, #F97316, #EF4444, #F43F5E);
      }
      .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 14px;
        margin-bottom: 14px;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 12px;
      }
      .icon-wrap {
        width: 48px;
        height: 48px;
        border-radius: 13px;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(239, 68, 68, 0.2);
        border: 1px solid rgba(248, 113, 113, 0.5);
        box-shadow: 0 0 22px rgba(239, 68, 68, 0.25);
        flex-shrink: 0;
      }
      .eyebrow {
        font: 800 10.5px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        letter-spacing: 0.12em;
        text-transform: uppercase;
        color: #FCA5A5;
        margin-bottom: 4px;
      }
      .title {
        font-size: 19px;
        font-weight: 800;
        letter-spacing: -0.01em;
        color: #FFFFFF;
        margin: 0;
      }
      .score-pill {
        flex-shrink: 0;
        padding: 8px 13px;
        border-radius: 999px;
        background: rgba(239, 68, 68, 0.22);
        border: 1px solid rgba(248, 113, 113, 0.65);
        color: #FECACA;
        font: 800 12.5px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      }
      .summary {
        margin: 0 0 14px;
        font-size: 13.5px;
        line-height: 1.5;
        color: #E2E8F0;
      }
      .telemetry-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 8px;
        margin-bottom: 14px;
      }
      .telemetry-cell {
        padding: 8px 10px;
        border-radius: 10px;
        background: rgba(30, 41, 59, 0.55);
        border: 1px solid rgba(148, 163, 184, 0.2);
      }
      .telemetry-cell.lock {
        background: rgba(127, 29, 29, 0.28);
        border-color: rgba(248, 113, 113, 0.42);
      }
      .cell-label {
        display: block;
        font: 700 9.5px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        letter-spacing: 0.08em;
        color: #94A3B8;
        margin-bottom: 4px;
      }
      .cell-value {
        display: block;
        font-size: 12px;
        font-weight: 700;
        color: #F8FAFC;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .telemetry-cell.lock .cell-value {
        color: #FECACA;
      }
      .flags-list {
        list-style: none;
        padding: 0;
        margin: 0 0 16px;
        display: flex;
        flex-direction: column;
        gap: 8px;
        max-height: 164px;
        overflow-y: auto;
      }
      .flag-item {
        padding: 9px 12px;
        border-radius: 10px;
        background: rgba(127, 29, 29, 0.26);
        border: 1px solid rgba(248, 113, 113, 0.3);
        border-left: 3px solid #EF4444;
        font-size: 12.5px;
        line-height: 1.4;
      }
      .flag-title {
        font-weight: 700;
        color: #FEE2E2;
        display: block;
      }
      .flag-detail {
        color: #CBD5E1;
        font-size: 12px;
      }
      .ack-box {
        display: flex;
        align-items: flex-start;
        gap: 10px;
        padding: 12px;
        border-radius: 11px;
        background: rgba(30, 41, 59, 0.62);
        border: 1px solid rgba(148, 163, 184, 0.28);
        margin-bottom: 14px;
        cursor: pointer;
        font-size: 12.5px;
        line-height: 1.45;
        color: #E2E8F0;
        transition: border-color 0.16s ease;
      }
      .ack-box:hover {
        border-color: rgba(248, 113, 113, 0.55);
      }
      .ack-box.shake {
        border-color: #EF4444;
        box-shadow: 0 0 0 2px rgba(239, 68, 68, 0.35);
      }
      .ack-box input {
        margin-top: 2px;
        width: 16px;
        height: 16px;
        accent-color: #EF4444;
        cursor: pointer;
        flex-shrink: 0;
      }
      .actions {
        display: flex;
        align-items: center;
        justify-content: flex-end;
        gap: 10px;
      }
      .btn {
        border-radius: 10px;
        padding: 10px 16px;
        font-size: 13px;
        font-weight: 700;
        cursor: pointer;
        border: 1px solid transparent;
        transition: all 0.16s ease;
      }
      .btn-safe {
        background: linear-gradient(135deg, #EF4444, #DC2626);
        color: #FFFFFF;
        box-shadow: 0 6px 20px rgba(220, 38, 38, 0.38);
      }
      .btn-safe:hover {
        filter: brightness(1.08);
      }
      .btn-override {
        background: rgba(51, 65, 85, 0.55);
        border-color: rgba(148, 163, 184, 0.32);
        color: #94A3B8;
      }
      .btn-override[data-ready="true"] {
        background: rgba(245, 158, 11, 0.2);
        border-color: rgba(251, 191, 36, 0.72);
        color: #FDE68A;
      }
      .btn-override[data-ready="true"]:hover {
        background: rgba(245, 158, 11, 0.32);
      }
      .btn-override[aria-disabled="true"] {
        opacity: 0.65;
        cursor: not-allowed;
      }
      .hint {
        margin: 8px 0 0;
        font-size: 11.5px;
        color: #FCA5A5;
        min-height: 16px;
        text-align: right;
      }
    `;

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-labelledby", "phishlens-shield-title");

    const card = document.createElement("div");
    card.className = "card";

    const header = document.createElement("div");
    header.className = "header";

    const brand = document.createElement("div");
    brand.className = "brand";

    const iconWrap = document.createElement("div");
    iconWrap.className = "icon-wrap";
    iconWrap.appendChild(createSvgShieldIcon());

    const titleWrap = document.createElement("div");
    const eyebrow = document.createElement("div");
    eyebrow.className = "eyebrow";
    eyebrow.textContent = "PHISHLENS AI · ACTIVE SHIELD";

    const title = document.createElement("h2");
    title.className = "title";
    title.id = "phishlens-shield-title";
    title.textContent = "Critical Phishing Threat Detected";

    titleWrap.append(eyebrow, title);
    brand.append(iconWrap, titleWrap);

    const scorePill = document.createElement("div");
    scorePill.className = "score-pill";
    scorePill.textContent = `${assessment.risk_score ?? 90}/100 CRITICAL`;

    header.append(brand, scorePill);

    const summary = document.createElement("p");
    summary.className = "summary";
    summary.textContent =
      assessment.summary ||
      "PhishLens AI blocked form submission and PIN/password inputs on this page to protect your credentials.";

    const telemetryGrid = document.createElement("div");
    telemetryGrid.className = "telemetry-grid";

    const mkCell = (labelText, valText, extraClass = "") => {
      const cell = document.createElement("div");
      cell.className = extraClass ? `telemetry-cell ${extraClass}` : "telemetry-cell";
      const lbl = document.createElement("span");
      lbl.className = "cell-label";
      lbl.textContent = labelText;
      const val = document.createElement("span");
      val.className = "cell-value";
      val.textContent = valText;
      cell.append(lbl, val);
      return cell;
    };

    telemetryGrid.append(
      mkCell("TARGET", assessment.domain || window.location.hostname || "local-file"),
      mkCell("LOCKED INPUTS", `${lockedCount} Submit / PIN`, "lock"),
      mkCell("ENGINE", assessment.ml_status === "online" ? "ML Verified" : "Local Guard")
    );

    const flagsList = document.createElement("ul");
    flagsList.className = "flags-list";
    const flags = Array.isArray(assessment.flags) ? assessment.flags : [];
    if (flags.length > 0) {
      for (const flag of flags) {
        const li = document.createElement("li");
        li.className = "flag-item";
        const fTitle = document.createElement("span");
        fTitle.className = "flag-title";
        fTitle.textContent = flag.title || String(flag);
        li.appendChild(fTitle);
        if (flag.detail) {
          const fDetail = document.createElement("span");
          fDetail.className = "flag-detail";
          fDetail.textContent = flag.detail;
          li.appendChild(fDetail);
        }
        flagsList.appendChild(li);
      }
    } else {
      const li = document.createElement("li");
      li.className = "flag-item";
      const fTitle = document.createElement("span");
      fTitle.className = "flag-title";
      fTitle.textContent = "High-Risk Phishing Pattern Intercepted";
      li.appendChild(fTitle);
      flagsList.appendChild(li);
    }

    const ackLabel = document.createElement("label");
    ackLabel.className = "ack-box";

    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.id = "phishlens-ack-checkbox";

    const ackText = document.createElement("span");
    ackText.textContent =
      "I acknowledge this warning, understand my PIN or credentials may be stolen, and want to override the lock.";

    ackLabel.append(checkbox, ackText);

    const actions = document.createElement("div");
    actions.className = "actions";

    const leaveBtn = document.createElement("button");
    leaveBtn.type = "button";
    leaveBtn.className = "btn btn-safe";
    leaveBtn.id = "phishlens-leave-btn";
    leaveBtn.textContent = "Leave Safely";
    leaveBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    const overrideBtn = document.createElement("button");
    overrideBtn.type = "button";
    overrideBtn.className = "btn btn-override";
    overrideBtn.id = "phishlens-override-btn";
    overrideBtn.textContent = "Override & Unlock";
    overrideBtn.disabled = true;
    overrideBtn.setAttribute("aria-disabled", "true");
    overrideBtn.setAttribute("data-ready", "false");

    const hint = document.createElement("p");
    hint.className = "hint";
    hint.id = "phishlens-override-hint";
    hint.textContent = "Check the confirmation box above to enable Override & Unlock.";

    checkbox.addEventListener("change", () => {
      const ready = Boolean(checkbox.checked);
      overrideBtn.disabled = !ready;
      overrideBtn.setAttribute("aria-disabled", ready ? "false" : "true");
      overrideBtn.setAttribute("data-ready", ready ? "true" : "false");
      if (ready) {
        ackLabel.classList.remove("shake");
        hint.textContent = "";
      } else {
        hint.textContent = "Check the confirmation box above to enable Override & Unlock.";
      }
    });

    overrideBtn.addEventListener("click", async (event) => {
      if (!event.isTrusted) {
        return;
      }
      if (!checkbox.checked) {
        ackLabel.classList.add("shake");
        hint.textContent = "Check the confirmation box above before overriding.";
        return;
      }

      overrideBtn.disabled = true;
      overrideBtn.textContent = "Unlocking...";

      state.locked = false;
      state.overriddenForUrl = window.location.href;
      stopMutationGuard();
      unlockSensitiveControls();
      removeShieldOverlay();
      mountOverrideStatusPill();

      await safeSendMessage({
        type: "PHISHLENS_SUBMIT_FEEDBACK",
        payload: {
          user_action: "override",
          source: "overlay",
          url: window.location.href,
          verdict: assessment.verdict,
          risk_score: assessment.risk_score,
          flags: (assessment.flags || []).map((f) => f.title || String(f)),
          notes: "User acknowledged warning checkbox and clicked Override & Unlock.",
        },
      });
    });

    actions.append(leaveBtn, overrideBtn);
    card.append(header, summary, telemetryGrid, flagsList, ackLabel, actions, hint);
    backdrop.appendChild(card);
    shadow.append(style, backdrop);
    mountTarget.appendChild(host);
  }

  function applyAssessment(assessment) {
    if (!assessment || typeof assessment !== "object") {
      return;
    }
    state.lastAssessment = assessment;

    if (state.overriddenForUrl === window.location.href) {
      return;
    }
    removeOverridePill();

    if (assessment.verdict === "critical") {
      const alreadyMounted = state.locked && Boolean(document.getElementById(SHIELD_HOST_ID));
      state.locked = true;
      const lockedCount = lockSensitiveControls();
      startMutationGuard();
      if (!alreadyMounted) {
        mountCriticalOverlay(assessment, lockedCount);
      }
    } else if (assessment.verdict === "suspicious") {
      if (state.locked) {
        state.locked = false;
        stopMutationGuard();
        unlockSensitiveControls();
        removeShieldOverlay();
      }
      mountSuspiciousBanner(assessment);
    } else {
      removeSuspiciousBanner();
      if (state.locked) {
        state.locked = false;
        stopMutationGuard();
        unlockSensitiveControls();
        removeShieldOverlay();
      }
    }
  }

  function captureImgElementToDataUrl(img) {
    const rawW = img.naturalWidth || img.width;
    const rawH = img.naturalHeight || img.height;
    if (!rawW || !rawH) {
      return { ok: false, error: "Selected image has not finished loading." };
    }
    const maxEdge = 1600;
    const scale = Math.max(rawW, rawH) > maxEdge ? maxEdge / Math.max(rawW, rawH) : 1;
    const width = Math.max(1, Math.round(rawW * scale));
    const height = Math.max(1, Math.round(rawH * scale));
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return { ok: false, error: "2D canvas unavailable for image capture." };
    }
    ctx.fillStyle = "#FFFFFF";
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);
    try {
      return { ok: true, dataUrl: canvas.toDataURL("image/png") };
    } catch {
      return { ok: false, error: "Cross-origin image blocked canvas capture." };
    }
  }

  function captureRenderedImageDataUrl(srcUrl) {
    const imgs = Array.from(document.querySelectorAll("img"));
    const match = imgs.find((img) => img.currentSrc === srcUrl || img.src === srcUrl);
    if (!match) {
      return { ok: false, error: "Could not locate selected image element on page." };
    }
    return captureImgElementToDataUrl(match);
  }

  async function scanCurrentPage(forceRefresh = false) {
    const payload = extractPageFeatures();
    const response = await safeSendMessage({
      type: "PHISHLENS_ANALYZE_PAGE",
      payload,
      forceRefresh,
    });
    if (response?.ok && response.assessment) {
      applyAssessment(response.assessment);
    }
  }

  document.addEventListener("submit", blockSubmitEvent, true);
  document.addEventListener("keydown", blockEnterKeySubmit, true);

  if (isExtensionAlive()) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (sender?.id && sender.id !== chrome.runtime.id) {
        return false;
      }
      if (!message || typeof message !== "object") {
        return false;
      }

      if (message.type === "PHISHLENS_APPLY_ASSESSMENT") {
        applyAssessment(message.assessment);
        sendResponse({ ok: true });
        return false;
      }

      if (message.type === "PHISHLENS_COLLECT_FEATURES") {
        sendResponse({ ok: true, payload: extractPageFeatures() });
        return false;
      }

      if (message.type === "PHISHLENS_COLLECT_QR_CANDIDATES") {
        const maxCount = Number.isInteger(message.maxCount) ? message.maxCount : 10;
        sendResponse({ ok: true, candidates: collectQrCandidates(maxCount) });
        return false;
      }

      if (message.type === "PHISHLENS_TRIGGER_RESCAN") {
        void scanCurrentPage(true);
        sendResponse({ ok: true });
        return false;
      }

      if (message.type === "PHISHLENS_CAPTURE_IMG_DATA_URL") {
        sendResponse(captureRenderedImageDataUrl(message.srcUrl));
        return false;
      }

      if (message.type === "PHISHLENS_ALERT_QR") {
        window.alert(String(message.message || ""));
        sendResponse({ ok: true });
        return false;
      }

      return false;
    });
  }

  // Trigger initial scan cleanly once content script attaches at document_idle.
  void scanCurrentPage(false);
})();

// What we have coded so far: Upgraded Trusted-Types-safe content.js with QR candidate discovery, tactical telemetry grid red overlay, Re-Lock support on override pill, and submit/PIN locking.
