/**
 * PhishLens AI — Content Script (URL, DOM & Form Extraction + Control Locking).
 *
 * Message-Passing Contracts:
 * - content.js -> background.js (`PHISHLENS_ANALYZE_PAGE`):
 *     Sends extracted URL, query_params, forms_extracted, dom_signals, features,
 *     and qrCandidates on document_idle and on debounced dynamic DOM mutations.
 * - background.js -> content.js (`PHISHLENS_APPLY_ASSESSMENT`):
 *     Applies LOW / MEDIUM / HIGH verdicts via warning.js Shadow DOM interface and
 *     locks sensitive submit/password/PIN/card inputs on HIGH risk.
 * - warning.js callbacks -> background.js:
 *     `PHISHLENS_SUBMIT_FEEDBACK` (`user_action: "override"`), `PHISHLENS_CLEAR_TAB_BYPASS`,
 *     and `PHISHLENS_CLOSE_UNSAFE_TAB`.
 */

(function initPhishLensContent() {
  if (window.__PHISHLENS_CONTENT_INITIALIZED__) {
    return;
  }
  window.__PHISHLENS_CONTENT_INITIALIZED__ = true;

  const warningApi = globalThis.__PHISHLENS_WARNING__;
  const LOCK_ATTR = "data-phishlens-locked";
  const LOCK_STYLE_ID = "phishlens-lock-style";
  const DYNAMIC_RESCAN_DEBOUNCE_MS = 750;
  const MAX_DYNAMIC_RESCANS = 8;

  const SENSITIVE_FIELD_RE = /\b(pin|otp|passcode|cvv|cvc|ssn|secret|one\s*time\s*code|security\s*code|card\s*number)\b/i;
  const CREDIT_CARD_RE = /\b(cc|card\s*number|cardnumber|cvv|cvc|expir|pan|credit\s*card|debit\s*card)\b/i;
  const SUBMIT_TEXT_RE = /\b(submit|verify|confirm|unlock|continue|sign\s*in|log\s*in|authorize|proceed)\b/i;
  const QR_HINT_RE = /\b(qr|qrcode|barcode|scan|auth)\b/i;
  const UPI_TEXT_RE = /(?:upi:\/\/pay|\b(?:upi\s*id|vpa|virtual\s*payment\s*address|enter\s*upi|pay\s*via\s*upi)\b)/i;
  const UPI_FIELD_RE = /\b(upi|vpa|payee)\b/i;
  const DOMAIN_TEXT_RE = /\b(?:https?:\/\/)?([a-z0-9-]+\.[a-z]{2,}(?:\.[a-z]{2,})?)\b/i;
  const OBFUSCATED_SCRIPT_RE = /\b(eval|Function|unescape|fromCharCode)\s*\(|_0x[a-f0-9]{4,}|(\\x[0-9a-f]{2}){6,}|(\\u[0-9a-f]{4}){5,}|atob\s*\([^)]{16,}\)/i;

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
    lockAllFormControls: false,
    lockingInProgress: false,
    overriddenForUrl: null,
    dismissedWarningForUrl: null,
    lastAssessment: null,
    lastDomSignature: "",
    dynamicRescanCount: 0,
    dynamicDebounceTimer: null,
    lockObserver: null,
    domMutationObserver: null,
    defenseStats: {
      blocked_submits: 0,
      blocked_pastes: 0,
      blocked_tamper: 0,
      total_blocked: 0,
      manual_lock: false,
    },
    pendingTamperCount: 0,
    tamperFlushTimer: null,
  };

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
    if (warningApi?.isWarningUiNode) {
      return warningApi.isWarningUiNode(node);
    }
    return false;
  }

  function normalizeFieldDescriptor(raw) {
    return String(raw || "")
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/[_-]+/g, " ");
  }

  function getFieldDescriptor(input) {
    return normalizeFieldDescriptor(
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
  }

  function classifySensitiveField(input) {
    if (!(input instanceof HTMLInputElement)) {
      return null;
    }
    const inputType = (input.getAttribute("type") || "text").toLowerCase();
    if (
      inputType === "hidden" ||
      inputType === "submit" ||
      inputType === "button" ||
      inputType === "checkbox" ||
      inputType === "radio"
    ) {
      return null;
    }
    const descriptor = getFieldDescriptor(input);
    const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();

    if (inputType === "password") {
      return "password";
    }
    if (CREDIT_CARD_RE.test(descriptor) || autocomplete.startsWith("cc-")) {
      return "credit-card";
    }
    if (SENSITIVE_FIELD_RE.test(descriptor)) {
      return "pin-otp";
    }
    const maxLen = Number(input.getAttribute("maxlength"));
    const inputMode = (input.getAttribute("inputmode") || "").toLowerCase();
    if (inputMode === "numeric" && Number.isFinite(maxLen) && maxLen >= 4 && maxLen <= 8) {
      return "pin-otp";
    }
    if (UPI_FIELD_RE.test(descriptor)) {
      return "upi";
    }
    if (inputType === "email" || autocomplete === "email" || /\bemail\b/i.test(descriptor)) {
      return "email";
    }
    if (inputType === "tel" || autocomplete === "tel" || /\b(phone|mobile|tel)\b/i.test(descriptor)) {
      return "tel";
    }
    return null;
  }

  function isLockableSensitiveInput(input) {
    const kind = classifySensitiveField(input);
    return kind === "password" || kind === "pin-otp" || kind === "credit-card";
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

  function extractQueryParams(rawUrl) {
    const paramsObj = {};
    try {
      const parsed = new URL(rawUrl);
      let count = 0;
      for (const [key, val] of parsed.searchParams.entries()) {
        if (count >= 20) {
          break;
        }
        paramsObj[key] = String(val).slice(0, 120);
        count += 1;
      }
    } catch {
      // Ignore unparseable query strings.
    }
    return paramsObj;
  }

  function inspectHiddenIframes() {
    const currentOrigin = window.location.origin;
    let externalIframeCount = 0;
    const hiddenIframes = [];

    for (const frame of document.querySelectorAll("iframe")) {
      if (isInsidePhishLensUi(frame)) {
        continue;
      }
      const rawSrc = (frame.getAttribute("src") || "").trim();
      if (rawSrc && !rawSrc.startsWith("about:") && !rawSrc.startsWith("javascript:")) {
        try {
          const resolved = new URL(rawSrc, window.location.href);
          if (
            resolved.origin !== currentOrigin &&
            (resolved.protocol === "http:" || resolved.protocol === "https:")
          ) {
            externalIframeCount += 1;
          }
        } catch {
          // Ignore invalid iframe src.
        }
      }

      const rect = frame.getBoundingClientRect();
      const style = window.getComputedStyle(frame);
      const hiddenReason = frame.hidden || style.display === "none"
        ? "display:none"
        : style.visibility === "hidden"
          ? "visibility:hidden"
          : Number.parseFloat(style.opacity || "1") === 0
            ? "opacity:0"
            : rect.width <= 2 || rect.height <= 2
              ? "tiny-dimensions"
              : rect.right < 0 || rect.bottom < 0
                ? "offscreen"
                : "";

      if (hiddenReason) {
        hiddenIframes.push({
          src: rawSrc.slice(0, 120) || "(inline)",
          reason: hiddenReason,
        });
      }
    }

    return { externalIframeCount, hiddenIframes: hiddenIframes.slice(0, 10) };
  }

  function inspectObfuscatedScripts() {
    let obfuscatedCount = 0;
    const scripts = Array.from(document.querySelectorAll("script"));
    for (const script of scripts.slice(0, 25)) {
      if (script.src) {
        continue;
      }
      const snippet = (script.textContent || "").slice(0, 8192);
      if (snippet && OBFUSCATED_SCRIPT_RE.test(snippet)) {
        obfuscatedCount += 1;
      }
    }
    return obfuscatedCount;
  }

  function rootDomainLabel(hostname) {
    const parts = String(hostname || "").toLowerCase().replace(/^www\./, "").split(".").filter(Boolean);
    if (parts.length >= 2) {
      return parts.slice(-2).join(".");
    }
    return parts[0] || "";
  }

  function inspectMismatchedLinks() {
    const mismatched = [];
    const links = Array.from(document.querySelectorAll("a[href]"));
    for (const link of links.slice(0, 80)) {
      if (isInsidePhishLensUi(link)) {
        continue;
      }
      const hrefRaw = (link.getAttribute("href") || "").trim();
      if (!hrefRaw || hrefRaw.startsWith("#") || hrefRaw.toLowerCase().startsWith("javascript:")) {
        continue;
      }
      const text = (link.textContent || "").trim();
      const claimedMatch = text.match(DOMAIN_TEXT_RE);
      if (!claimedMatch) {
        continue;
      }
      try {
        const actualUrl = new URL(hrefRaw, window.location.href);
        if (actualUrl.protocol !== "http:" && actualUrl.protocol !== "https:") {
          continue;
        }
        const claimedRoot = rootDomainLabel(claimedMatch[1]);
        const actualRoot = rootDomainLabel(actualUrl.hostname);
        if (claimedRoot && actualRoot && claimedRoot !== actualRoot) {
          mismatched.push({
            claimed_domain: claimedMatch[1],
            actual_domain: actualUrl.hostname,
            href: actualUrl.href.slice(0, 120),
          });
        }
      } catch {
        // Ignore unparseable hrefs.
      }
    }
    return mismatched.slice(0, 8);
  }

  function collectQrCandidates(maxCount = 4) {
    const scored = [];
    const seen = new Set();

    for (const img of document.querySelectorAll("img")) {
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

    for (const canvas of document.querySelectorAll("canvas")) {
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
    let creditCardCount = 0;
    let sensitiveCount = 0;
    let hiddenCount = 0;

    for (const input of inputs) {
      const t = (input.getAttribute("type") || "text").toLowerCase();
      if (t === "hidden") {
        hiddenCount += 1;
        continue;
      }
      const kind = classifySensitiveField(input);
      if (kind === "password") {
        hasPassword = true;
        sensitiveCount += 1;
      } else if (kind === "pin-otp") {
        hasPin = true;
        sensitiveCount += 1;
      } else if (kind === "credit-card") {
        creditCardCount += 1;
        sensitiveCount += 1;
      } else if (kind === "email" || kind === "tel" || kind === "upi") {
        sensitiveCount += 1;
      }
    }

    const currentOrigin = window.location.origin;
    const externalFormActions = [];
    const seenExternalActions = new Set();
    const formsExtracted = [];

    const resolveActionUrl = (rawAction) => {
      const trimmed = (rawAction || "").trim();
      if (!trimmed || trimmed.startsWith("#")) {
        return { resolvedHref: window.location.href, crossOrigin: false };
      }
      if (trimmed.toLowerCase().startsWith("javascript:")) {
        return { resolvedHref: trimmed, crossOrigin: false };
      }
      try {
        const resolved = new URL(trimmed, window.location.href);
        const crossOrigin =
          resolved.origin !== currentOrigin &&
          (resolved.protocol === "http:" || resolved.protocol === "https:");
        if (crossOrigin && !seenExternalActions.has(resolved.href)) {
          seenExternalActions.add(resolved.href);
          externalFormActions.push(resolved.href);
        }
        return { resolvedHref: resolved.href, crossOrigin };
      } catch {
        return { resolvedHref: trimmed, crossOrigin: false };
      }
    };

    forms.slice(0, 15).forEach((form, index) => {
      const rawAction = form.getAttribute("action") || "";
      const { resolvedHref, crossOrigin } = resolveActionUrl(rawAction);
      const method = (form.getAttribute("method") || "GET").toUpperCase();
      const formInputs = Array.from(form.querySelectorAll("input"));
      const sensitiveTypes = Array.from(
        new Set(formInputs.map(classifySensitiveField).filter(Boolean))
      );
      formsExtracted.push({
        index: index + 1,
        action: resolvedHref.slice(0, 160),
        method,
        cross_origin: crossOrigin,
        input_count: formInputs.length,
        sensitive_fields: sensitiveTypes,
      });
    });

    for (const actionEl of document.querySelectorAll("button[formaction], input[formaction]")) {
      resolveActionUrl(actionEl.getAttribute("formaction"));
    }

    const { externalIframeCount, hiddenIframes } = inspectHiddenIframes();
    const obfuscatedScriptCount = inspectObfuscatedScripts();
    const mismatchedLinks = inspectMismatchedLinks();

    const bodyText =
      document.body && typeof document.body.innerText === "string"
        ? document.body.innerText.slice(0, 3000)
        : "";
    const combinedLower = `${document.title || ""} ${bodyText}`.toLowerCase();
    const matchedUrgency = URGENCY_TERMS.filter((term) => combinedLower.includes(term));

    const upiLinks = Array.from(
      document.querySelectorAll('a[href^="upi://"], form[action^="upi://"]')
    )
      .map((el) => el.getAttribute("href") || el.getAttribute("action") || "")
      .filter(Boolean)
      .slice(0, 5);
    const hasUpiInput = inputs.some((input) => UPI_FIELD_RE.test(getFieldDescriptor(input)));
    const hasUpiForm = upiLinks.length > 0 || hasUpiInput || UPI_TEXT_RE.test(bodyText);

    const queryParams = extractQueryParams(window.location.href);
    const domSignature = [
      window.location.href,
      forms.length,
      inputs.length,
      hiddenIframes.length,
      obfuscatedScriptCount,
      mismatchedLinks.length,
      externalFormActions.length,
    ].join("|");

    return {
      url: window.location.href,
      domain: window.location.hostname || "local-file",
      protocol: window.location.protocol,
      title: document.title || "",
      query_params: queryParams,
      forms_extracted: formsExtracted,
      dom_signals: {
        hidden_iframes: hiddenIframes,
        obfuscated_script_count: obfuscatedScriptCount,
        mismatched_links: mismatchedLinks,
      },
      features: {
        has_password_input: hasPassword,
        has_password_field: hasPassword ? 1 : 0,
        has_pin_input: hasPin,
        has_upi_form: hasUpiForm,
        upi_links: upiLinks,
        credit_card_input_count: creditCardCount,
        sensitive_input_count: sensitiveCount,
        form_count: forms.length,
        cross_origin_form_count: externalFormActions.length,
        submit_control_count: buttons.filter(isSubmitControl).length,
        external_form_actions: externalFormActions.slice(0, 5),
        external_iframe_count: externalIframeCount,
        hidden_iframe_count: hiddenIframes.length,
        obfuscated_script_count: obfuscatedScriptCount,
        mismatched_link_count: mismatchedLinks.length,
        suspicious_keywords: matchedUrgency,
        suspicious_keywords_count: matchedUrgency.length,
        urgency_score_hint: matchedUrgency.length,
        link_count: document.querySelectorAll("a[href]").length,
        hidden_input_count: hiddenCount,
        text_sample: bodyText.slice(0, 800),
      },
      qrCandidates: collectQrCandidates(4),
      _domSignature: domSignature,
    };
  }

  function syncDefenseUiStats() {
    warningApi?.updateDefenseStats?.({ ...state.defenseStats });
  }

  function recordDefenseInterception(eventType, reason, increment = 1) {
    const delta = Math.max(1, Math.min(20, Number(increment) || 1));
    if (eventType === "submit") {
      state.defenseStats.blocked_submits += delta;
    } else if (eventType === "paste") {
      state.defenseStats.blocked_pastes += delta;
    } else if (eventType === "tamper") {
      state.defenseStats.blocked_tamper += delta;
    }
    state.defenseStats.total_blocked =
      state.defenseStats.blocked_submits +
      state.defenseStats.blocked_pastes +
      state.defenseStats.blocked_tamper;
    syncDefenseUiStats();

    void safeSendMessage({
      type: "PHISHLENS_RECORD_DEFENSE_EVENT",
      eventType,
      count: delta,
      reason,
    });
  }

  function queueTamperReport() {
    state.pendingTamperCount += 1;
    state.defenseStats.blocked_tamper += 1;
    state.defenseStats.total_blocked =
      state.defenseStats.blocked_submits +
      state.defenseStats.blocked_pastes +
      state.defenseStats.blocked_tamper;
    syncDefenseUiStats();

    if (state.tamperFlushTimer) {
      return;
    }
    state.tamperFlushTimer = setTimeout(() => {
      const batched = state.pendingTamperCount;
      state.pendingTamperCount = 0;
      state.tamperFlushTimer = null;
      if (batched > 0) {
        void safeSendMessage({
          type: "PHISHLENS_RECORD_DEFENSE_EVENT",
          eventType: "tamper",
          count: batched,
          reason: "Re-locked script attempt to modify protected form control",
        });
      }
    }, 320);
  }

  function ensureLockHighlightStyle() {
    if (document.getElementById(LOCK_STYLE_ID)) {
      return;
    }
    const parent = document.head || document.documentElement;
    if (!parent) {
      return;
    }
    const style = document.createElement("style");
    style.id = LOCK_STYLE_ID;
    style.textContent = `
      [${LOCK_ATTR}="1"] {
        outline: 2px solid rgba(239, 68, 68, 0.72) !important;
        outline-offset: 2px !important;
        cursor: not-allowed !important;
      }
    `;
    parent.appendChild(style);
  }

  function removeLockHighlightStyle() {
    document.getElementById(LOCK_STYLE_ID)?.remove();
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
    recordDefenseInterception("submit", "Form submission intercepted on flagged page");
  }

  function blockEnterKeySubmit(event) {
    if (!state.locked || event.key !== "Enter") {
      return;
    }
    const active = document.activeElement;
    if (active && active.closest && active.closest("form") && !isInsidePhishLensUi(active)) {
      event.preventDefault();
      event.stopImmediatePropagation();
      recordDefenseInterception("submit", "Enter-key form submit intercepted on locked form");
    }
  }

  function blockPasteEvent(event) {
    if (!state.locked) {
      return;
    }
    const target = event.target;
    if (target instanceof Node && isInsidePhishLensUi(target)) {
      return;
    }
    const isLockedTarget =
      target instanceof Element &&
      (target.getAttribute(LOCK_ATTR) === "1" ||
        isLockableSensitiveInput(target) ||
        Boolean(target.closest?.("form")));
    if (!isLockedTarget) {
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    recordDefenseInterception("paste", "Blocked clipboard paste into protected credential field");
  }

  function blockBeforeInputEvent(event) {
    if (!state.locked) {
      return;
    }
    const target = event.target;
    if (target instanceof Node && isInsidePhishLensUi(target)) {
      return;
    }
    if (
      target instanceof Element &&
      (target.getAttribute(LOCK_ATTR) === "1" || isLockableSensitiveInput(target))
    ) {
      event.preventDefault();
      event.stopImmediatePropagation();
      if (event.inputType === "insertFromPaste") {
        recordDefenseInterception("paste", "Blocked paste insertion into locked input");
      }
    }
  }

  function lockSensitiveControls(includeAllFormControls = false) {
    if (state.lockingInProgress) {
      return 0;
    }
    state.lockingInProgress = true;
    let count = 0;
    try {
      ensureLockHighlightStyle();
      const candidates = document.querySelectorAll("input, button");
      for (const el of candidates) {
        if (isInsidePhishLensUi(el)) {
          continue;
        }
        const kind = el instanceof HTMLInputElement ? classifySensitiveField(el) : null;
        const inFormControl =
          includeAllFormControls &&
          Boolean(el.closest?.("form")) &&
          (kind !== null || el instanceof HTMLButtonElement);
        if (isSubmitControl(el) || isLockableSensitiveInput(el) || inFormControl) {
          if (!originalDisabledMap.has(el)) {
            originalDisabledMap.set(el, Boolean(el.disabled));
          }
          if (!el.disabled) {
            el.disabled = true;
          }
          if (el.getAttribute(LOCK_ATTR) !== "1") {
            el.setAttribute(LOCK_ATTR, "1");
          }
          if (!el.getAttribute("title")) {
            el.setAttribute("title", "Protected by PhishLens AI Active Defense Shield");
          }
          count += 1;
        }
      }
      if (state.lockObserver) {
        state.lockObserver.takeRecords();
      }
    } finally {
      state.lockingInProgress = false;
    }
    return count;
  }

  function unlockSensitiveControls() {
    removeLockHighlightStyle();
    const lockedEls = document.querySelectorAll(`[${LOCK_ATTR}="1"]`);
    for (const el of lockedEls) {
      const priorDisabled = originalDisabledMap.get(el);
      if ("disabled" in el) {
        el.disabled = Boolean(priorDisabled);
      }
      el.removeAttribute(LOCK_ATTR);
    }
  }

  function startLockMutationGuard() {
    if (state.lockObserver || !document.documentElement) {
      return;
    }
    state.lockObserver = new MutationObserver((mutations) => {
      if (!state.locked || state.lockingInProgress) {
        return;
      }
      const touchesPage = mutations.some((m) => !isInsidePhishLensUi(m.target));
      if (touchesPage) {
        queueTamperReport();
        lockSensitiveControls(state.lockAllFormControls);
      }
    });
    state.lockObserver.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled", "type"],
    });
  }

  function stopLockMutationGuard() {
    if (state.lockObserver) {
      state.lockObserver.disconnect();
      state.lockObserver = null;
    }
  }

  function handleRelock() {
    state.overriddenForUrl = null;
    void safeSendMessage({ type: "PHISHLENS_CLEAR_TAB_BYPASS" });
    if (state.lastAssessment) {
      applyAssessment({ ...state.lastAssessment, bypassed: false });
    }
  }

  function applyAssessment(assessment) {
    if (!assessment || typeof assessment !== "object") {
      return;
    }
    state.lastAssessment = assessment;
    if (assessment.defense_stats && typeof assessment.defense_stats === "object") {
      const incoming = assessment.defense_stats;
      state.defenseStats = {
        ...state.defenseStats,
        ...incoming,
        blocked_submits: Math.max(state.defenseStats.blocked_submits, Number(incoming.blocked_submits) || 0),
        blocked_pastes: Math.max(state.defenseStats.blocked_pastes, Number(incoming.blocked_pastes) || 0),
        blocked_tamper: Math.max(state.defenseStats.blocked_tamper, Number(incoming.blocked_tamper) || 0),
      };
      state.defenseStats.total_blocked =
        state.defenseStats.blocked_submits +
        state.defenseStats.blocked_pastes +
        state.defenseStats.blocked_tamper;
      state.defenseStats.manual_lock = Boolean(incoming.manual_lock || assessment.manual_lock);
    }

    if (assessment.protection_paused) {
      state.locked = false;
      state.lockAllFormControls = false;
      stopLockMutationGuard();
      unlockSensitiveControls();
      warningApi?.removeShieldOverlay();
      warningApi?.removeSuspiciousBanner();
      warningApi?.removeOverridePill();
      return;
    }

    if (assessment.bypassed || state.overriddenForUrl === window.location.href) {
      if (state.locked) {
        state.locked = false;
        state.lockAllFormControls = false;
        stopLockMutationGuard();
        unlockSensitiveControls();
      }
      warningApi?.removeShieldOverlay();
      warningApi?.removeSuspiciousBanner();
      warningApi?.mountOverrideStatusPill({
        onRelock: handleRelock,
        defenseStats: state.defenseStats,
      });
      return;
    }
    warningApi?.removeOverridePill();

    const isCritical = assessment.verdict === "critical" || assessment.risk_level === "HIGH";
    const isSuspicious = assessment.verdict === "suspicious" || assessment.risk_level === "MEDIUM";
    const isUnverified =
      assessment.verdict === "unverified" ||
      assessment.risk_level === "UNKNOWN" ||
      assessment.backend_state === "UNAVAILABLE" ||
      assessment.backend_state === "AUTHENTICATION_REQUIRED" ||
      assessment.backend_state === "INVALID_RESPONSE";
    const strictLocksSuspicious = assessment.defense_mode === "strict" && isSuspicious;
    const manualLocked = Boolean(assessment.manual_lock);

    if (isCritical) {
      state.lockAllFormControls = false;
      const alreadyMounted = Boolean(
        state.locked &&
          warningApi &&
          document.getElementById(warningApi.SHIELD_HOST_ID)
      );
      state.locked = true;
      const lockedCount = lockSensitiveControls(false);
      startLockMutationGuard();
      if (!alreadyMounted) {
        warningApi?.mountCriticalOverlay(
          { ...assessment, defense_stats: state.defenseStats },
          lockedCount,
          {
            onGoBackToSafety: () => {
              if (window.history.length > 1) {
                window.history.back();
              } else {
                void safeSendMessage({ type: "PHISHLENS_CLOSE_UNSAFE_TAB" });
              }
            },
            onProceedAnyway: async () => {
              state.locked = false;
              state.overriddenForUrl = window.location.href;
              stopLockMutationGuard();
              unlockSensitiveControls();
              warningApi?.removeShieldOverlay();
              warningApi?.mountOverrideStatusPill({
                onRelock: handleRelock,
                defenseStats: state.defenseStats,
              });
              await safeSendMessage({
                type: "PHISHLENS_SUBMIT_FEEDBACK",
                payload: {
                  user_action: "override",
                  source: "overlay",
                  url: window.location.href,
                  verdict: assessment.verdict,
                  risk_score: assessment.risk_score,
                  flags: (assessment.flags || []).map((f) => f.title || String(f)),
                  notes: "User acknowledged risk warning and clicked Proceed Anyway (Unsafe).",
                },
              });
            },
          }
        );
      } else {
        syncDefenseUiStats();
      }
      return;
    }

    warningApi?.removeShieldOverlay();

    if (strictLocksSuspicious || manualLocked) {
      state.locked = true;
      state.lockAllFormControls = true;
      const lockedCount = lockSensitiveControls(true);
      startLockMutationGuard();
      warningApi?.removeSuspiciousBanner();
      warningApi?.mountSuspiciousBanner(
        {
          ...assessment,
          forms_locked: true,
          locked_count: lockedCount,
        },
        {
          onDismiss: () => {
            state.dismissedWarningForUrl = window.location.href;
          },
          onToggleManualLock: async () => {
            await safeSendMessage({
              type: "PHISHLENS_SET_MANUAL_LOCK",
              locked: false,
            });
          },
        }
      );
    } else if (isSuspicious || isUnverified) {
      state.lockAllFormControls = false;
      if (state.locked) {
        state.locked = false;
        stopLockMutationGuard();
        unlockSensitiveControls();
      }
      if (state.dismissedWarningForUrl !== window.location.href) {
        warningApi?.removeSuspiciousBanner();
        warningApi?.mountSuspiciousBanner(
          { ...assessment, forms_locked: false, locked_count: 0 },
          {
            onDismiss: () => {
              state.dismissedWarningForUrl = window.location.href;
            },
            onToggleManualLock: async () => {
              await safeSendMessage({
                type: "PHISHLENS_SET_MANUAL_LOCK",
                locked: true,
              });
            },
          }
        );
      }
    } else if (assessment.verdict === "safe" && assessment.authoritative !== false) {
      state.lockAllFormControls = false;
      warningApi?.removeSuspiciousBanner();
      if (state.locked) {
        state.locked = false;
        stopLockMutationGuard();
        unlockSensitiveControls();
      }
    } else {
      state.lockAllFormControls = false;
      warningApi?.removeSuspiciousBanner();
      warningApi?.mountSuspiciousBanner(
        {
          ...assessment,
          verdict: "unverified",
          backend_state: assessment.backend_state || "UNAVAILABLE",
          forms_locked: false,
          locked_count: 0,
        },
        {
          onDismiss: () => {
            state.dismissedWarningForUrl = window.location.href;
          },
          onToggleManualLock: async () => {
            await safeSendMessage({
              type: "PHISHLENS_SET_MANUAL_LOCK",
              locked: true,
            });
          },
        }
      );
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
    const { _domSignature, ...payload } = extractPageFeatures();
    state.lastDomSignature = _domSignature;
    const response = await safeSendMessage({
      type: "PHISHLENS_ANALYZE_PAGE",
      payload,
      forceRefresh,
    });
    if (response?.ok && response.assessment) {
      applyAssessment(response.assessment);
    } else {
      applyAssessment({
        ok: false,
        authoritative: false,
        verdict: "unverified",
        risk_level: "UNKNOWN",
        risk_score: null,
        backend_state: "UNAVAILABLE",
        summary: response?.error || "Background security verification unavailable.",
        flags: [],
      });
    }
  }

  function nodeContainsSecurityRelevantTag(node) {
    if (!(node instanceof Element) || isInsidePhishLensUi(node)) {
      return false;
    }
    const tag = node.tagName;
    if (tag === "FORM" || tag === "INPUT" || tag === "IFRAME" || tag === "SCRIPT" || tag === "A") {
      return true;
    }
    return Boolean(node.querySelector?.("form, input, iframe, script, a[href]"));
  }

  function startDynamicExtractionObserver() {
    if (state.domMutationObserver || !document.body) {
      return;
    }
    state.domMutationObserver = new MutationObserver((mutations) => {
      if (state.dynamicRescanCount >= MAX_DYNAMIC_RESCANS) {
        return;
      }
      const hasRelevantAddition = mutations.some((m) =>
        Array.from(m.addedNodes).some(nodeContainsSecurityRelevantTag)
      );
      if (!hasRelevantAddition) {
        return;
      }
      clearTimeout(state.dynamicDebounceTimer);
      state.dynamicDebounceTimer = setTimeout(() => {
        const snapshot = extractPageFeatures();
        if (snapshot._domSignature === state.lastDomSignature) {
          return;
        }
        state.dynamicRescanCount += 1;
        void scanCurrentPage(true);
      }, DYNAMIC_RESCAN_DEBOUNCE_MS);
    });

    state.domMutationObserver.observe(document.body, {
      childList: true,
      subtree: true,
    });
  }

  document.addEventListener("submit", blockSubmitEvent, true);
  document.addEventListener("keydown", blockEnterKeySubmit, true);
  document.addEventListener("paste", blockPasteEvent, true);
  document.addEventListener("beforeinput", blockBeforeInputEvent, true);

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
        const { _domSignature, ...payload } = extractPageFeatures();
        sendResponse({ ok: true, payload });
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

  void scanCurrentPage(false);
  startDynamicExtractionObserver();
})();

// What we have coded so far: Upgraded content.js extracting URL/query params, forms, hidden iframes, obfuscated scripts, mismatched links, debounced MutationObserver scans, and active submit/paste/tamper locking wired to warning.js.
