/**
 * PhishLens AI — Isolated Shadow DOM Warning & Defense Interface.
 *
 * Loaded ahead of content.js inside the MV3 content-script isolated world.
 * Renders:
 * - Full-screen non-bypassable Shadow DOM warning interstitial for HIGH/critical pages
 *   ("Go Back to Safety" + checkbox-gated "Proceed Anyway (Unsafe)").
 * - Non-blocking top-right Shadow DOM caution banner for MEDIUM/suspicious pages.
 * - Floating override status pill with instant "Re-Lock" shield recovery.
 *
 * Security Invariant: Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` usage
 * (100% Trusted Types compliant on strict sites like google.com).
 */

(function initPhishLensWarningUi() {
  if (globalThis.__PHISHLENS_WARNING__) {
    return;
  }

  const SHIELD_HOST_ID = "phishlens-shield-host";
  const WARNING_BANNER_ID = "phishlens-suspicious-banner";
  const OVERRIDE_PILL_ID = "phishlens-override-pill";

  function isWarningUiNode(node) {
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

  function removeShieldOverlay() {
    document.getElementById(SHIELD_HOST_ID)?.remove();
  }

  function removeSuspiciousBanner() {
    document.getElementById(WARNING_BANNER_ID)?.remove();
  }

  function removeOverridePill() {
    document.getElementById(OVERRIDE_PILL_ID)?.remove();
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

  function mountSuspiciousBanner(assessment, { onDismiss } = {}) {
    if (document.getElementById(WARNING_BANNER_ID)) {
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
        width: min(375px, calc(100vw - 28px));
        padding: 13px 14px 12px;
        border-radius: 13px;
        background: linear-gradient(180deg, rgba(18, 22, 38, 0.97) 0%, rgba(10, 14, 24, 0.98) 100%);
        border: 1px solid rgba(245, 158, 11, 0.65);
        box-shadow: 0 18px 44px rgba(0, 0, 0, 0.58), 0 0 24px rgba(245, 158, 11, 0.16);
        color: #F8FAFC;
        font: 500 12px/1.42 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        backdrop-filter: blur(10px);
        overflow: hidden;
      }
      .banner::before {
        content: "";
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 3px;
        background: linear-gradient(90deg, #F59E0B, #F97316);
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
      .close:hover { color: #FFFFFF; }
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
    badge.textContent = `PHISHLENS CAUTION · ${assessment.risk_level || "MEDIUM"} (${assessment.risk_score ?? 40}/100)`;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "close";
    closeBtn.setAttribute("aria-label", "Dismiss warning");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      host.remove();
      if (typeof onDismiss === "function") {
        onDismiss();
      }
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

  function mountOverrideStatusPill({ onRelock } = {}) {
    if (document.getElementById(OVERRIDE_PILL_ID) || !document.body) {
      return;
    }
    const pillHost = document.createElement("div");
    pillHost.id = OVERRIDE_PILL_ID;
    const shadow = pillHost.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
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
      .relock:hover { background: rgba(239, 68, 68, 0.36); }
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
    label.textContent = "PhishLens Bypassed · Unlocked";

    const relockBtn = document.createElement("button");
    relockBtn.className = "relock";
    relockBtn.type = "button";
    relockBtn.textContent = "Re-Lock";
    relockBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      pillHost.remove();
      if (typeof onRelock === "function") {
        onRelock();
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

  function mountCriticalOverlay(assessment, lockedCount, { onGoBackToSafety, onProceedAnyway } = {}) {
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
      :host { all: initial; }
      @keyframes phishPulse {
        0%, 100% { box-shadow: 0 0 18px rgba(239, 68, 68, 0.3); }
        50% { box-shadow: 0 0 32px rgba(239, 68, 68, 0.65); }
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
          radial-gradient(circle at 50% 18%, rgba(220, 38, 38, 0.42), rgba(12, 4, 9, 0.96) 66%),
          repeating-linear-gradient(0deg, rgba(255,255,255,0.015) 0px, rgba(255,255,255,0.015) 1px, transparent 1px, transparent 4px);
        backdrop-filter: blur(15px);
        -webkit-backdrop-filter: blur(15px);
        font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
        color: #F8FAFC;
        box-sizing: border-box;
      }
      .card {
        position: relative;
        width: min(600px, 100%);
        max-height: calc(100vh - 32px);
        overflow-y: auto;
        overflow-x: hidden;
        background: linear-gradient(180deg, rgba(24, 12, 20, 0.98) 0%, rgba(10, 13, 23, 0.99) 100%);
        border: 1px solid rgba(239, 68, 68, 0.68);
        border-radius: 18px;
        padding: 24px;
        box-shadow: 0 30px 90px rgba(0, 0, 0, 0.82), 0 0 0 1px rgba(248, 113, 113, 0.2), 0 0 54px rgba(239, 68, 68, 0.25);
        box-sizing: border-box;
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
        background: rgba(239, 68, 68, 0.22);
        border: 1px solid rgba(248, 113, 113, 0.55);
        animation: phishPulse 2.4s ease-in-out infinite;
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
        background: rgba(239, 68, 68, 0.24);
        border: 1px solid rgba(248, 113, 113, 0.68);
        color: #FECACA;
        font: 800 12px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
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
        background: rgba(127, 29, 29, 0.30);
        border-color: rgba(248, 113, 113, 0.44);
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
      .telemetry-cell.lock .cell-value { color: #FECACA; }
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
      .ack-box:hover { border-color: rgba(248, 113, 113, 0.55); }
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
        flex-wrap: wrap;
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
      .btn-safe:hover { filter: brightness(1.08); }
      .btn-override {
        background: rgba(51, 65, 85, 0.55);
        border-color: rgba(148, 163, 184, 0.32);
        color: #94A3B8;
      }
      .btn-override[data-ready="true"] {
        background: rgba(245, 158, 11, 0.22);
        border-color: rgba(251, 191, 36, 0.75);
        color: #FDE68A;
      }
      .btn-override[data-ready="true"]:hover { background: rgba(245, 158, 11, 0.34); }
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
    eyebrow.textContent = "PHISHLENS AI · DEFENSE INTERCEPT";

    const title = document.createElement("h2");
    title.className = "title";
    title.id = "phishlens-shield-title";
    title.textContent = "Dangerous Phishing Page Blocked";

    titleWrap.append(eyebrow, title);
    brand.append(iconWrap, titleWrap);

    const scorePill = document.createElement("div");
    scorePill.className = "score-pill";
    scorePill.textContent = `${assessment.risk_level || "HIGH"} · ${assessment.risk_score ?? 90}/100`;

    header.append(brand, scorePill);

    const summary = document.createElement("p");
    summary.className = "summary";
    summary.textContent =
      assessment.summary ||
      "PhishLens AI blocked form submission and sensitive inputs on this page to protect your credentials.";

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

    const formCount = Array.isArray(assessment.forms_extracted)
      ? assessment.forms_extracted.length
      : 0;
    telemetryGrid.append(
      mkCell("TARGET", assessment.domain || window.location.hostname || "local-file"),
      mkCell("LOCKED INPUTS", `${lockedCount} Controls (${formCount} Form${formCount === 1 ? "" : "s"})`, "lock"),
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
      "I understand this site is flagged HIGH risk and may steal my credentials, PIN, or card details.";

    ackLabel.append(checkbox, ackText);

    const actions = document.createElement("div");
    actions.className = "actions";

    const leaveBtn = document.createElement("button");
    leaveBtn.type = "button";
    leaveBtn.className = "btn btn-safe";
    leaveBtn.id = "phishlens-leave-btn";
    leaveBtn.textContent = "Go Back to Safety";
    leaveBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) {
        return;
      }
      if (typeof onGoBackToSafety === "function") {
        onGoBackToSafety();
      }
    });

    const overrideBtn = document.createElement("button");
    overrideBtn.type = "button";
    overrideBtn.className = "btn btn-override";
    overrideBtn.id = "phishlens-override-btn";
    overrideBtn.textContent = "Proceed Anyway (Unsafe)";
    overrideBtn.disabled = true;
    overrideBtn.setAttribute("aria-disabled", "true");
    overrideBtn.setAttribute("data-ready", "false");

    const hint = document.createElement("p");
    hint.className = "hint";
    hint.id = "phishlens-override-hint";
    hint.textContent = "Check the confirmation box above to enable Proceed Anyway (Unsafe).";

    checkbox.addEventListener("change", () => {
      const ready = Boolean(checkbox.checked);
      overrideBtn.disabled = !ready;
      overrideBtn.setAttribute("aria-disabled", ready ? "false" : "true");
      overrideBtn.setAttribute("data-ready", ready ? "true" : "false");
      if (ready) {
        ackLabel.classList.remove("shake");
        hint.textContent = "";
      } else {
        hint.textContent = "Check the confirmation box above to enable Proceed Anyway (Unsafe).";
      }
    });

    overrideBtn.addEventListener("click", async (event) => {
      if (!event.isTrusted) {
        return;
      }
      if (!checkbox.checked) {
        ackLabel.classList.add("shake");
        hint.textContent = "Check the confirmation box above before proceeding.";
        return;
      }
      overrideBtn.disabled = true;
      overrideBtn.textContent = "Unlocking...";
      if (typeof onProceedAnyway === "function") {
        await onProceedAnyway();
      }
    });

    actions.append(leaveBtn, overrideBtn);
    card.append(header, summary, telemetryGrid, flagsList, ackLabel, actions, hint);
    backdrop.appendChild(card);
    shadow.append(style, backdrop);
    mountTarget.appendChild(host);
  }

  globalThis.__PHISHLENS_WARNING__ = Object.freeze({
    SHIELD_HOST_ID,
    WARNING_BANNER_ID,
    OVERRIDE_PILL_ID,
    isWarningUiNode,
    mountCriticalOverlay,
    mountSuspiciousBanner,
    mountOverrideStatusPill,
    removeShieldOverlay,
    removeSuspiciousBanner,
    removeOverridePill,
  });
})();

// What we have coded so far: Extracted dedicated Trusted-Types-safe warning.js Shadow DOM Warning & Defense Interface with HIGH interstitial, MEDIUM caution banner, and Re-Lock pill.
