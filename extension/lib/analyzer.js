/**
 * Pure URL, payload, verdict, UPI QR, and contract normalization helpers shared by
 * the MV3 service worker, popup UI, mock ML server, and automated unit tests.
 */

export const VALID_USER_ACTIONS = Object.freeze([
  "override",
  "confirm_scam",
  "false_alarm",
]);

export const VERDICT_LEVELS = Object.freeze({
  SAFE: "safe",
  SUSPICIOUS: "suspicious",
  CRITICAL: "critical",
  UNVERIFIED: "unverified",
});

export const BACKEND_STATES = Object.freeze({
  SAFE: "SAFE",
  WARN: "WARN",
  BLOCK: "BLOCK",
  UNAVAILABLE: "UNAVAILABLE",
  AUTHENTICATION_REQUIRED: "AUTHENTICATION_REQUIRED",
  INVALID_RESPONSE: "INVALID_RESPONSE",
});

export const RISK_LEVELS = Object.freeze({
  LOW: "LOW",
  MEDIUM: "MEDIUM",
  HIGH: "HIGH",
  UNKNOWN: "UNKNOWN",
});

const UPI_LURE_RE = /(refund|cashback|reward|bonus|kyc|urgent|verify|claim|lottery|prize|suspend|block)/i;

/**
 * Clamp any numeric score input into an integer between 0 and 100 inclusive.
 *
 * @param {unknown} value - Candidate numeric risk score.
 * @returns {number} Integer score in [0, 100].
 */
export function clampScore(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.max(0, Math.min(100, Math.round(num)));
}

/**
 * Map a numeric risk score to `safe`, `suspicious`, or `critical`.
 *
 * @param {unknown} score - Candidate risk score.
 * @param {{ SUSPICIOUS_MIN?: number, CRITICAL_MIN?: number }} [thresholds]
 * @returns {"safe"|"suspicious"|"critical"}
 */
export function resolveVerdict(score, thresholds = {}) {
  const suspiciousMin = Number.isFinite(Number(thresholds?.SUSPICIOUS_MIN))
    ? Number(thresholds.SUSPICIOUS_MIN)
    : 40;
  const criticalMin = Number.isFinite(Number(thresholds?.CRITICAL_MIN))
    ? Number(thresholds.CRITICAL_MIN)
    : 75;
  const bounded = clampScore(score);

  if (bounded >= criticalMin) {
    return VERDICT_LEVELS.CRITICAL;
  }
  if (bounded >= suspiciousMin) {
    return VERDICT_LEVELS.SUSPICIOUS;
  }
  return VERDICT_LEVELS.SAFE;
}

/**
 * Convert a verdict string or numeric risk score into `LOW`, `MEDIUM`, `HIGH`, or `UNKNOWN`.
 *
 * @param {"safe"|"suspicious"|"critical"|"unverified"|number} verdictOrScore
 * @param {{ SUSPICIOUS_MIN?: number, CRITICAL_MIN?: number }} [thresholds]
 * @returns {"LOW"|"MEDIUM"|"HIGH"|"UNKNOWN"}
 */
export function resolveRiskLevel(verdictOrScore, thresholds = {}) {
  const verdict =
    typeof verdictOrScore === "string"
      ? verdictOrScore.toLowerCase()
      : resolveVerdict(verdictOrScore, thresholds);
  if (verdict === VERDICT_LEVELS.UNVERIFIED || verdict === "unknown") {
    return RISK_LEVELS.UNKNOWN;
  }
  if (verdict === VERDICT_LEVELS.CRITICAL || verdict === "high") {
    return RISK_LEVELS.HIGH;
  }
  if (verdict === VERDICT_LEVELS.SUSPICIOUS || verdict === "medium") {
    return RISK_LEVELS.MEDIUM;
  }
  return RISK_LEVELS.LOW;
}

/**
 * Safely parse a URL string and return `{ valid, parsed, protocol, hostname, href }`.
 * Never throws on malformed or opaque URLs.
 *
 * @param {unknown} rawUrl
 * @returns {{ valid: boolean, parsed: URL|null, protocol: string, hostname: string, href: string }}
 */
export function parseUrlSafe(rawUrl) {
  if (typeof rawUrl !== "string") {
    return { valid: false, parsed: null, protocol: "", hostname: "", href: "" };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, parsed: null, protocol: "", hostname: "", href: "" };
  }
  try {
    const parsed = new URL(trimmed);
    return {
      valid: true,
      parsed,
      protocol: parsed.protocol.toLowerCase(),
      hostname: parsed.hostname.toLowerCase(),
      href: parsed.href,
    };
  } catch {
    return { valid: false, parsed: null, protocol: "", hostname: "", href: trimmed };
  }
}

/**
 * Extract a displayable domain/origin label from any URL string.
 *
 * @param {unknown} rawUrl
 * @returns {string}
 */
export function extractDomain(rawUrl) {
  const info = parseUrlSafe(rawUrl);
  if (!info.valid) {
    return "unknown";
  }
  if (info.protocol === "file:") {
    return "local-file";
  }
  return info.hostname || info.protocol.replace(":", "") || "unknown";
}

/**
 * Return true only for web/local document schemes PhishLens should scan.
 * Restricted internal pages (`chrome://`, `edge://`, `about:`, extensions) return false
 * so clean browser tabs never log spurious injection errors.
 *
 * @param {unknown} rawUrl
 * @returns {boolean}
 */
export function isAnalyzableUrl(rawUrl) {
  const info = parseUrlSafe(rawUrl);
  if (!info.valid) {
    return false;
  }
  return (
    info.protocol === "http:" ||
    info.protocol === "https:" ||
    info.protocol === "file:"
  );
}

/**
 * Compute lexical URL features aligned with PhishLens ML feature extraction.
 *
 * @param {unknown} rawUrl
 * @returns {object}
 */
export function extractUrlFeatures(rawUrl) {
  const clean = typeof rawUrl === "string" ? rawUrl.trim() : "";
  const info = parseUrlSafe(clean);
  const host = info.hostname || "";
  const labels = host.split(".").filter(Boolean);
  const dotCount = (host.match(/\./g) || []).length;
  const hyphenCount = (host.match(/-/g) || []).length;
  const atSymbolCount = (clean.match(/@/g) || []).length;
  const ipLiteral = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? 1 : 0;

  let entropy = 0;
  if (clean.length > 0) {
    const counts = new Map();
    for (const ch of clean) {
      counts.set(ch, (counts.get(ch) || 0) + 1);
    }
    for (const count of counts.values()) {
      const p = count / clean.length;
      entropy -= p * Math.log2(p);
    }
  }

  return {
    url_length: clean.length,
    domain_length: host.length,
    subdomain_count: ipLiteral ? 0 : Math.max(0, labels.length - 2),
    dot_count: dotCount,
    hyphen_count: hyphenCount,
    at_symbol_count: atSymbolCount,
    ip_literal: ipLiteral,
    shannon_entropy: Number(entropy.toFixed(4)),
  };
}

/**
 * Parse a `upi://pay?...` payment QR URI into structured fields.
 *
 * @param {unknown} content
 * @returns {{ is_upi: boolean, payee_vpa: string, payee_name: string, amount: number, currency: string, note: string, payee_domain_match: number } | null}
 */
export function parseUpiPayload(content, sourcePageUrl = "") {
  const clean = typeof content === "string" ? content.trim() : "";
  if (!clean || !/^upi:\/\/pay\b/i.test(clean)) {
    return null;
  }
  let params;
  try {
    const queryIdx = clean.indexOf("?");
    params = new URLSearchParams(queryIdx >= 0 ? clean.slice(queryIdx + 1) : "");
  } catch {
    return null;
  }
  const payeeVpa = (params.get("pa") || "").trim();
  const payeeName = (params.get("pn") || "").trim();
  const currency = (params.get("cu") || "INR").trim().toUpperCase();
  const note = (params.get("tn") || "").trim();
  const rawAmt = Number.parseFloat((params.get("am") || "0").replace(/,/g, ""));
  const amount = Number.isFinite(rawAmt) && rawAmt >= 0 ? rawAmt : 0;

  let payeeDomainMatch = 0;
  const pageHost = extractDomain(sourcePageUrl);
  if (payeeVpa && pageHost && pageHost !== "unknown" && pageHost !== "local-file") {
    const mainLabel = pageHost.replace(/^www\./, "").split(".")[0] || "";
    const lowerVpa = payeeVpa.toLowerCase();
    if (mainLabel.length >= 2 && lowerVpa.includes(mainLabel)) {
      payeeDomainMatch = 1;
    }
  }

  return {
    is_upi: true,
    payee_vpa: payeeVpa,
    payee_name: payeeName,
    amount,
    currency,
    note,
    payee_domain_match: payeeDomainMatch,
  };
}

/**
 * Validate that a data URL declares an image MIME type (never text/html or scripts).
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isImageDataUrl(value) {
  if (typeof value !== "string") {
    return false;
  }
  return /^data:image\/[a-z0-9.+-]+(?:;charset=[^;,]+)?(?:;base64)?,/i.test(value.trim());
}

/**
 * Detect hazardous executable, privileged, or risky UPI payment URI schemes inside QR payloads.
 *
 * @param {string} content
 * @param {string} [sourcePageUrl]
 * @returns {object | null}
 */
export function classifyDangerousQrScheme(content, sourcePageUrl = "") {
  const clean = typeof content === "string" ? content.trim() : "";
  if (!clean) {
    return null;
  }
  const lower = clean.toLowerCase();

  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("vbscript:") ||
    lower.startsWith("data:text/html") ||
    lower.startsWith("data:application/")
  ) {
    return {
      verdict: VERDICT_LEVELS.CRITICAL,
      risk_score: 92,
      summary: "QR payload uses an executable script/HTML URI scheme and must not be opened.",
      flags: [
        {
          id: "dangerous_qr_scheme",
          severity: "critical",
          title: "Executable / Script URI in QR",
          detail: `Blocked unsafe scheme prefix: ${clean.slice(0, 48)}`,
        },
      ],
    };
  }

  const upiInfo = parseUpiPayload(clean, sourcePageUrl);
  if (upiInfo) {
    const combinedUpiText = `${upiInfo.payee_vpa} ${upiInfo.payee_name} ${upiInfo.note}`;
    const hasLure = UPI_LURE_RE.test(combinedUpiText);
    const highAmount = upiInfo.amount >= 2000;
    const score =
      40 +
      (hasLure ? 30 : 0) +
      (highAmount ? 18 : 0) +
      (upiInfo.payee_domain_match === 0 && sourcePageUrl ? 12 : 0);
    const bounded = clampScore(score);
    const verdict = resolveVerdict(bounded);

    return {
      verdict,
      risk_score: bounded,
      upi: upiInfo,
      summary:
        verdict === VERDICT_LEVELS.CRITICAL
          ? `High-risk UPI payment QR to ${upiInfo.payee_vpa || "unknown VPA"} (${upiInfo.currency} ${upiInfo.amount}). Verify before paying.`
          : `UPI payment QR to ${upiInfo.payee_vpa || "unknown VPA"} (${upiInfo.currency} ${upiInfo.amount}). Verify payee identity.`,
      flags: [
        {
          id: "upi_qr_payment",
          severity: verdict === VERDICT_LEVELS.CRITICAL ? "critical" : "suspicious",
          title: hasLure ? "Suspicious UPI Lure Payment QR" : "UPI Payment Request QR",
          detail: `Payee: ${upiInfo.payee_vpa || "n/a"} · Amount: ${upiInfo.currency} ${upiInfo.amount}`,
        },
      ],
    };
  }

  if (
    lower.startsWith("upi://") ||
    lower.startsWith("intent:") ||
    lower.startsWith("file:") ||
    (lower.startsWith("tel:") && /[*#]/.test(lower))
  ) {
    const isPaymentUri = lower.startsWith("upi://");
    return {
      verdict: VERDICT_LEVELS.SUSPICIOUS,
      risk_score: isPaymentUri ? 66 : 62,
      summary: isPaymentUri
        ? "QR encodes a direct UPI payment request. Verify recipient and amount before paying."
        : "QR payload invokes a privileged local/USSD/intent URI scheme. Inspect carefully.",
      flags: [
        {
          id: isPaymentUri ? "payment_qr_uri" : "suspicious_qr_scheme",
          severity: "suspicious",
          title: isPaymentUri ? "Payment Request URI in QR" : "Privileged / USSD URI Scheme in QR",
          detail: `Detected sensitive non-web URI: ${clean.slice(0, 64)}`,
        },
      ],
    };
  }

  return null;
}

/**
 * Normalize server or heuristic flags into uniform structured objects.
 *
 * @param {unknown} rawFlags
 * @returns {Array<{ id: string, severity: "critical"|"suspicious"|"info", title: string, detail: string }>}
 */
export function normalizeFlags(rawFlags) {
  if (!Array.isArray(rawFlags)) {
    return [];
  }
  const normalized = [];
  for (let i = 0; i < rawFlags.length; i += 1) {
    const item = rawFlags[i];
    if (typeof item === "string" && item.trim()) {
      normalized.push({
        id: `flag-${i + 1}`,
        severity: "suspicious",
        title: item.trim(),
        detail: "",
      });
    } else if (item && typeof item === "object") {
      const title = typeof item.title === "string" && item.title.trim()
        ? item.title.trim()
        : typeof item.label === "string" && item.label.trim()
          ? item.label.trim()
          : "";
      if (!title) {
        continue;
      }
      const rawSeverity = String(item.severity || "suspicious").toLowerCase();
      const severity =
        rawSeverity === "critical" || rawSeverity === "high"
          ? "critical"
          : rawSeverity === "info" || rawSeverity === "low"
            ? "info"
            : "suspicious";
      normalized.push({
        id: typeof item.id === "string" && item.id.trim() ? item.id.trim() : `flag-${i + 1}`,
        severity,
        title,
        detail: typeof item.detail === "string" ? item.detail.trim() : "",
      });
    }
  }
  return normalized;
}

/**
 * Normalize an assessment object returned by either the ML server or offline heuristics.
 * Enforces verdict consistency against thresholds so UI and blocker never disagree.
 *
 * @param {unknown} rawResponse
 * @param {string} targetUrl
 * @param {{ SUSPICIOUS_MIN?: number, CRITICAL_MIN?: number }} [thresholds]
 * @param {"ml_server"|"local_fallback"} [source]
 */
export function normalizeAssessment(
  rawResponse,
  targetUrl,
  thresholds = {},
  source = "gateway"
) {
  const obj = rawResponse && typeof rawResponse === "object" ? rawResponse : {};
  const rawScore = obj.risk_score ?? obj.score;
  const hasFiniteScore =
    rawScore !== null &&
    rawScore !== undefined &&
    rawScore !== "" &&
    typeof rawScore !== "boolean" &&
    Number.isFinite(Number(rawScore));
  const unverifiedState =
    obj.ok === false ||
    obj.verdict === VERDICT_LEVELS.UNVERIFIED ||
    obj.backend_state === BACKEND_STATES.UNAVAILABLE ||
    obj.backend_state === BACKEND_STATES.AUTHENTICATION_REQUIRED ||
    obj.backend_state === BACKEND_STATES.INVALID_RESPONSE ||
    !hasFiniteScore;

  const riskScore = hasFiniteScore ? clampScore(rawScore) : null;
  const verdict = unverifiedState
    ? VERDICT_LEVELS.UNVERIFIED
    : resolveVerdict(riskScore, thresholds);
  const riskLevel = resolveRiskLevel(verdict, thresholds);
  const flags = normalizeFlags(obj.flags);
  const url = typeof obj.url === "string" && obj.url.trim() ? obj.url.trim() : targetUrl;
  const reasons = Array.isArray(obj.reasons)
    ? obj.reasons
        .map((r) => (r && typeof r === "object" ? String(r.message || r.code || "") : String(r)))
        .filter(Boolean)
    : flags.map((f) => f.title);

  return {
    ok: !unverifiedState && obj.ok !== false,
    authoritative: !unverifiedState && obj.authoritative !== false,
    scan_id: Number.isInteger(Number(obj.scan_id)) && Number(obj.scan_id) >= 1 ? Number(obj.scan_id) : null,
    final_decision: typeof obj.final_decision === "string" ? obj.final_decision : null,
    backend_state:
      typeof obj.backend_state === "string" && obj.backend_state.trim()
        ? obj.backend_state.trim()
        : unverifiedState
          ? BACKEND_STATES.INVALID_RESPONSE
          : verdict === VERDICT_LEVELS.CRITICAL
            ? BACKEND_STATES.BLOCK
            : verdict === VERDICT_LEVELS.SUSPICIOUS
              ? BACKEND_STATES.WARN
              : BACKEND_STATES.SAFE,
    analysis_status:
      typeof obj.analysis_status === "string" && obj.analysis_status.trim()
        ? obj.analysis_status.trim()
        : unverifiedState
          ? "incomplete"
          : "complete",
    incomplete_analysis: Boolean(obj.incomplete_analysis || unverifiedState),
    url,
    domain: extractDomain(url),
    risk_score: riskScore,
    risk_level: riskLevel,
    verdict,
    flags,
    reasons,
    forms_extracted: Array.isArray(obj.forms_extracted) ? obj.forms_extracted : [],
    query_params: obj.query_params && typeof obj.query_params === "object" ? obj.query_params : {},
    dom_signals: obj.dom_signals && typeof obj.dom_signals === "object" ? obj.dom_signals : {},
    summary:
      typeof obj.summary === "string" && obj.summary.trim()
        ? obj.summary.trim()
        : verdict === VERDICT_LEVELS.CRITICAL
          ? "High-confidence phishing indicators detected. Sensitive inputs locked."
          : verdict === VERDICT_LEVELS.SUSPICIOUS
            ? "Elevated phishing indicators present. Verify sender and domain before proceeding."
            : verdict === VERDICT_LEVELS.UNVERIFIED
              ? "Security verification unavailable. Backend Policy Guard could not confirm page safety."
              : "No phishing signals detected on this page.",
    model_version:
      typeof obj.model_version === "string" && obj.model_version.trim()
        ? obj.model_version.trim()
        : "phishlens-gateway-v1",
    source,
    ml_status: unverifiedState ? "unavailable" : "online",
    analyzed_at:
      typeof obj.analyzed_at === "string" && obj.analyzed_at.trim()
        ? obj.analyzed_at.trim()
        : new Date().toISOString(),
  };
}

/**
 * Build a unified QR scan record combining raw decoded payload, optional gateway URL
 * assessment, parsed UPI metadata, and source metadata for popup and alert rendering.
 * Never defaults an unverified URL QR scan to a clean "safe" verdict.
 *
 * @param {string} content - Decoded QR string.
 * @param {object|null} assessment - Normalized gateway assessment when payload is a URL.
 * @param {object} [meta]
 * @returns {object}
 */
export function buildQrScanRecord(content, assessment = null, meta = {}) {
  const cleanContent = typeof content === "string" ? content.trim() : "";
  const isUrl = isAnalyzableUrl(cleanContent);
  const schemeAlert =
    !assessment && !isUrl
      ? classifyDangerousQrScheme(cleanContent, meta.sourcePageUrl || "")
      : null;
  const effectiveVerdict =
    assessment?.verdict || schemeAlert?.verdict || (isUrl ? VERDICT_LEVELS.UNVERIFIED : "text");
  const effectiveScore =
    assessment?.risk_score !== undefined
      ? assessment.risk_score
      : schemeAlert?.risk_score ?? (isUrl ? null : 0);
  const effectiveSummary =
    assessment?.summary ||
    schemeAlert?.summary ||
    (isUrl
      ? "URL decoded from QR image; awaiting central backend verification."
      : "Plain-text / non-URL QR payload decoded.");
  const effectiveFlags = Array.isArray(assessment?.flags)
    ? assessment.flags
    : schemeAlert?.flags || [];

  return {
    content: cleanContent,
    scan_id: assessment?.scan_id ?? null,
    backend_state: assessment?.backend_state ?? (isUrl ? BACKEND_STATES.UNAVAILABLE : null),
    is_url: isUrl,
    dangerous_scheme: Boolean(schemeAlert),
    upi: schemeAlert?.upi || null,
    domain: isUrl ? extractDomain(cleanContent) : null,
    verdict: effectiveVerdict,
    risk_level: isUrl || schemeAlert ? resolveRiskLevel(effectiveVerdict) : RISK_LEVELS.LOW,
    risk_score: effectiveScore,
    summary: effectiveSummary,
    flags: effectiveFlags,
    reasons: Array.isArray(assessment?.reasons) && assessment.reasons.length > 0
      ? assessment.reasons
      : effectiveFlags.map((f) => f.title),
    source_label: typeof meta.sourceLabel === "string" ? meta.sourceLabel : "qr_image",
    src_url: typeof meta.srcUrl === "string" ? meta.srcUrl : "",
    scanned_at: new Date().toISOString(),
    assessment,
  };
}

/**
 * Validate whether a feedback `user_action` matches the backend contract.
 *
 * @param {unknown} action
 * @returns {boolean}
 */
export function isValidUserAction(action) {
  return typeof action === "string" && VALID_USER_ACTIONS.includes(action);
}

/**
 * Normalize per-tab active-defense interception counters persisted in session storage.
 *
 * @param {unknown} rawStats
 * @returns {{ blocked_submits: number, blocked_pastes: number, blocked_tamper: number, total_blocked: number, manual_lock: boolean, last_event_reason: string, last_event_at: string }}
 */
export function normalizeDefenseStats(rawStats) {
  const src = rawStats && typeof rawStats === "object" ? rawStats : {};
  const toNonNegInt = (v) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  };
  const blockedSubmits = toNonNegInt(src.blocked_submits);
  const blockedPastes = toNonNegInt(src.blocked_pastes);
  const blockedTamper = toNonNegInt(src.blocked_tamper);
  return {
    blocked_submits: blockedSubmits,
    blocked_pastes: blockedPastes,
    blocked_tamper: blockedTamper,
    total_blocked: blockedSubmits + blockedPastes + blockedTamper,
    manual_lock: Boolean(src.manual_lock),
    last_event_reason:
      typeof src.last_event_reason === "string" ? src.last_event_reason.slice(0, 80) : "",
    last_event_at:
      typeof src.last_event_at === "string" ? src.last_event_at : "",
  };
}

/**
 * Compute proportional threat category breakdown scores [0..100] from an assessment
 * so HUD vector bars and Shield chips reflect which attack surfaces triggered.
 *
 * @param {unknown} assessment
 * @returns {{ url_risk: number, dom_traps: number, form_exfil: number, qr_risk: number }}
 */
export function computeThreatVectorBreakdown(assessment) {
  const obj = assessment && typeof assessment === "object" ? assessment : {};
  if (obj.protection_paused || obj.unsupported) {
    return { url_risk: 0, dom_traps: 0, form_exfil: 0, qr_risk: 0 };
  }

  const flags = Array.isArray(obj.flags) ? obj.flags : [];
  let urlRisk = 0;
  let domTraps = 0;
  let formExfil = 0;
  let qrRisk = 0;

  for (const flag of flags) {
    const id = String(flag?.id || "").toLowerCase();
    const pts = flag?.severity === "critical" ? 45 : flag?.severity === "suspicious" ? 26 : 10;
    if (
      id.includes("url") ||
      id.includes("punycode") ||
      id.includes("ip_origin") ||
      id.includes("subdomain") ||
      id.includes("phish_signature")
    ) {
      urlRisk += pts;
    } else if (id.includes("qr") || id.includes("upi_qr")) {
      qrRisk += pts + 15;
    } else if (
      id.includes("iframe") ||
      id.includes("obfuscated") ||
      id.includes("mismatched") ||
      id.includes("urgency")
    ) {
      domTraps += pts;
    } else if (
      id.includes("pin") ||
      id.includes("password") ||
      id.includes("credential") ||
      id.includes("form") ||
      id.includes("card") ||
      id.includes("hidden_input") ||
      id.includes("upi")
    ) {
      formExfil += pts;
    } else {
      domTraps += Math.round(pts * 0.6);
    }
  }

  const domSignals = obj.dom_signals && typeof obj.dom_signals === "object" ? obj.dom_signals : {};
  const forms = Array.isArray(obj.forms_extracted) ? obj.forms_extracted : [];
  if (Array.isArray(domSignals.hidden_iframes) && domSignals.hidden_iframes.length > 0) {
    domTraps += 24;
  }
  if (Number(domSignals.obfuscated_script_count) > 0) {
    domTraps += 22;
  }
  if (Array.isArray(domSignals.mismatched_links) && domSignals.mismatched_links.length > 0) {
    domTraps += 28;
  }
  if (forms.some((f) => f?.cross_origin)) {
    formExfil += 34;
  }
  if (forms.some((f) => Array.isArray(f?.sensitive_fields) && f.sensitive_fields.length > 0)) {
    formExfil += 24;
  }

  return {
    url_risk: clampScore(urlRisk),
    dom_traps: clampScore(domTraps),
    form_exfil: clampScore(formExfil),
    qr_risk: clampScore(qrRisk),
  };
}

// What we have coded so far: Implemented URL lexical feature extraction, UPI QR parsing, dangerous URI classification, score/verdict normalization, defense stats, threat vector breakdown, QR record building, and action validation in lib/analyzer.js.
