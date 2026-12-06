/**
 * Pure URL, payload, verdict, and contract normalization helpers shared by the
 * MV3 service worker, popup UI, mock ML server, and automated unit tests.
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
});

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
  source = "ml_server"
) {
  const obj = rawResponse && typeof rawResponse === "object" ? rawResponse : {};
  const riskScore = clampScore(obj.risk_score ?? obj.score ?? 0);
  const verdict = resolveVerdict(riskScore, thresholds);
  const flags = normalizeFlags(obj.flags);
  const url = typeof obj.url === "string" && obj.url.trim() ? obj.url.trim() : targetUrl;

  return {
    ok: obj.ok !== false,
    url,
    domain: extractDomain(url),
    risk_score: riskScore,
    verdict,
    flags,
    summary:
      typeof obj.summary === "string" && obj.summary.trim()
        ? obj.summary.trim()
        : verdict === VERDICT_LEVELS.CRITICAL
          ? "High-confidence phishing indicators detected. Sensitive inputs locked."
          : verdict === VERDICT_LEVELS.SUSPICIOUS
            ? "Elevated phishing indicators present. Verify sender and domain before proceeding."
            : "No phishing signals detected on this page.",
    model_version:
      typeof obj.model_version === "string" && obj.model_version.trim()
        ? obj.model_version.trim()
        : source === "local_fallback"
          ? "local-heuristic-fallback-v1"
          : "phishlens-ml",
    source,
    ml_status: source === "ml_server" ? "online" : "offline",
    analyzed_at:
      typeof obj.analyzed_at === "string" && obj.analyzed_at.trim()
        ? obj.analyzed_at.trim()
        : new Date().toISOString(),
  };
}

/**
 * Build a unified QR scan record combining raw decoded payload, optional ML URL
 * assessment, and source metadata for popup and alert rendering.
 *
 * @param {string} content - Decoded QR string.
 * @param {object|null} assessment - Normalized ML assessment when payload is a URL.
 * @param {object} [meta]
 * @returns {object}
 */
export function buildQrScanRecord(content, assessment = null, meta = {}) {
  const cleanContent = typeof content === "string" ? content.trim() : "";
  const isUrl = isAnalyzableUrl(cleanContent);
  return {
    content: cleanContent,
    is_url: isUrl,
    domain: isUrl ? extractDomain(cleanContent) : null,
    verdict: assessment?.verdict || (isUrl ? "safe" : "text"),
    risk_score: assessment?.risk_score ?? 0,
    summary:
      assessment?.summary ||
      (isUrl
        ? "URL decoded from QR image."
        : "Plain-text / non-URL QR payload decoded."),
    flags: Array.isArray(assessment?.flags) ? assessment.flags : [],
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

// What we have coded so far: Implemented pure URL parsing, score/verdict normalization, flag normalization, QR scan record builder, and action validation in lib/analyzer.js.
