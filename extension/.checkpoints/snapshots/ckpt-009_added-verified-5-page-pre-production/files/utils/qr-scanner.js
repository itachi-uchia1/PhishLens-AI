/**
 * Modular QR scanner utility helpers shared by the MV3 background worker,
 * popup UI, and automated unit tests.
 */

import { isAnalyzableUrl, parseUrlSafe } from "../lib/analyzer.js";

/**
 * Format a human-readable QR scan summary banner for alerts and UI feedback.
 *
 * @param {object} record - Record produced by `buildQrScanRecord`.
 * @returns {string}
 */
export function formatQrAlertMessage(record) {
  if (!record || typeof record !== "object") {
    return "PhishLens QR Scanner\n\nNo QR code detected.";
  }

  let text = `PhishLens QR Scan Result\n\nContent:\n${record.content || ""}`;
  if (record.upi) {
    text += `\n\nUPI Payee: ${record.upi.payee_vpa || "n/a"}\nAmount: ${record.upi.currency} ${record.upi.amount}`;
  }
  if (record.assessment || record.dangerous_scheme) {
    const levelLabel = record.risk_level ? `${record.risk_level} · ` : "";
    text += `\n\nThreat Verdict: ${levelLabel}${String(record.verdict || "").toUpperCase()} (${record.risk_score ?? 0}/100)\n${record.summary || ""}`;
  }
  return text;
}

/**
 * Determine whether a decoded QR payload represents a navigable web URL
 * that should be evaluated by `analyzeThreat` before visiting.
 *
 * @param {unknown} payload
 * @returns {{ shouldAnalyze: boolean, url: string, protocol: string }}
 */
export function inspectQrNavigationTarget(payload) {
  const clean = typeof payload === "string" ? payload.trim() : "";
  if (!clean || !isAnalyzableUrl(clean)) {
    return { shouldAnalyze: false, url: clean, protocol: "" };
  }
  const info = parseUrlSafe(clean);
  return {
    shouldAnalyze: true,
    url: info.href || clean,
    protocol: info.protocol,
  };
}

// What we have coded so far: Created utils/qr-scanner.js providing QR alert formatting and pre-navigation URL inspection helpers.
