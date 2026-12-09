/**
 * Unit tests for analyzer.js normalization and heuristics.js phishing scoring.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CONFIG } from "../config.js";
import {
  buildQrScanRecord,
  clampScore,
  classifyDangerousQrScheme,
  extractDomain,
  extractUrlFeatures,
  isAnalyzableUrl,
  isImageDataUrl,
  isValidUserAction,
  normalizeAssessment,
  normalizeFlags,
  parseUpiPayload,
  resolveRiskLevel,
  resolveVerdict,
} from "../lib/analyzer.js";
import { analyzeThreat } from "../background.js";
import { evaluatePhishingSignals } from "../lib/heuristics.js";
import { formatQrAlertMessage, inspectQrNavigationTarget } from "../utils/qr-scanner.js";

test("clampScore and resolveVerdict respect boundaries", () => {
  assert.equal(clampScore(-10), 0);
  assert.equal(clampScore(140), 100);
  assert.equal(clampScore("not-a-number"), 0);
  assert.equal(clampScore(74.6), 75);

  assert.equal(resolveVerdict(0, CONFIG.THRESHOLDS), "safe");
  assert.equal(resolveVerdict(39, CONFIG.THRESHOLDS), "safe");
  assert.equal(resolveVerdict(40, CONFIG.THRESHOLDS), "suspicious");
  assert.equal(resolveVerdict(74, CONFIG.THRESHOLDS), "suspicious");
  assert.equal(resolveVerdict(75, CONFIG.THRESHOLDS), "critical");
  assert.equal(resolveVerdict(100, CONFIG.THRESHOLDS), "critical");
});

test("isAnalyzableUrl excludes internal browser protocols cleanly", () => {
  assert.equal(isAnalyzableUrl("https://www.google.com/search?q=phish"), true);
  assert.equal(isAnalyzableUrl("https://github.com/"), true);
  assert.equal(isAnalyzableUrl("http://127.0.0.1:8000/test-scam.html"), true);
  assert.equal(isAnalyzableUrl("file:///C:/test-scam.html"), true);

  assert.equal(isAnalyzableUrl("chrome://extensions"), false);
  assert.equal(isAnalyzableUrl("edge://settings"), false);
  assert.equal(isAnalyzableUrl("about:blank"), false);
  assert.equal(isAnalyzableUrl(""), false);
  assert.equal(isAnalyzableUrl(null), false);
});

test("extractDomain handles web URLs, file URLs, and malformed inputs", () => {
  assert.equal(extractDomain("https://github.com/openai"), "github.com");
  assert.equal(extractDomain("file:///C:/test-scam.html"), "local-file");
  assert.equal(extractDomain("not-a-url"), "unknown");
});

test("normalizeFlags and normalizeAssessment produce uniform contracts", () => {
  const flags = normalizeFlags([
    "Legacy string flag",
    { id: "f2", severity: "high", title: "Critical Trap", detail: "Details here" },
    { title: "" },
  ]);
  assert.equal(flags.length, 2);
  assert.equal(flags[0].severity, "suspicious");
  assert.equal(flags[1].severity, "critical");

  const assessment = normalizeAssessment(
    { risk_score: 88, flags },
    "http://example.test/login",
    CONFIG.THRESHOLDS,
    "ml_server"
  );
  assert.equal(assessment.verdict, "critical");
  assert.equal(assessment.risk_score, 88);
  assert.equal(assessment.ml_status, "online");
});

test("isValidUserAction validates only permitted backend actions", () => {
  assert.equal(isValidUserAction("override"), true);
  assert.equal(isValidUserAction("confirm_scam"), true);
  assert.equal(isValidUserAction("false_alarm"), true);
  assert.equal(isValidUserAction("delete_all"), false);
  assert.equal(isValidUserAction(""), false);
});

test("evaluatePhishingSignals returns safe on google.com/github.com and critical on test-scam.html", () => {
  const google = evaluatePhishingSignals(
    { url: "https://www.google.com/", title: "Google", features: {} },
    CONFIG.THRESHOLDS
  );
  assert.equal(google.verdict, "safe");
  assert.equal(google.flags.length, 0);

  const github = evaluatePhishingSignals(
    { url: "https://github.com/login", title: "Sign in to GitHub", features: { has_password_input: true } },
    CONFIG.THRESHOLDS
  );
  assert.equal(github.verdict, "safe");

  const scam = evaluatePhishingSignals(
    {
      url: "http://127.0.0.1:8000/test-scam.html",
      title: "URGENT Security Alert — Verify Your Bank PIN Immediately",
      features: {
        has_password_input: true,
        has_pin_input: true,
        sensitive_input_count: 2,
        external_form_actions: ["https://attacker-collect.invalid/harvest"],
        suspicious_keywords: ["urgent", "suspended", "pin", "verify immediately"],
      },
    },
    CONFIG.THRESHOLDS
  );
  assert.equal(scam.verdict, "critical");
  assert.ok(scam.risk_score >= 75);
  assert.ok(scam.flags.length >= 3);

  const qrPhishUrlOnly = evaluatePhishingSignals(
    { url: "http://127.0.0.1:8000/test-scam.html", scan_type: "qr_code", features: {} },
    CONFIG.THRESHOLDS
  );
  assert.equal(qrPhishUrlOnly.verdict, "critical");
  assert.ok(qrPhishUrlOnly.risk_score >= 75);

  const suspicious = evaluatePhishingSignals(
    {
      url: "http://127.0.0.1:8000/test-suspicious.html",
      title: "Account Update — Billing Notice",
      features: { suspicious_keywords: ["confirm identity"] },
    },
    CONFIG.THRESHOLDS
  );
  assert.equal(suspicious.verdict, "suspicious");
  assert.ok(suspicious.risk_score >= 40 && suspicious.risk_score < 75);
});

test("buildQrScanRecord handles URL QR verdicts and plain-text QR payloads", () => {
  const urlRecord = buildQrScanRecord(
    "http://127.0.0.1:8000/test-scam.html",
    { verdict: "critical", risk_score: 92, summary: "Critical QR phishing link", flags: [] },
    { sourceLabel: "popup_upload", srcUrl: "qr.png" }
  );
  assert.equal(urlRecord.is_url, true);
  assert.equal(urlRecord.verdict, "critical");
  assert.equal(urlRecord.risk_score, 92);
  assert.equal(urlRecord.domain, "127.0.0.1");

  const textRecord = buildQrScanRecord("AUTH-CODE-991", null, { sourceLabel: "context_menu" });
  assert.equal(textRecord.is_url, false);
  assert.equal(textRecord.dangerous_scheme, false);
  assert.equal(textRecord.verdict, "text");
  assert.equal(textRecord.domain, null);

  const jsSchemeRecord = buildQrScanRecord("javascript:alert(document.cookie)", null, {
    sourceLabel: "popup_upload",
  });
  assert.equal(jsSchemeRecord.is_url, false);
  assert.equal(jsSchemeRecord.dangerous_scheme, true);
  assert.equal(jsSchemeRecord.verdict, "critical");
  assert.ok(jsSchemeRecord.risk_score >= 75);

  const ussdRecord = buildQrScanRecord("tel:*21*9999999999#", null, { sourceLabel: "popup_upload" });
  assert.equal(ussdRecord.dangerous_scheme, true);
  assert.equal(ussdRecord.verdict, "suspicious");
  const upiScamRecord = buildQrScanRecord(
    "upi://pay?pa=kycrefund@fakebank&pn=UrgentKYCRefund&am=4999&cu=INR",
    null,
    { sourceLabel: "page_canvas" }
  );
  assert.equal(upiScamRecord.dangerous_scheme, true);
  assert.equal(upiScamRecord.verdict, "critical");
  assert.ok(upiScamRecord.risk_score >= 75);
  const upiLowRiskMismatch = buildQrScanRecord(
    "upi://pay?pa=merchant@okaxis&pn=LocalStore&am=150&cu=INR",
    null,
    { sourceLabel: "page_img", sourcePageUrl: "https://other-site.example/" }
  );
  assert.equal(upiLowRiskMismatch.dangerous_scheme, true);
  assert.equal(upiLowRiskMismatch.verdict, "suspicious");
  assert.ok(classifyDangerousQrScheme("data:text/html,<script>1</script>")?.verdict === "critical");
});

test("isImageDataUrl accepts image data URLs and rejects HTML/script payloads", () => {
  assert.equal(isImageDataUrl("data:image/png;base64,iVBORw0KGgo="), true);
  assert.equal(isImageDataUrl("data:image/svg+xml;base64,PHN2Zz4="), true);
  assert.equal(isImageDataUrl("data:text/html,<script>alert(1)</script>"), false);
  assert.equal(isImageDataUrl("javascript:alert(1)"), false);
});

test("evaluatePhishingSignals detects @ userinfo obfuscation, deep subdomains, and insecure HTTP passwords with PIN", () => {
  const userinfoPhish = evaluatePhishingSignals(
    { url: "https://google.com@evil-login.example/signin", features: { has_password_input: true } },
    CONFIG.THRESHOLDS
  );
  assert.ok(userinfoPhish.flags.some((f) => f.id === "url_userinfo_obfuscation"));
  assert.ok(userinfoPhish.risk_score >= 40);

  const httpWithPin = evaluatePhishingSignals(
    {
      url: "http://banking-verify.example/auth",
      features: { has_password_input: true, has_pin_input: true, external_iframe_count: 1 },
    },
    CONFIG.THRESHOLDS
  );
  assert.ok(httpWithPin.flags.some((f) => f.id === "insecure_password_http"));
  assert.ok(httpWithPin.flags.some((f) => f.id === "external_iframe_with_creds"));
  assert.equal(httpWithPin.verdict, "critical");
});

test("extractUrlFeatures, parseUpiPayload, and UPI form scoring align with PhishLens ML features", () => {
  const feats = extractUrlFeatures("http://192.168.1.50/login@bank-secure.example");
  assert.equal(feats.ip_literal, 1);
  assert.equal(feats.at_symbol_count, 1);
  assert.equal(feats.dot_count, 3);
  assert.ok(feats.shannon_entropy > 3);

  const upiUri = "upi://pay?pa=kycrefund@fakebank&pn=UrgentKYCRefund&am=4999&cu=INR";
  const parsedUpi = parseUpiPayload(upiUri, "https://legitimate-bank.example/");
  assert.equal(parsedUpi.is_upi, true);
  assert.equal(parsedUpi.payee_vpa, "kycrefund@fakebank");
  assert.equal(parsedUpi.amount, 4999);
  assert.equal(parsedUpi.payee_domain_match, 0);

  const upiQrRecord = buildQrScanRecord(upiUri, null, {
    sourceLabel: "popup_upload",
    sourcePageUrl: "https://legitimate-bank.example/",
  });
  assert.equal(upiQrRecord.dangerous_scheme, true);
  assert.equal(upiQrRecord.verdict, "critical");
  assert.equal(upiQrRecord.upi.amount, 4999);

  const upiFormScore = evaluatePhishingSignals(
    {
      url: "https://rewards-claim.example/pay",
      features: { has_upi_form: true, suspicious_keywords: ["kyc", "refund"] },
    },
    CONFIG.THRESHOLDS
  );
  assert.ok(upiFormScore.flags.some((f) => f.id === "upi_lure_form"));
  assert.ok(upiFormScore.risk_score >= 40);
});

test("analyzeThreat and DOM signal scoring return structured LOW/MEDIUM/HIGH verdicts", async () => {
  assert.equal(resolveRiskLevel("safe"), "LOW");
  assert.equal(resolveRiskLevel("suspicious"), "MEDIUM");
  assert.equal(resolveRiskLevel("critical"), "HIGH");

  const domTrapScore = evaluatePhishingSignals(
    {
      url: "https://untrusted-portal.example/verify",
      features: {
        has_password_input: true,
        hidden_iframe_count: 1,
        obfuscated_script_count: 1,
        mismatched_link_count: 1,
      },
    },
    CONFIG.THRESHOLDS
  );
  assert.equal(domTrapScore.risk_level, "HIGH");
  assert.equal(domTrapScore.verdict, "critical");
  assert.ok(domTrapScore.reasons.includes("Hidden Iframe Detected"));
  assert.ok(domTrapScore.reasons.includes("Obfuscated Script Patterns Detected"));
  assert.ok(domTrapScore.reasons.includes("Deceptive Link Text vs. Destination Mismatch"));

  const qrCheck = inspectQrNavigationTarget("https://github.com/PhishLens-AI");
  assert.equal(qrCheck.shouldAnalyze, true);
  assert.equal(inspectQrNavigationTarget("PLAIN_TOKEN_123").shouldAnalyze, false);

  const alertMsg = formatQrAlertMessage(upiQrRecordHelper());
  assert.ok(alertMsg.includes("UPI Payee: test@upi"));

  const threatRes = await analyzeThreat({
    url: "https://www.google.com/",
    title: "Google",
    features: {},
  });
  assert.equal(threatRes.ok, false);
  assert.equal(threatRes.verdict, "unverified");
  assert.equal(threatRes.risk_level, "UNKNOWN");
  assert.equal(threatRes.risk_score, null);
  assert.equal(threatRes.backend_state, "AUTHENTICATION_REQUIRED");

  const unverifiedQr = buildQrScanRecord("https://example.org/promo", null, {
    sourceLabel: "test",
  });
  assert.equal(unverifiedQr.verdict, "unverified");
  assert.equal(unverifiedQr.risk_level, "UNKNOWN");
  assert.equal(unverifiedQr.risk_score, null);
});

function upiQrRecordHelper() {
  return buildQrScanRecord("upi://pay?pa=test@upi&am=100&cu=INR", null, {
    sourceLabel: "test",
  });
}

// What we have coded so far: Added heuristics-and-analyzer.test.mjs covering score bounds, allowlists, URL/DOM/form extraction scoring, analyzeThreat, UPI QR parsing, and action validation.
