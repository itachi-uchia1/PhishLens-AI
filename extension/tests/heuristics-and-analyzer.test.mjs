/**
 * Unit tests for analyzer.js normalization and heuristics.js phishing scoring.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CONFIG } from "../config.js";
import {
  buildQrScanRecord,
  clampScore,
  extractDomain,
  isAnalyzableUrl,
  isValidUserAction,
  normalizeAssessment,
  normalizeFlags,
  resolveVerdict,
} from "../lib/analyzer.js";
import { evaluatePhishingSignals } from "../lib/heuristics.js";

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
  assert.equal(textRecord.verdict, "text");
  assert.equal(textRecord.domain, null);
});

// What we have coded so far: Added heuristics-and-analyzer.test.mjs covering score bounds, allowlists, critical phishing detection, QR scan records, and action validation.
