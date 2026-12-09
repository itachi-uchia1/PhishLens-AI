/**
 * Central Integration Gateway client & MV3 fail-closed integration tests.
 * Uses mocked fetch and chrome storage stubs to verify contract compliance,
 * Policy Guard exclusivity, session-only token isolation, and error fail-closed states.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CONFIG } from "../config.js";
import { BACKEND_STATES, RISK_LEVELS, VERDICT_LEVELS, normalizeAssessment } from "../lib/analyzer.js";
import {
  buildGatewayScanRequest,
  fetchGatewayDiagnostics,
  fetchGatewayScanById,
  normalizeGatewayBaseUrl,
  redactSecretMaterial,
  submitGatewayFeedback,
  submitGatewayScan,
} from "../lib/gateway.js";
import {
  analyzeThreat,
  clearGatewaySessionToken,
  getGatewayRuntimeConfig,
  getGatewayStatusSummary,
  setGatewaySessionConfig,
  submitFeedbackToBackend,
} from "../background.js";

function installChromeStorageMock() {
  const localStore = {};
  const sessionStore = {};
  const accessLevels = [];
  const prevChrome = globalThis.chrome;

  globalThis.chrome = {
    runtime: { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
    storage: {
      local: {
        async get(key) {
          return key in localStore ? { [key]: localStore[key] } : {};
        },
        async set(obj) {
          Object.assign(localStore, obj);
        },
      },
      session: {
        async setAccessLevel(opts) {
          accessLevels.push(opts?.accessLevel);
        },
        async get(key) {
          return key in sessionStore ? { [key]: sessionStore[key] } : {};
        },
        async set(obj) {
          Object.assign(sessionStore, obj);
        },
        async remove(key) {
          if (Array.isArray(key)) {
            for (const k of key) delete sessionStore[k];
          } else {
            delete sessionStore[key];
          }
        },
      },
    },
  };

  return {
    localStore,
    sessionStore,
    accessLevels,
    restore() {
      globalThis.chrome = prevChrome;
    },
  };
}

function makeGatewayScanResponse(overrides = {}) {
  return {
    api_version: "1.0",
    scan_id: 42,
    client_id: "chrome-extension-local",
    request_id: "req-1",
    event_id: "req-1",
    idempotency_key: "req-1",
    idempotent_replay: false,
    correlation_id: "corr-1",
    source_channel: "browser_extension",
    scan_type: "page",
    final_decision: "ALLOW",
    analysis_status: "complete",
    risk_score: 4,
    normalized_target: "https://example.org/",
    trusted_domain_matched: false,
    confirmed_threat_hit: false,
    incomplete_analysis: false,
    reasons: [
      {
        code: "all_required_checks_clean",
        message: "All required checks reported no threat.",
        severity: "info",
      },
    ],
    decision_explanation: "Policy Guard authorized ALLOW after clean verification.",
    threat_intel_summary: { any_threat_found: false, providers_checked: 2 },
    ml_summary: { available: true, model_version: "ml-v2", risk_score: 4 },
    llm_advisory: null,
    adapter_status: "active",
    warnings: [],
    client_observation_ignored_for_authority: true,
    created_at: "2026-12-09T12:00:00Z",
    ...overrides,
  };
}

test("session token isolation: stored strictly in session storage with TRUSTED_CONTEXTS and never returned to UI", async () => {
  const mockEnv = installChromeStorageMock();
  try {
    const res = await setGatewaySessionConfig({
      baseUrl: "https://gateway.phishlens.local",
      clientId: "ext-test-client",
      token: "ephemeral-session-token-xyz",
    });
    assert.equal(res.ok, true);
    assert.equal(res.config.hasToken, true);
    assert.equal(res.config.baseUrl, "https://gateway.phishlens.local");
    assert.equal("token" in res.config, false);

    assert.ok(mockEnv.accessLevels.includes("TRUSTED_CONTEXTS"));
    assert.equal(
      JSON.stringify(mockEnv.localStore).includes("ephemeral-session-token-xyz"),
      false,
      "Session token must never enter chrome.storage.local"
    );
    assert.ok(JSON.stringify(mockEnv.sessionStore).includes("ephemeral-session-token-xyz"));

    const statusOnly = await getGatewayStatusSummary();
    assert.equal(statusOnly.hasToken, true);
    assert.equal("token" in statusOnly, false);

    const internalCfg = await getGatewayRuntimeConfig({ includeToken: true });
    assert.equal(internalCfg.token, "ephemeral-session-token-xyz");

    await clearGatewaySessionToken();
    const afterClear = await getGatewayStatusSummary();
    assert.equal(afterClear.hasToken, false);
  } finally {
    await clearGatewaySessionToken().catch(() => {});
    mockEnv.restore();
  }
});

test("missing token fails closed as AUTHENTICATION_REQUIRED without any outbound HTTP call", async () => {
  let fetchCalls = 0;
  const mockFetch = async () => {
    fetchCalls += 1;
    throw new Error("Should not call fetch when unauthenticated");
  };

  const result = await analyzeThreat(
    { url: "https://www.google.com/", title: "Google", features: {} },
    { token: "", fetchImpl: mockFetch }
  );
  assert.equal(fetchCalls, 0);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, VERDICT_LEVELS.UNVERIFIED);
  assert.equal(result.backend_state, BACKEND_STATES.AUTHENTICATION_REQUIRED);
  assert.equal(result.risk_score, null);
});

test("Policy Guard ALLOW, WARN, and BLOCK map cleanly with required headers and envelope fields", async () => {
  const sentHeaders = [];
  const sentBodies = [];

  for (const [decision, expectedVerdict, expectedBackend, expectedScore] of [
    ["ALLOW", VERDICT_LEVELS.SAFE, BACKEND_STATES.SAFE, 4],
    ["WARN", VERDICT_LEVELS.SUSPICIOUS, BACKEND_STATES.WARN, 58],
    ["BLOCK", VERDICT_LEVELS.CRITICAL, BACKEND_STATES.BLOCK, 95],
  ]) {
    const mockFetch = async (url, init) => {
      assert.equal(url, `${CONFIG.GATEWAY_BASE_URL}${CONFIG.ENDPOINTS.SCANS}`);
      sentHeaders.push(init.headers);
      sentBodies.push(JSON.parse(init.body));
      return new Response(
        JSON.stringify(
          makeGatewayScanResponse({
            scan_id: 100 + expectedScore,
            final_decision: decision,
            risk_score: expectedScore,
          })
        ),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const res = await analyzeThreat(
      {
        url: "https://target.example/login",
        title: "Login Page",
        forms_extracted: [
          { action_domain: "evil.example", method: "post", cross_origin: true, sensitive_fields: ["password"] },
        ],
        dom_signals: { text_sample: "Verify account now" },
        features: { has_password_input: true },
      },
      {
        baseUrl: CONFIG.GATEWAY_BASE_URL,
        clientId: "ext-client-1",
        token: "test-session-token",
        fetchImpl: mockFetch,
      }
    );

    assert.equal(res.ok, true);
    assert.equal(res.verdict, expectedVerdict);
    assert.equal(res.backend_state, expectedBackend);
    assert.equal(res.risk_score, expectedScore);
    assert.equal(res.scan_id, 100 + expectedScore);
  }

  assert.equal(sentHeaders[0]["X-PhishLens-Client-Id"], "ext-client-1");
  assert.equal(sentHeaders[0].Authorization, "Bearer test-session-token");
  assert.equal(sentBodies[0].api_version, "1.0");
  assert.equal(sentBodies[0].source_channel, "browser_extension");
  assert.equal(sentBodies[0].browser_payload.input_type, "url");
  assert.equal(sentBodies[0].browser_payload.forms[0].method, "POST");
  assert.equal(sentBodies[0].browser_payload.forms[0].has_password, true);
});

test("client advisory SAFE/0 cannot override Policy Guard BLOCK", async () => {
  const res = await submitGatewayScan(
    {
      url: "https://phishing.example/claim",
      client_advisory_verdict: "safe",
      client_advisory_score: 0,
    },
    {
      baseUrl: CONFIG.GATEWAY_BASE_URL,
      clientId: "ext-client-1",
      token: "tok-1234",
      fetchImpl: async () =>
        new Response(
          JSON.stringify(makeGatewayScanResponse({ final_decision: "BLOCK", risk_score: 99 })),
          { status: 200 }
        ),
    }
  );
  assert.equal(res.verdict, VERDICT_LEVELS.CRITICAL);
  assert.equal(res.backend_state, BACKEND_STATES.BLOCK);
  assert.equal(res.final_decision, "BLOCK");
});

test("HTTP 401, 403, 409, 413, 422, 429, 500, timeout, and malformed JSON all fail closed without retry", async () => {
  for (const [status, body, expectedState] of [
    [401, { error_code: "invalid_token", detail: "Token Bearer secret-token-999 rejected" }, BACKEND_STATES.AUTHENTICATION_REQUIRED],
    [403, { error_code: "origin_denied", detail: "Extension origin not allowlisted" }, BACKEND_STATES.AUTHENTICATION_REQUIRED],
    [409, { error_code: "idempotency_conflict", detail: "In flight" }, BACKEND_STATES.UNAVAILABLE],
    [413, { error_code: "payload_too_large", detail: "Too large" }, BACKEND_STATES.UNAVAILABLE],
    [422, { error_code: "validation_error", detail: "Invalid" }, BACKEND_STATES.UNAVAILABLE],
    [429, { error_code: "rate_limited", detail: "Too many" }, BACKEND_STATES.UNAVAILABLE],
    [500, { error_code: "internal", detail: "Boom" }, BACKEND_STATES.UNAVAILABLE],
  ]) {
    let calls = 0;
    const out = await submitGatewayScan(
      { url: "https://example.org" },
      {
        baseUrl: CONFIG.GATEWAY_BASE_URL,
        clientId: "ext-1",
        token: "secret-token-999",
        fetchImpl: async () => {
          calls += 1;
          return new Response(JSON.stringify(body), { status });
        },
      }
    );
    assert.equal(calls, 1, `Expected zero retries for HTTP ${status}`);
    assert.equal(out.ok, false);
    assert.equal(out.verdict, VERDICT_LEVELS.UNVERIFIED);
    assert.equal(out.risk_level, RISK_LEVELS.UNKNOWN);
    assert.equal(out.risk_score, null);
    assert.equal(out.backend_state, expectedState);
    assert.equal(out.summary.includes("secret-token-999"), false);
  }

  let timeoutCalls = 0;
  const timedOut = await submitGatewayScan(
    { url: "https://example.org" },
    {
      baseUrl: CONFIG.GATEWAY_BASE_URL,
      clientId: "ext-1",
      token: "tok",
      timeoutMs: 25,
      fetchImpl: async (_url, init) =>
        new Promise((_resolve, reject) => {
          timeoutCalls += 1;
          init.signal.addEventListener("abort", () => {
            const e = new Error("Aborted");
            e.name = "AbortError";
            reject(e);
          });
        }),
    }
  );
  assert.equal(timeoutCalls, 1);
  assert.equal(timedOut.backend_state, BACKEND_STATES.UNAVAILABLE);
  assert.equal(timedOut.verdict, VERDICT_LEVELS.UNVERIFIED);

  const nonJson = await submitGatewayScan(
    { url: "https://example.org" },
    {
      baseUrl: CONFIG.GATEWAY_BASE_URL,
      clientId: "ext-1",
      token: "tok",
      fetchImpl: async () => new Response("<html>502 Bad Gateway</html>", { status: 200 }),
    }
  );
  assert.equal(nonJson.backend_state, BACKEND_STATES.INVALID_RESPONSE);

  const badDecision = await submitGatewayScan(
    { url: "https://example.org" },
    {
      baseUrl: CONFIG.GATEWAY_BASE_URL,
      clientId: "ext-1",
      token: "tok",
      fetchImpl: async () =>
        new Response(JSON.stringify(makeGatewayScanResponse({ final_decision: "PROCEED_FREE" })), {
          status: 200,
        }),
    }
  );
  assert.equal(badDecision.backend_state, BACKEND_STATES.INVALID_RESPONSE);
  assert.equal(badDecision.verdict, VERDICT_LEVELS.UNVERIFIED);
});

test("buildGatewayScanRequest bounds excerpts and enforces byte limits", () => {
  const { envelope, byteLength } = buildGatewayScanRequest({
    url: `https://example.org/${"a".repeat(3000)}`,
    title: "T".repeat(700),
    text_excerpt: "X".repeat(8000),
    html_excerpt: "<p>hi</p>",
    redirect_count: 100,
  });
  assert.equal(envelope.browser_payload.url.length, CONFIG.MAX_URL_LENGTH);
  assert.equal(envelope.browser_payload.page_title.length, 512);
  assert.equal(envelope.browser_payload.text_excerpt.length, CONFIG.MAX_TEXT_EXCERPT_LENGTH);
  assert.equal(envelope.browser_payload.redirect_count, 50);
  assert.ok(byteLength <= CONFIG.MAX_REQUEST_BYTES);
});

test("submitGatewayFeedback sends versioned IntegrationFeedbackRequest with scan_id and fetchGatewayScanById queries scan status", async () => {
  const captured = [];
  const fbRes = await submitFeedbackToBackend(
    {
      scan_id: 77,
      user_action: "confirm_scam",
      url: "https://phish.example/login",
      verdict: "critical",
      risk_score: 91,
      notes: "Confirmed phishing page",
    },
    null,
    {
      baseUrl: CONFIG.GATEWAY_BASE_URL,
      clientId: "ext-client-1",
      token: "fb-token-1",
      fetchImpl: async (url, init) => {
        captured.push({ url, init, body: JSON.parse(init.body) });
        return new Response(
          JSON.stringify({
            api_version: "1.0",
            ok: true,
            feedback_id: 12,
            scan_id: 77,
            client_id: "ext-client-1",
            request_id: "fb-1",
            user_action: "confirm_scam",
            feedback_category: "threat_confirmation",
            total_entries: 4,
            advisory_note: "Recorded",
            recorded_at: "2026-12-09T12:00:00Z",
          }),
          { status: 201 }
        );
      },
    }
  );
  assert.equal(fbRes.ok, true);
  assert.equal(fbRes.data.scan_id, 77);
  assert.equal(captured[0].url, `${CONFIG.GATEWAY_BASE_URL}${CONFIG.ENDPOINTS.FEEDBACK}`);
  assert.equal(captured[0].body.scan_id, 77);
  assert.equal(captured[0].body.feedback_category, "threat_confirmation");

  const missingTokenFb = await submitGatewayFeedback(
    { user_action: "false_alarm" },
    { baseUrl: CONFIG.GATEWAY_BASE_URL, clientId: "ext-client-1", token: "" }
  );
  assert.equal(missingTokenFb.ok, false);
  assert.equal(missingTokenFb.authRequired, true);

  const scanLookup = await fetchGatewayScanById(77, "https://phish.example/login", {
    baseUrl: CONFIG.GATEWAY_BASE_URL,
    clientId: "ext-client-1",
    token: "fb-token-1",
    fetchImpl: async (url) => {
      assert.equal(url, `${CONFIG.GATEWAY_BASE_URL}${CONFIG.ENDPOINTS.SCAN_STATUS_PREFIX}77`);
      return new Response(
        JSON.stringify(makeGatewayScanResponse({ scan_id: 77, final_decision: "WARN", risk_score: 62 })),
        { status: 200 }
      );
    },
  });
  assert.equal(scanLookup.ok, true);
  assert.equal(scanLookup.scan_id, 77);
  assert.equal(scanLookup.verdict, VERDICT_LEVELS.SUSPICIOUS);
});

test("normalizeGatewayBaseUrl and redactSecretMaterial protect credentials and transport boundaries", () => {
  assert.equal(normalizeGatewayBaseUrl("https://api.phishlens.example/").baseUrl, "https://api.phishlens.example");
  assert.equal(normalizeGatewayBaseUrl("http://remote-insecure.example").valid, false);
  assert.equal(normalizeGatewayBaseUrl("https://user:pass@api.phishlens.example").valid, false);

  const redacted = redactSecretMaterial(
    "Failed with Bearer abc.def.ghi and https://x.example/?token=supersecret123",
    ["custom-secret-value"]
  );
  assert.equal(redacted.includes("abc.def.ghi"), false);
  assert.equal(redacted.includes("supersecret123"), false);
});

test("timeout alignment: 25s scan budget, bounded 4.5s health timeout, stable idempotency, and null score never becomes safe", async () => {
  assert.equal(CONFIG.REQUEST_TIMEOUT_MS, 25000);
  assert.equal(CONFIG.HEALTH_CHECK_TIMEOUT_MS, 4500);

  const builtA = buildGatewayScanRequest(
    { url: "https://example.org/login" },
    { clientId: "ext-1", requestId: "req-stable-1", idempotencyKey: "idem-stable-1" }
  );
  const builtB = buildGatewayScanRequest(
    { url: "https://example.org/login" },
    { clientId: "ext-1", requestId: "req-stable-1", idempotencyKey: "idem-stable-1" }
  );
  assert.equal(builtA.envelope.idempotency_key, "idem-stable-1");
  assert.equal(builtB.envelope.idempotency_key, builtA.envelope.idempotency_key);

  const missingScoreNormalized = normalizeAssessment(
    { ok: true, url: "https://example.org" },
    "https://example.org"
  );
  assert.equal(missingScoreNormalized.verdict, VERDICT_LEVELS.UNVERIFIED);
  assert.equal(missingScoreNormalized.risk_level, RISK_LEVELS.UNKNOWN);
  assert.equal(missingScoreNormalized.risk_score, null);

  let abortedHealth = false;
  const healthRes = await fetchGatewayDiagnostics({
    baseUrl: CONFIG.GATEWAY_BASE_URL,
    timeoutMs: 20,
    fetchImpl: async (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => {
          abortedHealth = true;
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      }),
  });
  assert.equal(abortedHealth, true);
  assert.equal(healthRes.ok, false);
});

// What we have coded so far: Added gateway-integration.test.mjs covering MV3 session token isolation, Policy Guard verdict fidelity, fail-closed HTTP/timeout/parse handling, feedback contracts, timeout alignment, idempotency, and secret redaction.
