/**
 * Integration tests for mock ML server and mock Backend feedback-log.json server.
 * Uses ephemeral ports and temp directories so workspace mock logs stay clean.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createBackendServer, DEFAULT_BACKEND_MOCK_URL } from "../mocks/backend-server.mjs";
import { createMlServer, DEFAULT_ML_MOCK_URL } from "../mocks/ml-server.mjs";

async function listenEphemeral(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return `http://127.0.0.1:${addr.port}`;
}

test("Mock ML server logs POST payloads and scores safe/suspicious/critical", async () => {
  const logs = [];
  const server = createMlServer({ logger: (msg) => logs.push(msg) });
  const baseUrl = await listenEphemeral(server);
  const mlPath = new URL(DEFAULT_ML_MOCK_URL).pathname;

  try {
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);

    const scamRes = await fetch(`${baseUrl}${mlPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: "test-1",
        url: "http://127.0.0.1:8000/test-scam.html",
        title: "URGENT Bank PIN Verify",
        features: { has_password_input: true, has_pin_input: true },
      }),
    });
    assert.equal(scamRes.status, 200);
    const scamData = await scamRes.json();
    assert.equal(scamData.verdict, "critical");
    assert.ok(scamData.risk_score >= 75);
    assert.ok(logs.some((entry) => entry.includes('"request_id": "test-1"')));

    const badRes = await fetch(`${baseUrl}${mlPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ missing_url: true }),
    });
    assert.equal(badRes.status, 400);
  } finally {
    server.close();
  }
});

test("Mock Backend server grows feedback-log.json atomically and blocks path traversal", async () => {
  const tempDir = await fsp.mkdtemp(path.join(os.tmpdir(), "phishlens-backend-"));
  const logFile = path.join(tempDir, "feedback-log.json");
  const server = createBackendServer({
    logFilePath: logFile,
    logger: () => {},
  });
  const baseUrl = await listenEphemeral(server);
  const feedbackPath = new URL(DEFAULT_BACKEND_MOCK_URL).pathname;

  try {
    const actions = ["override", "confirm_scam", "false_alarm"];
    // Fire concurrently to verify atomic write serialization prevents dropped updates.
    const responses = await Promise.all(
      actions.map((action, idx) =>
        fetch(`${baseUrl}${feedbackPath}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            event_id: `evt-${idx}`,
            user_action: action,
            url: "http://127.0.0.1:8000/test-scam.html",
          }),
        })
      )
    );

    for (const res of responses) {
      assert.equal(res.status, 201);
    }

    const stored = JSON.parse(fs.readFileSync(logFile, "utf8"));
    assert.equal(stored.length, 3);
    assert.deepEqual(
      stored.map((item) => item.user_action).sort(),
      ["confirm_scam", "false_alarm", "override"]
    );

    const invalidRes = await fetch(`${baseUrl}${feedbackPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_action: "invalid_action" }),
    });
    assert.equal(invalidRes.status, 400);

    const staticScam = await fetch(`${baseUrl}/test-scam.html`);
    assert.equal(staticScam.status, 200);
    const scamHtml = await staticScam.text();
    assert.ok(scamHtml.includes("bank-pin"));

    const traversal = await fetch(`${baseUrl}/../config.js`);
    assert.ok(traversal.status === 403 || traversal.status === 404);
  } finally {
    server.close();
    await fsp.rm(tempDir, { recursive: true, force: true });
  }
});

// What we have coded so far: Added mock-servers.test.mjs validating ML payload logging, concurrent feedback-log.json writes, and static path-traversal defenses.
