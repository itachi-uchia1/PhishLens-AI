/**
 * PhishLens AI — Mock Backend Feedback & Test-Fixture Server.
 *
 * Listens on the host/port configured in config.js (default 127.0.0.1:8000):
 * - POST /api/feedback -> validates user_action (override|confirm_scam|false_alarm)
 *   and atomically appends to mocks/feedback-log.json.
 * - GET /api/feedback -> returns logged entries and total count.
 * - GET /test-scam.html, /test-qr.html, /test-safe.html, /test-suspicious.html,
 *   and /test-pages/* -> serves local verification fixtures safely over HTTP.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isValidUserAction } from "../lib/analyzer.js";

export const DEFAULT_BACKEND_MOCK_URL = "http://127.0.0.1:8080/api/feedback";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_FEEDBACK_LOG = path.join(__dirname, "feedback-log.json");
const DEFAULT_TEST_PAGES_DIR = path.resolve(__dirname, "..", "test-pages");
const MAX_BODY_BYTES = 512 * 1024;

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("Request body exceeds 512 KiB limit."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        reject(new Error("Empty request body."));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON request body."));
      }
    });
    req.on("error", (err) => reject(err));
  });
}

async function readFeedbackArray(logFilePath) {
  if (!fs.existsSync(logFilePath)) {
    return [];
  }
  const raw = await fsp.readFile(logFilePath, "utf8");
  if (!raw.trim()) {
    return [];
  }
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error("feedback-log.json root must be a JSON array.");
  }
  return parsed;
}

async function writeJsonAtomic(filePath, data) {
  await fsp.mkdir(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  await fsp.writeFile(tmpPath, JSON.stringify(data, null, 2) + "\n", "utf8");
  await fsp.rename(tmpPath, filePath);
}

export function createBackendServer({
  logFilePath = DEFAULT_FEEDBACK_LOG,
  testPagesDir = DEFAULT_TEST_PAGES_DIR,
  logger = console.log,
} = {}) {
  const backendUrl = new URL(DEFAULT_BACKEND_MOCK_URL);
  const feedbackPath = backendUrl.pathname || "/api/feedback";
  const resolvedTestDir = path.resolve(testPagesDir);

  // Serialize feedback file writes so rapid consecutive clicks never lose entries.
  let writeChain = Promise.resolve();

  const appendFeedback = (entry) => {
    const task = writeChain.then(async () => {
      const entries = await readFeedbackArray(logFilePath);
      entries.push(entry);
      await writeJsonAtomic(logFilePath, entries);
      return entries.length;
    });
    writeChain = task.catch(() => {});
    return task;
  };

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
      });
      res.end();
      return;
    }

    if (req.method === "GET" && reqUrl.pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "phishlens-backend-mock",
        feedback_endpoint: feedbackPath,
      });
      return;
    }

    if (req.method === "GET" && reqUrl.pathname === feedbackPath) {
      try {
        const entries = await readFeedbackArray(logFilePath);
        sendJson(res, 200, {
          ok: true,
          total_entries: entries.length,
          entries,
        });
      } catch (err) {
        sendJson(res, 500, { ok: false, error: err.message });
      }
      return;
    }

    if (req.method === "POST" && reqUrl.pathname === feedbackPath) {
      try {
        const payload = await readJsonBody(req);
        if (!payload || typeof payload !== "object" || !isValidUserAction(payload.user_action)) {
          sendJson(res, 400, {
            ok: false,
            error: "Invalid user_action. Expected one of: override, confirm_scam, false_alarm.",
          });
          return;
        }

        const record = {
          event_id:
            typeof payload.event_id === "string" && payload.event_id.trim()
              ? payload.event_id.trim()
              : `evt-${Date.now()}`,
          recorded_at: new Date().toISOString(),
          user_action: payload.user_action,
          source: typeof payload.source === "string" ? payload.source : "unknown",
          url: typeof payload.url === "string" ? payload.url : "",
          domain: typeof payload.domain === "string" ? payload.domain : "",
          verdict: typeof payload.verdict === "string" ? payload.verdict : "unknown",
          risk_score: Number.isFinite(Number(payload.risk_score))
            ? Number(payload.risk_score)
            : 0,
          flags: Array.isArray(payload.flags) ? payload.flags : [],
          notes: typeof payload.notes === "string" ? payload.notes : "",
        };

        const totalEntries = await appendFeedback(record);
        logger(
          `[BACKEND-MOCK ${record.recorded_at}] Recorded user_action="${record.user_action}" ` +
            `(source=${record.source}, url=${record.url}) -> feedback-log.json (total=${totalEntries})`
        );

        sendJson(res, 201, {
          ok: true,
          total_entries: totalEntries,
          entry: record,
        });
      } catch (err) {
        const status = err.message.includes("limit") ? 413 : 400;
        sendJson(res, status, { ok: false, error: err.message });
      }
      return;
    }

    // Serve test fixtures safely over HTTP (supports /, /test-scam.html, and /test-pages/*).
    if (req.method === "GET") {
      let relPath = decodeURIComponent(reqUrl.pathname);
      if (relPath === "/") {
        relPath = "/index.html";
      } else if (relPath.startsWith("/test-pages/")) {
        relPath = relPath.slice("/test-pages".length);
      }
      const normalizedRel = relPath.replace(/^\/+/, "");
      const candidatePath = path.resolve(resolvedTestDir, normalizedRel);

      if (
        !candidatePath.startsWith(resolvedTestDir + path.sep) &&
        candidatePath !== resolvedTestDir
      ) {
        sendJson(res, 403, { ok: false, error: "Forbidden path." });
        return;
      }

      if (fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile()) {
        const ext = path.extname(candidatePath).toLowerCase();
        const contentType = MIME_TYPES[ext] || "application/octet-stream";
        const content = await fsp.readFile(candidatePath);
        res.writeHead(200, { "Content-Type": contentType });
        res.end(content);
        return;
      }
    }

    sendJson(res, 404, { ok: false, error: `Route not found: ${req.method} ${reqUrl.pathname}` });
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const backendUrl = new URL(DEFAULT_BACKEND_MOCK_URL);
  const host = backendUrl.hostname || "127.0.0.1";
  const port = Number(backendUrl.port) || 8080;
  const server = createBackendServer();
  server.listen(port, host, () => {
    console.log(`[BACKEND-MOCK] Listening on http://${host}:${port}${backendUrl.pathname}`);
    console.log(`[BACKEND-MOCK] Test Scam URL: http://${host}:${port}/test-scam.html`);
    console.log(`[BACKEND-MOCK] Test QR URL:   http://${host}:${port}/test-qr.html`);
  });
}

// What we have coded so far: Implemented mock Backend HTTP server atomically logging feedback actions to feedback-log.json and serving test-pages over HTTP.
