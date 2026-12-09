/**
 * PhishLens AI — Mock ML Inference Server.
 *
 * Listens on the host/port configured in config.js (default 127.0.0.1:8001),
 * logs every incoming POST /predict payload clearly to stdout, and returns
 * deterministic safe / suspicious / critical risk verdicts.
 */

import http from "node:http";
import { pathToFileURL } from "node:url";
import { CONFIG } from "../config.js";
import { evaluatePhishingSignals } from "../lib/heuristics.js";

export const DEFAULT_ML_MOCK_URL = "http://127.0.0.1:8001/predict";
const MAX_BODY_BYTES = 1024 * 1024;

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
        reject(new Error("Request body exceeds 1 MiB limit."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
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

export function createMlServer({ logger = console.log } = {}) {
  const mlUrl = new URL(DEFAULT_ML_MOCK_URL);
  const predictPath = mlUrl.pathname || "/predict";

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
        service: "phishlens-ml-mock",
        endpoint: predictPath,
      });
      return;
    }

    if (req.method === "POST" && reqUrl.pathname === predictPath) {
      try {
        const payload = await readJsonBody(req);
        if (!payload || typeof payload !== "object" || typeof payload.url !== "string") {
          sendJson(res, 400, { ok: false, error: "Payload must include a string 'url' field." });
          return;
        }

        const result = evaluatePhishingSignals(payload, CONFIG.THRESHOLDS);
        logger(
          `\n[ML-MOCK ${new Date().toISOString()}] POST ${predictPath}\n` +
            `Payload:\n${JSON.stringify(payload, null, 2)}\n` +
            `Verdict => ${result.verdict.toUpperCase()} (risk_score=${result.risk_score}, flags=${result.flags.length})`
        );

        sendJson(res, 200, result);
      } catch (err) {
        const status = err.message.includes("limit") ? 413 : 400;
        sendJson(res, status, { ok: false, error: err.message });
      }
      return;
    }

    sendJson(res, 404, { ok: false, error: `Route not found: ${req.method} ${reqUrl.pathname}` });
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const mlUrl = new URL(DEFAULT_ML_MOCK_URL);
  const host = mlUrl.hostname || "127.0.0.1";
  const port = Number(mlUrl.port) || 8001;
  const server = createMlServer();
  server.listen(port, host, () => {
    console.log(`[ML-MOCK] Listening on http://${host}:${port}${mlUrl.pathname}`);
  });
}

// What we have coded so far: Implemented mock ML HTTP server logging incoming POST payloads and returning deterministic safe/suspicious/critical verdicts.
