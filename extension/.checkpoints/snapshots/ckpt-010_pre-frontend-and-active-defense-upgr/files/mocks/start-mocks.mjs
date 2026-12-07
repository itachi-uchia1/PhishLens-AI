/**
 * PhishLens AI — Combined Local Mock Runner.
 *
 * Starts both the Mock ML inference server (port 8001) and the Mock Backend +
 * test-pages server (port 8000) in one terminal session for live extension testing.
 */

import { CONFIG } from "../config.js";
import { createBackendServer } from "./backend-server.mjs";
import { createMlServer } from "./ml-server.mjs";

const mlUrl = new URL(CONFIG.ML_API_URL);
const backendUrl = new URL(CONFIG.BACKEND_API_URL);

const mlHost = mlUrl.hostname || "127.0.0.1";
const mlPort = Number(mlUrl.port) || 8001;
const backendHost = backendUrl.hostname || "127.0.0.1";
const backendPort = Number(backendUrl.port) || 8000;

const mlServer = createMlServer();
const backendServer = createBackendServer();

mlServer.listen(mlPort, mlHost, () => {
  console.log(`[PHISHLENS-DEV] Mock ML Server ready:      http://${mlHost}:${mlPort}${mlUrl.pathname}`);
});

backendServer.listen(backendPort, backendHost, () => {
  console.log(`[PHISHLENS-DEV] Mock Backend ready:        http://${backendHost}:${backendPort}${backendUrl.pathname}`);
  console.log(`[PHISHLENS-DEV] Test Suite Index:          http://${backendHost}:${backendPort}/`);
  console.log(`[PHISHLENS-DEV] Critical Scam Fixture:     http://${backendHost}:${backendPort}/test-scam.html`);
  console.log(`[PHISHLENS-DEV] QR Scanner Fixture:        http://${backendHost}:${backendPort}/test-qr.html`);
});

function shutdown(signal) {
  console.log(`\n[PHISHLENS-DEV] Received ${signal}; closing mock servers...`);
  mlServer.close();
  backendServer.close(() => {
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

// What we have coded so far: Created start-mocks.mjs launching both Mock ML and Mock Backend servers cleanly in one command.
