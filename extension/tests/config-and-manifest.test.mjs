/**
 * Regression & architectural invariant tests for manifest.json, config.js isolation,
 * Trusted-Types safety in content.js, and progress-comment discipline.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { CONFIG } from "../config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, "..");

test("manifest.json is valid Manifest V3 and all referenced files exist", () => {
  const manifestPath = path.join(EXT_ROOT, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(manifest.manifest_version, 3);
  assert.ok(Number(manifest.minimum_chrome_version) >= 116);
  assert.ok(manifest.content_security_policy?.extension_pages?.includes("script-src 'self'"));
  assert.ok(manifest.content_security_policy?.extension_pages?.includes("object-src 'none'"));
  assert.equal(manifest.background.type, "module");
  assert.ok(fs.existsSync(path.join(EXT_ROOT, manifest.background.service_worker)));
  assert.ok(fs.existsSync(path.join(EXT_ROOT, manifest.action.default_popup)));

  for (const iconRel of Object.values(manifest.icons)) {
    const absIcon = path.join(EXT_ROOT, iconRel);
    assert.ok(fs.existsSync(absIcon), `Missing icon: ${iconRel}`);
    const header = fs.readFileSync(absIcon).subarray(0, 8);
    assert.deepEqual(
      Array.from(header),
      [137, 80, 78, 71, 13, 10, 26, 10],
      `Invalid PNG signature for ${iconRel}`
    );
  }

  for (const cs of manifest.content_scripts) {
    for (const jsFile of cs.js) {
      assert.ok(fs.existsSync(path.join(EXT_ROOT, jsFile)), `Missing content script: ${jsFile}`);
    }
  }
  assert.ok(manifest.content_scripts[0].js.includes("warning.js"));
  assert.ok(manifest.content_scripts[0].js.includes("content.js"));

  for (const perm of ["contextMenus", "offscreen", "storage", "activeTab", "scripting", "tabs"]) {
    assert.ok(manifest.permissions.includes(perm), `Missing MV3 permission: ${perm}`);
  }
});

test("config.js is the ONLY extension file containing environment API URLs", () => {
  assert.ok(CONFIG.GATEWAY_BASE_URL.startsWith("http"));
  assert.ok(CONFIG.ENDPOINTS.SCANS.startsWith("/api/v1/integrations/"));
  assert.ok(CONFIG.ENDPOINTS.FEEDBACK.startsWith("/api/v1/integrations/"));
  assert.equal("ML_API_URL" in CONFIG, false);
  assert.equal("BACKEND_API_URL" in CONFIG, false);

  const extensionRuntimeFiles = [
    "manifest.json",
    "background.js",
    "warning.js",
    "content.js",
    "popup.html",
    "popup.css",
    "popup.js",
    "offscreen.html",
    "offscreen.js",
    path.join("lib", "analyzer.js"),
    path.join("lib", "gateway.js"),
    path.join("lib", "heuristics.js"),
    path.join("utils", "qr-scanner.js"),
  ];

  const forbiddenPatterns = [
    /https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?/i,
    /\/api\/feedback/i,
    /\/predict\b/i,
    /\/api\/v1\/integrations\//i,
  ];

  for (const rel of extensionRuntimeFiles) {
    const content = fs.readFileSync(path.join(EXT_ROOT, rel), "utf8");
    for (const pattern of forbiddenPatterns) {
      assert.equal(
        pattern.test(content),
        false,
        `File ${rel} leaked URL/endpoint literal matching ${pattern}`
      );
    }
  }
});

test("content.js and warning.js enforce Trusted Types, CSP safety, and clean scrolling CSS", () => {
  for (const fileName of ["content.js", "warning.js"]) {
    const raw = fs.readFileSync(path.join(EXT_ROOT, fileName), "utf8");
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/i.test(codeOnly), false);
    assert.equal(/\bfetch\s*\(/i.test(codeOnly), false);
    assert.equal(/\beval\s*\(|new\s+Function\b/i.test(codeOnly), false);
  }
  const warningRaw = fs.readFileSync(path.join(EXT_ROOT, "warning.js"), "utf8");
  const cardCss = warningRaw.match(/\.card\s*\{[\s\S]*?\}/)?.[0] || "";
  assert.ok(cardCss.includes("overflow-y: auto;"));
  assert.equal(cardCss.includes("overflow: hidden;"), false);
  assert.ok(warningRaw.includes("phishlens-suspicious-banner"));

  const contentRaw = fs.readFileSync(path.join(EXT_ROOT, "content.js"), "utf8");
  assert.ok(contentRaw.includes("formaction"));
  assert.ok(contentRaw.includes("forms_extracted"));
  assert.ok(contentRaw.includes("dom_signals"));
});

test("runtime message listeners enforce sender.id and extension-page trust boundaries", () => {
  const bg = fs.readFileSync(path.join(EXT_ROOT, "background.js"), "utf8");
  const off = fs.readFileSync(path.join(EXT_ROOT, "offscreen.js"), "utf8");
  const cs = fs.readFileSync(path.join(EXT_ROOT, "content.js"), "utf8");

  assert.ok(bg.includes("sender.id !== chrome.runtime.id"));
  assert.ok(bg.includes("if (!isExtensionPage)"));
  assert.ok(bg.includes("extensionOrigin"));
  assert.ok(bg.includes("isImageDataUrl"));
  assert.ok(off.includes("sender.id !== chrome.runtime.id"));
  assert.ok(off.includes("IMAGE_LOAD_TIMEOUT_MS"));
  assert.ok(cs.includes("sender.id !== chrome.runtime.id"));
});

test("every authored extension code file ends with a progress summary comment", () => {
  const codeFiles = [
    "config.js",
    "background.js",
    "warning.js",
    "content.js",
    "offscreen.html",
    "offscreen.js",
    "popup.html",
    "popup.css",
    "popup.js",
    path.join("lib", "analyzer.js"),
    path.join("lib", "gateway.js"),
    path.join("lib", "heuristics.js"),
    path.join("utils", "qr-scanner.js"),
    path.join("mocks", "ml-server.mjs"),
    path.join("mocks", "backend-server.mjs"),
    path.join("mocks", "start-mocks.mjs"),
    path.join("scripts", "package_extension.py"),
    path.join("test-pages", "index.html"),
    path.join("test-pages", "test-phishing.html"),
    path.join("test-pages", "test-scam.html"),
    path.join("test-pages", "test-suspicious.html"),
    path.join("test-pages", "test-safe.html"),
    path.join("test-pages", "test-qr.html"),
  ];

  for (const rel of codeFiles) {
    const text = fs.readFileSync(path.join(EXT_ROOT, rel), "utf8").trimEnd();
    assert.ok(
      text.includes("What we have coded so far:"),
      `Missing end progress comment in ${rel}`
    );
  }
});

// What we have coded so far: Added config-and-manifest.test.mjs verifying MV3 integrity, single-file config.js isolation, Trusted Types safety, and progress comments.
