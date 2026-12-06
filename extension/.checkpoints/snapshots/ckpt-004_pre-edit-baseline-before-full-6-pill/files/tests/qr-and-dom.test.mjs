/**
 * Verifies real QR PNG decoding via vendored jsQR and checks test-page fixtures.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const require = createRequire(import.meta.url);
const jsQR = require("../vendor/jsQR.js");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_PAGES_DIR = path.resolve(__dirname, "..", "test-pages");

/**
 * Minimal RGBA/RGB/Grayscale PNG decoder using built-in node:zlib for zero-dep testing.
 */
function decodePngToRgba(filePath) {
  const buf = fs.readFileSync(filePath);
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < 8; i += 1) {
    assert.equal(buf[i], sig[i]);
  }

  let offset = 8;
  let width = 0;
  let height = 0;
  let colorType = 0;
  const idatChunks = [];

  while (offset < buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const data = buf.subarray(offset + 8, offset + 8 + length);
    offset += 12 + length;

    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      colorType = data[9];
    } else if (type === "IDAT") {
      idatChunks.push(data);
    } else if (type === "IEND") {
      break;
    }
  }

  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : 4;
  const stride = width * bpp;
  const unpacked = Buffer.alloc(height * stride);

  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  };

  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (stride + 1)];
    const rowStart = y * (stride + 1) + 1;
    const outStart = y * stride;
    for (let x = 0; x < stride; x += 1) {
      const val = raw[rowStart + x];
      const left = x >= bpp ? unpacked[outStart + x - bpp] : 0;
      const up = y > 0 ? unpacked[outStart - stride + x] : 0;
      const upLeft = y > 0 && x >= bpp ? unpacked[outStart - stride + x - bpp] : 0;
      let recon = val;
      if (filter === 1) recon = (val + left) & 0xff;
      else if (filter === 2) recon = (val + up) & 0xff;
      else if (filter === 3) recon = (val + ((left + up) >> 1)) & 0xff;
      else if (filter === 4) recon = (val + paeth(left, up, upLeft)) & 0xff;
      unpacked[outStart + x] = recon;
    }
  }

  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i += 1) {
    if (bpp === 4) {
      rgba[i * 4] = unpacked[i * 4];
      rgba[i * 4 + 1] = unpacked[i * 4 + 1];
      rgba[i * 4 + 2] = unpacked[i * 4 + 2];
      rgba[i * 4 + 3] = unpacked[i * 4 + 3];
    } else if (bpp === 3) {
      rgba[i * 4] = unpacked[i * 3];
      rgba[i * 4 + 1] = unpacked[i * 3 + 1];
      rgba[i * 4 + 2] = unpacked[i * 3 + 2];
      rgba[i * 4 + 3] = 255;
    } else {
      const g = unpacked[i];
      rgba[i * 4] = g;
      rgba[i * 4 + 1] = g;
      rgba[i * 4 + 2] = g;
      rgba[i * 4 + 3] = 255;
    }
  }

  return { width, height, data: rgba };
}

test("vendored jsQR decodes all 3 test-qr PNG fixtures accurately", () => {
  const expected = [
    ["qr-phish.png", "http://127.0.0.1:8000/test-scam.html"],
    ["qr-safe.png", "https://github.com/PhishLens-AI"],
    ["qr-text.png", "PHISHLENS-QR-OK: Verified Payload 2026"],
  ];

  for (const [filename, expectedText] of expected) {
    const { width, height, data } = decodePngToRgba(path.join(TEST_PAGES_DIR, filename));
    const decoded = jsQR(data, width, height, { inversionAttempts: "attemptBoth" });
    assert.ok(decoded, `Failed to decode ${filename}`);
    assert.equal(decoded.data, expectedText);
  }
});

test("test-scam.html and test-qr.html contain expected locking and QR img fixtures", () => {
  const scamHtml = fs.readFileSync(path.join(TEST_PAGES_DIR, "test-scam.html"), "utf8");
  assert.ok(scamHtml.includes('type="password"'));
  assert.ok(scamHtml.includes('name="pin"'));
  assert.ok(scamHtml.includes('type="submit"'));

  const qrHtml = fs.readFileSync(path.join(TEST_PAGES_DIR, "test-qr.html"), "utf8");
  assert.ok(qrHtml.includes('src="qr-phish.png"'));
  assert.ok(qrHtml.includes('src="qr-safe.png"'));
  assert.ok(qrHtml.includes('src="qr-text.png"'));
});

// What we have coded so far: Added qr-and-dom.test.mjs verifying pure-JS PNG QR decoding and test-scam/test-qr fixture structures.
