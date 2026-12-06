/**
 * PhishLens AI — Offscreen QR Decoder.
 *
 * Rasterizes image data URLs (PNG, JPEG, WebP, GIF, SVG) onto a padded white-backed
 * canvas so borderless/transparent/inverted QR codes decode reliably via jsQR
 * (with native BarcodeDetector fallback if available).
 */

const MAX_CANVAS_EDGE = 1600;
const QUIET_ZONE_PX = 24;

function loadImage(dataUrl) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Failed to load image into offscreen decoder."));
    img.src = dataUrl;
  });
}

function drawPaddedAndExtract(canvas, ctx, img, scaleFactor = 1) {
  const rawW = img.naturalWidth || img.width || 300;
  const rawH = img.naturalHeight || img.height || 300;
  if (rawW <= 0 || rawH <= 0) {
    throw new Error("Image has zero dimensions.");
  }

  const maxDim = Math.max(rawW, rawH) * scaleFactor;
  const clampRatio = maxDim > MAX_CANVAS_EDGE ? MAX_CANVAS_EDGE / maxDim : 1;
  const drawW = Math.max(1, Math.round(rawW * scaleFactor * clampRatio));
  const drawH = Math.max(1, Math.round(rawH * scaleFactor * clampRatio));

  canvas.width = drawW + QUIET_ZONE_PX * 2;
  canvas.height = drawH + QUIET_ZONE_PX * 2;

  // Fill pure white so transparent PNG/SVG QR codes maintain crisp module contrast.
  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.imageSmoothingEnabled = scaleFactor <= 1;
  ctx.drawImage(img, QUIET_ZONE_PX, QUIET_ZONE_PX, drawW, drawH);

  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

async function decodeWithJsQr(imageData) {
  const decoder = typeof window.jsQR === "function" ? window.jsQR : null;
  if (!decoder) {
    return null;
  }
  const hit = decoder(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: "attemptBoth",
  });
  return hit?.data ? String(hit.data) : null;
}

async function decodeWithNativeDetector(canvas) {
  if (typeof BarcodeDetector === "undefined") {
    return null;
  }
  try {
    const formats = await BarcodeDetector.getSupportedFormats();
    if (!formats.includes("qr_code")) {
      return null;
    }
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const hits = await detector.detect(canvas);
    const first = hits.find((item) => typeof item.rawValue === "string" && item.rawValue.trim());
    return first ? first.rawValue : null;
  } catch {
    return null;
  }
}

async function decodeQrFromDataUrl(dataUrl) {
  const img = await loadImage(dataUrl);
  // Create a dedicated canvas per decode call so concurrent requests never clobber pixels.
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) {
    throw new Error("2D canvas context unavailable.");
  }

  // Pass 1: native scale with white quiet-zone padding.
  let imageData = drawPaddedAndExtract(canvas, ctx, img, 1);
  let decoded = await decodeWithJsQr(imageData);
  if (decoded) {
    return decoded;
  }

  // Pass 2: upscale small QR thumbnails (e.g., < 260px) to sharpen finder patterns.
  if (Math.max(img.naturalWidth || 0, img.naturalHeight || 0) < 320) {
    imageData = drawPaddedAndExtract(canvas, ctx, img, 2);
    decoded = await decodeWithJsQr(imageData);
    if (decoded) {
      return decoded;
    }
  }

  // Pass 3: Chromium BarcodeDetector fallback if supported on host OS.
  decoded = await decodeWithNativeDetector(canvas);
  if (decoded) {
    return decoded;
  }

  return null;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.target !== "offscreen" || message.type !== "PHISHLENS_DECODE_QR") {
    return false;
  }
  decodeQrFromDataUrl(message.dataUrl)
    .then((content) => {
      if (content) {
        sendResponse({ ok: true, content });
      } else {
        sendResponse({ ok: false, error: "No QR code found in the selected image." });
      }
    })
    .catch((err) => {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : "QR decode failed.",
      });
    });
  return true;
});

// What we have coded so far: Implemented multi-pass offscreen.js QR decoder using white quiet-zone padding, jsQR, and native BarcodeDetector fallback.
