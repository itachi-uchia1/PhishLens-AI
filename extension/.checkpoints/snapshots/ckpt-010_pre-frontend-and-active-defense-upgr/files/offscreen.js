/**
 * PhishLens AI — Offscreen QR Decoder.
 *
 * Rasterizes image data URLs (PNG, JPEG, WebP, GIF, SVG) onto a padded white-backed
 * canvas so borderless/transparent/inverted QR codes decode reliably via jsQR
 * (with native BarcodeDetector fallback if available).
 */

const MAX_CANVAS_EDGE = 2400;
const QUIET_ZONE_PX = 24;
const IMAGE_LOAD_TIMEOUT_MS = 10000;

function loadImage(dataUrl) {
  return new Promise((resolve, reject) => {
    if (typeof dataUrl !== "string" || !/^data:image\//i.test(dataUrl.trim())) {
      reject(new Error("Invalid non-image data URL."));
      return;
    }
    const img = new Image();
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      img.src = "";
      reject(new Error("Timed out loading image into offscreen decoder."));
    }, IMAGE_LOAD_TIMEOUT_MS);

    img.onload = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(img);
    };
    img.onerror = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error("Failed to load image into offscreen decoder."));
    };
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

async function decodeQrTiles(sourceCanvas) {
  const w = sourceCanvas.width;
  const h = sourceCanvas.height;
  if (Math.max(w, h) < 700) {
    return null;
  }

  // Scan 2x2 quadrants + centered crop so small QR codes inside full-tab screenshots
  // get clean local thresholding without dark-mode UI clutter skewing finder patterns.
  const halfW = Math.round(w * 0.58);
  const halfH = Math.round(h * 0.58);
  const regions = [
    [0, 0, halfW, halfH],
    [Math.max(0, w - halfW), 0, halfW, halfH],
    [0, Math.max(0, h - halfH), halfW, halfH],
    [Math.max(0, w - halfW), Math.max(0, h - halfH), halfW, halfH],
    [Math.round((w - halfW) / 2), Math.round((h - halfH) / 2), halfW, halfH],
  ];

  const tileCanvas = document.createElement("canvas");
  const tileCtx = tileCanvas.getContext("2d", { willReadFrequently: true });
  if (!tileCtx) {
    return null;
  }

  for (const [sx, sy, sw, sh] of regions) {
    const cw = Math.min(sw, w - sx);
    const ch = Math.min(sh, h - sy);
    if (cw <= 32 || ch <= 32) {
      continue;
    }
    tileCanvas.width = cw + QUIET_ZONE_PX * 2;
    tileCanvas.height = ch + QUIET_ZONE_PX * 2;
    tileCtx.fillStyle = "#FFFFFF";
    tileCtx.fillRect(0, 0, tileCanvas.width, tileCanvas.height);
    tileCtx.drawImage(sourceCanvas, sx, sy, cw, ch, QUIET_ZONE_PX, QUIET_ZONE_PX, cw, ch);
    const tileImgData = tileCtx.getImageData(0, 0, tileCanvas.width, tileCanvas.height);
    const decoded = await decodeWithJsQr(tileImgData);
    if (decoded) {
      return decoded;
    }
  }
  return null;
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

  // Pass 2: upscale small QR thumbnails (e.g., < 320px) to sharpen finder patterns.
  if (Math.max(img.naturalWidth || 0, img.naturalHeight || 0) < 320) {
    imageData = drawPaddedAndExtract(canvas, ctx, img, 2);
    decoded = await decodeWithJsQr(imageData);
    if (decoded) {
      return decoded;
    }
  }

  // Pass 3: high-contrast grayscale threshold pass for faint/low-contrast screenshots.
  imageData = drawPaddedAndExtract(canvas, ctx, img, 1);
  const thresholded = new Uint8ClampedArray(imageData.data.length);
  for (let i = 0; i < imageData.data.length; i += 4) {
    const luma = 0.299 * imageData.data[i] + 0.587 * imageData.data[i + 1] + 0.114 * imageData.data[i + 2];
    const bw = luma < 140 ? 0 : 255;
    thresholded[i] = bw;
    thresholded[i + 1] = bw;
    thresholded[i + 2] = bw;
    thresholded[i + 3] = 255;
  }
  decoded = await decodeWithJsQr({
    data: thresholded,
    width: imageData.width,
    height: imageData.height,
  });
  if (decoded) {
    return decoded;
  }

  // Pass 4: overlapping tile regions for full-tab screenshots containing small QR codes.
  decoded = await decodeQrTiles(canvas);
  if (decoded) {
    return decoded;
  }

  // Pass 5: Chromium BarcodeDetector fallback if supported on host OS.
  decoded = await decodeWithNativeDetector(canvas);
  if (decoded) {
    return decoded;
  }

  return null;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender?.id && sender.id !== chrome.runtime.id) {
    return false;
  }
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
