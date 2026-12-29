// ============================================================================
// DropBridge MCP — Pure-JS Zero-Dependency Media & Magic-Byte Prober
//   Inspects actual binary headers (PNG, JPEG, WebP, GIF, SVG, AVIF, MP4,
//   WebM, PDF, ZIP/AAB/APK, ICO) to extract MIME types and exact pixel dimensions
//   without spawning any external binary or trusting file extensions.
// ============================================================================
import fs from "node:fs";
import path from "node:path";

const EXTENSION_TO_MIME = Object.freeze({
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".avif": "image/avif",
  ".ico": "image/x-icon",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".mov": "video/quicktime",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".aab": "application/zip",
  ".apk": "application/zip"
});

export function mimeForExtension(ext) {
  return EXTENSION_TO_MIME[String(ext || "").toLowerCase()] || "application/octet-stream";
}

function readHeaderBytes(filePath, maxBytes = 65536) {
  const fd = fs.openSync(filePath, "r");
  try {
    const stat = fs.fstatSync(fd);
    const len = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(len);
    const bytesRead = fs.readSync(fd, buf, 0, len, 0);
    return { buf: buf.subarray(0, bytesRead), size: stat.size };
  } finally {
    fs.closeSync(fd);
  }
}

export function detectMagicMime(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return null;

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }

  // GIF87a / GIF89a
  if (buf.length >= 6) {
    const sig6 = buf.subarray(0, 6).toString("ascii");
    if (sig6 === "GIF87a" || sig6 === "GIF89a") return "image/gif";
  }

  // WebP: RIFF....WEBP
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }

  // ICO: 00 00 01 00
  if (buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0x01 && buf[3] === 0x00) {
    return "image/x-icon";
  }

  // PDF: %PDF-
  if (buf.length >= 5 && buf.subarray(0, 5).toString("ascii") === "%PDF-") {
    return "application/pdf";
  }

  // ZIP / AAB / APK: PK\x03\x04 or empty archive PK\x05\x06
  if (
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06))
  ) {
    return "application/zip";
  }

  // EBML / WebM: 1A 45 DF A3
  if (buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) {
    return "video/webm";
  }

  // ISO BMFF (MP4 / MOV / AVIF): ....ftyp
  if (buf.length >= 12 && buf.subarray(4, 8).toString("ascii") === "ftyp") {
    const brand = buf.subarray(8, 12).toString("ascii").trim();
    if (brand === "avif" || brand === "avis" || brand === "mif1") return "image/avif";
    if (brand === "qt") return "video/quicktime";
    return "video/mp4";
  }

  // SVG (UTF-8 XML/SVG snippet)
  const headText = buf.subarray(0, Math.min(buf.length, 1024)).toString("utf8").trimStart();
  if (/^(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)*<svg[\s>]/i.test(headText)) {
    return "image/svg+xml";
  }

  return null;
}

function parsePngDimensions(buf) {
  if (buf.length < 24) return null;
  if (buf.subarray(12, 16).toString("ascii") !== "IHDR") return null;
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  return width > 0 && height > 0 ? { width, height } : null;
}

function parseGifDimensions(buf) {
  if (buf.length < 10) return null;
  const width = buf.readUInt16LE(6);
  const height = buf.readUInt16LE(8);
  return width > 0 && height > 0 ? { width, height } : null;
}

function parseJpegDimensions(buf) {
  let offset = 2; // skip FF D8
  while (offset + 4 < buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < buf.length && buf[offset] === 0xff) offset += 1;
    if (offset >= buf.length) break;
    const marker = buf[offset];
    offset += 1;
    // Standalone markers without length
    if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (offset + 2 > buf.length) break;
    const segLen = buf.readUInt16BE(offset);
    if (segLen < 2) break;
    // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof && offset + 7 <= buf.length) {
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      return width > 0 && height > 0 ? { width, height } : null;
    }
    offset += segLen;
  }
  return null;
}

function parseWebpDimensions(buf) {
  if (buf.length < 30) return null;
  const chunk = buf.subarray(12, 16).toString("ascii");
  if (chunk === "VP8X") {
    const width = 1 + buf.readUIntLE(24, 3);
    const height = 1 + buf.readUIntLE(27, 3);
    return width > 0 && height > 0 ? { width, height } : null;
  }
  if (chunk === "VP8 " && buf.length >= 30) {
    // Keyframe start code 9D 01 2A at bytes 23..25
    if (buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a) {
      const width = buf.readUInt16LE(26) & 0x3fff;
      const height = buf.readUInt16LE(28) & 0x3fff;
      return width > 0 && height > 0 ? { width, height } : null;
    }
  }
  if (chunk === "VP8L" && buf.length >= 25 && buf[20] === 0x2f) {
    const bits = buf.readUInt32LE(21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >> 14) & 0x3fff) + 1;
    return width > 0 && height > 0 ? { width, height } : null;
  }
  return null;
}

function parseSvgDimensions(buf) {
  const head = buf.subarray(0, Math.min(buf.length, 4096)).toString("utf8");
  const svgTag = head.match(/<svg\b[^>]*>/i)?.[0];
  if (!svgTag) return null;
  const wMatch = svgTag.match(/\bwidth\s*=\s*["']\s*([0-9.]+)\s*(?:px)?\s*["']/i);
  const hMatch = svgTag.match(/\bheight\s*=\s*["']\s*([0-9.]+)\s*(?:px)?\s*["']/i);
  if (wMatch && hMatch) {
    const width = Math.round(Number(wMatch[1]));
    const height = Math.round(Number(hMatch[1]));
    if (width > 0 && height > 0) return { width, height };
  }
  const vbMatch = svgTag.match(/\bviewBox\s*=\s*["']\s*[0-9.-]+[\s,]+[0-9.-]+[\s,]+([0-9.]+)[\s,]+([0-9.]+)\s*["']/i);
  if (vbMatch) {
    const width = Math.round(Number(vbMatch[1]));
    const height = Math.round(Number(vbMatch[2]));
    if (width > 0 && height > 0) return { width, height };
  }
  return null;
}

export function probeMediaFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const expectedMime = mimeForExtension(ext);
  const { buf, size } = readHeaderBytes(filePath, 131072);
  const detectedMime = detectMagicMime(buf);

  let dims = null;
  if (detectedMime === "image/png") dims = parsePngDimensions(buf);
  else if (detectedMime === "image/jpeg") dims = parseJpegDimensions(buf);
  else if (detectedMime === "image/webp") dims = parseWebpDimensions(buf);
  else if (detectedMime === "image/gif") dims = parseGifDimensions(buf);
  else if (detectedMime === "image/svg+xml") dims = parseSvgDimensions(buf);

  const aspectRatio = dims ? Number((dims.width / dims.height).toFixed(4)) : null;

  return {
    ext,
    size,
    expectedMime,
    detectedMime,
    mime: detectedMime || expectedMime,
    width: dims?.width ?? null,
    height: dims?.height ?? null,
    aspectRatio
  };
}

export function isMimeCompatibleWithExtension(ext, detectedMime) {
  if (!detectedMime) return false;
  const expected = mimeForExtension(ext);
  if (expected === detectedMime) return true;
  // Allow MP4/QuickTime brand overlap (both ISO BMFF)
  if ((expected === "video/mp4" && detectedMime === "video/quicktime") ||
      (expected === "video/quicktime" && detectedMime === "video/mp4")) {
    return true;
  }
  return false;
}

export function parseAspectRatioSpec(spec) {
  if (typeof spec === "number" && Number.isFinite(spec) && spec > 0) return spec;
  const text = String(spec || "").trim();
  if (!text) return null;
  const ratioMatch = text.match(/^([0-9]+(?:\.[0-9]+)?)\s*[:/xX]\s*([0-9]+(?:\.[0-9]+)?)$/);
  if (ratioMatch) {
    const a = Number(ratioMatch[1]);
    const b = Number(ratioMatch[2]);
    if (a > 0 && b > 0) return a / b;
  }
  const num = Number(text);
  return Number.isFinite(num) && num > 0 ? num : null;
}

export function validateAssetSpec(probe, spec = {}) {
  const failures = [];
  if (!spec || typeof spec !== "object") {
    return { ok: true, failures };
  }

  if (spec.maxBytes && probe.size > Number(spec.maxBytes)) {
    failures.push(`File size ${probe.size} bytes exceeds maxBytes ${spec.maxBytes}.`);
  }
  if (spec.exactWidth && probe.width !== Number(spec.exactWidth)) {
    failures.push(`Width ${probe.width ?? "unknown"} does not match exactWidth ${spec.exactWidth}.`);
  }
  if (spec.exactHeight && probe.height !== Number(spec.exactHeight)) {
    failures.push(`Height ${probe.height ?? "unknown"} does not match exactHeight ${spec.exactHeight}.`);
  }
  if (spec.minWidth && (!probe.width || probe.width < Number(spec.minWidth))) {
    failures.push(`Width ${probe.width ?? "unknown"} is below minWidth ${spec.minWidth}.`);
  }
  if (spec.minHeight && (!probe.height || probe.height < Number(spec.minHeight))) {
    failures.push(`Height ${probe.height ?? "unknown"} is below minHeight ${spec.minHeight}.`);
  }
  if (spec.maxWidth && probe.width && probe.width > Number(spec.maxWidth)) {
    failures.push(`Width ${probe.width} exceeds maxWidth ${spec.maxWidth}.`);
  }
  if (spec.maxHeight && probe.height && probe.height > Number(spec.maxHeight)) {
    failures.push(`Height ${probe.height} exceeds maxHeight ${spec.maxHeight}.`);
  }
  if (spec.aspectRatio) {
    const targetRatio = parseAspectRatioSpec(spec.aspectRatio);
    const tolerance = Number.isFinite(Number(spec.aspectTolerance)) ? Number(spec.aspectTolerance) : 0.03;
    if (targetRatio) {
      if (!probe.aspectRatio) {
        failures.push(`Cannot verify aspectRatio ${spec.aspectRatio} (image dimensions unreadable).`);
      } else if (Math.abs(probe.aspectRatio - targetRatio) > tolerance) {
        failures.push(
          `Aspect ratio ${probe.width}x${probe.height} (${probe.aspectRatio}) differs from required ${spec.aspectRatio} (${targetRatio.toFixed(4)} ± ${tolerance}).`
        );
      }
    }
  }
  if (Array.isArray(spec.allowedMimes) && spec.allowedMimes.length > 0) {
    const allowed = spec.allowedMimes.map((m) => String(m).toLowerCase());
    if (!allowed.includes(String(probe.mime || "").toLowerCase())) {
      failures.push(`MIME ${probe.mime} not in allowedMimes [${allowed.join(", ")}].`);
    }
  }

  return { ok: failures.length === 0, failures };
}
