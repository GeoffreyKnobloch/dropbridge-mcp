import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../src/config.mjs";
import {
  detectMagicMime,
  isMimeCompatibleWithExtension,
  parseAspectRatioSpec,
  probeMediaFile,
  validateAssetSpec
} from "../src/media-probe.mjs";
import {
  DropBridgeSecurityError,
  appendAuditRecord,
  computeFileSha256,
  isOriginAllowed,
  resolveAllowlistedAsset
} from "../src/security.mjs";

function makeMinimalPng(width, height) {
  const buf = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8; // bit depth
  buf[25] = 6; // RGBA
  return buf;
}

function makeMinimalJpeg(width, height) {
  // SOI + APP0 (minimal) + SOF0 with dimensions + EOI
  const sof0 = Buffer.from([
    0xff, 0xc0, 0x00, 0x11, 0x08,
    (height >> 8) & 0xff, height & 0xff,
    (width >> 8) & 0xff, width & 0xff,
    0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01
  ]);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), sof0, Buffer.from([0xff, 0xd9])]);
}

function makeMinimalGif(width, height) {
  const buf = Buffer.alloc(14);
  buf.write("GIF89a", 0, "ascii");
  buf.writeUInt16LE(width, 6);
  buf.writeUInt16LE(height, 8);
  return buf;
}

function makeMinimalWebpVp8x(width, height) {
  const buf = Buffer.alloc(30);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8X", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  buf.writeUIntLE(width - 1, 24, 3);
  buf.writeUIntLE(height - 1, 27, 3);
  return buf;
}

test("media-probe parses PNG, JPEG, WebP, GIF, SVG dimensions and detects spoofed headers", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dropbridge-probe-"));
  try {
    const pngPath = path.join(tmp, "icon-256.png");
    const jpgPath = path.join(tmp, "cover-1360x850.jpg");
    const webpPath = path.join(tmp, "hero-1920x1080.webp");
    const gifPath = path.join(tmp, "anim-640x360.gif");
    const svgPath = path.join(tmp, "logo.svg");
    const spoofPath = path.join(tmp, "fake.jpg");

    fs.writeFileSync(pngPath, makeMinimalPng(256, 256));
    fs.writeFileSync(jpgPath, makeMinimalJpeg(1360, 850));
    fs.writeFileSync(webpPath, makeMinimalWebpVp8x(1920, 1080));
    fs.writeFileSync(gifPath, makeMinimalGif(640, 360));
    fs.writeFileSync(svgPath, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"></svg>');
    fs.writeFileSync(spoofPath, "<html>not actually a jpeg</html>");

    const png = probeMediaFile(pngPath);
    assert.equal(png.detectedMime, "image/png");
    assert.equal(png.width, 256);
    assert.equal(png.height, 256);
    assert.equal(png.aspectRatio, 1);

    const jpg = probeMediaFile(jpgPath);
    assert.equal(jpg.detectedMime, "image/jpeg");
    assert.equal(jpg.width, 1360);
    assert.equal(jpg.height, 850);
    assert.equal(jpg.aspectRatio, 1.6);

    const webp = probeMediaFile(webpPath);
    assert.equal(webp.detectedMime, "image/webp");
    assert.equal(webp.width, 1920);
    assert.equal(webp.height, 1080);

    const gif = probeMediaFile(gifPath);
    assert.equal(gif.detectedMime, "image/gif");
    assert.equal(gif.width, 640);
    assert.equal(gif.height, 360);

    const svg = probeMediaFile(svgPath);
    assert.equal(svg.detectedMime, "image/svg+xml");
    assert.equal(svg.width, 512);
    assert.equal(svg.height, 512);

    const spoof = probeMediaFile(spoofPath);
    assert.equal(spoof.detectedMime, null);
    assert.equal(isMimeCompatibleWithExtension(".jpg", spoof.detectedMime), false);
    assert.equal(detectMagicMime(Buffer.from("%PDF-1.7\n")), "application/pdf");
    assert.equal(parseAspectRatioSpec("16:9")?.toFixed(4), "1.7778");
    assert.equal(parseAspectRatioSpec("4:1"), 4);

    assert.equal(validateAssetSpec(jpg, { exactWidth: 1360, exactHeight: 850, aspectRatio: "16:10" }).ok, true);
    const badSpec = validateAssetSpec(jpg, { exactWidth: 1920, aspectRatio: "16:9" });
    assert.equal(badSpec.ok, false);
    assert.equal(badSpec.failures.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("security jail blocks traversal, out-of-root files, UNC paths, disallowed extensions, and magic-byte spoofing", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "dropbridge-sec-"));
  const allowedDir = path.join(base, "allowed-assets");
  const secretDir = path.join(base, "secrets");
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(secretDir, { recursive: true });

  try {
    const validPng = path.join(allowedDir, "cover.png");
    const spoofJpg = path.join(allowedDir, "spoof.jpg");
    const envFile = path.join(allowedDir, ".env");
    const secretPng = path.join(secretDir, "private.png");

    fs.writeFileSync(validPng, makeMinimalPng(1280, 720));
    fs.writeFileSync(spoofJpg, "plain text pretending to be jpeg");
    fs.writeFileSync(envFile, "API_KEY=secret");
    fs.writeFileSync(secretPng, makeMinimalPng(100, 100));

    const auditLogPath = path.join(base, "audit.jsonl");
    const cfg = loadConfig({
      argv: ["--roots", allowedDir, "--audit-log", auditLogPath],
      env: {}
    });

    // 1. Valid relative & absolute paths resolve cleanly
    const okRel = resolveAllowlistedAsset("cover.png", cfg, { exactWidth: 1280, exactHeight: 720 });
    assert.equal(okRel.relativePath, "cover.png");
    assert.equal(okRel.probe.width, 1280);

    const okAbs = resolveAllowlistedAsset(validPng, cfg);
    assert.equal(okAbs.fileName, "cover.png");

    // 2. Traversal outside allowed root fails
    assert.throws(
      () => resolveAllowlistedAsset("../secrets/private.png", cfg),
      (err) => err instanceof DropBridgeSecurityError && err.code === "OUTSIDE_ALLOWED_ROOTS"
    );

    // 3. Direct absolute path outside root fails
    assert.throws(
      () => resolveAllowlistedAsset(secretPng, cfg),
      (err) => err instanceof DropBridgeSecurityError && err.code === "OUTSIDE_ALLOWED_ROOTS"
    );

    // 4. UNC / network path fails
    assert.throws(
      () => resolveAllowlistedAsset("\\\\evil-host\\share\\cover.png", cfg),
      (err) => err instanceof DropBridgeSecurityError && err.code === "INVALID_PATH"
    );

    // 5. Disallowed extension (.env) fails
    assert.throws(
      () => resolveAllowlistedAsset(".env", cfg),
      (err) => err instanceof DropBridgeSecurityError && err.code === "EXTENSION_NOT_ALLOWED"
    );

    // 6. Spoofed magic bytes fail
    assert.throws(
      () => resolveAllowlistedAsset("spoof.jpg", cfg),
      (err) => err instanceof DropBridgeSecurityError && err.code === "MAGIC_BYTES_MISMATCH"
    );

    // 7. Spec mismatch fails before upload
    assert.throws(
      () => resolveAllowlistedAsset("cover.png", cfg, { exactWidth: 2000, exactHeight: 500 }),
      (err) => err instanceof DropBridgeSecurityError && err.code === "SPEC_MISMATCH"
    );

    // 8. Symlink/junction escaping allowed root fails (test when OS permits creating symlink/junction)
    const escapeLinkDir = path.join(allowedDir, "escape-link");
    let linkCreated = false;
    try {
      fs.symlinkSync(secretDir, escapeLinkDir, "junction");
      linkCreated = true;
    } catch { /* ignore if OS disallows */ }
    if (linkCreated) {
      assert.throws(
        () => resolveAllowlistedAsset(path.join(escapeLinkDir, "private.png"), cfg),
        (err) => err instanceof DropBridgeSecurityError && err.code === "OUTSIDE_ALLOWED_ROOTS"
      );
    }

    // 9. Origin allowlist rules (exact, wildcard subdomain, deny)
    assert.equal(isOriginAllowed("https://gamejolt.com/dashboard/1", ["*.gamejolt.com"]).allowed, true);
    assert.equal(isOriginAllowed("https://dev.gx.games/details", ["*.gx.games"]).allowed, true);
    assert.equal(isOriginAllowed("https://evil.example/upload", ["*.gamejolt.com", "my.gamepix.com"]).allowed, false);
    assert.equal(isOriginAllowed("https://anything.example/", []).allowed, true);

    // 10. SHA-256 & append-only JSONL audit log
    const sha = computeFileSha256(validPng);
    assert.match(sha, /^[a-f0-9]{64}$/);
    appendAuditRecord(cfg, { tool: "test", status: "UPLOADED", sha256: sha });
    const lines = fs.readFileSync(auditLogPath, "utf8").trim().split("\n");
    assert.equal(lines.length, 1);
    assert.equal(JSON.parse(lines[0]).sha256, sha);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
