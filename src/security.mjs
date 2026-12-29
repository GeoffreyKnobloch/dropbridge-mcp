// ============================================================================
// DropBridge MCP — Security Policy, Canonical Realpath Jail & Audit Trail
//   Hard-enforces:
//   1. Explicit non-empty allowlisted root directory jail (realpath + symlink safe)
//   2. Extension allowlist + binary magic-byte verification (anti-spoofing)
//   3. Max file size cap
//   4. Optional destination origin allowlist (wildcard subdomain support)
//   5. Append-only JSONL audit trail with SHA-256 checksums
// ============================================================================
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { normalizePathForCompare } from "./config.mjs";
import { isMimeCompatibleWithExtension, probeMediaFile, validateAssetSpec } from "./media-probe.mjs";

export class DropBridgeSecurityError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = "DropBridgeSecurityError";
    this.code = code;
    this.details = details;
  }
}

export function isPathInsideRoot(candidateRealPath, rootRealPath) {
  const normCandidate = normalizePathForCompare(candidateRealPath);
  const normRoot = normalizePathForCompare(rootRealPath);
  const rel = path.relative(normRoot, normCandidate);
  if (!rel) return true;
  if (rel.startsWith("..") || path.isAbsolute(rel)) return false;
  return true;
}

export function resolveAllowlistedAsset(rawInputPath, config, spec = null) {
  if (!config.allowedRoots || config.allowedRoots.length === 0) {
    throw new DropBridgeSecurityError(
      "NO_ALLOWED_ROOTS",
      "No allowed asset roots are configured. Set DROPBRIDGE_ALLOWED_ROOTS or pass --roots <dir>."
    );
  }

  const input = String(rawInputPath || "").trim();
  if (!input) {
    throw new DropBridgeSecurityError("EMPTY_PATH", "Asset path is required.");
  }

  // Reject UNC network paths and null bytes immediately
  if (input.includes("\0") || /^\\\\|^\/\//.test(input)) {
    throw new DropBridgeSecurityError("INVALID_PATH", `Network/UNC or malformed paths are forbidden: ${input}`);
  }

  // If relative path is provided, try resolving against each configured root in order
  let candidatePath = null;
  if (path.isAbsolute(input)) {
    candidatePath = path.resolve(input);
  } else {
    for (const root of config.allowedRoots) {
      const attempt = path.resolve(root, input);
      if (fs.existsSync(attempt)) {
        candidatePath = attempt;
        break;
      }
    }
    if (!candidatePath) {
      // Fallback to first root so error message stays clean and deterministic
      candidatePath = path.resolve(config.allowedRoots[0], input);
    }
  }

  if (!fs.existsSync(candidatePath)) {
    throw new DropBridgeSecurityError("FILE_NOT_FOUND", `Asset file not found: ${candidatePath}`);
  }

  // Resolve symlinks/junctions to real canonical path before boundary verification
  const canonicalPath = fs.realpathSync(candidatePath);
  const stat = fs.statSync(canonicalPath);
  if (!stat.isFile()) {
    throw new DropBridgeSecurityError("NOT_A_FILE", `Target path is not a regular file: ${canonicalPath}`);
  }

  const matchedRoot = config.allowedRoots.find((root) => isPathInsideRoot(canonicalPath, root));
  if (!matchedRoot) {
    throw new DropBridgeSecurityError(
      "OUTSIDE_ALLOWED_ROOTS",
      `Access denied: "${canonicalPath}" is outside DropBridge allowed roots.`,
      { allowedRoots: config.allowedRoots }
    );
  }

  const ext = path.extname(canonicalPath).toLowerCase();
  if (!config.allowedExtensions.has(ext)) {
    throw new DropBridgeSecurityError(
      "EXTENSION_NOT_ALLOWED",
      `File extension "${ext || "(none)"}" is not allowed. Allowed: ${Array.from(config.allowedExtensions).join(", ")}`
    );
  }

  if (stat.size <= 0) {
    throw new DropBridgeSecurityError("EMPTY_FILE", `Asset file is empty (0 bytes): ${canonicalPath}`);
  }
  if (stat.size > config.maxFileBytes) {
    throw new DropBridgeSecurityError(
      "FILE_TOO_LARGE",
      `Asset "${path.basename(canonicalPath)}" (${stat.size} bytes) exceeds limit (${config.maxFileBytes} bytes).`
    );
  }

  const probe = probeMediaFile(canonicalPath);
  if (config.verifyMagicBytes && !isMimeCompatibleWithExtension(ext, probe.detectedMime)) {
    throw new DropBridgeSecurityError(
      "MAGIC_BYTES_MISMATCH",
      `Binary signature mismatch for "${path.basename(canonicalPath)}": extension "${ext}" expects "${probe.expectedMime}" but file header detected "${probe.detectedMime || "unknown"}".`
    );
  }

  if (spec) {
    const specCheck = validateAssetSpec(probe, spec);
    if (!specCheck.ok) {
      throw new DropBridgeSecurityError(
        "SPEC_MISMATCH",
        `Asset "${path.basename(canonicalPath)}" failed upload spec validation: ${specCheck.failures.join(" ")}`,
        { probe, failures: specCheck.failures }
      );
    }
  }

  return {
    canonicalPath,
    matchedRoot,
    relativePath: path.relative(matchedRoot, canonicalPath).replace(/\\/g, "/"),
    fileName: path.basename(canonicalPath),
    probe
  };
}

export function isOriginAllowed(pageUrl, allowedOrigins = []) {
  if (!allowedOrigins || allowedOrigins.length === 0) {
    return { allowed: true, origin: extractOrigin(pageUrl) };
  }

  let parsed;
  try {
    parsed = new URL(String(pageUrl || ""));
  } catch {
    return { allowed: false, origin: "", reason: `Invalid target page URL: ${pageUrl}` };
  }

  const origin = parsed.origin.toLowerCase();
  const host = parsed.hostname.toLowerCase();

  for (const ruleRaw of allowedOrigins) {
    const rule = String(ruleRaw || "").trim().toLowerCase();
    if (!rule) continue;
    if (rule === "*" || rule === origin || rule === host) {
      return { allowed: true, origin };
    }
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(1); // ".example.com"
      const bare = rule.slice(2);   // "example.com"
      if (host === bare || host.endsWith(suffix)) {
        return { allowed: true, origin };
      }
    }
  }

  return {
    allowed: false,
    origin,
    reason: `Destination origin "${origin}" is not in DROPBRIDGE_ALLOWED_ORIGINS [${allowedOrigins.join(", ")}].`
  };
}

export function extractOrigin(urlStr) {
  try {
    return new URL(String(urlStr || "")).origin;
  } catch {
    return "";
  }
}

export function computeFileSha256(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const chunk = Buffer.allocUnsafe(65536);
    while (true) {
      const bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (bytesRead <= 0) break;
      hash.update(chunk.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

export function appendAuditRecord(config, record) {
  if (!config?.auditLogPath) return;
  try {
    const abs = path.resolve(config.auditLogPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const entry = {
      ts: new Date().toISOString(),
      ...record
    };
    fs.appendFileSync(abs, `${JSON.stringify(entry)}\n`, "utf8");
  } catch {
    // Audit write error must never corrupt protocol stdout
  }
}
