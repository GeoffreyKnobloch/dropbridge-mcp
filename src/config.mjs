// ============================================================================
// DropBridge MCP — Configuration Loader
//   Pure config-driven architecture (CLI flags > env vars > JSON config file).
//   Zero brand or workspace hardcoding so anyone can deploy & commercialize.
// ============================================================================
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_ALLOWED_EXTENSIONS = Object.freeze([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".svg",
  ".avif",
  ".ico",
  ".mp4",
  ".webm",
  ".mov",
  ".pdf",
  ".zip",
  ".aab",
  ".apk"
]);

export const DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024; // 100 MiB
export const DEFAULT_DRAG_DROP_MAX_BYTES = 25 * 1024 * 1024; // 25 MiB (in-memory DataTransfer safety cap)
export const DEFAULT_CDP_URL = "http://127.0.0.1:9222";

function splitList(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item || "").trim()).filter(Boolean);
  }
  const str = String(raw).trim();
  if (!str) return [];
  // Support path.delimiter (`;` on Windows, `:` on POSIX) AND commas, while
  // preserving Windows drive letters like `C:\...` when splitting on `:`.
  if (process.platform === "win32") {
    return str.split(/[;,]+/).map((s) => s.trim()).filter(Boolean);
  }
  return str.split(/[,:;\n]+/).map((s) => s.trim()).filter(Boolean);
}

function normalizeExtension(ext) {
  const clean = String(ext || "").trim().toLowerCase();
  if (!clean) return "";
  return clean.startsWith(".") ? clean : `.${clean}`;
}

export function normalizePathForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function resolveRealRoot(dirPath) {
  const resolved = path.resolve(String(dirPath || "").trim());
  if (!fs.existsSync(resolved)) {
    return null;
  }
  const real = fs.realpathSync(resolved);
  const stat = fs.statSync(real);
  if (!stat.isDirectory()) {
    return null;
  }
  return real;
}

export function parseCliArgs(argv = []) {
  const parsed = {
    roots: [],
    extensions: [],
    origins: [],
    cdpUrl: "",
    activePortFile: "",
    autoDiscoverActivePort: true,
    maxFileBytes: 0,
    auditLogPath: "",
    configPath: "",
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => (i + 1 < argv.length ? argv[++i] : "");
    if (arg === "--help" || arg === "-h") {
      parsed.help = true;
    } else if (arg === "--version" || arg === "-v") {
      parsed.version = true;
    } else if (arg === "--root" || arg === "--roots") {
      parsed.roots.push(...splitList(next()));
    } else if (arg.startsWith("--roots=")) {
      parsed.roots.push(...splitList(arg.slice("--roots=".length)));
    } else if (arg.startsWith("--root=")) {
      parsed.roots.push(...splitList(arg.slice("--root=".length)));
    } else if (arg === "--ext" || arg === "--extensions") {
      parsed.extensions.push(...splitList(next()));
    } else if (arg.startsWith("--extensions=")) {
      parsed.extensions.push(...splitList(arg.slice("--extensions=".length)));
    } else if (arg === "--origins" || arg === "--allowed-origins") {
      parsed.origins.push(...splitList(next()));
    } else if (arg.startsWith("--origins=")) {
      parsed.origins.push(...splitList(arg.slice("--origins=".length)));
    } else if (arg === "--cdp-url") {
      parsed.cdpUrl = String(next()).trim();
    } else if (arg.startsWith("--cdp-url=")) {
      parsed.cdpUrl = arg.slice("--cdp-url=".length).trim();
    } else if (arg === "--active-port-file") {
      parsed.activePortFile = String(next()).trim();
    } else if (arg === "--no-auto-discover") {
      parsed.autoDiscoverActivePort = false;
    } else if (arg === "--max-mb") {
      const mb = Number(next());
      if (Number.isFinite(mb) && mb > 0) parsed.maxFileBytes = Math.round(mb * 1024 * 1024);
    } else if (arg === "--audit-log") {
      parsed.auditLogPath = String(next()).trim();
    } else if (arg === "--config") {
      parsed.configPath = String(next()).trim();
    }
  }
  return parsed;
}

export function getDefaultChromeActivePortCandidates(platform = process.platform, env = process.env) {
  const candidates = [];
  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    candidates.push(
      path.join(localAppData, "Google", "Chrome", "User Data", "DevToolsActivePort"),
      path.join(localAppData, "Google", "Chrome Beta", "User Data", "DevToolsActivePort"),
      path.join(localAppData, "Google", "Chrome SxS", "User Data", "DevToolsActivePort"),
      path.join(localAppData, "Microsoft", "Edge", "User Data", "DevToolsActivePort"),
      path.join(localAppData, "BraveSoftware", "Brave-Browser", "User Data", "DevToolsActivePort")
    );
  } else if (platform === "darwin") {
    const appSupport = path.join(os.homedir(), "Library", "Application Support");
    candidates.push(
      path.join(appSupport, "Google", "Chrome", "DevToolsActivePort"),
      path.join(appSupport, "Google", "Chrome Canary", "DevToolsActivePort"),
      path.join(appSupport, "Microsoft Edge", "DevToolsActivePort"),
      path.join(appSupport, "BraveSoftware", "Brave-Browser", "DevToolsActivePort")
    );
  } else {
    const configHome = env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
    candidates.push(
      path.join(configHome, "google-chrome", "DevToolsActivePort"),
      path.join(configHome, "chromium", "DevToolsActivePort"),
      path.join(configHome, "microsoft-edge", "DevToolsActivePort"),
      path.join(configHome, "BraveSoftware", "Brave-Browser", "DevToolsActivePort")
    );
  }
  return candidates;
}

export function loadConfig({ argv = [], env = process.env, cwd = process.cwd() } = {}) {
  const cli = parseCliArgs(argv);
  const configPath = cli.configPath || String(env.DROPBRIDGE_CONFIG || "").trim();
  let fileCfg = {};
  if (configPath) {
    const absCfg = path.resolve(cwd, configPath);
    if (!fs.existsSync(absCfg)) {
      throw new Error(`DropBridge config file not found: ${absCfg}`);
    }
    fileCfg = JSON.parse(fs.readFileSync(absCfg, "utf8"));
  }

  const rawRoots = [
    ...splitList(fileCfg.allowedRoots),
    ...splitList(env.DROPBRIDGE_ALLOWED_ROOTS),
    ...cli.roots
  ];

  // Deduplicate and canonicalize existing roots; track missing ones for clear diagnostics
  const seenRoots = new Set();
  const allowedRoots = [];
  const missingRoots = [];

  for (const raw of rawRoots) {
    const candidate = path.isAbsolute(raw) ? raw : path.resolve(cwd, raw);
    const real = resolveRealRoot(candidate);
    if (!real) {
      missingRoots.push(candidate);
      continue;
    }
    const key = normalizePathForCompare(real);
    if (!seenRoots.has(key)) {
      seenRoots.add(key);
      allowedRoots.push(real);
    }
  }

  const rawExtensions = cli.extensions.length
    ? cli.extensions
    : splitList(env.DROPBRIDGE_ALLOWED_EXTS).length
      ? splitList(env.DROPBRIDGE_ALLOWED_EXTS)
      : splitList(fileCfg.allowedExtensions).length
        ? splitList(fileCfg.allowedExtensions)
        : DEFAULT_ALLOWED_EXTENSIONS;

  const allowedExtensions = new Set(rawExtensions.map(normalizeExtension).filter(Boolean));

  const rawOrigins = [
    ...splitList(fileCfg.allowedOrigins),
    ...splitList(env.DROPBRIDGE_ALLOWED_ORIGINS),
    ...cli.origins
  ].map((o) => o.toLowerCase());

  const maxFileBytes =
    cli.maxFileBytes ||
    (Number(env.DROPBRIDGE_MAX_FILE_BYTES) > 0 ? Number(env.DROPBRIDGE_MAX_FILE_BYTES) : 0) ||
    (Number(fileCfg.maxFileBytes) > 0 ? Number(fileCfg.maxFileBytes) : 0) ||
    DEFAULT_MAX_FILE_BYTES;

  const dragDropMaxBytes =
    (Number(env.DROPBRIDGE_DRAG_DROP_MAX_BYTES) > 0 ? Number(env.DROPBRIDGE_DRAG_DROP_MAX_BYTES) : 0) ||
    (Number(fileCfg.dragDropMaxBytes) > 0 ? Number(fileCfg.dragDropMaxBytes) : 0) ||
    DEFAULT_DRAG_DROP_MAX_BYTES;

  const cdpUrl =
    cli.cdpUrl ||
    String(env.DROPBRIDGE_CDP_URL || "").trim() ||
    String(fileCfg.cdpUrl || "").trim() ||
    DEFAULT_CDP_URL;

  const activePortFile =
    cli.activePortFile ||
    String(env.DROPBRIDGE_ACTIVE_PORT_FILE || "").trim() ||
    String(fileCfg.activePortFile || "").trim() ||
    "";

  const autoDiscoverActivePort =
    cli.autoDiscoverActivePort &&
    String(env.DROPBRIDGE_AUTO_DISCOVER || "true").toLowerCase() !== "false" &&
    fileCfg.autoDiscoverActivePort !== false;

  const auditLogPath =
    cli.auditLogPath ||
    String(env.DROPBRIDGE_AUDIT_LOG || "").trim() ||
    String(fileCfg.auditLogPath || "").trim() ||
    "";

  const verifyMagicBytes =
    String(env.DROPBRIDGE_VERIFY_MAGIC_BYTES || "true").toLowerCase() !== "false" &&
    fileCfg.verifyMagicBytes !== false;

  return {
    allowedRoots,
    missingRoots,
    allowedExtensions,
    allowedOrigins: rawOrigins,
    maxFileBytes,
    dragDropMaxBytes,
    cdpUrl,
    activePortFile,
    autoDiscoverActivePort,
    auditLogPath,
    verifyMagicBytes,
    help: cli.help,
    version: cli.version
  };
}
