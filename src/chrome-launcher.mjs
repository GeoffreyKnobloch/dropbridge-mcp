// ============================================================================
// DropBridge MCP by Neant TV — Zero-Prompt Dedicated Chrome Launcher
//   Launches an isolated, persistent Chromium/Chrome publishing profile with
//   Chrome's official `--remote-debugging-port=<port> --user-data-dir=<dir>`.
//   Eliminates repeated Chrome 144+ "Allow remote debugging?" dialogs while
//   keeping your personal browser profile completely untouched and isolated.
// ============================================================================
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_DEBUG_PORT = 9222;

export function getDefaultProfileDir(platform = process.platform, env = process.env) {
  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(localAppData, "DropBridge", "chrome-profile");
  }
  if (platform === "darwin") {
    return path.join(os.homedir(), "Library", "Application Support", "DropBridge", "chrome-profile");
  }
  const configHome = env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  return path.join(configHome, "dropbridge", "chrome-profile");
}

export function getChromeBinaryCandidates(platform = process.platform, env = process.env) {
  if (platform === "win32") {
    const pf = env.PROGRAMFILES || "C:\\Program Files";
    const pf86 = env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)";
    const local = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return [
      path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
      path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
      path.join(local, "Google", "Chrome", "Application", "chrome.exe"),
      path.join(pf, "Google", "Chrome Beta", "Application", "chrome.exe"),
      path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
      path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
      path.join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
      path.join(local, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
    ];
  }
  if (platform === "darwin") {
    return [
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
      "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
      "/Applications/Chromium.app/Contents/MacOS/Chromium"
    ];
  }
  return [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/brave-browser",
    "/usr/bin/microsoft-edge"
  ];
}

export function findChromeExecutable({ explicitPath = "", platform = process.platform, env = process.env } = {}) {
  const custom = String(explicitPath || env.DROPBRIDGE_CHROME_PATH || "").trim();
  if (custom) {
    if (!fs.existsSync(custom)) {
      throw new Error(`Configured Chrome executable not found: ${custom}`);
    }
    return custom;
  }
  for (const candidate of getChromeBinaryCandidates(platform, env)) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function buildLaunchChromeArgs({
  port = DEFAULT_DEBUG_PORT,
  profileDir = getDefaultProfileDir(),
  initialUrl = ""
} = {}) {
  const safePort = Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) <= 65535
    ? Number(port)
    : DEFAULT_DEBUG_PORT;
  const args = [
    `--remote-debugging-port=${safePort}`,
    `--user-data-dir=${path.resolve(profileDir)}`,
    "--no-first-run",
    "--no-default-browser-check"
  ];
  if (initialUrl && /^https?:\/\//i.test(initialUrl)) {
    args.push(initialUrl);
  }
  return args;
}

async function probeCdpHttp(port) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1200);
  try {
    const res = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: controller.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function launchPublishingChrome({
  port = DEFAULT_DEBUG_PORT,
  profileDir = getDefaultProfileDir(),
  chromePath = "",
  initialUrl = "",
  waitReadyMs = 8000
} = {}) {
  const existing = await probeCdpHttp(port);
  if (existing) {
    return {
      alreadyRunning: true,
      port,
      httpUrl: `http://127.0.0.1:${port}`,
      browser: existing.Browser || "Chrome",
      profileDir: path.resolve(profileDir)
    };
  }

  const exe = findChromeExecutable({ explicitPath: chromePath });
  if (!exe) {
    throw new Error(
      "Could not auto-detect Chrome/Edge/Brave on this system. Pass --chrome-path <path-to-chrome> or set DROPBRIDGE_CHROME_PATH."
    );
  }

  const resolvedProfile = path.resolve(profileDir);
  fs.mkdirSync(resolvedProfile, { recursive: true });
  const args = buildLaunchChromeArgs({ port, profileDir: resolvedProfile, initialUrl });

  const child = spawn(exe, args, {
    detached: true,
    stdio: "ignore",
    windowsHide: false
  });
  child.unref();

  const deadline = Date.now() + Math.max(1500, Number(waitReadyMs) || 8000);
  let version = null;
  while (Date.now() < deadline) {
    version = await probeCdpHttp(port);
    if (version) break;
    await new Promise((r) => setTimeout(r, 300));
  }

  return {
    alreadyRunning: false,
    launched: true,
    ready: Boolean(version),
    pid: child.pid,
    executable: exe,
    port,
    httpUrl: `http://127.0.0.1:${port}`,
    browser: version?.Browser || path.basename(exe),
    profileDir: resolvedProfile
  };
}

