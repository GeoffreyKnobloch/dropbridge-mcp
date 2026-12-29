#!/usr/bin/env node
// ============================================================================
// DropBridge MCP by Neant TV — CLI & Stdio MCP Server Entrypoint
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_DEBUG_PORT, getDefaultProfileDir, launchPublishingChrome } from "../src/chrome-launcher.mjs";
import { loadConfig } from "../src/config.mjs";
import { createStdioMcpServer, logStderr } from "../src/mcp-transport.mjs";
import { createDropBridgeTools } from "../src/tools.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgPath = path.resolve(__dirname, "..", "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));

const HELP_TEXT = `DropBridge MCP by Neant TV — v${pkg.version} (https://neant.tv)
Zero-dependency, sandbox-jailed MCP server for reliable browser file uploads, native file-chooser interception, and HTML5 drag-and-drop over official Chrome DevTools Protocol (CDP).

USAGE:
  dropbridge-mcp --roots <dir1[,dir2]> [options]
  dropbridge-mcp --launch-chrome [--port 9222] [--profile-dir <dir>] [--url <https://...>]

MCP SERVER OPTIONS:
  --roots <dirs>            Allowlisted local asset directories (env: DROPBRIDGE_ALLOWED_ROOTS)
  --extensions <exts>       Allowed file extensions (env: DROPBRIDGE_ALLOWED_EXTS)
  --origins <origins>       Optional destination origin allowlist, e.g. "*.gamejolt.com,my.gamepix.com" (env: DROPBRIDGE_ALLOWED_ORIGINS)
  --cdp-url <url>           Chrome CDP URL (default: http://127.0.0.1:9222, env: DROPBRIDGE_CDP_URL)
  --active-port-file <path> Explicit Chrome DevToolsActivePort path (env: DROPBRIDGE_ACTIVE_PORT_FILE)
  --no-auto-discover        Disable DevToolsActivePort auto-discovery
  --max-mb <number>         Max single file upload size in MiB (default: 100)
  --audit-log <file>        Append-only JSONL upload audit log path (env: DROPBRIDGE_AUDIT_LOG)
  --config <file.json>      Optional JSON config file (env: DROPBRIDGE_CONFIG)

ZERO-PROMPT CHROME LAUNCHER:
  --launch-chrome           Launch an isolated DropBridge Publishing Chrome profile with --remote-debugging-port (ZERO permission popups ever, keeps personal Chrome separate)
  --port <number>           Remote debugging port for --launch-chrome (default: ${DEFAULT_DEBUG_PORT})
  --profile-dir <dir>       Custom Chrome profile folder (default: ${getDefaultProfileDir()})
  --chrome-path <exe>       Explicit Chrome/Edge/Brave binary path (env: DROPBRIDGE_CHROME_PATH)
  --url <https://...>       Optional starting URL to open in publishing Chrome

  -v, --version             Print version
  -h, --help                Show help

CHROME SETUP (choose one):
  1. Zero-prompt dedicated publishing profile (recommended for heavy workflows):
     npx -y dropbridge-mcp --launch-chrome
  2. Existing signed-in Chrome 144+ (1 Allow click per session with 25s keepalive):
     Open chrome://inspect/#remote-debugging and enable remote debugging.
`;

const rawArgv = process.argv.slice(2);

if (rawArgv.includes("--launch-chrome")) {
  let port = DEFAULT_DEBUG_PORT;
  let profileDir = getDefaultProfileDir();
  let chromePath = "";
  let initialUrl = "";
  for (let i = 0; i < rawArgv.length; i += 1) {
    const a = rawArgv[i];
    if (a === "--port" && rawArgv[i + 1]) port = Number(rawArgv[++i]) || DEFAULT_DEBUG_PORT;
    else if (a === "--profile-dir" && rawArgv[i + 1]) profileDir = rawArgv[++i];
    else if (a === "--chrome-path" && rawArgv[i + 1]) chromePath = rawArgv[++i];
    else if (a === "--url" && rawArgv[i + 1]) initialUrl = rawArgv[++i];
  }
  launchPublishingChrome({ port, profileDir, chromePath, initialUrl })
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      process.exit(0);
    })
    .catch((err) => {
      process.stderr.write(`Failed to launch publishing Chrome: ${err?.message || String(err)}\n`);
      process.exit(1);
    });
} else {
  const config = loadConfig({ argv: rawArgv, env: process.env, cwd: process.cwd() });

  if (config.help) {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
  }
  if (config.version) {
    process.stdout.write(`${pkg.version}\n`);
    process.exit(0);
  }

  if (!config.allowedRoots.length) {
    logStderr(
      "dropbridge-mcp",
      "WARNING: No valid DROPBRIDGE_ALLOWED_ROOTS configured. Upload tools will deny all paths until --roots or DROPBRIDGE_ALLOWED_ROOTS points to an existing directory."
    );
  }

  const tools = createDropBridgeTools(config);
  const server = createStdioMcpServer({
    name: "dropbridge-mcp",
    version: pkg.version,
    instructions:
      "DropBridge MCP by Neant TV provides sandbox-jailed local asset verification and browser file upload over official Chrome DevTools Protocol (CDP). Works cleanly alongside Chrome DevTools MCP & Playwright. Always call dropbridge_status first to verify open Chrome tabs and allowed asset roots, use dropbridge_inspect_page to locate file inputs or upload triggers, and verify dimensions with spec guards when portals require exact aspect ratios.",
    tools
  });

  server.start();
}
