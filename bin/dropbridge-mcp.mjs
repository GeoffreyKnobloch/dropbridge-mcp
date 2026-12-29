#!/usr/bin/env node
// ============================================================================
// DropBridge MCP — CLI & Stdio MCP Server Entrypoint
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../src/config.mjs";
import { createStdioMcpServer, logStderr } from "../src/mcp-transport.mjs";
import { createDropBridgeTools } from "../src/tools.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgPath = path.resolve(__dirname, "..", "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));

const HELP_TEXT = `DropBridge MCP by Neant TV — v${pkg.version} (https://neant.tv)
Zero-dependency, sandbox-jailed MCP server for reliable browser file uploads over official Chrome DevTools Protocol (CDP).

USAGE:
  dropbridge-mcp --roots <dir1[,dir2]> [options]

OPTIONS:
  --roots <dirs>            Allowlisted local asset directories (env: DROPBRIDGE_ALLOWED_ROOTS)
  --extensions <exts>       Allowed file extensions (env: DROPBRIDGE_ALLOWED_EXTS)
  --origins <origins>       Optional destination origin allowlist, e.g. "*.gamejolt.com,my.gamepix.com" (env: DROPBRIDGE_ALLOWED_ORIGINS)
  --cdp-url <url>           Chrome CDP URL (default: http://127.0.0.1:9222, env: DROPBRIDGE_CDP_URL)
  --active-port-file <path> Explicit Chrome DevToolsActivePort path (env: DROPBRIDGE_ACTIVE_PORT_FILE)
  --no-auto-discover        Disable DevToolsActivePort auto-discovery
  --max-mb <number>         Max single file upload size in MiB (default: 100)
  --audit-log <file>        Append-only JSONL upload audit log path (env: DROPBRIDGE_AUDIT_LOG)
  --config <file.json>      Optional JSON config file (env: DROPBRIDGE_CONFIG)
  -v, --version             Print version
  -h, --help                Show help

CHROME SETUP (choose one):
  1. Chrome 144+ (recommended, keeps signed-in sessions):
     Open chrome://inspect/#remote-debugging and enable remote debugging.
  2. Any Chromium browser:
     Launch with --remote-debugging-port=9222
`;

const config = loadConfig({ argv: process.argv.slice(2), env: process.env, cwd: process.cwd() });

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
    "DropBridge MCP by Neant TV provides sandbox-jailed local asset verification and browser file upload over official Chrome DevTools Protocol (CDP). Always call dropbridge_status first to verify open Chrome tabs and allowed asset roots, use dropbridge_inspect_page to locate file inputs or upload triggers, and verify dimensions with spec guards when portals require exact aspect ratios.",
  tools
});

server.start();
