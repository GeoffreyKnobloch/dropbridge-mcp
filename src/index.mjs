// ============================================================================
// DropBridge MCP — Programmatic Entrypoint
// ============================================================================
export { loadConfig, parseCliArgs, DEFAULT_ALLOWED_EXTENSIONS, DEFAULT_MAX_FILE_BYTES } from "./config.mjs";
export {
  DropBridgeSecurityError,
  resolveAllowlistedAsset,
  isPathInsideRoot,
  isOriginAllowed,
  computeFileSha256,
  appendAuditRecord
} from "./security.mjs";
export {
  probeMediaFile,
  detectMagicMime,
  validateAssetSpec,
  parseAspectRatioSpec,
  isMimeCompatibleWithExtension
} from "./media-probe.mjs";
export { DropBridgeCdpClient, DropBridgeCdpError, CdpSocket, readDevToolsActivePort } from "./cdp-client.mjs";
export {
  DEFAULT_DEBUG_PORT,
  getDefaultProfileDir,
  getChromeBinaryCandidates,
  findChromeExecutable,
  buildLaunchChromeArgs,
  launchPublishingChrome
} from "./chrome-launcher.mjs";
export { createDropBridgeTools } from "./tools.mjs";
export { createStdioMcpServer } from "./mcp-transport.mjs";
