// ============================================================================
// DropBridge MCP — Tool Registry (8 Focused, Composable, Commercial-Grade Tools)
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import {
  DropBridgeCdpClient,
  DropBridgeCdpError,
  clickElementTrusted,
  resolveBackendNodeId,
  resolveElementObjectId
} from "./cdp-client.mjs";
import { probeMediaFile, validateAssetSpec } from "./media-probe.mjs";
import {
  DropBridgeSecurityError,
  appendAuditRecord,
  computeFileSha256,
  isOriginAllowed,
  resolveAllowlistedAsset
} from "./security.mjs";

const SPEC_SCHEMA = {
  type: "object",
  description: "Optional pre-flight asset validation rules checked BEFORE uploading.",
  properties: {
    exactWidth: { type: "integer", description: "Required exact pixel width (e.g., 1360)." },
    exactHeight: { type: "integer", description: "Required exact pixel height (e.g., 850)." },
    minWidth: { type: "integer", description: "Minimum pixel width." },
    minHeight: { type: "integer", description: "Minimum pixel height." },
    maxWidth: { type: "integer", description: "Maximum pixel width." },
    maxHeight: { type: "integer", description: "Maximum pixel height." },
    aspectRatio: { type: "string", description: "Target aspect ratio like '16:9', '4:1', '1:1', or '1.6'." },
    aspectTolerance: { type: "number", description: "Allowed ratio delta (default 0.03)." },
    maxBytes: { type: "integer", description: "Portal max byte limit (e.g., 1572864 for 1.5 MB)." },
    allowedMimes: {
      type: "array",
      items: { type: "string" },
      description: "Allowed MIME types, e.g. ['image/jpeg', 'image/png']."
    }
  }
};

function walkAllowedFiles(rootDir, config, { subfolder = "", maxDepth = 4, limit = 100, query = "" } = {}) {
  const startDir = subfolder ? path.resolve(rootDir, subfolder) : rootDir;
  if (!fs.existsSync(startDir)) return [];
  const startReal = fs.realpathSync(startDir);
  const normRoot = process.platform === "win32" ? rootDir.toLowerCase() : rootDir;
  const normStart = process.platform === "win32" ? startReal.toLowerCase() : startReal;
  const relCheck = path.relative(normRoot, normStart);
  if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
    throw new DropBridgeSecurityError("OUTSIDE_ALLOWED_ROOTS", `Subfolder "${subfolder}" escapes allowed root.`);
  }

  const q = String(query || "").trim().toLowerCase();
  const results = [];

  function walk(dir, depth) {
    if (results.length >= limit || depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (results.length >= limit) break;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === "node_modules" || ent.name === ".git") continue;
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (!config.allowedExtensions.has(ext)) continue;
        const rel = path.relative(rootDir, full).replace(/\\/g, "/");
        if (q && !rel.toLowerCase().includes(q)) continue;
        try {
          const probe = probeMediaFile(full);
          results.push({
            root: rootDir,
            relativePath: rel,
            absolutePath: full,
            fileName: ent.name,
            sizeBytes: probe.size,
            mime: probe.mime,
            width: probe.width,
            height: probe.height,
            aspectRatio: probe.aspectRatio
          });
        } catch {
          // Skip unreadable files
        }
      }
    }
  }

  walk(startReal, 0);
  return results;
}

function assertPageOriginAllowed(pageUrl, config, auditContext = {}) {
  const check = isOriginAllowed(pageUrl, config.allowedOrigins);
  if (!check.allowed) {
    appendAuditRecord(config, {
      ...auditContext,
      status: "DENIED_ORIGIN",
      pageUrl,
      reason: check.reason
    });
    throw new DropBridgeSecurityError("ORIGIN_NOT_ALLOWED", check.reason, { pageUrl });
  }
  return check.origin;
}

function normalizeFileList(args) {
  const list = [];
  if (args.filePath) list.push(args.filePath);
  if (Array.isArray(args.filePaths)) list.push(...args.filePaths);
  const cleaned = list.map((f) => String(f || "").trim()).filter(Boolean);
  if (cleaned.length === 0) {
    throw new DropBridgeSecurityError("EMPTY_FILES", "Provide filePath or a non-empty filePaths array.");
  }
  return cleaned;
}

export function createDropBridgeTools(config, { cdpClient = null } = {}) {
  const cdp = cdpClient || new DropBridgeCdpClient(config);

  return [
    {
      name: "dropbridge_status",
      title: "Inspect DropBridge Policy & Open Chrome Tabs",
      description:
        "Inspect DropBridge MCP security policy, allowlisted asset roots, and live Chrome remote-debugging tabs. Call this first to discover open tabs and confirm Chrome connectivity.",
      annotations: { title: "Inspect DropBridge Policy & Open Chrome Tabs", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      inputSchema: { type: "object", properties: {} },
      handler: async () => {
        const policy = {
          allowedRoots: config.allowedRoots,
          missingRoots: config.missingRoots,
          allowedExtensions: Array.from(config.allowedExtensions),
          allowedOrigins: config.allowedOrigins.length ? config.allowedOrigins : ["*(unrestricted)"],
          maxFileBytes: config.maxFileBytes,
          dragDropMaxBytes: config.dragDropMaxBytes,
          verifyMagicBytes: config.verifyMagicBytes,
          auditLogEnabled: Boolean(config.auditLogPath)
        };

        try {
          const { endpoint, pages } = await cdp.listPages();
          return {
            connected: true,
            browser: endpoint.browser || "Chrome",
            connectionMode: endpoint.mode,
            connectionSource: endpoint.source,
            policy,
            openTabs: pages.map((p) => ({
              targetId: p.targetId,
              title: p.title,
              url: p.url
            }))
          };
        } catch (err) {
          return {
            connected: false,
            error: err?.code || "CHROME_NOT_CONNECTED",
            message: err?.message || String(err),
            details: err?.details || null,
            policy
          };
        }
      }
    },

    {
      name: "dropbridge_list_assets",
      title: "List Allowlisted Local Media & Release Assets",
      description:
        "Browse uploadable files inside DropBridge's allowlisted roots with exact pixel dimensions, aspect ratio, file size, and verified magic-byte MIME type.",
      annotations: { title: "List Allowlisted Local Media & Release Assets", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      inputSchema: {
        type: "object",
        properties: {
          subfolder: { type: "string", description: "Optional subfolder relative to an allowed root (e.g. 'portal-packages/media')." },
          query: { type: "string", description: "Optional case-insensitive filename/path filter (e.g. 'gamepix' or '1920x1080')." },
          limit: { type: "integer", description: "Max files to return (default 50, max 200)." }
        }
      },
      handler: async (args) => {
        if (!config.allowedRoots.length) {
          throw new DropBridgeSecurityError(
            "NO_ALLOWED_ROOTS",
            "No allowed roots configured. Set DROPBRIDGE_ALLOWED_ROOTS or pass --roots <dir>."
          );
        }
        const limit = Math.min(200, Math.max(1, Number(args.limit) || 50));
        const assets = [];
        for (const root of config.allowedRoots) {
          const remaining = limit - assets.length;
          if (remaining <= 0) break;
          assets.push(
            ...walkAllowedFiles(root, config, {
              subfolder: args.subfolder || "",
              query: args.query || "",
              limit: remaining
            })
          );
        }
        return {
          allowedRoots: config.allowedRoots,
          count: assets.length,
          assets
        };
      }
    },

    {
      name: "dropbridge_verify_asset",
      title: "Verify Local Asset Dimensions, MIME & SHA-256",
      description:
        "Validate a local allowlisted asset against portal specs (exact/min/max pixel dimensions, aspect ratio, max byte size, MIME, magic bytes, and SHA-256) before uploading.",
      annotations: { title: "Verify Local Asset Dimensions, MIME & SHA-256", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      inputSchema: {
        type: "object",
        required: ["filePath"],
        properties: {
          filePath: { type: "string", description: "Absolute path inside an allowed root, or relative path from an allowed root." },
          spec: SPEC_SCHEMA
        }
      },
      handler: async (args) => {
        const asset = resolveAllowlistedAsset(args.filePath, config, null);
        const specResult = validateAssetSpec(asset.probe, args.spec || {});
        return {
          ok: specResult.ok,
          failures: specResult.failures,
          fileName: asset.fileName,
          canonicalPath: asset.canonicalPath,
          relativePath: asset.relativePath,
          sha256: computeFileSha256(asset.canonicalPath),
          probe: asset.probe
        };
      }
    },

    {
      name: "dropbridge_inspect_page",
      title: "Inspect Chrome Tab for File Inputs & Upload Buttons",
      description:
        "Scan a Chrome tab (including open Shadow DOM) for all <input type='file'> elements, custom upload buttons, dropzones, and Save/Publish actions so you know the exact selector to target.",
      annotations: { title: "Inspect Chrome Tab for File Inputs & Upload Buttons", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      inputSchema: {
        type: "object",
        properties: {
          targetId: { type: "string", description: "Exact Chrome tab targetId from dropbridge_status." },
          tabUrlMatch: { type: "string", description: "Substring matching the tab URL or title (e.g. 'gamepix.com' or 'gamejolt.com')." }
        }
      },
      handler: async (args) => {
        return cdp.withPageSession({ targetId: args.targetId, tabUrlMatch: args.tabUrlMatch }, async (session) => {
          const evalRes = await session.send("Runtime.evaluate", {
            returnByValue: true,
            expression: `(() => {
              function collectRoots(root, out = []) {
                out.push(root);
                const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
                let n = walker.nextNode();
                while (n) {
                  if (n.shadowRoot) collectRoots(n.shadowRoot, out);
                  n = walker.nextNode();
                }
                return out;
              }
              function bestSelector(el) {
                if (el.id) return '#' + CSS.escape(el.id);
                const name = el.getAttribute('name');
                if (name) return el.tagName.toLowerCase() + '[name="' + name.replace(/"/g, '\\\\"') + '"]';
                const testId = el.getAttribute('data-testid') || el.getAttribute('data-stats-id');
                if (testId) {
                  const attr = el.getAttribute('data-testid') ? 'data-testid' : 'data-stats-id';
                  return el.tagName.toLowerCase() + '[' + attr + '="' + testId.replace(/"/g, '\\\\"') + '"]';
                }
                const aria = el.getAttribute('aria-label');
                if (aria) return el.tagName.toLowerCase() + '[aria-label="' + aria.replace(/"/g, '\\\\"') + '"]';
                return el.tagName.toLowerCase() + (el.type ? '[type="' + el.type + '"]' : '');
              }
              const roots = collectRoots(document);
              const fileInputs = [];
              const uploadTriggers = [];
              const saveButtons = [];
              const uploadRegex = /(upload|choose|select file|cover|header|thumbnail|banner|icon|image|avatar|eyecatch|画像|アップロード|カバー|썸네일|업로드)/i;
              const saveRegex = /(save|publish|submit|confirm|apply|update|crop|done|公開|保存|저장|게시)/i;

              for (const r of roots) {
                for (const inp of r.querySelectorAll('input[type="file"]')) {
                  const rect = inp.getBoundingClientRect();
                  const parentText = (inp.closest('label, form, section, div')?.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 140);
                  fileInputs.push({
                    index: fileInputs.length,
                    selector: bestSelector(inp),
                    id: inp.id || null,
                    name: inp.name || null,
                    accept: inp.accept || null,
                    multiple: Boolean(inp.multiple),
                    disabled: Boolean(inp.disabled),
                    visible: rect.width > 0 && rect.height > 0,
                    nearbyText: parentText
                  });
                }
                for (const btn of r.querySelectorAll('button, a, label, [role="button"]')) {
                  const rect = btn.getBoundingClientRect();
                  if (rect.width <= 0 || rect.height <= 0) continue;
                  const text = (btn.innerText || btn.getAttribute('aria-label') || btn.getAttribute('title') || '').trim().replace(/\\s+/g, ' ').slice(0, 100);
                  if (!text) continue;
                  if (uploadRegex.test(text) && uploadTriggers.length < 30) {
                    uploadTriggers.push({ selector: bestSelector(btn), tag: btn.tagName.toLowerCase(), text });
                  }
                  if (saveRegex.test(text) && saveButtons.length < 20) {
                    saveButtons.push({ selector: bestSelector(btn), tag: btn.tagName.toLowerCase(), text, disabled: Boolean(btn.disabled) });
                  }
                }
              }
              return {
                url: location.href,
                title: document.title,
                fileInputCount: fileInputs.length,
                fileInputs,
                uploadTriggers,
                saveButtons
              };
            })()`
          });
          return {
            targetId: session.page.targetId,
            ...(evalRes?.result?.value || {})
          };
        });
      }
    },

    {
      name: "dropbridge_upload_input",
      title: "Upload Allowlisted Files into a Page File Input",
      description:
        "Attach one or more allowlisted local files directly to an existing <input type='file'> element via CDP DOM.setFileInputFiles (works on hidden inputs too). Call after dropbridge_status and dropbridge_inspect_page when the page exposes a real <input type='file'>; use dropbridge_click_and_upload when a button triggers an OS file picker with no exposed input, or dropbridge_drag_drop for JS-only DataTransfer dropzones. Enforces canonical realpath jailing (DROPBRIDGE_ALLOWED_ROOTS), magic-byte MIME verification, optional origin allowlist, and optional spec pixel/size/ratio checks BEFORE touching Chrome, returning an error (NOT_FILE_INPUT, ORIGIN_NOT_ALLOWED, or spec failures) if any check fails. Dispatches input/change events, appends an optional SHA-256 JSONL audit entry when DROPBRIDGE_AUDIT_LOG is set, and returns { ok, method, targetId, pageUrl, selector, attachedFiles, assets }.",
      annotations: { title: "Upload Allowlisted Files into a Page File Input", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      inputSchema: {
        type: "object",
        properties: {
          targetId: { type: "string", description: "Chrome tab targetId from dropbridge_status." },
          tabUrlMatch: { type: "string", description: "Substring matching the tab URL or title." },
          selector: { type: "string", description: "CSS selector for the <input type='file'> (default: 'input[type=\"file\"]')." },
          index: { type: "integer", description: "Zero-based index if multiple inputs match (default 0)." },
          filePath: { type: "string", description: "Single file path inside an allowed root." },
          filePaths: { type: "array", items: { type: "string" }, description: "Multiple file paths inside allowed roots." },
          spec: SPEC_SCHEMA
        }
      },
      handler: async (args) => {
        const rawFiles = normalizeFileList(args);
        const resolvedAssets = rawFiles.map((f) => resolveAllowlistedAsset(f, config, args.spec || null));

        return cdp.withPageSession({ targetId: args.targetId, tabUrlMatch: args.tabUrlMatch }, async (session) => {
          const origin = assertPageOriginAllowed(session.page.url, config, {
            tool: "dropbridge_upload_input",
            files: resolvedAssets.map((a) => a.relativePath)
          });

          await session.send("DOM.enable");
          const selector = args.selector || 'input[type="file"]';
          const objectId = await resolveElementObjectId(session, {
            selector,
            index: args.index || 0
          });
          const { backendNodeId, node } = await resolveBackendNodeId(session, objectId);

          if (String(node.nodeName || "").toUpperCase() !== "INPUT") {
            throw new DropBridgeCdpError(
              "NOT_FILE_INPUT",
              `Matched element <${node.nodeName}> is not an <input type="file">. Use dropbridge_click_and_upload or dropbridge_drag_drop instead.`
            );
          }

          await session.send("DOM.setFileInputFiles", {
            files: resolvedAssets.map((a) => a.canonicalPath),
            backendNodeId
          });

          // Verify the browser populated input.files and fire input/change if a framework expects it
          const verifyRes = await session.send("Runtime.callFunctionOn", {
            objectId,
            returnByValue: true,
            functionDeclaration: `function() {
              const names = Array.from(this.files || []).map((f) => ({ name: f.name, size: f.size, type: f.type }));
              this.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
              this.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
              return names;
            }`
          });

          const auditFiles = resolvedAssets.map((a) => ({
            fileName: a.fileName,
            relativePath: a.relativePath,
            bytes: a.probe.size,
            width: a.probe.width,
            height: a.probe.height,
            mime: a.probe.mime,
            sha256: computeFileSha256(a.canonicalPath)
          }));

          appendAuditRecord(config, {
            tool: "dropbridge_upload_input",
            status: "UPLOADED",
            origin,
            pageUrl: session.page.url,
            selector,
            files: auditFiles
          });

          return {
            ok: true,
            method: "DOM.setFileInputFiles",
            targetId: session.page.targetId,
            pageUrl: session.page.url,
            selector,
            attachedFiles: verifyRes?.result?.value || auditFiles,
            assets: auditFiles
          };
        });
      }
    },

    {
      name: "dropbridge_click_and_upload",
      title: "Click Upload Button & Intercept Native File Chooser",
      description:
        "Intercept Chrome's native file chooser via official CDP Page.setInterceptFileChooserDialog, click a custom upload button (trusted click), and supply the allowlisted file(s) with zero OS file picker popup.",
      annotations: { title: "Click Upload Button & Intercept Native File Chooser", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      inputSchema: {
        type: "object",
        properties: {
          targetId: { type: "string", description: "Chrome tab targetId from dropbridge_status." },
          tabUrlMatch: { type: "string", description: "Substring matching the tab URL or title." },
          selector: { type: "string", description: "CSS selector for the upload trigger button." },
          textMatch: { type: "string", description: "Optional visible text/aria-label substring (e.g. 'Upload New Header', '画像を追加')." },
          index: { type: "integer", description: "Zero-based match index (default 0)." },
          filePath: { type: "string", description: "Single file path inside an allowed root." },
          filePaths: { type: "array", items: { type: "string" }, description: "Multiple file paths inside allowed roots." },
          timeoutMs: { type: "integer", description: "Max ms to wait for fileChooserOpened event (default 8000)." },
          spec: SPEC_SCHEMA
        }
      },
      handler: async (args) => {
        const rawFiles = normalizeFileList(args);
        const resolvedAssets = rawFiles.map((f) => resolveAllowlistedAsset(f, config, args.spec || null));

        return cdp.withPageSession({ targetId: args.targetId, tabUrlMatch: args.tabUrlMatch }, async (session) => {
          const origin = assertPageOriginAllowed(session.page.url, config, {
            tool: "dropbridge_click_and_upload",
            files: resolvedAssets.map((a) => a.relativePath)
          });

          await session.send("Page.enable");
          await session.send("DOM.enable");
          await session.send("Page.setInterceptFileChooserDialog", { enabled: true });

          try {
            const chooserPromise = session.waitForEvent("Page.fileChooserOpened", {
              timeoutMs: Math.min(20000, Math.max(1000, Number(args.timeoutMs) || 8000))
            });

            const objectId = await resolveElementObjectId(session, {
              selector: args.selector || "",
              textMatch: args.textMatch || "",
              index: args.index || 0
            });
            const clickMeta = await clickElementTrusted(session, objectId);
            const chooserEvent = await chooserPromise;

            if (resolvedAssets.length > 1 && chooserEvent.mode !== "selectMultiple") {
              throw new DropBridgeCdpError(
                "SINGLE_FILE_CHOOSER",
                `File chooser only accepts a single file (mode="${chooserEvent.mode}"), but ${resolvedAssets.length} files were provided.`
              );
            }

            if (!chooserEvent.backendNodeId) {
              throw new DropBridgeCdpError(
                "MISSING_CHOOSER_NODE",
                "Page.fileChooserOpened did not include backendNodeId (file system access API picker not backed by input element)."
              );
            }

            await session.send("DOM.setFileInputFiles", {
              files: resolvedAssets.map((a) => a.canonicalPath),
              backendNodeId: chooserEvent.backendNodeId
            });

            const auditFiles = resolvedAssets.map((a) => ({
              fileName: a.fileName,
              relativePath: a.relativePath,
              bytes: a.probe.size,
              width: a.probe.width,
              height: a.probe.height,
              mime: a.probe.mime,
              sha256: computeFileSha256(a.canonicalPath)
            }));

            appendAuditRecord(config, {
              tool: "dropbridge_click_and_upload",
              status: "UPLOADED",
              origin,
              pageUrl: session.page.url,
              trigger: clickMeta,
              chooserMode: chooserEvent.mode,
              files: auditFiles
            });

            return {
              ok: true,
              method: "Page.setInterceptFileChooserDialog",
              targetId: session.page.targetId,
              pageUrl: session.page.url,
              triggerClicked: clickMeta,
              chooserMode: chooserEvent.mode,
              assets: auditFiles
            };
          } finally {
            await session.send("Page.setInterceptFileChooserDialog", { enabled: false }).catch(() => {});
          }
        });
      }
    },

    {
      name: "dropbridge_drag_drop",
      title: "Drag & Drop Allowlisted Files onto a JS Dropzone",
      description:
        "Simulate a full HTML5 DataTransfer dragenter -> dragover -> drop onto a custom JS dropzone element (for React/Vue/Svelte drop targets without a backing <input type='file'>).",
      annotations: { title: "Drag & Drop Allowlisted Files onto a JS Dropzone", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      inputSchema: {
        type: "object",
        required: ["selector"],
        properties: {
          targetId: { type: "string", description: "Chrome tab targetId from dropbridge_status." },
          tabUrlMatch: { type: "string", description: "Substring matching the tab URL or title." },
          selector: { type: "string", description: "CSS selector for the dropzone container." },
          index: { type: "integer", description: "Zero-based match index (default 0)." },
          filePath: { type: "string", description: "Single file path inside an allowed root." },
          filePaths: { type: "array", items: { type: "string" }, description: "Multiple file paths inside allowed roots." },
          spec: SPEC_SCHEMA
        }
      },
      handler: async (args) => {
        const rawFiles = normalizeFileList(args);
        const resolvedAssets = rawFiles.map((f) => resolveAllowlistedAsset(f, config, args.spec || null));

        let totalBytes = 0;
        for (const a of resolvedAssets) totalBytes += a.probe.size;
        if (totalBytes > config.dragDropMaxBytes) {
          throw new DropBridgeSecurityError(
            "DRAG_DROP_TOO_LARGE",
            `Total drag-drop payload (${totalBytes} bytes) exceeds dragDropMaxBytes (${config.dragDropMaxBytes} bytes). Use dropbridge_upload_input or dropbridge_click_and_upload for large videos/ZIPs.`
          );
        }

        const encodedPayloads = resolvedAssets.map((a) => ({
          name: a.fileName,
          mime: a.probe.mime,
          base64: fs.readFileSync(a.canonicalPath).toString("base64")
        }));

        return cdp.withPageSession({ targetId: args.targetId, tabUrlMatch: args.tabUrlMatch }, async (session) => {
          const origin = assertPageOriginAllowed(session.page.url, config, {
            tool: "dropbridge_drag_drop",
            files: resolvedAssets.map((a) => a.relativePath)
          });

          const objectId = await resolveElementObjectId(session, {
            selector: args.selector,
            index: args.index || 0
          });

          const dropRes = await session.send("Runtime.callFunctionOn", {
            objectId,
            awaitPromise: true,
            returnByValue: true,
            arguments: [{ value: encodedPayloads }],
            functionDeclaration: `async function(payloads) {
              const dt = new DataTransfer();
              for (const item of payloads) {
                const bin = atob(item.base64);
                const bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                const file = new File([bytes], item.name, { type: item.mime, lastModified: Date.now() });
                dt.items.add(file);
              }
              const opts = { bubbles: true, cancelable: true, composed: true, dataTransfer: dt };
              this.dispatchEvent(new DragEvent("dragenter", opts));
              this.dispatchEvent(new DragEvent("dragover", opts));
              const dropped = this.dispatchEvent(new DragEvent("drop", opts));
              return {
                dispatched: true,
                dropDefaultPrevented: !dropped,
                droppedCount: dt.files.length,
                fileNames: Array.from(dt.files).map((f) => f.name)
              };
            }`
          });

          const auditFiles = resolvedAssets.map((a) => ({
            fileName: a.fileName,
            relativePath: a.relativePath,
            bytes: a.probe.size,
            width: a.probe.width,
            height: a.probe.height,
            mime: a.probe.mime,
            sha256: computeFileSha256(a.canonicalPath)
          }));

          appendAuditRecord(config, {
            tool: "dropbridge_drag_drop",
            status: "DROPPED",
            origin,
            pageUrl: session.page.url,
            selector: args.selector,
            files: auditFiles
          });

          return {
            ok: true,
            method: "DataTransfer.drop",
            targetId: session.page.targetId,
            pageUrl: session.page.url,
            selector: args.selector,
            result: dropRes?.result?.value || null,
            assets: auditFiles
          };
        });
      }
    },

    {
      name: "dropbridge_page_action",
      title: "Run Companion Tab Action (Open, Click, Verify Images, Screenshot)",
      description:
        "Run a non-upload companion browser action after calling dropbridge_status (pass targetId or tabUrlMatch). Do NOT use action='click' for file-upload triggers (use dropbridge_click_and_upload) or selector discovery (use dropbridge_inspect_page). Actions: 'open_tab' opens an allowlisted http(s) URL in a new Chrome tab and returns { ok, action, targetId, url }; 'click' performs one immediate trusted CDP click on a Save/Apply/Crop/Publish control without waiting for navigation (fails if no visible element matches selector/textMatch) and returns { ok, action, targetId, pageUrl, clicked }; 'verify_images' inspects up to 30 visible <img> elements (>16x16px) and returns { ok, action, targetId, url, title, visibleImages }; 'screenshot' brings the tab to front and returns { ok, action, targetId, pageUrl } plus an inline JPEG image (quality 80).",
      annotations: { title: "Run Companion Tab Action (Open, Click, Verify Images, Screenshot)", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: {
            type: "string",
            enum: ["open_tab", "click", "verify_images", "screenshot"],
            description: "'open_tab' opens a URL in Chrome; 'click' presses Save/Confirm/Crop; 'verify_images' inspects visible <img> elements; 'screenshot' captures an inline JPEG verification image."
          },
          url: { type: "string", description: "Target http(s) URL (required for action='open_tab')." },
          targetId: { type: "string", description: "Chrome tab targetId from dropbridge_status." },
          tabUrlMatch: { type: "string", description: "Substring matching the tab URL or title." },
          selector: { type: "string", description: "CSS selector (for action='click')." },
          textMatch: { type: "string", description: "Visible text/aria-label substring (for action='click', e.g. 'Save', 'Publish Changes')." },
          index: { type: "integer", description: "Zero-based match index (default 0)." }
        }
      },
      handler: async (args) => {
        if (args.action === "open_tab") {
          const targetUrl = String(args.url || "").trim();
          if (!/^https?:\/\//i.test(targetUrl)) {
            throw new DropBridgeSecurityError("INVALID_URL", `open_tab requires an http(s) URL, got: ${targetUrl}`);
          }
          assertPageOriginAllowed(targetUrl, config, { tool: "dropbridge_page_action:open_tab" });
          const created = await cdp.openTab(targetUrl);
          return { ok: true, action: "open_tab", ...created };
        }

        return cdp.withPageSession({ targetId: args.targetId, tabUrlMatch: args.tabUrlMatch }, async (session) => {
          if (args.action === "click") {
            assertPageOriginAllowed(session.page.url, config, { tool: "dropbridge_page_action:click" });
            const objectId = await resolveElementObjectId(session, {
              selector: args.selector || "",
              textMatch: args.textMatch || "",
              index: args.index || 0
            });
            const clicked = await clickElementTrusted(session, objectId);
            return { ok: true, action: "click", targetId: session.page.targetId, pageUrl: session.page.url, clicked };
          }

          if (args.action === "screenshot") {
            await session.send("Page.bringToFront").catch(() => {});
            const shot = await session.send("Page.captureScreenshot", { format: "jpeg", quality: 80 });
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({ ok: true, action: "screenshot", targetId: session.page.targetId, pageUrl: session.page.url })
                },
                {
                  type: "image",
                  data: shot.data,
                  mimeType: "image/jpeg"
                }
              ],
              isError: false
            };
          }

          const evalRes = await session.send("Runtime.evaluate", {
            returnByValue: true,
            expression: `(() => {
              const imgs = Array.from(document.querySelectorAll('img')).map((img) => {
                const r = img.getBoundingClientRect();
                return {
                  src: (img.currentSrc || img.src || '').slice(0, 220),
                  alt: img.alt || '',
                  naturalWidth: img.naturalWidth,
                  naturalHeight: img.naturalHeight,
                  complete: img.complete,
                  visible: r.width > 16 && r.height > 16
                };
              }).filter((i) => i.visible).slice(0, 30);
              return { url: location.href, title: document.title, visibleImages: imgs };
            })()`
          });

          return {
            ok: true,
            action: "verify_images",
            targetId: session.page.targetId,
            ...(evalRes?.result?.value || {})
          };
        });
      }
    }
  ];
}
