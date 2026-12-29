import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "..", "bin", "dropbridge-mcp.mjs");

function makeMinimalPng(width, height) {
  const buf = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8;
  buf[25] = 6;
  return buf;
}

// Minimal RFC 6455 WebSocket framing for zero-dep local mock CDP testing
function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  if (payload.length < 65536) {
    const hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(payload.length, 2);
    return Buffer.concat([hdr, payload]);
  }
  const hdr = Buffer.alloc(10);
  hdr[0] = 0x81;
  hdr[1] = 127;
  hdr.writeBigUInt64BE(BigInt(payload.length), 2);
  return Buffer.concat([hdr, payload]);
}

function attachWsFrameParser(socket, onMessage) {
  let buf = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const payload = Buffer.from(buf.subarray(offset, offset + len));
      buf = buf.subarray(offset + len);
      if (masked && maskKey) {
        for (let i = 0; i < payload.length; i += 1) {
          payload[i] ^= maskKey[i % 4];
        }
      }
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      if (opcode === 0x1) {
        onMessage(payload.toString("utf8"));
      }
    }
  });
}

async function startMockCdpServer() {
  const cdpCalls = [];
  const activeSockets = new Set();
  let wsUpgradeCount = 0;
  let interceptEnabled = false;

  const server = http.createServer((req, res) => {
    const addr = server.address();
    const port = addr.port;
    if (req.url === "/json/version") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          Browser: "Chrome/159.0.0.0",
          webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/browser/mock-browser`
        })
      );
      return;
    }
    if (req.url === "/json/list") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          {
            id: "PAGE-GAMEPIX",
            type: "page",
            title: "My GamePix - Car Soccer",
            url: "https://my.gamepix.com/games/car-soccer",
            webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/PAGE-GAMEPIX`
          },
          {
            id: "PAGE-UNTRUSTED",
            type: "page",
            title: "Untrusted Portal",
            url: "https://untrusted.example/upload",
            webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/PAGE-UNTRUSTED`
          }
        ])
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    wsUpgradeCount += 1;
    activeSockets.add(socket);
    socket.on("error", () => {});
    socket.on("close", () => activeSockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    const sendJson = (obj) => socket.write(encodeWsTextFrame(JSON.stringify(obj)));

    attachWsFrameParser(socket, (raw) => {
      const msg = JSON.parse(raw);
      cdpCalls.push({ method: msg.method, params: msg.params, sessionId: msg.sessionId });

      if (msg.method === "Browser.getVersion") {
        sendJson({ id: msg.id, result: { product: "Chrome/159.0.0.0" } });
        return;
      }
      if (msg.method === "Target.getTargets") {
        sendJson({
          id: msg.id,
          result: {
            targetInfos: [
              { targetId: "PAGE-GAMEPIX", type: "page", title: "My GamePix - Car Soccer", url: "https://my.gamepix.com/games/car-soccer" }
            ]
          }
        });
        return;
      }
      if (msg.method === "Target.createTarget") {
        sendJson({ id: msg.id, result: { targetId: "PAGE-NEW-1" } });
        return;
      }
      if (msg.method === "Page.captureScreenshot") {
        sendJson({ id: msg.id, result: { data: Buffer.from("fake-jpg").toString("base64") } });
        return;
      }
      if (msg.method === "Target.attachToTarget") {
        sendJson({ id: msg.id, result: { sessionId: "FLAT-SESS-1" } });
        return;
      }
      if (msg.method === "Target.detachFromTarget") {
        sendJson({ id: msg.id, result: {} });
        return;
      }
      if (msg.method === "DOM.enable" || msg.method === "Page.enable" || msg.method === "Page.bringToFront") {
        sendJson({ id: msg.id, result: {} });
        return;
      }
      if (msg.method === "Page.setInterceptFileChooserDialog") {
        interceptEnabled = Boolean(msg.params?.enabled);
        sendJson({ id: msg.id, result: {} });
        return;
      }
      if (msg.method === "Runtime.evaluate") {
        if (msg.params?.returnByValue) {
          sendJson({
            id: msg.id,
            result: {
              result: {
                value: {
                  url: "https://my.gamepix.com/games/car-soccer",
                  title: "My GamePix - Car Soccer",
                  fileInputCount: 1,
                  fileInputs: [{ index: 0, selector: 'input[name="cover"]', accept: "image/jpeg,image/png", disabled: false }],
                  uploadTriggers: [{ selector: "button.upload-cover", tag: "button", text: "Upload Cover" }],
                  saveButtons: [{ selector: "button.save", tag: "button", text: "Save Changes", disabled: false }]
                }
              }
            }
          });
        } else {
          sendJson({ id: msg.id, result: { result: { objectId: "OBJ-1", type: "object" } } });
        }
        return;
      }
      if (msg.method === "DOM.describeNode") {
        sendJson({ id: msg.id, result: { node: { nodeName: "INPUT", backendNodeId: 4242 } } });
        return;
      }
      if (msg.method === "DOM.setFileInputFiles") {
        sendJson({ id: msg.id, result: {} });
        return;
      }
      if (msg.method === "Runtime.callFunctionOn") {
        const fnSrc = String(msg.params?.functionDeclaration || "");
        if (fnSrc.includes("getBoundingClientRect")) {
          sendJson({
            id: msg.id,
            result: { result: { value: { x: 200, y: 150, width: 140, height: 42, tag: "BUTTON", text: "Upload Cover" } } }
          });
        } else if (fnSrc.includes("DataTransfer")) {
          const payloads = msg.params?.arguments?.[0]?.value || [];
          sendJson({
            id: msg.id,
            result: {
              result: {
                value: {
                  dispatched: true,
                  dropDefaultPrevented: true,
                  droppedCount: payloads.length,
                  fileNames: payloads.map((p) => p.name)
                }
              }
            }
          });
        } else {
          sendJson({
            id: msg.id,
            result: { result: { value: [{ name: "cover-1360x850.png", size: 33, type: "image/png" }] } }
          });
        }
        return;
      }
      if (msg.method === "Input.dispatchMouseEvent") {
        sendJson({ id: msg.id, result: {} });
        if (msg.params?.type === "mouseReleased" && interceptEnabled) {
          setTimeout(() => {
            sendJson({
              method: "Page.fileChooserOpened",
              params: { frameId: "FRAME-1", mode: "selectSingle", backendNodeId: 7777 }
            });
          }, 15);
        }
        return;
      }

      sendJson({ id: msg.id, result: {} });
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    port,
    cdpUrl: `http://127.0.0.1:${port}`,
    cdpCalls,
    getWsUpgradeCount: () => wsUpgradeCount,
    close: async () => {
      for (const s of activeSockets) {
        try { s.destroy(); } catch { /* ignore */ }
      }
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

function createMcpClient(proc) {
  let seq = 1;
  let buffer = "";
  let stderrLog = "";
  const waiters = new Map();

  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (c) => { stderrLog += c; });
  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    buffer += chunk;
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const msg = JSON.parse(trimmed);
      if (msg.id && waiters.has(msg.id)) {
        const w = waiters.get(msg.id);
        waiters.delete(msg.id);
        w.resolve(msg);
      }
    }
  });

  function call(method, params = {}) {
    const id = seq++;
    return new Promise((resolve, reject) => {
      const label = `${method}${params?.name ? `:${params.name}` : ""}${params?.arguments?.action ? `:${params.arguments.action}` : ""}`;
      const timer = setTimeout(() => {
        waiters.delete(id);
        reject(new Error(`Timed out waiting for MCP response to ${label}. stderr=${stderrLog}`));
      }, 5000);
      waiters.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        }
      });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  return { call };
}

test("end-to-end MCP stdio server handles status, list, verify, inspect, input upload, chooser intercept, drag-drop, origin guard & audit log", async () => {
  const mockCdp = await startMockCdpServer();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dropbridge-e2e-"));
  const assetDir = path.join(tmp, "assets");
  const auditPath = path.join(tmp, "audit.jsonl");
  fs.mkdirSync(assetDir, { recursive: true });

  const coverPath = path.join(assetDir, "cover-1360x850.png");
  fs.writeFileSync(coverPath, makeMinimalPng(1360, 850));

  const proc = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      DROPBRIDGE_ALLOWED_ROOTS: assetDir,
      DROPBRIDGE_ALLOWED_ORIGINS: "my.gamepix.com,*.gamejolt.com",
      DROPBRIDGE_CDP_URL: mockCdp.cdpUrl,
      DROPBRIDGE_AUTO_DISCOVER: "false",
      DROPBRIDGE_AUDIT_LOG: auditPath
    }
  });

  const mcp = createMcpClient(proc);
  try {
    // 1. Initialize & list tools
    const init = await mcp.call("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "test", version: "1" } });
    assert.equal(init.result.serverInfo.name, "dropbridge-mcp");

    const listed = await mcp.call("tools/list");
    const toolNames = listed.result.tools.map((t) => t.name);
    assert.equal(toolNames.length, 8);
    assert.ok(toolNames.includes("dropbridge_upload_input"));
    assert.ok(toolNames.includes("dropbridge_click_and_upload"));
    assert.ok(toolNames.includes("dropbridge_drag_drop"));

    // 2. Status
    const statusResp = await mcp.call("tools/call", { name: "dropbridge_status", arguments: {} });
    assert.equal(statusResp.result.isError, false);
    const statusData = JSON.parse(statusResp.result.content[0].text);
    assert.equal(statusData.connected, true);
    assert.equal(statusData.openTabs.length, 2);

    // 3. List assets
    const listResp = await mcp.call("tools/call", { name: "dropbridge_list_assets", arguments: { query: "1360" } });
    const listData = JSON.parse(listResp.result.content[0].text);
    assert.equal(listData.count, 1);
    assert.equal(listData.assets[0].width, 1360);
    assert.equal(listData.assets[0].height, 850);

    // 4. Inspect page
    const inspectResp = await mcp.call("tools/call", {
      name: "dropbridge_inspect_page",
      arguments: { tabUrlMatch: "gamepix.com" }
    });
    const inspectData = JSON.parse(inspectResp.result.content[0].text);
    assert.equal(inspectData.fileInputCount, 1);

    // 5. Direct input upload with spec validation
    const uploadResp = await mcp.call("tools/call", {
      name: "dropbridge_upload_input",
      arguments: {
        tabUrlMatch: "gamepix.com",
        selector: 'input[name="cover"]',
        filePath: "cover-1360x850.png",
        spec: { exactWidth: 1360, exactHeight: 850, aspectRatio: "16:10" }
      }
    });
    assert.equal(uploadResp.result.isError, false);
    const uploadData = JSON.parse(uploadResp.result.content[0].text);
    assert.equal(uploadData.ok, true);
    const setFilesCall = mockCdp.cdpCalls.find((c) => c.method === "DOM.setFileInputFiles" && c.params.backendNodeId === 4242);
    assert.ok(setFilesCall);
    assert.equal(setFilesCall.params.files[0], fs.realpathSync(coverPath));

    // 6. Click & intercept file chooser upload (verifies intercept turns ON then OFF)
    const clickUploadResp = await mcp.call("tools/call", {
      name: "dropbridge_click_and_upload",
      arguments: {
        tabUrlMatch: "gamepix.com",
        textMatch: "Upload Cover",
        filePath: "cover-1360x850.png"
      }
    });
    assert.equal(clickUploadResp.result.isError, false);
    const clickUploadData = JSON.parse(clickUploadResp.result.content[0].text);
    assert.equal(clickUploadData.ok, true);
    assert.equal(clickUploadData.chooserMode, "selectSingle");
    const chooserSetCall = mockCdp.cdpCalls.find((c) => c.method === "DOM.setFileInputFiles" && c.params.backendNodeId === 7777);
    assert.ok(chooserSetCall);
    const interceptCalls = mockCdp.cdpCalls.filter((c) => c.method === "Page.setInterceptFileChooserDialog");
    assert.equal(interceptCalls[0].params.enabled, true);
    assert.equal(interceptCalls[interceptCalls.length - 1].params.enabled, false);

    // 7. Synthetic HTML5 DataTransfer drag-and-drop
    const dropResp = await mcp.call("tools/call", {
      name: "dropbridge_drag_drop",
      arguments: {
        tabUrlMatch: "gamepix.com",
        selector: ".dropzone",
        filePath: "cover-1360x850.png"
      }
    });
    assert.equal(dropResp.result.isError, false);
    const dropData = JSON.parse(dropResp.result.content[0].text);
    assert.equal(dropData.ok, true);
    assert.equal(dropData.result.droppedCount, 1);

    // 8. Destination origin guard blocks untrusted tab
    const deniedResp = await mcp.call("tools/call", {
      name: "dropbridge_upload_input",
      arguments: {
        tabUrlMatch: "untrusted.example",
        selector: 'input[type="file"]',
        filePath: "cover-1360x850.png"
      }
    });
    assert.equal(deniedResp.result.isError, true);
    const deniedErr = JSON.parse(deniedResp.result.content[0].text);
    assert.equal(deniedErr.error, "ORIGIN_NOT_ALLOWED");

    // 9. Open tab + screenshot verification
    const openResp = await mcp.call("tools/call", {
      name: "dropbridge_page_action",
      arguments: { action: "open_tab", url: "https://my.gamepix.com/games/car-soccer" }
    });
    assert.equal(openResp.result.isError, false);
    assert.equal(JSON.parse(openResp.result.content[0].text).targetId, "PAGE-NEW-1");

    const shotResp = await mcp.call("tools/call", {
      name: "dropbridge_page_action",
      arguments: { action: "screenshot", tabUrlMatch: "gamepix.com" }
    });
    assert.equal(shotResp.result.isError, false);
    assert.equal(shotResp.result.content[1].type, "image");
    assert.equal(shotResp.result.content[1].mimeType, "image/jpeg");

    // 10. Verify JSONL audit log recorded all 4 operations (3 uploads + 1 denied origin)
    const auditLines = fs.readFileSync(auditPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(auditLines.length, 4);
    assert.equal(auditLines[0].status, "UPLOADED");
    assert.equal(auditLines[3].status, "DENIED_ORIGIN");
  } finally {
    proc.stdin.end();
    await new Promise((resolve) => {
      const t = setTimeout(() => { proc.kill(); resolve(); }, 1000);
      proc.once("exit", () => { clearTimeout(t); resolve(); });
    });
    await mockCdp.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("DevToolsActivePort browser-WS auto-discovery uses Target.attachToTarget flattened session cleanly", async () => {
  const mockCdp = await startMockCdpServer();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dropbridge-activeport-"));
  const assetDir = path.join(tmp, "assets");
  const activePortFile = path.join(tmp, "DevToolsActivePort");
  fs.mkdirSync(assetDir, { recursive: true });
  fs.writeFileSync(path.join(assetDir, "header-2000x500.png"), makeMinimalPng(2000, 500));
  fs.writeFileSync(activePortFile, `${mockCdp.port}\n/devtools/browser/mock-browser\n`, "utf8");

  const proc = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      DROPBRIDGE_ALLOWED_ROOTS: assetDir,
      DROPBRIDGE_CDP_URL: `ws://127.0.0.1:${mockCdp.port}/devtools/browser/mock-browser`,
      DROPBRIDGE_ACTIVE_PORT_FILE: activePortFile
    }
  });

  const mcp = createMcpClient(proc);
  try {
    await mcp.call("initialize", { protocolVersion: "2025-03-26" });
    const statusResp = await mcp.call("tools/call", { name: "dropbridge_status", arguments: {} });
    const statusData = JSON.parse(statusResp.result.content[0].text);
    assert.equal(statusData.connected, true);
    assert.equal(statusData.connectionMode, "browser_ws");
    assert.equal(statusData.openTabs[0].targetId, "PAGE-GAMEPIX");

    const uploadResp = await mcp.call("tools/call", {
      name: "dropbridge_upload_input",
      arguments: {
        tabUrlMatch: "gamepix.com",
        selector: 'input[name="cover"]',
        filePath: "header-2000x500.png",
        spec: { exactWidth: 2000, exactHeight: 500, aspectRatio: "4:1" }
      }
    });
    assert.equal(uploadResp.result.isError, false);
    const setFiles = mockCdp.cdpCalls.find((c) => c.method === "DOM.setFileInputFiles");
    assert.equal(setFiles?.sessionId, "FLAT-SESS-1");
    assert.ok(mockCdp.cdpCalls.some((c) => c.method === "Target.detachFromTarget"));
    // Critical Chrome 144+ guarantee: ONLY 1 browser WebSocket opened across status + upload (zero re-prompts!)
    assert.equal(mockCdp.getWsUpgradeCount(), 1);
  } finally {
    proc.stdin.end();
    await new Promise((resolve) => {
      const t = setTimeout(() => { proc.kill(); resolve(); }, 1000);
      proc.once("exit", () => { clearTimeout(t); resolve(); });
    });
    await mockCdp.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
