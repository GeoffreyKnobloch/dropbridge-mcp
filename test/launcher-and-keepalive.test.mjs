import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import {
  DEFAULT_DEBUG_PORT,
  DropBridgeCdpClient,
  buildLaunchChromeArgs,
  getChromeBinaryCandidates,
  getDefaultProfileDir,
  loadConfig
} from "../src/index.mjs";

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x81;
  hdr[1] = 126;
  hdr.writeUInt16BE(payload.length, 2);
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
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const payload = Buffer.from(buf.subarray(offset, offset + len));
      buf = buf.subarray(offset + len);
      if (masked && maskKey) {
        for (let i = 0; i < payload.length; i += 1) payload[i] ^= maskKey[i % 4];
      }
      if (opcode === 0x8) { socket.end(); return; }
      if (opcode === 0x1) onMessage(payload.toString("utf8"));
    }
  });
}

test("chrome-launcher computes OS-appropriate profile paths and safe launch flags", () => {
  const winProfile = getDefaultProfileDir("win32", { LOCALAPPDATA: "C:\\Users\\demo\\AppData\\Local" });
  assert.ok(winProfile.endsWith(path.join("DropBridge", "chrome-profile")));

  const macProfile = getDefaultProfileDir("darwin", {});
  assert.ok(macProfile.includes("Application Support"));

  const linuxProfile = getDefaultProfileDir("linux", { XDG_CONFIG_HOME: "/tmp/xdg" });
  assert.ok(linuxProfile.includes("dropbridge"));

  assert.ok(getChromeBinaryCandidates("win32", {}).length >= 4);
  assert.ok(getChromeBinaryCandidates("darwin", {}).length >= 3);
  assert.ok(getChromeBinaryCandidates("linux", {}).length >= 3);

  const args = buildLaunchChromeArgs({
    port: DEFAULT_DEBUG_PORT,
    profileDir: "./tmp-profile",
    initialUrl: "https://neant.tv"
  });
  assert.ok(args.includes("--remote-debugging-port=9222"));
  assert.ok(args.some((a) => a.startsWith("--user-data-dir=")));
  assert.ok(args.includes("--no-first-run"));
  assert.ok(args.includes("https://neant.tv"));

  // Non-http(s) URLs are rejected from launch args
  const safeArgs = buildLaunchChromeArgs({ port: 9333, profileDir: "./tmp-profile", initialUrl: "javascript:alert(1)" });
  assert.ok(safeArgs.includes("--remote-debugging-port=9333"));
  assert.ok(!safeArgs.some((a) => a.includes("javascript:")));
});

test("persistent browser_ws client sends keepalive heartbeats and cleans up timer on close", async () => {
  let versionCalls = 0;
  const sockets = new Set();
  const server = http.createServer((_req, res) => { res.writeHead(404); res.end(); });
  server.on("upgrade", (req, socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
    const accept = crypto
      .createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    attachWsFrameParser(socket, (raw) => {
      const msg = JSON.parse(raw);
      if (msg.method === "Browser.getVersion") {
        versionCalls += 1;
        socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result: { product: "Chrome/159" } })));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const cfg = loadConfig({
    env: {
      DROPBRIDGE_CDP_URL: `ws://127.0.0.1:${port}/devtools/browser/keepalive-test`,
      DROPBRIDGE_AUTO_DISCOVER: "false"
    }
  });
  const cdp = new DropBridgeCdpClient(cfg, { keepaliveMs: 60 });

  try {
    await cdp.discoverEndpoint();
    await new Promise((r) => setTimeout(r, 180));
    assert.ok(versionCalls >= 2, `Expected keepalive heartbeats, got ${versionCalls} Browser.getVersion calls`);
    await cdp.close();
    // Allow any already-in-flight loopback TCP frame to drain before snapshotting
    await new Promise((r) => setTimeout(r, 40));
    const countAfterClose = versionCalls;
    await new Promise((r) => setTimeout(r, 160));
    assert.equal(versionCalls, countAfterClose, "Keepalive timer must stop after close()");
  } finally {
    await cdp.close();
    for (const s of sockets) { try { s.destroy(); } catch { /* ignore */ } }
    await new Promise((resolve) => server.close(resolve));
  }
});

