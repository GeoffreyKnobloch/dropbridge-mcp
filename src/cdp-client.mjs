// ============================================================================
// DropBridge MCP — Zero-Dependency Official Chrome DevTools Protocol Client
//   Supports both official Chrome remote-debugging connection modes:
//   1. Explicit CDP HTTP endpoint (`http://127.0.0.1:9222/json/list`)
//   2. Chrome 144+ `chrome://inspect/#remote-debugging` (`DevToolsActivePort`
//      browser WebSocket + `Target.getTargets` + `Target.attachToTarget` flatten)
//   Uses Node.js native `fetch` and native `WebSocket` (Node 22+).
// ============================================================================
import fs from "node:fs";
import path from "node:path";
import { getDefaultChromeActivePortCandidates } from "./config.mjs";

export class DropBridgeCdpError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = "DropBridgeCdpError";
    this.code = code;
    this.details = details;
  }
}

export function readDevToolsActivePort(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    const raw = fs.readFileSync(filePath, "utf8").trim();
    const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 2) return null;
    const port = Number(lines[0]);
    const wsPath = lines[1];
    if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
    if (!wsPath.startsWith("/")) return null;
    return {
      port,
      wsPath,
      wsUrl: `ws://127.0.0.1:${port}${wsPath}`,
      httpUrl: `http://127.0.0.1:${port}`,
      sourceFile: filePath
    };
  } catch {
    return null;
  }
}

async function fetchJsonWithTimeout(url, timeoutMs = 2500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${url}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export class CdpSocket {
  constructor(wsUrl, { timeoutMs = 15000 } = {}) {
    this.wsUrl = wsUrl;
    this.timeoutMs = timeoutMs;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.eventListeners = new Set();
    this.closed = false;
  }

  async connect() {
    if (typeof globalThis.WebSocket !== "function") {
      throw new DropBridgeCdpError(
        "NO_WEBSOCKET",
        "Native WebSocket is unavailable in this Node.js runtime. Upgrade to Node.js 22+."
      );
    }

    await new Promise((resolve, reject) => {
      let settled = false;
      const ws = new globalThis.WebSocket(this.wsUrl);
      this.ws = ws;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { ws.close(); } catch { /* ignore */ }
          reject(new DropBridgeCdpError("CDP_CONNECT_TIMEOUT", `Timed out connecting to ${this.wsUrl}`));
        }
      }, this.timeoutMs);

      ws.addEventListener("open", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      });

      ws.addEventListener("error", (ev) => {
        const msg = ev?.message || ev?.error?.message || `WebSocket error connecting to ${this.wsUrl}`;
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new DropBridgeCdpError("CDP_CONNECT_FAILED", msg));
        }
      });

      ws.addEventListener("message", (ev) => {
        const text = typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8");
        let msg;
        try {
          msg = JSON.parse(text);
        } catch {
          return;
        }
        if (msg.id && this.pending.has(msg.id)) {
          const entry = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) {
            entry.reject(
              new DropBridgeCdpError(
                "CDP_PROTOCOL_ERROR",
                msg.error.message || `CDP error (${msg.error.code})`,
                msg.error
              )
            );
          } else {
            entry.resolve(msg.result || {});
          }
          return;
        }
        if (msg.method) {
          for (const listener of Array.from(this.eventListeners)) {
            try {
              listener(msg);
            } catch { /* ignore listener errors */ }
          }
        }
      });

      ws.addEventListener("close", () => {
        this.closed = true;
        for (const [id, entry] of this.pending.entries()) {
          clearTimeout(entry.timer);
          this.pending.delete(id);
          entry.reject(new DropBridgeCdpError("CDP_CLOSED", "CDP WebSocket closed before response arrived."));
        }
      });
    });
  }

  send(method, params = {}, { sessionId = undefined, timeoutMs = undefined } = {}) {
    if (this.closed || !this.ws || this.ws.readyState !== 1) {
      return Promise.reject(new DropBridgeCdpError("CDP_NOT_CONNECTED", "CDP WebSocket is not open."));
    }
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;

    return new Promise((resolve, reject) => {
      const limit = timeoutMs || this.timeoutMs;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new DropBridgeCdpError("CDP_COMMAND_TIMEOUT", `CDP command "${method}" timed out after ${limit}ms.`));
      }, limit);

      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  onEvent(handler) {
    this.eventListeners.add(handler);
    return () => this.eventListeners.delete(handler);
  }

  waitForEvent(method, { sessionId = undefined, timeoutMs = 8000, predicate = null } = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        off();
        reject(new DropBridgeCdpError("CDP_EVENT_TIMEOUT", `Timed out waiting for CDP event "${method}" (${timeoutMs}ms).`));
      }, timeoutMs);

      const off = this.onEvent((msg) => {
        if (msg.method !== method) return;
        if (sessionId && msg.sessionId !== sessionId) return;
        if (predicate && !predicate(msg.params || {})) return;
        clearTimeout(timer);
        off();
        resolve(msg.params || {});
      });
    });
  }

  close() {
    this.closed = true;
    try {
      this.ws?.close();
    } catch { /* ignore */ }
  }
}

export class DropBridgeCdpClient {
  constructor(config, { keepaliveMs = 25000 } = {}) {
    this.config = config;
    this.keepaliveMs = Number(keepaliveMs) > 0 ? Number(keepaliveMs) : 0;
    this.targetQueues = new Map();
    this.cachedEndpoint = null;
    this.browserSocket = null;
    this.connectPromise = null;
    this.discoverPromise = null;
    this.keepaliveTimer = null;
  }

  stopKeepalive() {
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  startKeepalive(sock) {
    this.stopKeepalive();
    if (!this.keepaliveMs || !sock) return;
    this.keepaliveTimer = setInterval(() => {
      if (this.browserSocket !== sock || sock.closed || sock.ws?.readyState !== 1) {
        this.stopKeepalive();
        return;
      }
      sock.send("Browser.getVersion", {}, { timeoutMs: 5000 }).catch(() => {
        // If heartbeat fails, socket closed; next call will reconnect cleanly
      });
    }, this.keepaliveMs);
    if (typeof this.keepaliveTimer.unref === "function") {
      this.keepaliveTimer.unref();
    }
  }

  async close() {
    this.stopKeepalive();
    if (this.browserSocket) {
      this.browserSocket.close();
      this.browserSocket = null;
    }
    this.cachedEndpoint = null;
    this.connectPromise = null;
    this.discoverPromise = null;
  }

  async ensureBrowserSocket(wsUrl, { connectTimeoutMs = 30000 } = {}) {
    if (this.browserSocket && !this.browserSocket.closed && this.browserSocket.ws?.readyState === 1 && this.browserSocket.wsUrl === wsUrl) {
      return this.browserSocket;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }
    this.connectPromise = (async () => {
      this.stopKeepalive();
      if (this.browserSocket) {
        this.browserSocket.close();
        this.browserSocket = null;
      }
      const sock = new CdpSocket(wsUrl, { timeoutMs: connectTimeoutMs });
      await sock.connect();
      this.browserSocket = sock;
      this.startKeepalive(sock);
      return sock;
    })();
    try {
      return await this.connectPromise;
    } finally {
      this.connectPromise = null;
    }
  }

  async discoverEndpoint() {
    if (this.cachedEndpoint) {
      if (this.cachedEndpoint.mode === "browser_ws" && this.browserSocket && !this.browserSocket.closed && this.browserSocket.ws?.readyState === 1) {
        return this.cachedEndpoint;
      }
      if (this.cachedEndpoint.mode === "http") {
        return this.cachedEndpoint;
      }
    }
    if (this.discoverPromise) {
      return this.discoverPromise;
    }
    this.discoverPromise = this._discoverEndpointInternal();
    try {
      return await this.discoverPromise;
    } finally {
      this.discoverPromise = null;
    }
  }

  async _discoverEndpointInternal() {

    const attempts = [];

    // 1. Explicit CDP HTTP/WS URL (e.g., http://127.0.0.1:9222)
    if (this.config.cdpUrl) {
      const base = this.config.cdpUrl.replace(/\/+$/, "");
      if (base.startsWith("ws://") || base.startsWith("wss://")) {
        const sock = await this.ensureBrowserSocket(base, { connectTimeoutMs: 30000 });
        const version = await sock.send("Browser.getVersion").catch(() => ({}));
        this.cachedEndpoint = {
          mode: "browser_ws",
          wsUrl: base,
          browser: version.product || "Chrome",
          source: "DROPBRIDGE_CDP_URL"
        };
        return this.cachedEndpoint;
      }
      try {
        const version = await fetchJsonWithTimeout(`${base}/json/version`, 1800);
        this.cachedEndpoint = {
          mode: "http",
          httpUrl: base,
          wsUrl: version.webSocketDebuggerUrl || "",
          browser: version.Browser || "Chrome",
          source: "DROPBRIDGE_CDP_URL"
        };
        return this.cachedEndpoint;
      } catch (err) {
        attempts.push(`${base}/json/version (${err?.message || "unreachable"})`);
      }
    }

    // 2. Explicit DevToolsActivePort file or Chrome 144+ auto-discovery
    const portCandidates = [];
    if (this.config.activePortFile) {
      portCandidates.push(this.config.activePortFile);
    } else if (this.config.autoDiscoverActivePort) {
      portCandidates.push(...getDefaultChromeActivePortCandidates());
    }

    for (const candidate of portCandidates) {
      const parsed = readDevToolsActivePort(candidate);
      if (!parsed) continue;
      // Try HTTP first (classic --remote-debugging-port), then persistent browser WS (chrome://inspect/#remote-debugging)
      try {
        const version = await fetchJsonWithTimeout(`${parsed.httpUrl}/json/version`, 1200);
        this.cachedEndpoint = {
          mode: "http",
          httpUrl: parsed.httpUrl,
          wsUrl: version.webSocketDebuggerUrl || parsed.wsUrl,
          browser: version.Browser || "Chrome",
          source: `DevToolsActivePort (${path.basename(path.dirname(candidate))})`
        };
        return this.cachedEndpoint;
      } catch {
        // Chrome 144+ remote debugging exposes browser WS directly & shows a 1-time native
        // "Allow remote debugging?" dialog; hold ONE persistent multiplexed socket so Chrome never re-prompts.
        try {
          const sock = await this.ensureBrowserSocket(parsed.wsUrl, { connectTimeoutMs: 30000 });
          const version = await sock.send("Browser.getVersion").catch(() => ({}));
          this.cachedEndpoint = {
            mode: "browser_ws",
            wsUrl: parsed.wsUrl,
            browser: version.product || "Chrome",
            source: `DevToolsActivePort (${candidate})`
          };
          return this.cachedEndpoint;
        } catch (err) {
          attempts.push(`${parsed.wsUrl} (${err?.message || "unreachable"})`);
        }
      }
    }

    throw new DropBridgeCdpError(
      "CHROME_NOT_CONNECTED",
      "Could not connect to a Chrome/Chromium remote debugging session. Enable chrome://inspect/#remote-debugging in Chrome (and click Allow on Chrome's prompt) OR launch Chrome with --remote-debugging-port=9222.",
      {
        attempts,
        setupSteps: [
          "Option 1 (Chrome 144+, zero restart, keeps signed-in sessions): Open chrome://inspect/#remote-debugging in Chrome, check 'Allow remote debugging for this browser instance', and click Allow when Chrome prompts.",
          "Option 2 (Any Chrome/Edge/Brave): Launch with --remote-debugging-port=9222 (and optional --user-data-dir=<profile>)."
        ]
      }
    );
  }

  async listPages() {
    const endpoint = await this.discoverEndpoint();

    if (endpoint.mode === "http") {
      const raw = await fetchJsonWithTimeout(`${endpoint.httpUrl}/json/list`, 4000);
      const pages = (Array.isArray(raw) ? raw : [])
        .filter((t) => t.type === "page" && t.url && !t.url.startsWith("devtools://"))
        .map((t) => ({
          targetId: t.id,
          title: t.title || "",
          url: t.url,
          webSocketDebuggerUrl: t.webSocketDebuggerUrl || ""
        }));
      return { endpoint, pages };
    }

    const sock = await this.ensureBrowserSocket(endpoint.wsUrl, { connectTimeoutMs: 30000 });
    const res = await sock.send("Target.getTargets");
    const pages = (res.targetInfos || [])
      .filter((t) => t.type === "page" && t.url && !t.url.startsWith("devtools://"))
      .map((t) => ({
        targetId: t.targetId,
        title: t.title || "",
        url: t.url,
        webSocketDebuggerUrl: ""
      }));
    return { endpoint, pages };
  }

  async resolvePage({ targetId = "", tabUrlMatch = "" } = {}) {
    const { endpoint, pages } = await this.listPages();
    if (pages.length === 0) {
      throw new DropBridgeCdpError("NO_OPEN_PAGES", "Connected to Chrome, but no normal browser pages/tabs are open.");
    }

    if (targetId) {
      const exact = pages.find((p) => p.targetId === targetId);
      if (!exact) {
        throw new DropBridgeCdpError("TARGET_NOT_FOUND", `No open Chrome tab found with targetId "${targetId}".`, {
          availableTabs: pages.map((p) => ({ targetId: p.targetId, title: p.title, url: p.url }))
        });
      }
      return { endpoint, page: exact };
    }

    if (tabUrlMatch) {
      const needle = String(tabUrlMatch).toLowerCase();
      const matches = pages.filter(
        (p) => p.url.toLowerCase().includes(needle) || p.title.toLowerCase().includes(needle)
      );
      if (matches.length === 0) {
        throw new DropBridgeCdpError("TAB_NOT_FOUND", `No open Chrome tab matches "${tabUrlMatch}".`, {
          availableTabs: pages.map((p) => ({ targetId: p.targetId, title: p.title, url: p.url }))
        });
      }
      return { endpoint, page: matches[0], ambiguousCount: matches.length };
    }

    return { endpoint, page: pages[0] };
  }

  async openTab(url) {
    const endpoint = await this.discoverEndpoint();
    let wsUrl = endpoint.wsUrl;
    if (!wsUrl && endpoint.mode === "http") {
      const version = await fetchJsonWithTimeout(`${endpoint.httpUrl}/json/version`, 2500);
      wsUrl = version.webSocketDebuggerUrl;
    }
    if (!wsUrl) {
      throw new DropBridgeCdpError("NO_BROWSER_WS", "Browser-level WebSocket URL unavailable to open a new tab.");
    }
    const sock = await this.ensureBrowserSocket(wsUrl, { connectTimeoutMs: 30000 });
    const created = await sock.send("Target.createTarget", { url });
    return { targetId: created.targetId, url };
  }

  // Serializes operations targeting the same tab so concurrent tool calls never collide
  enqueueForTarget(targetId, task) {
    const prev = this.targetQueues.get(targetId) || Promise.resolve();
    const next = prev.then(task, task);
    const tail = next.then(
      () => {
        if (this.targetQueues.get(targetId) === tail) {
          this.targetQueues.delete(targetId);
        }
      },
      () => {
        if (this.targetQueues.get(targetId) === tail) {
          this.targetQueues.delete(targetId);
        }
      }
    );
    this.targetQueues.set(targetId, tail);
    return next;
  }

  async withPageSession(matchOpts, fn) {
    const { endpoint, page } = await this.resolvePage(matchOpts);

    return this.enqueueForTarget(page.targetId, async () => {
      const useDirectPageWs = endpoint.mode === "http" && page.webSocketDebuggerUrl;
      let sock;
      let ownsSocket = false;
      if (useDirectPageWs) {
        sock = new CdpSocket(page.webSocketDebuggerUrl, { timeoutMs: 20000 });
        await sock.connect();
        ownsSocket = true;
      } else {
        sock = await this.ensureBrowserSocket(endpoint.wsUrl, { connectTimeoutMs: 30000 });
      }

      let sessionId = undefined;
      try {
        if (!useDirectPageWs) {
          const attached = await sock.send("Target.attachToTarget", {
            targetId: page.targetId,
            flatten: true
          });
          sessionId = attached.sessionId;
        }

        const session = {
          page,
          endpoint,
          sessionId,
          send: (method, params = {}, opts = {}) =>
            sock.send(method, params, { ...opts, sessionId }),
          waitForEvent: (method, opts = {}) =>
            sock.waitForEvent(method, { ...opts, sessionId })
        };

        return await fn(session);
      } finally {
        if (sessionId) {
          await sock.send("Target.detachFromTarget", { sessionId }).catch(() => {});
        }
        if (ownsSocket) {
          sock.close();
        }
      }
    });
  }
}

// ============================================================================
// In-Page DOM Query Helpers (Supports Shadow DOM + Visible Text Matching)
// ============================================================================
export function buildFindElementExpression({ selector = "", textMatch = "", index = 0, tagFilter = "" }) {
  const argsJson = JSON.stringify({
    selector: String(selector || ""),
    textMatch: String(textMatch || "").trim().toLowerCase(),
    index: Math.max(0, Number(index) || 0),
    tagFilter: String(tagFilter || "").trim().toLowerCase()
  });

  return `(() => {
    const opts = ${argsJson};
    function collectRoots(root, out = []) {
      out.push(root);
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      let node = walker.nextNode();
      while (node) {
        if (node.shadowRoot) collectRoots(node.shadowRoot, out);
        node = walker.nextNode();
      }
      return out;
    }
    const roots = collectRoots(document);
    let matches = [];
    if (opts.selector) {
      for (const r of roots) {
        try {
          matches.push(...r.querySelectorAll(opts.selector));
        } catch (e) {}
      }
    } else {
      const sel = opts.tagFilter || 'button, a, label, [role="button"], input[type="file"]';
      for (const r of roots) {
        try {
          matches.push(...r.querySelectorAll(sel));
        } catch (e) {}
      }
    }
    if (opts.textMatch) {
      matches = matches.filter((el) => {
        const hay = [
          el.innerText || "",
          el.textContent || "",
          el.getAttribute?.("aria-label") || "",
          el.getAttribute?.("title") || "",
          el.getAttribute?.("placeholder") || "",
          el.getAttribute?.("name") || ""
        ].join(" ").toLowerCase();
        return hay.includes(opts.textMatch);
      });
    }
    return matches[opts.index] || null;
  })()`;
}

export async function resolveElementObjectId(session, queryOpts) {
  const expr = buildFindElementExpression(queryOpts);
  const evalRes = await session.send("Runtime.evaluate", {
    expression: expr,
    returnByValue: false
  });
  if (evalRes.exceptionDetails) {
    throw new DropBridgeCdpError(
      "DOM_QUERY_ERROR",
      evalRes.exceptionDetails.text || "DOM query threw an exception."
    );
  }
  const objectId = evalRes?.result?.objectId;
  if (!objectId || evalRes?.result?.subtype === "null") {
    throw new DropBridgeCdpError(
      "ELEMENT_NOT_FOUND",
      `Target element not found (selector="${queryOpts.selector || ""}", textMatch="${queryOpts.textMatch || ""}", index=${queryOpts.index || 0}).`
    );
  }
  return objectId;
}

export async function resolveBackendNodeId(session, objectId) {
  const described = await session.send("DOM.describeNode", { objectId });
  const backendNodeId = described?.node?.backendNodeId;
  if (!backendNodeId) {
    throw new DropBridgeCdpError("NODE_DESCRIBE_FAILED", "Could not resolve CDP backendNodeId for element.");
  }
  return { backendNodeId, node: described.node };
}

export async function clickElementTrusted(session, objectId) {
  await session.send("Page.bringToFront").catch(() => {});

  const rectRes = await session.send("Runtime.callFunctionOn", {
    objectId,
    returnByValue: true,
    functionDeclaration: `function() {
      this.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      const r = this.getBoundingClientRect();
      return {
        x: r.left + r.width / 2,
        y: r.top + r.height / 2,
        width: r.width,
        height: r.height,
        tag: this.tagName,
        text: (this.innerText || this.getAttribute?.("aria-label") || "").trim().slice(0, 100)
      };
    }`
  });

  const rect = rectRes?.result?.value;
  if (!rect || rect.width <= 0 || rect.height <= 0) {
    throw new DropBridgeCdpError(
      "ELEMENT_NOT_VISIBLE",
      "Target trigger element has zero bounding box (hidden or off-layout) and cannot receive a trusted click."
    );
  }

  const x = Math.round(rect.x);
  const y = Math.round(rect.y);

  await session.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none" });
  await session.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await session.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });

  return { x, y, tag: rect.tag, text: rect.text };
}
