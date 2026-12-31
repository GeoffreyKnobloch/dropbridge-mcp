// ============================================================================
// DropBridge MCP — Zero-Dependency MCP Stdio Server Transport (JSON-RPC 2.0)
//   Supports MCP 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25.
//   Strict stdout purity: all logs route exclusively to stderr.
// ============================================================================
import readline from "node:readline";

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2024-11-05",
  "2025-03-26",
  "2025-06-18",
  "2025-11-25"
]);

export function logStderr(tag, ...parts) {
  try {
    const line = parts
      .map((p) => (typeof p === "string" ? p : JSON.stringify(p)))
      .join(" ");
    process.stderr.write(`[${tag}] ${line}\n`);
  } catch { /* ignore */ }
}

export function createStdioMcpServer({ name, version = "1.0.0", instructions = "", tools = [] }) {
  const toolMap = new Map();
  for (const t of tools) {
    if (!t || !t.name || typeof t.handler !== "function") {
      throw new Error(`Invalid MCP tool definition: ${t?.name || "(unnamed)"}`);
    }
    toolMap.set(t.name, t);
  }

  // Guard stdout from accidental console.log calls
  console.log = (...args) => logStderr(name, ...args);
  console.info = (...args) => logStderr(name, ...args);
  console.warn = (...args) => logStderr(name, ...args);

  function send(msg) {
    try {
      process.stdout.write(`${JSON.stringify(msg)}\n`);
    } catch (err) {
      logStderr(name, "stdout write failed:", err?.message || String(err));
    }
  }

  function sendResult(id, result) {
    send({ jsonrpc: "2.0", id, result });
  }

  function sendError(id, code, message, data = undefined) {
    const error = { code, message };
    if (data !== undefined) error.data = data;
    send({ jsonrpc: "2.0", id, error });
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg !== "object") return null;
    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== null && msg.id !== undefined;
    const method = String(msg.method || "");

    if (!hasId) {
      return null;
    }

    const id = msg.id;
    try {
      if (method === "initialize") {
        const requested = String(msg.params?.protocolVersion || "");
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requested) ? requested : "2025-03-26";
        const result = {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false }
          },
          serverInfo: { name, version }
        };
        if (instructions) result.instructions = instructions;
        return { jsonrpc: "2.0", id, result };
      }

      if (method === "ping") {
        return { jsonrpc: "2.0", id, result: {} };
      }

      if (method === "tools/list") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            tools: Array.from(toolMap.values()).map((t) => {
              const def = {
                name: t.name,
                ...(t.title ? { title: t.title } : {}),
                description: t.description,
                inputSchema: t.inputSchema || { type: "object", properties: {} }
              };
              if (t.annotations && typeof t.annotations === "object") {
                def.annotations = t.annotations;
              }
              return def;
            })
          }
        };
      }

      if (method === "resources/list") {
        return { jsonrpc: "2.0", id, result: { resources: [] } };
      }

      if (method === "prompts/list") {
        return { jsonrpc: "2.0", id, result: { prompts: [] } };
      }

      if (method === "tools/call") {
        const toolName = String(msg.params?.name || "");
        const args = msg.params?.arguments && typeof msg.params.arguments === "object" ? msg.params.arguments : {};
        const tool = toolMap.get(toolName);
        if (!tool) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${toolName}` } };
        }
        try {
          const out = await tool.handler(args);
          if (out && Array.isArray(out.content)) {
            return { jsonrpc: "2.0", id, result: out };
          }
          const text = typeof out === "string" ? out : JSON.stringify(out, null, 2);
          return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: false } };
        } catch (toolErr) {
          const errPayload = {
            error: toolErr?.code || toolErr?.name || "TOOL_ERROR",
            message: toolErr?.message || String(toolErr),
            ...(toolErr?.details ? { details: toolErr.details } : {})
          };
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(errPayload, null, 2) }],
              isError: true
            }
          };
        }
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
    } catch (err) {
      return { jsonrpc: "2.0", id, error: { code: -32603, message: err?.message || "Internal server error" } };
    }
  }

  function start() {
    process.stdin.setEncoding("utf8");
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity
    });
    rl.on("line", (rawLine) => {
      const line = String(rawLine || "").trim();
      if (!line) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (err) {
        logStderr(name, "Malformed JSON line ignored:", err?.message || String(err));
        return;
      }
      Promise.resolve(handleMessage(msg))
        .then((response) => {
          if (response) send(response);
        })
        .catch((err) => {
          logStderr(name, "Unhandled message error:", err?.message || String(err));
        });
    });
    rl.on("close", () => process.exit(0));
    process.on("SIGINT", () => process.exit(0));
    process.on("SIGTERM", () => process.exit(0));
    logStderr(name, `DropBridge MCP v${version} ready (${toolMap.size} tools)`);
  }

  return { start, handleMessage, sendResult, sendError };
}
