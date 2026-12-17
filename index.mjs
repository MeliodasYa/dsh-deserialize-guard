/**
 * dsh-deserialize-guard - Host Entry (Cordis plugin).
 */
import { ownerAdmission, sendJson } from "./server/auth.mjs";
import { createAuditService } from "./server/service.mjs";

export const name = "dsh-deserialize-guard";
const API_PREFIX = "/dsh-deserialize-guard/api";

export function apply(ctx) {
  const service = createAuditService({ ctx });

  ctx.on?.("fs/write-intent", (payload) => {
    try {
      const target = payload?.path || payload?.filePath || "";
      const content = payload?.content || payload?.new_content || "";
      if (target && content) service.observeWriteIntent(target, content);
    } catch {}
  });

  ctx.inject?.(["tools"], (toolCtx) => {
    const tools = toolCtx?.tools;
    if (!tools?.register) return;
    tools.register({
      name: "deserialize_guard_scan",
      description: "Scan Python, JS/TS, PHP, Java and Ruby files for unsafe deserialization and dynamic code execution: pickle/dill/joblib, torch.load without weights_only, allow_pickle=True, unsafe yaml.load, eval/exec/new Function, unserialize(), ObjectInputStream, Marshal.load.",
      parameters: { type: "object", properties: { cwd: { type: "string" }, files: { type: "array", items: { type: "string" } } } },
      output: { schema: { type: "string" }, render: (_args, value) => [{ type: "text", text: String(value) }] },
      async execute(args = {}) { return JSON.stringify(service.scanWorkspace(args), null, 2); },
    });
    tools.register({
      name: "deserialize_guard_rewrite",
      description: "Rewrite a code snippet into safe equivalents: yaml.safe_load, torch.load(weights_only=True), allow_pickle=False, json instead of pickle, ast.literal_eval/JSON.parse instead of eval, json_decode instead of unserialize.",
      parameters: { type: "object", properties: { input: { type: "string" } }, required: ["input"] },
      output: { schema: { type: "string" }, render: (_args, value) => [{ type: "text", text: String(value) }] },
      async execute(args = {}) { return JSON.stringify(service.generate(args), null, 2); },
    });
  });

  ctx.inject?.(["connection", "webServer"], (webCtx) => {
    const registerFn = () =>
      webCtx.webServer.register({
        kind: "prefix",
        path: API_PREFIX,
        auth: "required",
        handler: async (req, res, peer) => {
          const admission = ownerAdmission(webCtx.connection, req, peer);
          if (!admission.ok) { sendJson(res, admission.status, { ok: false, error: "unauthorized" }); return; }
          let url;
          try { url = new URL(req.url || "/", "http://localhost"); }
          catch { sendJson(res, 400, { ok: false, error: "invalid-url" }); return; }
          const route = url.pathname.slice(API_PREFIX.length) || "/";
          try { await service.handleHttp(req, res, { route, url, method: req.method || "GET" }); }
          catch (error) {
            ctx.logger?.warn?.(`[dsh-deserialize-guard] API error: ${String(error?.message || error)}`);
            sendJson(res, 500, { ok: false, error: "internal", message: String(error?.message || error) });
          }
        },
      });
    if (typeof webCtx.effect === "function") webCtx.effect(registerFn, "dsh-deserialize-guard: API routes");
    else registerFn();
  });
}

export default { name, apply };
