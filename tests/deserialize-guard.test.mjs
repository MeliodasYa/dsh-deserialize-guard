import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches all 5 unsafe deserialization & dynamic eval rules across languages", () => {
  const py = `
import pickle, yaml, torch, numpy as np
data = pickle.loads(blob)
model = torch.load("weights.pt")
arr = np.load("data.npy", allow_pickle=True)
cfg = yaml.load(open("cfg.yml"))
res = eval(user_expr)
safe_cfg = yaml.safe_load(open("ok.yml"))
safe_model = torch.load("ok.pt", weights_only=True)
`;
  const pyRules = new Set(scanText(py, "app/loader.py").map((f) => f.ruleId));
  for (const r of ["PICKLE_FAMILY_LOAD", "TORCH_NUMPY_PICKLE_LOAD", "YAML_UNSAFE_LOAD", "DYNAMIC_CODE_EVAL"]) {
    assert.ok(pyRules.has(r), r);
  }

  const jsRules = new Set(scanText('const f = new Function("x", code);\nconst n = eval(expr);\nconst o = require("node-serialize").unserialize(raw);', "src/run.js").map((f) => f.ruleId));
  assert.ok(jsRules.has("DYNAMIC_CODE_EVAL"));
  assert.ok(jsRules.has("NATIVE_OBJECT_DESERIALIZER"));

  assert.equal(scanText("$x = unserialize($raw);", "index.php")[0].ruleId, "NATIVE_OBJECT_DESERIALIZER");
  assert.equal(scanText("new ObjectInputStream(in);", "Loader.java")[0].ruleId, "NATIVE_OBJECT_DESERIALIZER");
  assert.equal(scanText("Marshal.load(blob)", "loader.rb")[0].ruleId, "NATIVE_OBJECT_DESERIALIZER");

  assert.equal(scanText('JSON.parse(raw); yaml.safe_load(raw);', "ok.py").length, 0);
});

test("Safe rewriter converts Python pickle/yaml/torch/eval and PHP unserialize cleanly", () => {
  const sample = `import pickle
import yaml
import torch

cfg = yaml.load(open("cfg.yml"))
state = pickle.loads(blob)
model = torch.load("model.pt")
expr = eval(user_text)`;
  const res = generate({ input: sample });
  assert.equal(res.ok, true);
  assert.ok(res.replacements >= 5);
  assert.ok(res.code.includes("yaml.safe_load("));
  assert.ok(res.code.includes("json.loads("));
  assert.ok(res.code.includes("weights_only=True"));
  assert.ok(res.code.includes("ast.literal_eval("));
  assert.equal(scanText(res.code, "safe.py").length, 0);

  const php = generate({ input: "$data = unserialize($payload);" });
  assert.equal(php.ok, true);
  assert.ok(php.code.includes("json_decode($payload, true)"));
  assert.equal(scanText(php.code, "safe.php").length, 0);
  assert.equal(generate({ input: "   " }).ok, false);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-deserialize-guard/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-deserialize-guard/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
