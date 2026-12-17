/**
 * Unsafe deserialization & dynamic code execution scanner (zero external dependencies).
 * Python, JS/TS, PHP, Java, Ruby.
 */
import path from "node:path";

const LANG_BY_EXT = {
  ".py": "py", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
  ".php": "php", ".java": "java", ".kt": "java", ".rb": "rb",
};

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  return Boolean(LANG_BY_EXT[path.extname(norm)]);
}

export function langOf(file) {
  return LANG_BY_EXT[path.extname(String(file || "").toLowerCase())] || "js";
}

function codeLines(text, lang) {
  let src = String(text || "");
  const cStyle = lang === "js" || lang === "java" || lang === "php";
  if (cStyle) src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => {
    let l = line;
    if (cStyle) l = l.replace(/(^|[^:"'`\\])\/\/.*$/, "$1");
    if (lang === "py" || lang === "rb" || lang === "php") l = l.replace(/(^|\s)#(?![{\[]).*$/, "$1");
    return l;
  });
}

const RULES = [
  {
    id: "PICKLE_FAMILY_LOAD", severity: "CRITICAL", langs: ["py"],
    re: /\b(?:pickle|cPickle|_pickle|dill|cloudpickle|jsonpickle)\.(?:loads?|decode|Unpickler)\s*\(|\b(?:pd|pandas)\.read_pickle\s*\(|\bjoblib\.load\s*\(|\bshelve\.open\s*\(/,
    message: "pickle-family deserialization executes arbitrary code embedded in the payload (`__reduce__`): loading an untrusted file or blob is remote code execution.",
    fixHint: "Use a data-only format (JSON, MessagePack, Parquet, safetensors) or sign and verify the blob with HMAC before unpickling trusted data only.",
  },
  {
    id: "TORCH_NUMPY_PICKLE_LOAD", severity: "HIGH", langs: ["py"],
    test: (code) => {
      const t = /\btorch\.load\s*\(/.exec(code);
      if (t && !/weights_only\s*=\s*True/.test(code)) return t;
      return /\b(?:np|numpy)\.load\s*\([^)]*allow_pickle\s*=\s*True/.exec(code);
    },
    message: "`torch.load()` without `weights_only=True` / `np.load(allow_pickle=True)` unpickles arbitrary objects from model or array files downloaded from the internet.",
    fixHint: "Use `torch.load(path, weights_only=True)` (or safetensors) and `np.load(path, allow_pickle=False)`.",
  },
  {
    id: "YAML_UNSAFE_LOAD", severity: "CRITICAL", langs: ["py", "rb"],
    test: (code, lang) => {
      if (lang === "rb") return /\b(?:YAML|Psych)\.(?:load|unsafe_load|load_file)\s*\((?![^)]*permitted_classes)/.exec(code);
      const direct = /\byaml\.(?:unsafe_load|full_load|unsafe_load_all|full_load_all)\s*\(/.exec(code);
      if (direct) return direct;
      const load = /\byaml\.load(?:_all)?\s*\(/.exec(code);
      if (load && !/Loader\s*=\s*(?:yaml\.)?C?SafeLoader/.test(code)) return load;
      return null;
    },
    message: "Unsafe YAML loading constructs arbitrary objects (`!!python/object/apply:os.system`), turning a config or upload into code execution.",
    fixHint: "Use `yaml.safe_load()` (Python) or `YAML.safe_load` (Ruby).",
  },
  {
    id: "DYNAMIC_CODE_EVAL", severity: "CRITICAL", langs: ["py", "js", "php", "rb"],
    test: (code, lang) => {
      if (lang === "py") return /(?<![\w.])(?:eval|exec)\s*\(/.exec(code);
      if (lang === "js") return /(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInContext|runInThisContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]/.exec(code);
      if (lang === "php") return /(?<![\w>])(?:eval|assert|create_function)\s*\(/.exec(code);
      if (lang === "rb") return /(?<![\w.])(?:eval|instance_eval|class_eval)\s*\(/.exec(code);
      return null;
    },
    message: "Dynamic code evaluation runs attacker-influenced strings as code.",
    fixHint: "Parse data instead of executing it: `ast.literal_eval` / `json.loads` (Python), `JSON.parse` (JS), a lookup table of allowed operations, or a sandboxed expression parser.",
  },
  {
    id: "NATIVE_OBJECT_DESERIALIZER", severity: "CRITICAL", langs: ["java", "php", "js", "rb"],
    test: (code, lang) => {
      if (lang === "java") return /\bnew\s+ObjectInputStream\s*\(|\bnew\s+XMLDecoder\s*\(|\bXStream\s*\(\s*\)|\.enableDefaultTyping\s*\(/.exec(code);
      if (lang === "php") { const u = /(?<![\w>])unserialize\s*\(/.exec(code); return u && !/allowed_classes/.test(code) ? u : null; }
      if (lang === "js") return /\brequire\s*\(\s*["'](?:node-serialize|funcster|serialize-to-js)["']\s*\)|\bfrom\s+["'](?:node-serialize|funcster|serialize-to-js)["']|\.unserialize\s*\(/.exec(code);
      if (lang === "rb") return /\bMarshal\.load\s*\(|\bOj\.load\s*\((?![^)]*mode:\s*:strict)/.exec(code);
      return null;
    },
    message: "Native object deserializers (Java ObjectInputStream, PHP unserialize, Ruby Marshal, node-serialize) instantiate attacker-chosen classes and trigger gadget chains.",
    fixHint: "Exchange plain JSON (`json_decode`, `JSON.parse`, Jackson without default typing) or enforce a strict class allowlist (`ObjectInputFilter`, `allowed_classes => false`).",
  },
];

export function scanText(rawText, fileLabel = "app/loader.py") {
  const lang = langOf(fileLabel);
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, lang);
  const findings = [];
  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    for (const rule of RULES) {
      if (!rule.langs.includes(lang)) continue;
      const m = rule.test ? rule.test(code, lang) : rule.re.exec(code);
      if (!m) continue;
      findings.push({ ruleId: rule.id, severity: rule.severity, file: fileLabel, line: i + 1, column: m.index + 1, snippet: String(rawLines[i] || "").trim().slice(0, 140), message: rule.message, fixHint: rule.fixHint });
    }
  }
  return findings;
}
