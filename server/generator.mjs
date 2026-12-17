/**
 * Safe deserialization & eval rewriter (zero external dependencies).
 */
export function generate({ input = "" } = {}) {
  const src = String(input || "");
  if (!src.trim()) {
    return { ok: false, error: "Provide a source snippet to rewrite safely." };
  }

  let out = src;
  let replacements = 0;
  const countReplace = (regex, replacer) => {
    out = out.replace(regex, (...args) => {
      replacements += 1;
      return typeof replacer === "function" ? replacer(...args) : replacer;
    });
  };

  // 1. yaml.unsafe_load / yaml.full_load -> yaml.safe_load
  countReplace(/\byaml\.(?:unsafe_load|full_load)(_all)?\s*\(/g, (_m, all) => `yaml.safe_load${all || ""}(`);

  // 2. yaml.load(...) without SafeLoader -> yaml.safe_load(...)
  out = out.replace(/\byaml\.load(_all)?\s*\(([^()\n]*(?:\([^()\n]*\)[^()\n]*)*)\)/g, (full, all, args) => {
    if (/C?SafeLoader/.test(args)) return full;
    replacements += 1;
    const cleaned = args.replace(/\s*,\s*Loader\s*=\s*(?:yaml\.)?\w+/g, "");
    return `yaml.safe_load${all || ""}(${cleaned})`;
  });

  // 3. torch.load(...) without weights_only=True
  out = out.replace(/\btorch\.load\s*\(([^()\n]*(?:\([^()\n]*\)[^()\n]*)*)\)/g, (full, args) => {
    if (/weights_only\s*=\s*True/.test(args)) return full;
    replacements += 1;
    if (/weights_only\s*=\s*False/.test(args)) {
      return `torch.load(${args.replace(/weights_only\s*=\s*False/, "weights_only=True")})`;
    }
    return `torch.load(${args.trim() ? `${args}, weights_only=True` : "weights_only=True"})`;
  });

  // 4. np.load(..., allow_pickle=True) -> allow_pickle=False
  countReplace(/\ballow_pickle\s*=\s*True\b/g, "allow_pickle=False");

  // 5. pickle -> json
  countReplace(/^(\s*)import\s+pickle\b(.*)$/gm, "$1import json$2");
  countReplace(/\bpickle\.loads\s*\(/g, "json.loads(");
  countReplace(/\bpickle\.load\s*\(/g, "json.load(");

  // 6. Python/bare eval(...) -> ast.literal_eval(...)
  let usedAst = false;
  out = out.replace(/(?<![\w.])eval\s*\(/g, () => {
    replacements += 1;
    usedAst = true;
    return "ast.literal_eval(";
  });
  if (usedAst && !/^\s*import\s+ast\b/m.test(out)) {
    out = `import ast\n${out}`;
  }

  // 7. PHP unserialize($raw) without allowed_classes -> json_decode($raw, true)
  out = out.replace(/(?<![\w>])unserialize\s*\(([^)]+)\)/g, (full, args) => {
    if (/allowed_classes/.test(args)) return full;
    replacements += 1;
    return `json_decode(${args.trim()}, true)`;
  });

  return { ok: true, replacements, rewritten: out, code: out };
}
