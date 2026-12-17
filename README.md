# dsh-deserialize-guard

Zero-token unsafe deserialization & dynamic code execution auditor for Python, JS/TS, PHP, Java and Ruby: flags pickle/dill/joblib loads, torch.load without weights_only, np.load(allow_pickle=True), unsafe yaml.load, eval/exec/new Function, unserialize(), ObjectInputStream and Marshal.load, plus a one-click safe rewriter.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `deserialize_guard_scan`: Scan Python, JS/TS, PHP, Java and Ruby files for unsafe deserialization and dynamic code execution: pickle/dill/joblib, torch.load without weights_only, allow_pickle=True, unsafe yaml.load, eval/exec/new Function, unserialize(), ObjectInputStream, Marshal.load.
- `deserialize_guard_rewrite`: Rewrite a code snippet into safe equivalents: yaml.safe_load, torch.load(weights_only=True), allow_pickle=False, json instead of pickle, ast.literal_eval/JSON.parse instead of eval, json_decode instead of unserialize.

## Develop

```bash
npm run check
```

## License

MIT
