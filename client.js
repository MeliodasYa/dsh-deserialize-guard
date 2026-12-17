/**
 * dsh-deserialize-guard — Browser UI (Apple HIG Deserialize Guard Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-deserialize-guard",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-deserialize-guard-panel";
    const SIDE_ID = "dsh-deserialize-guard-side";
    const API_BASE = "/dsh-deserialize-guard/api";
    const STYLE_ID = "dsh-deserialize-guard-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "Deserialize Guard",
        "subtitle": "pickle / joblib · torch.load · yaml.load · eval / exec · unserialize · ObjectInputStream",
        "auditTab": "RCE Sinks",
        "guardTab": "Safe Rewriter",
        "hits": "RCE Sinks",
        "scanBtn": "Audit Deserializers",
        "genBtn": "Rewrite Safely",
        "noScan": "Click Audit Deserializers to find pickle, unsafe YAML, eval and native object deserializers that turn untrusted bytes into code execution.",
        "cleanMsg": "No unsafe deserializers or dynamic code execution sinks detected."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "Deserialize Guard 反序列化 RCE 盾",
        "subtitle": "pickle / joblib · torch.load · yaml.load · eval / exec · unserialize · ObjectInputStream",
        "auditTab": "RCE 隐患",
        "guardTab": "安全改写",
        "hits": "RCE 隐患",
        "scanBtn": "审计反序列化",
        "genBtn": "一键安全改写",
        "noScan": "点击「审计反序列化」，找出加载一个文件就能被远程执行代码的 pickle、yaml.load 与 eval。",
        "cleanMsg": "未发现不安全反序列化或动态代码执行，数据就只是数据！"
      }
    };

    const CSS = `
.dg-root { --dg-bg:#f5f5f7; --dg-surface:#ffffff; --dg-glass:rgba(255,255,255,0.78); --dg-fill:rgba(118,118,128,0.12); --dg-border:rgba(60,60,67,0.12); --dg-text:#1d1d1f; --dg-text-2:rgba(29,29,31,0.68); --dg-blue:#0071e3; --dg-green:#248a3d; --dg-red:#d70015; --dg-red-tint:rgba(255,59,48,0.14); --dg-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --dg-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--dg-font); color:var(--dg-text); background:var(--dg-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .dg-root,[data-theme="dark"] .dg-root,[data-color-mode="dark"] .dg-root { --dg-bg:#000000; --dg-surface:#1c1c1e; --dg-glass:rgba(28,28,30,0.78); --dg-fill:rgba(118,118,128,0.24); --dg-border:rgba(255,255,255,0.12); --dg-text:#f5f5f7; --dg-text-2:rgba(245,245,247,0.70); --dg-blue:#0a84ff; --dg-green:#30d158; --dg-red:#ff453a; --dg-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .dg-root { --dg-bg:#000000; --dg-surface:#1c1c1e; --dg-glass:rgba(28,28,30,0.78); --dg-fill:rgba(118,118,128,0.24); --dg-border:rgba(255,255,255,0.12); --dg-text:#f5f5f7; --dg-text-2:rgba(245,245,247,0.70); --dg-blue:#0a84ff; --dg-green:#30d158; --dg-red:#ff453a; --dg-red-tint:rgba(255,69,58,0.18); } }
.dg-num { font-variant-numeric:tabular-nums; }
.dg-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--dg-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--dg-border); flex-wrap:wrap; }
.dg-seg { display:inline-flex; padding:2px; gap:2px; background:var(--dg-fill); border-radius:10px; }
.dg-seg button { border:0; background:transparent; color:var(--dg-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.dg-seg button[aria-selected="true"] { background:var(--dg-surface); color:var(--dg-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.dg-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--dg-fill); color:var(--dg-text); }
.dg-btn-primary { background:var(--dg-blue); color:#fff; }
.dg-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.dg-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.dg-card { background:var(--dg-surface); border:1px solid var(--dg-border); border-radius:14px; padding:13px 15px; }
.dg-kpi-label { font-size:11px; color:var(--dg-text-2); font-weight:500; }
.dg-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.dg-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--dg-border); background:var(--dg-fill); cursor:pointer; }
.dg-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.dg-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--dg-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--dg-text); font-family:var(--dg-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M8 4L6 4L6 10L4 12L6 14L6 20L8 20M16 4L18 4L18 10L20 12L18 14L18 20L16 20M10 12L14 12" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "dg-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("import pickle\nimport yaml\nimport torch\n\ncfg = yaml.load(open(\"cfg.yml\"))\nstate = pickle.loads(blob)\nmodel = torch.load(\"model.pt\")\nexpr = eval(user_text)");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "dg-root" },
        h("div", { className: "dg-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--dg-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "dg-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "dg-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "dg-btn dg-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "dg-body" },
          h("div", { className: "dg-bento dg-num" },
            h("div", { className: "dg-card" }, h("div", { className: "dg-kpi-label" }, t.filesScanned), h("div", { className: "dg-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "dg-card" }, h("div", { className: "dg-kpi-label" }, t.hits), h("div", { className: "dg-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--dg-red)" : "var(--dg-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "dg-card" }, h("div", { className: "dg-kpi-label" }, t.critical), h("div", { className: "dg-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--dg-red)" : "var(--dg-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "dg-card" }, h("div", { className: "dg-kpi-label" }, t.liveAlerts), h("div", { className: "dg-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "dg-card", style: { color: "var(--dg-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "dg-card", style: { color: "var(--dg-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "dg-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--dg-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "dg-badge", style: { background: "var(--dg-red-tint)", color: "var(--dg-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--dg-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--dg-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "dg-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "dg-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "dg-btn dg-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--dg-mono)", fontSize: 11.5, background: "var(--dg-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "dg-pill dg-num", onClick, title: "Open Deserialize Guard" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `DESER · ${c} sinks` : "DESER · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 76, label: () => "Deserialize Guard" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "Deserialize Guard",
          guide: [{ id: "dgguide", order: 66, title: () => "Deserialize Guard", description: () => "Unsafe Deserialization & Eval Auditor" }],
        }), "dsh-deserialize-guard: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-deserialize-guard-hdr", order: 48 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
