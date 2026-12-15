(() => {
  "use strict";
  const T = self.Thompson;
  const $ = (s) => document.querySelector(s);
  const NS = "http://www.w3.org/2000/svg";
  const el = (tag, attrs = {}, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (parent) parent.appendChild(e);
    return e;
  };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const fmt = (n) => (n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e4 ? (n / 1e3).toFixed(0) + "k" : String(n));
  const SUP = { 2: "²", 3: "³", 4: "⁴", 5: "⁵" };

  const PRESETS = [
    { label: "Stack Overflow, 2016", re: "^[\\s\\u200c]+|[\\s\\u200c]+$", flags: "",
      note: "The whitespace-trimming regex behind Stack Overflow's July 2016 outage. One post with about 20,000 spaces was enough." },
    { label: "OWASP email", re: "^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$", flags: "",
      note: "An email validator used as an example in OWASP's ReDoS article." },
    { label: "words and spaces", re: "^(\\w+\\s?)*$", flags: "", note: "\"Words separated by single spaces.\" It looks harmless." },
    { label: ".*(?:.*=.*)", re: ".*(?:.*=.*)", flags: "", note: "The core of the regex in Cloudflare's July 2019 outage: three .* that can split the same text O(n³) ways." },
    { label: "(a+)+", re: "^(a+)+$", flags: "", note: "The textbook case of nested quantifiers." },
    { label: "UUID", re: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", flags: "i", note: "A safe one, for comparison." },
    { label: "email (safe)", re: "^[a-z0-9._%+-]+@[a-z0-9-]+(\\.[a-z0-9-]+)+$", flags: "i", note: "An email pattern written so that no two parts can match the same text." },
  ];

  let R = null, gen = 0;

  // ── the check ─────────────────────────────────────────────────────────────────────────────────────
  function check() {
    const myGen = ++gen;
    const input = $("#re").value.trim(), flags = $("#flags").value.trim();
    history.replaceState(null, "", "#re=" + encodeURIComponent(input) + (flags ? "&flags=" + encodeURIComponent(flags) : ""));
    document.querySelectorAll("#presets button").forEach((b) => b.classList.toggle("on", b.dataset.re === input));
    if (!input) { $("#verdict").innerHTML = ""; $("#attackcard").innerHTML = ""; $("#fixcard").innerHTML = ""; $("#racebox").hidden = true; return; }
    try { R = T.analyze(input, { flags }); } catch (e) {
      R = null;
      $("#verdict").className = "verdict unk";
      $("#verdict").innerHTML = `<div class="vt"><span class="icon">?</span>Can't analyse this pattern</div><div class="vd">${esc(e.message)}.</div>`;
      $("#attackcard").innerHTML = ""; $("#fixcard").innerHTML = ""; $("#racebox").hidden = true;
      return;
    }
    renderVerdict();
    renderAttack();
    renderFix();
    if (R.attack) { $("#racebox").hidden = false; race(myGen); } else $("#racebox").hidden = true;
    const p = PRESETS.find((p) => p.re === input);
    if (p) $("#verdict").insertAdjacentHTML("beforeend", `<div class="pnote">${esc(p.note)}</div>`);
    $("#str").value = R.attack ? R.attack.prefix + R.attack.pump.repeat(3) + R.attack.suffix : "";
    if ($("#under").open) renderViews();
  }

  function highlighted() {
    const s = R.src, mark = new Array(s.length).fill(false);
    for (const [a, b] of R.spans) for (let i = a; i < b; i++) mark[i] = true;
    let out = "", on = false;
    for (let i = 0; i < s.length; i++) {
      if (mark[i] !== on) { out += mark[i] ? "<mark>" : "</mark>"; on = mark[i]; }
      out += esc(s[i]);
    }
    return out + (on ? "</mark>" : "");
  }

  function renderVerdict() {
    const v = $("#verdict");
    const lit = `<code class="lit">/${highlighted()}/${esc(R.flags)}</code>`;
    const g = R.growth;
    const anchoredStart = R.ast.t === "bol" || (R.ast.t === "cat" && R.ast.a[0].t === "bol");
    let html;
    if (R.verdict === "exponential") {
      v.className = "verdict bad";
      html = `<div class="vt"><span class="icon">✖</span>Exponential backtracking (ReDoS)</div>
        <div class="vd">${lit}</div>
        <div class="vd">Each extra <code>${esc(JSON.stringify(R.attack.pump))}</code> multiplies a backtracking engine's work by about <b>×${g.ratio.toFixed(2)}</b>. The highlighted part${R.spans.length > 1 ? "s" : ""} can match the same text in more than one way inside a loop, so the number of ways to fail doubles with each repetition.</div>`;
    } else if (R.verdict === "polynomial") {
      v.className = "verdict warn";
      html = `<div class="vt"><span class="icon">⚠</span>Polynomial backtracking: O(n${SUP[R.degree] || "^" + R.degree})</div>
        <div class="vd">${lit}</div>
        <div class="vd">On an input of length n a backtracking engine takes about n${SUP[R.degree] || "^" + R.degree} steps (measured exponent ${g.degree.toFixed(2)}). The highlighted parts can consume the same run of text in overlapping ways${anchoredStart ? "" : ", and since the pattern isn't anchored with <code>^</code>, <code>.test()</code> retries it at every starting position"}. Short inputs are fine; a few hundred KB is not.</div>`;
    } else if (R.verdict === "safe") {
      v.className = "verdict good";
      html = `<div class="vt"><span class="icon">✓</span>No catastrophic backtracking found</div>
        <div class="vd">${lit}</div>
        <div class="vd">No part of this regex can loop over the same text in two different ways, so a backtracking engine stays linear on it.${R.note ? " " + esc(R.note) : ""}</div>`;
    } else {
      v.className = "verdict unk";
      html = `<div class="vt"><span class="icon">?</span>Couldn't decide</div><div class="vd">${lit}</div><div class="vd">${esc(R.reason || "")}.</div>`;
    }
    if (R.warnings.length) html += `<div class="vd dim">Not analysed: ${R.warnings.map(esc).join(", ")}. Ignoring them can only add ways to match, but a loop <i>inside</i> a lookaround isn't checked.</div>`;
    v.innerHTML = html;
  }

  const jsExpr = (a) => [a.prefix && JSON.stringify(a.prefix), JSON.stringify(a.pump) + ".repeat(n)", a.suffix && JSON.stringify(a.suffix)].filter(Boolean).join(" + ");
  function renderAttack() {
    const c = $("#attackcard");
    if (!R.attack) {
      c.innerHTML = `<h3>Attack input</h3><p class="dim">${R.verdict === "safe" ? "None: there's no ambiguity to exploit." : "None found."}</p>`;
      return;
    }
    const a = R.attack, g = R.growth;
    const okRuns = g.series.filter((r) => r.finished);
    const demoN = R.verdict === "exponential" ? 12 : 8;
    const sample = a.prefix + a.pump.repeat(demoN) + a.suffix;
    c.innerHTML = `<h3>Attack input</h3>
      <pre class="code" id="attackjs">${esc(jsExpr(a))}</pre>
      <div class="btns"><button id="copyattack">Copy as JavaScript</button><span class="dim">e.g. n = ${demoN}: <code>${esc(JSON.stringify(sample))}</code></span></div>
      <p class="dim">Verified before reporting: no match is possible, so a backtracking engine must try every way to fail. Thompson's own backtracker needed ${okRuns.length ? fmt(okRuns[okRuns.length - 1].steps) + " steps at length " + okRuns[okRuns.length - 1].len : "too many steps"}${R.verdict === "exponential" ? `, growing ×${g.ratio.toFixed(2)} per repetition` : ""}.</p>`;
    $("#copyattack").onclick = () => copy(jsExpr(a), $("#copyattack"));
  }

  function renderFix() {
    const c = $("#fixcard");
    if (R.verdict === "safe") {
      c.innerHTML = `<h3>Fix</h3><p>Nothing to fix. Linear-time engines such as RE2, Go's <code>regexp</code> and Rust's <code>regex</code> handle it too.</p><div class="btns"><button id="share">Copy link to this result</button></div>`;
      $("#share").onclick = () => copy(location.href, $("#share"));
      return;
    }
    let rw = null, rv = null;
    if (!R.multiline && !R.warnings.length) {
      try { rw = T.rewrite(R.input, { flags: R.flags.includes("i") ? "i" : "" }); } catch { rw = null; }
      if (rw && rw.equal) { try { rv = T.analyze(rw.regex); } catch { rv = null; } }
    }
    const flagsOut = R.flags.replace("i", "");
    const generic = `<ul class="advice">
        <li>Bound the input: check its length before matching.</li>
        <li>Remove the overlap between the highlighted parts, or bound their repetition (<code>{1,64}</code> instead of <code>+</code>).</li>
        <li>Or use a linear-time engine: RE2 (the <code>re2</code> package in Node, <code>google-re2</code> in Python), Go's <code>regexp</code>, Rust's <code>regex</code>, or .NET's <code>RegexOptions.NonBacktracking</code>.</li></ul>`;
    if (rw && rw.equal && rv && rv.verdict === "safe") {
      const out = `/${rw.regex}/${flagsOut}`;
      c.innerHTML = `<h3>Drop-in safe version</h3>
        <pre class="code">${esc(out)}</pre>
        <div class="btns"><button id="copyfix">Copy</button><button id="tryfix">Check it</button></div>
        <ul class="checks"><li>✓ Matches exactly the same strings: its minimal DFA is identical to yours.</li>
        <li>✓ The same analysis finds no ambiguity in it, so a backtracking engine stays linear.</li>
        <li class="dim">Groups become non-capturing <code>(?:…)</code>; use it where you need a yes/no answer (<code>.test()</code>, validation).</li></ul>`;
      $("#copyfix").onclick = () => copy(out, $("#copyfix"));
      $("#tryfix").onclick = () => { $("#re").value = out; $("#flags").value = ""; check(); };
    } else {
      const why = R.multiline ? "the m flag changes what ^ and $ mean" : R.warnings.length ? "it uses " + R.warnings.join(", ")
        : !rw ? "the pattern has ^ or $ in the middle"
        : rv && rv.verdict !== "safe" ? `every equivalent regex this method produces is still ${rv.verdict} under <code>.test()</code>'s search: the language itself forces overlap`
        : "no equivalent rewrite was found";
      c.innerHTML = `<h3>Fix</h3><p class="dim">No automatic rewrite: ${why}.</p>${generic}`;
    }
  }

  function copy(text, btn) {
    const done = () => { const t = btn.textContent; btn.textContent = "Copied ✓"; setTimeout(() => (btn.textContent = t), 1200); };
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, done); else done();
  }

  // ── the race: the real RegExp in a worker we can kill, vs. the linear NFA simulation
  let worker = null, lastRace = null;
  const WORKER_SRC = `onmessage = (e) => { const { src, flags, s } = e.data; const re = new RegExp(src, flags); const t0 = performance.now(); const m = re.test(s); postMessage({ ms: performance.now() - t0, m }); };`;
  function timeReal(src, flags, s, timeout) {
    return new Promise((resolve) => {
      if (!worker) worker = new Worker(URL.createObjectURL(new Blob([WORKER_SRC], { type: "text/javascript" })));
      const w = worker;
      const timer = setTimeout(() => { w.terminate(); if (worker === w) worker = null; resolve({ killed: true }); }, timeout);
      w.onmessage = (e) => { clearTimeout(timer); resolve(e.data); };
      w.onerror = (e) => { clearTimeout(timer); e.preventDefault(); resolve({ error: e.message || "error" }); };
      w.postMessage({ src, flags, s });
    });
  }
  function timeNFA(nfa, s, ml) {
    const reps = s.length < 2000 ? 20 : 1;
    const t0 = performance.now();
    for (let k = 0; k < reps; k++) T.searchAccepts(nfa, s, ml);
    return (performance.now() - t0) / reps;
  }

  // Replays measured rows (used to record the demo GIF, where headless browsers fake the clock).
  function replayRace(rows, exp) { gen++; $("#racebox").hidden = false; if (R && R.attack) $("#family").textContent = `— input: ${jsExpr(R.attack)}`; drawChart(rows, exp); summarize(rows, exp); }
  async function race(myGen) {
    if (self.THOMPSON_NO_RACE) return;
    const a = R.attack, exp = R.verdict === "exponential";
    const lit = /^\/([\s\S]+)\/([a-z]*)$/.exec(R.input);
    const src = lit ? lit[1] : R.input, flags = (lit ? lit[2] : "") + R.flags.replace(lit ? lit[2] : "", "");
    const nfa = T.thompsonNFA({ t: "cat", a: [{ t: "star", x: { t: "char", set: [[0, T.MAXC]] }, lazy: true }, R.ast] });
    $("#family").textContent = `— input: ${jsExpr(a)}`;
    const rows = [];
    $("#racetxt").innerHTML = `<div class="dim">Running your browser's RegExp in a worker…</div>`;
    drawChart(rows, exp);
    const TIMEOUT = 2500;
    const ns = exp ? Array.from({ length: 60 }, (_, i) => i + 1) : Array.from({ length: 13 }, (_, i) => 500 * 2 ** i);
    for (const n of ns) {
      if (myGen !== gen) return;
      const s = a.prefix + a.pump.repeat(n) + a.suffix;
      if (exp && n > 1 && rows.length && rows[rows.length - 1].ms < 0.05 && n % 2 === 1 && n < 40) { /* skip quick sizes */ }
      const r = await timeReal(src, flags, s, TIMEOUT);
      if (myGen !== gen) return;
      if (r.error) { $("#racetxt").innerHTML = `<div class="dim">Your browser couldn't run this regex: ${esc(r.error)}</div>`; return; }
      const row = { n, len: s.length, ms: r.killed ? null : r.ms, killed: !!r.killed };
      if (s.length <= 300000) row.nfa = timeNFA(nfa, s, R.multiline);
      rows.push(row);
      lastRace = { rows, exp };
      drawChart(rows, exp);
      summarize(rows, exp);
      if (r.killed || r.ms > 600) break;
    }
  }

  function summarize(rows, exp) {
    const done = rows.filter((r) => r.ms !== null);
    const killed = rows.find((r) => r.killed);
    const last = done[done.length - 1];
    let html = "";
    if (killed) html += `<div class="big"><span class="js">Your browser's RegExp</span> was still running after <b>2.5 s</b> on <b>${killed.len}</b> characters; Thompson stopped it.</div>`;
    else if (last) html += `<div class="big"><span class="js">Your browser's RegExp</span>: <b>${last.ms.toFixed(last.ms < 10 ? 1 : 0)} ms</b> on ${fmt(last.len)} characters.</div>`;
    const big = done.filter((r) => r.ms > 3);
    if (big.length >= 2) {
      const p = big[big.length - 2], q = big[big.length - 1];
      if (exp) {
        const ratio = Math.pow(q.ms / p.ms, 1 / (q.n - p.n));
        const target = Math.max(60, 2 * q.len);
        const pumps = (target - q.len) / R.attack.pump.length;
        const t = (q.ms / 1000) * Math.pow(ratio, pumps);
        if (ratio > 1.2) html += `<div>It grows ×${ratio.toFixed(2)} per repetition. A ${target}-character input would take about <b>${human(t)}</b>.</div>`;
      } else {
        const deg = Math.log(q.ms / p.ms) / Math.log(q.len / p.len);
        const t = (q.ms / 1000) * Math.pow(1e6 / q.len, deg);
        if (deg > 1.3) html += `<div>Measured exponent ${deg.toFixed(2)}. A 1 MB request body would take about <b>${human(t)}</b>.</div>`;
        else html += `<div>Your browser's engine keeps this one near-linear (exponent ${deg.toFixed(2)}): its own optimisations avoid the blow-up that the analysis predicts for a plain backtracker. Other engines (Python, Java, PCRE) may not.</div>`;
      }
    } else if (!killed && rows.length > 5 && done.every((r) => r.ms < 3)) {
      html += `<div>Your browser's engine handles this input quickly: V8's optimisations sometimes avoid a blow-up that Python, Java or PCRE would hit.</div>`;
    }
    const nf = rows.filter((r) => r.nfa !== undefined).pop();
    if (nf) html += `<div><span class="nfa">Thompson's NFA simulation</span> (linear time, in plain JavaScript): ${nf.nfa.toFixed(nf.nfa < 1 ? 2 : 0)} ms on ${fmt(nf.len)} characters.</div>`;
    $("#racetxt").innerHTML = html;
  }
  function human(sec) {
    if (sec < 1) return (sec * 1000).toFixed(0) + " ms";
    if (sec < 120) return sec.toFixed(0) + " seconds";
    if (sec < 7200) return (sec / 60).toFixed(0) + " minutes";
    if (sec < 172800) return (sec / 3600).toFixed(0) + " hours";
    if (sec < 3.15e7 * 2) return (sec / 86400).toFixed(0) + " days";
    const y = sec / 3.15e7;
    return y < 1e6 ? Math.round(y).toLocaleString("en") + " years" : y < 1e15 ? (y / 1e6).toFixed(0) + " million years" : "longer than the age of the universe";
  }

  function drawChart(rows, exp) {
    const svg = $("#chart");
    svg.innerHTML = "";
    const W = 760, H = 260, L = 58, Rr = 16, Tp = 14, B = 34;
    const lens = rows.map((r) => r.len);
    const xmin = exp ? 0 : Math.log10(Math.min(...lens, 500)), xmax = exp ? Math.max(20, ...lens) : Math.log10(Math.max(...lens, 64000));
    const X = (len) => L + ((exp ? len : Math.log10(len)) - xmin) / (xmax - xmin) * (W - L - Rr);
    const ylo = -2, yhi = 4;
    const Y = (ms) => Tp + (1 - (Math.log10(Math.max(ms, 0.01)) - ylo) / (yhi - ylo)) * (H - Tp - B);
    for (let e = ylo; e <= yhi; e++) {
      el("line", { class: "grid", x1: L, x2: W - Rr, y1: Y(10 ** e), y2: Y(10 ** e) }, svg);
      const t = el("text", { x: L - 6, y: Y(10 ** e) + 3, "text-anchor": "end" }, svg);
      t.textContent = e < 0 ? (10 ** e).toString() + " ms" : e < 3 ? 10 ** e + " ms" : 10 ** (e - 3) + " s";
    }
    const ticks = exp ? [0, 10, 20, 30, 40, 50, 60, 80, 100].filter((v) => v <= xmax) : [3, 4, 5, 6].filter((e) => e >= xmin - 0.01 && e <= xmax + 0.01).map((e) => 10 ** e);
    for (const v of ticks) {
      const t = el("text", { x: X(v || 0.0001), y: H - B + 16, "text-anchor": "middle" }, svg);
      t.textContent = exp ? v : v >= 1e6 ? v / 1e6 + "M" : v / 1e3 + "k";
    }
    const xl = el("text", { x: (L + W) / 2, y: H - 4, "text-anchor": "middle" }, svg);
    xl.textContent = "input length (characters" + (exp ? ")" : ", log scale)");
    el("line", { class: "ax", x1: L, x2: L, y1: Tp, y2: H - B }, svg);
    el("line", { class: "ax", x1: L, x2: W - Rr, y1: H - B, y2: H - B }, svg);
    const line = (pts, color, dash) => pts.length && el("path", { class: "ln", stroke: color, "stroke-dasharray": dash || "", d: pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ") }, svg);
    const real = rows.filter((r) => r.ms !== null).map((r) => [X(r.len), Y(r.ms)]);
    line(real, "var(--js)");
    const k = rows.find((r) => r.killed);
    if (k && real.length) {
      line([real[real.length - 1], [X(k.len), Tp]], "var(--js)", "4 4");
      const t = el("text", { x: X(k.len) - 6, y: Tp + 12, "text-anchor": "end", fill: "var(--js)" }, svg);
      t.textContent = "killed after 2.5 s";
    }
    line(rows.filter((r) => r.nfa !== undefined).map((r) => [X(r.len), Y(r.nfa)]), "var(--nfa)");
    const lg = el("g", { class: "lg" }, svg);
    [["var(--js)", "your browser's RegExp (backtracking)"], ["var(--nfa)", "Thompson NFA simulation (linear time)"]].forEach(([c, txt], i) => {
      el("line", { x1: L + 14, x2: L + 34, y1: Tp + 12 + i * 16, y2: Tp + 12 + i * 16, stroke: c, "stroke-width": 2.5 }, lg);
      const t = el("text", { x: L + 40, y: Tp + 16 + i * 16 }, lg);
      t.textContent = txt;
    });
  }

  // ── under the hood: automaton views ───────────────────────────────────────────────────────────────
  let C = null, round = 0, pos = 0, playing = null, trace = null;
  const views = {};

  function layout(n, succ, start) {
    const layer = new Array(n).fill(-1);
    layer[start] = 0;
    const q = [start];
    while (q.length) { const u = q.shift(); for (const v of succ(u)) if (layer[v] < 0) { layer[v] = layer[u] + 1; q.push(v); } }
    let maxL = Math.max(0, ...layer);
    for (let i = 0; i < n; i++) if (layer[i] < 0) layer[i] = ++maxL;
    const L = Array.from({ length: maxL + 1 }, () => []);
    for (let i = 0; i < n; i++) L[layer[i]].push(i);
    const preds = Array.from({ length: n }, () => []);
    for (let u = 0; u < n; u++) for (const v of succ(u)) preds[v].push(u);
    const idx = new Array(n);
    L.forEach((l) => l.forEach((v, k) => (idx[v] = k - (l.length - 1) / 2)));
    for (let pass = 0; pass < 2; pass++) for (let li = 1; li < L.length; li++) {
      const bc = (v) => { const p = preds[v].filter((u) => layer[u] < li); return p.length ? p.reduce((a, u) => a + idx[u], 0) / p.length : idx[v]; };
      L[li].sort((a, b) => bc(a) - bc(b));
      L[li].forEach((v, k) => (idx[v] = k - (L[li].length - 1) / 2));
    }
    const maxW = Math.max(...L.map((l) => l.length));
    const DX = 68, DY = 58, PADX = 40, PADY = 46;
    const pos = new Array(n);
    for (let i = 0; i < n; i++) pos[i] = { x: PADX + layer[i] * DX, y: PADY + ((maxW - 1) / 2 + idx[i]) * DY, layer: layer[i] };
    return { pos, w: PADX * 2 + maxL * DX, h: PADY * 2 + (maxW - 1) * DY };
  }

  function drawGraph(host, n, start, isAccept, edges, title) {
    host.innerHTML = "";
    const succ = Array.from({ length: n }, () => []);
    for (const e of edges) succ[e.from].push(e.to);
    const { pos, w, h } = layout(n, (u) => succ[u], start);
    const svg = el("svg", { width: Math.max(w, 200), height: Math.max(h, 120) }, host);
    const defs = el("defs", {}, svg);
    for (const [id, color] of [["ar", "#4a5160"], ["are", "#3a404c"]]) {
      const m = el("marker", { id: host.id + id, viewBox: "0 0 8 8", refX: 7, refY: 4, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
      el("path", { d: "M0,0 L8,4 L0,8 z", fill: color }, m);
    }
    const R = 14;
    const eg = el("g", {}, svg), lg = el("g", {}, svg), ng = el("g", {}, svg);
    const edgeEls = [];
    el("path", { class: "edge", d: `M${pos[start].x - 38},${pos[start].y} L${pos[start].x - R - 2},${pos[start].y}`, "marker-end": `url(#${host.id}ar)` }, eg);
    const pairCount = new Map();
    for (const e of edges) {
      const a = pos[e.from], b = pos[e.to];
      let d, lx, ly;
      if (e.from === e.to) {
        d = `M${a.x - 7},${a.y - R + 1} C${a.x - 22},${a.y - R - 30} ${a.x + 22},${a.y - R - 30} ${a.x + 7},${a.y - R + 1}`;
        lx = a.x; ly = a.y - R - 28;
      } else {
        const key = Math.min(e.from, e.to) + "," + Math.max(e.from, e.to);
        const k = pairCount.get(key) || 0;
        pairCount.set(key, k + 1);
        const dx = b.x - a.x, dy = b.y - a.y, dist = Math.hypot(dx, dy);
        const straight = b.layer === a.layer + 1 && k === 0 && !edges.some((f) => f.from === e.to && f.to === e.from);
        let bend = 0;
        if (!straight) bend = (b.layer > a.layer ? -1 : 1) * (16 + Math.min(70, dist * 0.18)) * (k % 2 ? -1 : 1);
        const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        const cx = mx - (dy / dist) * bend, cy = my + (dx / dist) * bend;
        const s = (p, c) => { const vx = c.x - p.x, vy = c.y - p.y, l = Math.hypot(vx, vy) || 1; return { x: p.x + (vx / l) * (R + 1), y: p.y + (vy / l) * (R + 1) }; };
        const p0 = s(a, { x: cx, y: cy }), p2 = s(b, { x: cx, y: cy });
        d = `M${p0.x},${p0.y} Q${cx},${cy} ${p2.x},${p2.y}`;
        lx = 0.25 * p0.x + 0.5 * cx + 0.25 * p2.x; ly = 0.25 * p0.y + 0.5 * cy + 0.25 * p2.y - 3;
      }
      const path = el("path", { class: "edge" + (e.eps ? " eps" : ""), d, "marker-end": `url(#${host.id}${e.eps ? "are" : "ar"})` }, eg);
      const t = el("text", { class: "elab" + (e.eps ? " eps" : ""), x: lx, y: ly }, lg);
      t.textContent = e.eps ? "ε" : e.label.length > 14 ? e.label.slice(0, 13) + "…" : e.label;
      if (!e.eps && e.label.length > 14) { const tt = el("title", {}, t); tt.textContent = e.label; }
      edgeEls.push({ path, e });
    }
    const nodes = [];
    for (let i = 0; i < n; i++) {
      const g = el("g", { class: "node", "data-id": i }, ng);
      el("circle", { class: "o", cx: pos[i].x, cy: pos[i].y, r: R }, g);
      if (isAccept(i)) el("circle", { cx: pos[i].x, cy: pos[i].y, r: R - 3.5, fill: "none" }, g);
      const t = el("text", { x: pos[i].x, y: pos[i].y }, g);
      t.textContent = i;
      const tt = el("title", {}, g);
      tt.textContent = title(i);
      nodes.push(g);
    }
    return { svg, nodes, edgeEls, pos };
  }
  const msg = (host, html) => { host.innerHTML = `<div class="msg">${html}</div>`; };
  function mergeRanges(rs) {
    const s = rs.map((r) => r.slice()).sort((a, b) => a[0] - b[0]), out = [];
    for (const r of s) { if (out.length && r[0] <= out[out.length - 1][1] + 1) out[out.length - 1][1] = Math.max(out[out.length - 1][1], r[1]); else out.push(r); }
    return out;
  }
  function dfaEdges(d) {
    const out = [];
    d.states.forEach((s, q) => {
      const by = new Map();
      s.trans.forEach((t, c) => { if (t >= 0) { if (!by.has(t)) by.set(t, []); by.get(t).push(d.classes[c]); } });
      for (const [t, rs] of by) out.push({ from: q, to: t, label: T.setLabel(mergeRanges(rs)) });
    });
    return out;
  }
  const PALETTE = ["#c08bff", "#5aa9ff", "#ff9d3d", "#5fd08a", "#ff6b9a", "#4dd6d6", "#ffd84d", "#a0a8b8", "#e88cff", "#9be36b"];

  function renderViews() {
    const vn = $("#viewnote");
    try { C = T.compile($("#re").value.trim(), { flags: $("#flags").value.trim() }); vn.textContent = ""; }
    catch (e) { C = null; vn.textContent = "These views can't show this pattern: " + e.message + "."; for (const id of ["g-nfa", "g-dfa", "g-min"]) msg($("#" + id), ""); return; }
    const N = C.nfa.states.length;
    $("#h-nfa").textContent = `· ${N} states`;
    views.nfa = null;
    if (N > 180) msg($("#g-nfa"), `${N} states: too many to draw legibly.`);
    else {
      const edges = [];
      C.nfa.states.forEach((s) => { for (const t of s.eps) edges.push({ from: s.id, to: t, eps: true }); for (const e of s.edges) edges.push({ from: s.id, to: e.to, label: T.setLabel(e.set) }); });
      views.nfa = drawGraph($("#g-nfa"), N, C.nfa.start, (i) => i === C.nfa.accept, edges, (i) => `NFA state ${i}${i === C.nfa.accept ? " (accepting)" : ""}`);
    }
    views.dfa = views.min = null;
    if (C.dfa.blowup) {
      $("#h-dfa").textContent = "· gave up"; $("#h-min").textContent = "";
      msg($("#g-dfa"), `The subset construction stopped after <b>${C.dfa.explored}</b> states: this DFA is exponentially larger than the ${N}-state NFA. The NFA simulation never builds it, so it stays linear.`);
      msg($("#g-min"), "Needs the DFA first.");
      $("#round").max = 0; $("#roundtxt").textContent = "";
    } else {
      const D = C.dfa, M = C.min;
      $("#h-dfa").textContent = `· ${D.states.length} states · ${D.classes.length} character classes`;
      $("#h-min").textContent = `· ${M.states.length} states`;
      if (D.states.length > 120) msg($("#g-dfa"), `${D.states.length} states: too many to draw.`);
      else views.dfa = drawGraph($("#g-dfa"), D.states.length, 0, (q) => D.states[q].accept, dfaEdges(D), (q) => `DFA state ${q} = NFA states {${[...D.states[q].nfa].sort((a, b) => a - b).join(", ")}}`);
      if (M.states.length > 120) msg($("#g-min"), `${M.states.length} states: too many to draw.`);
      else views.min = drawGraph($("#g-min"), M.states.length, 0, (q) => M.states[q].accept, dfaEdges(M), (q) => `minimal state ${q} = DFA states {${M.states[q].members.join(", ")}}`);
      $("#round").max = M.history.length - 1;
      round = M.history.length - 1;
      $("#round").value = round;
      wireHover();
      applyRound();
    }
    pos = 0;
    runViews();
  }

  function wireHover() {
    const clear = () => document.querySelectorAll(".node.sub,.node.hov").forEach((n) => n.classList.remove("sub", "hov"));
    if (views.dfa) views.dfa.nodes.forEach((g, q) => {
      g.addEventListener("mouseenter", () => {
        clear(); g.classList.add("hov");
        if (views.nfa) for (const s of C.dfa.states[q].nfa) views.nfa.nodes[s].classList.add("sub");
        if (views.min) { const m = C.min.states.findIndex((s) => s.members.includes(q)); if (m >= 0) views.min.nodes[m].classList.add("sub"); }
      });
      g.addEventListener("mouseleave", clear);
    });
    if (views.min) views.min.nodes.forEach((g, m) => {
      g.addEventListener("mouseenter", () => { clear(); g.classList.add("hov"); if (views.dfa) for (const q of C.min.states[m].members) views.dfa.nodes[q].classList.add("sub"); });
      g.addEventListener("mouseleave", clear);
    });
  }

  function applyRound() {
    if (!C || !C.min || !views.dfa) return;
    const h = C.min.history, cls = h[round], ids = [...new Set(cls)];
    views.dfa.nodes.forEach((g, q) => {
      const c = PALETTE[ids.indexOf(cls[q]) % PALETTE.length];
      g.querySelector("circle.o").style.fill = c + "33";
      g.querySelector("circle.o").style.stroke = c;
    });
    $("#roundtxt").textContent = round === 0 ? `start: accepting vs rejecting → ${ids.length} groups`
      : round === h.length - 1 ? `stable after ${round} rounds: ${ids.length} groups = ${C.min.states.length} minimal states`
      : `round ${round}: split groups whose transitions disagree → ${ids.length} groups`;
  }

  function runViews() {
    if (!C) return;
    const s = $("#str").value;
    trace = { nf: T.nfaMatch(C.nfa, s, true), dr: C.dfa.blowup ? null : T.dfaMatch(C.dfa, s, true), mr: C.min ? T.dfaMatch(C.min, s, true) : null, s };
    $("#pos").max = s.length;
    pos = Math.min(pos, s.length);
    $("#pos").value = pos;
    showPos();
  }

  function showPos() {
    if (!C || !trace) return;
    const { nf, dr, mr, s } = trace;
    $("#tape").innerHTML = [...s].map((ch, i) => `<span class="${i < pos ? "done" : i === pos ? "cur" : ""}">${esc(ch === " " ? "␣" : ch)}</span>`).join("") + `<span class="end ${pos === s.length ? "cur" : ""}">⊣</span>`;
    const set = nf.sets[pos] || new Set();
    if (views.nfa) views.nfa.nodes.forEach((g, i) => g.classList.toggle("on", set.has(i)));
    const dq = dr ? (dr.path[pos] === undefined ? -1 : dr.path[pos]) : -2;
    const mq = mr ? (mr.path[pos] === undefined ? -1 : mr.path[pos]) : -2;
    if (views.dfa) views.dfa.nodes.forEach((g, q) => g.classList.toggle("on", q === dq));
    if (views.min) views.min.nodes.forEach((g, q) => g.classList.toggle("on", q === mq));
    const prev = pos > 0 ? nf.sets[pos - 1] || new Set() : null;
    if (views.nfa) for (const { path, e } of views.nfa.edgeEls) path.classList.toggle("on", !!prev && !e.eps && prev.has(e.from) && set.has(e.to) && T.has(C.nfa.states[e.from].edges.find((x) => x.to === e.to).set, s.charCodeAt(pos - 1)));
    for (const [v, q, q0] of [[views.dfa, dq, dr && pos > 0 ? dr.path[pos - 1] : -1], [views.min, mq, mr && pos > 0 ? mr.path[pos - 1] : -1]])
      if (v) for (const { path, e } of v.edgeEls) path.classList.toggle("on", pos > 0 && e.from === q0 && e.to === q);
    const where = pos === s.length ? "after the whole input" : pos === 0 ? "before reading anything" : `after reading “${esc(s.slice(0, pos))}”`;
    $("#stepinfo").innerHTML = `${where}: the NFA is in <b>${set.size}</b> state${set.size === 1 ? "" : "s"} at once` +
      (dq >= 0 ? `, the DFA in state <b>${dq}</b>` : dq === -1 ? ", the DFA has fallen into the (implicit) dead state" : "") +
      (mq >= 0 ? `, the minimal DFA in <b>${mq}</b>` : "") + ".";
  }

  // ── wiring
  const pr = $("#presets");
  for (const p of PRESETS) {
    const b = document.createElement("button");
    b.textContent = p.label; b.dataset.re = p.re;
    b.onclick = () => { $("#re").value = p.re; $("#flags").value = p.flags; check(); };
    pr.appendChild(b);
  }
  let deb;
  $("#re").addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(check, 300); });
  $("#flags").addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(check, 300); });
  $("#under").addEventListener("toggle", () => { if ($("#under").open) renderViews(); });
  $("#str").addEventListener("input", () => { pos = 0; runViews(); });
  $("#pos").addEventListener("input", (e) => { pos = +e.target.value; showPos(); });
  $("#round").addEventListener("input", (e) => { round = +e.target.value; applyRound(); });
  $("#play").addEventListener("click", () => {
    if (playing) { clearInterval(playing); playing = null; $("#play").textContent = "▶ Step through input"; return; }
    if (!trace) return;
    if (pos >= trace.s.length) pos = 0;
    $("#play").textContent = "⏸ Pause";
    showPos();
    playing = setInterval(() => {
      if (pos >= trace.s.length) { clearInterval(playing); playing = null; $("#play").textContent = "▶ Step through input"; return; }
      pos++; $("#pos").value = pos; showPos();
    }, 650);
  });

  window.addEventListener("hashchange", () => {
    const h = new URLSearchParams(location.hash.slice(1));
    if (h.get("re") && (h.get("re") !== $("#re").value.trim() || (h.get("flags") || "") !== $("#flags").value.trim())) { $("#re").value = h.get("re"); $("#flags").value = h.get("flags") || ""; check(); }
  });
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get("re")) { $("#re").value = h.get("re"); $("#flags").value = h.get("flags") || ""; }
  else { $("#re").value = PRESETS[2].re; $("#flags").value = PRESETS[2].flags; }
  check();
  window.thompsonApp = { check, PRESETS, get R() { return R; }, get lastRace() { return lastRace; }, replayRace, renderViews, setPos: (p) => { pos = p; $("#pos").value = p; showPos(); }, setRound: (r) => { round = r; $("#round").value = r; applyRound(); } };
})();
