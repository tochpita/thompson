// Shared test runner for the browser (tests/index.html) and Node (`node tests/node.js`).
function runThompsonTests(T) {
  const results = [];
  const test = (name, fn) => {
    try { const d = fn(); results.push({ name, ok: d === true || d === undefined, detail: d === true || d === undefined ? "" : String(d) }); }
    catch (e) { results.push({ name, ok: false, detail: "threw: " + e.message }); }
  };
  const throws = (fn, re) => { try { fn(); return "did not throw"; } catch (e) { return re.test(e.message) || `wrong error: ${e.message}`; } };
  let seed = 12345;
  const rnd = () => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) / 4294967296);
  const pick = (a) => a[Math.floor(rnd() * a.length)];

  function engines(src, input) {
    const c = T.compile(src);
    const bt = T.backtrack(c.ast, input).match;
    const nfa = T.nfaMatch(c.nfa, input).match;
    const dfa = c.dfa.blowup ? nfa : T.dfaMatch(c.dfa, input).match;
    const min = c.min ? T.dfaMatch(c.min, input).match : nfa;
    return { bt, nfa, dfa, min };
  }

  // ── parser
  test("parses classes, escapes, groups and quantifiers", () => {
    for (const s of ["a(b|c)*d", "[a-z0-9_]+", "\\d{2,4}-\\w?", "(?:ab)+?", "[^\\s]*", "a{3}", "a{2,}", "x|", "()", "[]a]", "a.b", "\\.\\*", "^a|b$", "(?=x)y", "\\bword\\b"]) T.parse(s, { lenient: true });
  });
  test("rejects what is not regular, or not supported", () => {
    const bad = { "(a)\\1": /backreferences/, "(?<n>a)\\k<n>": /backreferences/, "(ab": /missing \)/, "ab)": /unmatched/, "[ab": /missing \]/, "*a": /nothing to repeat/, "a{3,1}": /out of order/, "[z-a]": /out of order/, "\\p{L}": /property/ };
    for (const [s, re] of Object.entries(bad)) { const r = throws(() => T.parse(s), re); if (r !== true) return `${s}: ${r}`; }
    const r1 = throws(() => T.compile("a^b"), /only at the very start and end/);
    if (r1 !== true) return "a^b: " + r1;
    const r2 = throws(() => T.compile("(?=a)a"), /lookaround/);
    if (r2 !== true) return "(?=a): " + r2;
  });
  test("JavaScript syntax: literals, flags, escapes, named groups", () => {
    const ok = [["/^\\x41\\u0042[\\u0043-\\u0045]$/", "ABD"], ["/^(?<year>\\d{4})-\\d\\d$/", "2024-05"], ["/^abc$/i", "aBC"], ["/^a.b$/s", "a\nb"], ["^\\cJ$", "\n"], ["^[\\w-]+$", "a-b"], ["^[]$", ""], ["^[^]$", "\n"]];
    for (const [src, input] of ok) {
      const P = T.parse(src);
      const C = T.compile(src);
      const want = /^\/[\s\S]+\/[a-z]*$/.test(src) ? eval(src).test(input) : new RegExp(src).test(input);
      const got = T.nfaMatch(C.nfa, input).match;
      if (got !== want) return `${src} on ${JSON.stringify(input)}: ${got}, RegExp ${want}`;
    }
  });

  // ── the four engines agree with JavaScript's RegExp
  function randomRegex(depth) {
    if (depth <= 0 || rnd() < 0.3) return pick(["a", "b", "c", ".", "[ab]", "[^a]", "a", "b"]);
    switch (Math.floor(rnd() * 7)) {
      case 0: return randomRegex(depth - 1) + randomRegex(depth - 1);
      case 1: return "(" + randomRegex(depth - 1) + "|" + randomRegex(depth - 1) + ")";
      case 2: return "(" + randomRegex(depth - 1) + ")*";
      case 3: return "(" + randomRegex(depth - 1) + ")+";
      case 4: return "(" + randomRegex(depth - 1) + ")?";
      case 5: { const lo = Math.floor(rnd() * 3), hi = lo + Math.floor(rnd() * 3); return "(" + randomRegex(depth - 1) + `){${lo},${hi}}`; }
      default: return "(?:" + randomRegex(depth - 1) + randomRegex(depth - 1) + ")" + pick(["", "*?", "+?", "??"]);
    }
  }
  test("4 engines × 600 random regexes × 12 inputs agree with RegExp", () => {
    let checks = 0;
    for (let k = 0; k < 600; k++) {
      const src = randomRegex(4);
      const js = new RegExp(`^(?:${src})$`);
      for (let j = 0; j < 12; j++) {
        let s = "";
        const len = Math.floor(rnd() * 8);
        for (let q = 0; q < len; q++) s += pick(["a", "b", "c", "a", "b"]);
        const want = js.test(s), got = engines(src, s);
        for (const [name, v] of Object.entries(got)) if (v !== want) return `/${src}/ on "${s}": ${name} says ${v}, RegExp says ${want}`;
        checks++;
      }
    }
    return checks === 7200 || `${checks} checks`;
  });
  test("realistic patterns agree with RegExp", () => {
    const cases = [
      ["[a-z]+@[a-z]+\\.(com|org)", ["bob@example.com", "bob@example.net", "@x.com", "a@b.org"]],
      ["\\d{3}-\\d{4}", ["555-1234", "5551234", "55-12345"]],
      ["(\\w+\\s?)+", ["hello world", "hello  world", ""]],
      ["0x[0-9a-fA-F]+", ["0xff", "0xFG", "0x"]],
      ["[^\\d\\s]+", ["abc", "a1", "é!"]],
    ];
    for (const [src, inputs] of cases) for (const s of inputs) {
      const want = new RegExp(`^(?:${src})$`).test(s), got = engines(src, s);
      for (const [name, v] of Object.entries(got)) if (v !== want) return `/${src}/ on "${s}": ${name} says ${v}`;
    }
  });

  // ── automata theory
  test("Dragon Book: (a|b)*abb has a 4-state minimal DFA", () => {
    const c = T.compile("(a|b)*abb");
    return c.min.states.length === 4 || `${c.min.states.length} states`;
  });
  test("(a|b)*a(a|b){3} needs 16 DFA states: 2^(n+1)", () => {
    const c = T.compile("(a|b)*a(a|b){3}");
    return c.min.states.length === 16 || `${c.min.states.length} states`;
  });
  test("…and the subset construction blows up at n = 9 (> 400 states)", () => T.compile("(a|b)*a(a|b){9}").dfa.blowup === true);
  test("Thompson NFA stays linear in the regex: n = 9 has under 100 states", () => T.compile("(a|b)*a(a|b){9}").nfa.states.length < 100 || T.compile("(a|b)*a(a|b){9}").nfa.states.length);
  test("equivalent regexes minimise to the same automaton", () => {
    const sig = (src) => { const m = T.compile(src).min; return m.states.map((s) => (s.accept ? "A" : "r") + s.trans.join(",")).join("|") + "/" + m.classes.length; };
    const pairs = [["(a|b)*", "(a*b*)*"], ["a(ba)*", "(ab)*a"], ["(a|ab)(c|bcd)", "a(c|bc|bcd|bbcd)"]];
    for (const [x, y] of pairs) {
      const mx = T.compile(x).min, my = T.compile(y).min;
      if (mx.states.length !== my.states.length) return `${x} → ${mx.states.length} states, ${y} → ${my.states.length}`;
    }
    return sig("(a|b)*") === sig("(a*b*)*") || "different automata";
  });
  test("minimal DFAs have no two equivalent states (200 random regexes)", () => {
    for (let k = 0; k < 200; k++) {
      const src = randomRegex(4);
      const m = T.compile(src).min;
      const n = m.states.length, C = m.classes.length;
      // Product BFS: states p, q are distinguishable iff some word leads exactly one of them to acceptance.
      const dist = new Set();
      const key = (p, q) => (p < q ? p + "," + q : q + "," + p);
      const acc = (p) => p >= 0 && m.states[p].accept;
      const step = (p, c) => (p < 0 ? -1 : m.states[p].trans[c]);
      let changed = true;
      for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) if (acc(p) !== acc(q)) dist.add(key(p, q));
      while (changed) {
        changed = false;
        for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) {
          if (dist.has(key(p, q))) continue;
          for (let c = 0; c < C; c++) {
            const a = step(p, c), b = step(q, c);
            if (a === b) continue;
            if (a < 0 || b < 0 ? acc(a) !== acc(b) || reachesAccept(m, a) !== reachesAccept(m, b) : dist.has(key(a, b))) { dist.add(key(p, q)); changed = true; break; }
          }
        }
      }
      for (let p = 0; p < n; p++) for (let q = p + 1; q < n; q++) if (!dist.has(key(p, q))) return `/${src}/: states ${p} and ${q} are equivalent`;
    }
  });
  function reachesAccept(m, p) {
    if (p < 0) return false;
    const seen = new Set([p]), st = [p];
    while (st.length) { const q = st.pop(); if (m.states[q].accept) return true; for (const t of m.states[q].trans) if (t >= 0 && !seen.has(t)) { seen.add(t); st.push(t); } }
    return false;
  }

  // ── performance shapes
  test("backtracking on (a+)+b doubles its work per extra 'a'", () => {
    const { ast } = T.parse("(a+)+b");
    const steps = [12, 13, 14, 15, 16].map((n) => T.backtrack(ast, "a".repeat(n)).steps);
    const ratios = steps.slice(1).map((s, i) => s / steps[i]);
    return ratios.every((r) => r > 1.8 && r < 2.2) || ratios.map((r) => r.toFixed(2)).join(" ");
  });
  test("the NFA simulation on the same input grows linearly", () => {
    const c = T.compile("(a+)+b");
    const w1 = T.nfaMatch(c.nfa, "a".repeat(1000)).work, w2 = T.nfaMatch(c.nfa, "a".repeat(2000)).work;
    return Math.abs(w2 / w1 - 2) < 0.05 || (w2 / w1).toFixed(3);
  });
  test("the backtracker reports when it gives up", () => {
    const r = T.backtrack(T.parse("(a+)+b").ast, "a".repeat(40), 1e5);
    return (r.finished === false && r.match === null) || JSON.stringify(r);
  });
  test("NFA trace: active sets, one per input position", () => {
    const c = T.compile("ab*c");
    const r = T.nfaMatch(c.nfa, "abbc", true);
    return (r.match && r.sets.length === 5) || `${r.match} ${r.sets.length}`;
  });

  // ── search semantics (RegExp.prototype.test), with ^ and $ anywhere
  function randomSearchRegex(depth) {
    const r = randomRegex(depth);
    const k = rnd();
    return k < 0.2 ? "^" + r : k < 0.4 ? r + "$" : k < 0.5 ? "^" + r + "|" + randomRegex(2) + "$" : r;
  }
  test("search mode: backtracker and NFA agree with RegExp.test (500 regexes × 10 inputs)", () => {
    for (let k = 0; k < 500; k++) {
      const src = randomSearchRegex(3);
      const js = new RegExp(src);
      const P = T.parse(src);
      const nfa = T.thompsonNFA({ t: "cat", a: [{ t: "star", x: { t: "char", set: [[0, T.MAXC]] }, lazy: true }, P.ast] });
      for (let j = 0; j < 10; j++) {
        let s = "";
        const len = Math.floor(rnd() * 7);
        for (let q = 0; q < len; q++) s += pick(["a", "b", "c", "a"]);
        const want = js.test(s);
        const bt = T.backtrack(P.ast, s, 1e7, { search: true }).match;
        const sa = T.searchAccepts(nfa, s, false);
        if (bt !== want || sa !== want) return `/${src}/ on "${s}": backtracker ${bt}, NFA ${sa}, RegExp ${want}`;
      }
    }
  });

  // ── the ReDoS analyzer
  const KNOWN = [
    ["^(a+)+$", "exponential"], ["(a+)+b", "exponential"], ["^(\\w+\\s?)*$", "exponential"], ["(x+x+)+y", "exponential"],
    ["^(([a-z])+.)+[A-Z]([a-z])+$", "exponential"], ["^(a|a?)+$", "exponential"], ["/^(a|b|ab)*c$/i", "exponential"],
    ["^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$", "exponential"],
    ["^[\\s\\u200c]+|[\\s\\u200c]+$", "polynomial", 2], ["/\\s+$/", "polynomial", 2], [".*(?:.*=.*)", "polynomial", 3], ["a+b", "polynomial", 2],
    ["^\\d+$", "safe"], ["^[a-z0-9._]+@[a-z0-9-]+(\\.[a-z0-9-]+)+$", "safe"], ["^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", "safe"],
    ["^#?([a-f0-9]{6}|[a-f0-9]{3})$", "safe"], ["(a|aa)+", "safe"], ["^\\s*$", "safe"], ["\\bfoo\\b", "safe"], ["^(?:\\d{1,3}\\.){3}\\d{1,3}$", "safe"],
  ];
  const analyses = new Map();
  const A = (src) => { if (!analyses.has(src)) analyses.set(src, T.analyze(src)); return analyses.get(src); };
  test(`analyzer verdicts on ${KNOWN.length} known patterns (incl. OWASP and the 2016 Stack Overflow outage regex)`, () => {
    for (const [src, verdict, degree] of KNOWN) {
      const r = A(src);
      if (r.verdict !== verdict) return `${src}: ${r.verdict}, expected ${verdict}`;
      if (degree && r.degree !== degree) return `${src}: degree ${r.degree}, expected ${degree}`;
    }
  });
  test("every generated attack string is rejected by the real RegExp (so nothing short-circuits)", () => {
    for (const [src, verdict] of KNOWN) {
      if (verdict === "safe") continue;
      const r = A(src), lit = /^\/([\s\S]+)\/([a-z]*)$/.exec(src);
      const re = lit ? new RegExp(lit[1], lit[2]) : new RegExp(src);
      for (const n of [5, 8, 11]) {
        const s = r.attack.prefix + r.attack.pump.repeat(n) + r.attack.suffix;
        if (re.test(s)) return `${src}: attack with n=${n} (${JSON.stringify(s)}) matches`;
      }
    }
  });
  test("measured growth: ×≥1.9 per pump for (a+)+, quadratic for \\s+$", () => {
    const e = A("^(a+)+$").growth, p = A("/\\s+$/").growth;
    return (e.ratio > 1.9 && Math.abs(p.degree - 2) < 0.15) || `ratio ${e.ratio}, degree ${p.degree}`;
  });
  test("the culprit is located in the source: (a+)+ points at the inner a", () => {
    const r = A("^(a+)+$");
    return JSON.stringify(r.spans) === "[[2,3]]" || JSON.stringify(r.spans);
  });

  // ── rewrites
  test("safe rewrites: equivalent (minimal DFAs), analyzer-clean, and agree with the original on random strings", () => {
    const cases = ["^(a+)+$", "^(\\w+\\s?)*$", "^(a|a?)+$", "^(([a-z])+.)+[A-Z]([a-z])+$", "^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$"];
    for (const src of cases) {
      const rw = T.rewrite(src);
      if (!rw || !rw.equal) return `${src}: no equivalent rewrite`;
      const v = T.analyze(rw.regex).verdict;
      if (v !== "safe") return `${src} → ${rw.regex}: ${v}`;
      const a = new RegExp(src), b = new RegExp(rw.regex);
      const chars = ["a", "b", "Z", "0", "-", ".", "_", "@", " ", "!"];
      for (let k = 0; k < 400; k++) {
        let s = "";
        const len = Math.floor(rnd() * 14);
        for (let q = 0; q < len; q++) s += pick(chars);
        if (a.test(s) !== b.test(s)) return `${src} vs ${rw.regex} differ on ${JSON.stringify(s)}`;
      }
    }
  });
  test("rewrite of (a+)+ is a+", () => T.rewrite("^(a+)+$").regex === "^a+$" || T.rewrite("^(a+)+$").regex);
  return results;
}

if (typeof module !== "undefined" && module.exports) module.exports = runThompsonTests;
