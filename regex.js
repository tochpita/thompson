/*
 * Thompson: a ReDoS analyzer built on four regex engines that share one parser.
 *
 *   parse()        JavaScript regex syntax → AST (classes, escapes, groups, | * + ? {m,n}, lazy, ^ $, flags i s m)
 *   backtrack()    a Perl/JavaScript-style backtracking matcher with a step counter
 *   thompsonNFA()  Thompson's construction (1968): an ε-NFA with O(|regex|) states
 *   nfaMatch()     NFA simulation on sets of states: O(|regex| · |input|), never exponential
 *   toDFA()        subset construction over a partition of the alphabet (with a state cap)
 *   minimize()     Moore's partition refinement → the unique minimal DFA
 *   analyze()      static ReDoS detection by NFA ambiguity: exponential (EDA) or polynomial (IDA)
 *                  degree, a generated attack string, and an empirical check of the blow-up
 *   rewrite()      a regex for the same language read back from the minimal DFA by state
 *                  elimination; shown only when it is equivalent and the analysis finds it safe
 *
 * The automaton views use whole-string semantics (like ^(?:…)$). analyze() uses RegExp.test semantics:
 * search anywhere unless the pattern says ^ or $. Zero dependencies; runs in browsers and in Node.
 */
function ThompsonFactory() {
  "use strict";

  const MAXC = 0xffff;
  class RegexError extends Error {
    constructor(msg, pos) { super(pos === undefined ? msg : `${msg} at position ${pos}`); this.pos = pos; }
  }

  // ── character sets: sorted, disjoint, merged [lo, hi] ranges
  const norm = (rs) => {
    const s = rs.map((r) => r.slice()).sort((a, b) => a[0] - b[0]), out = [];
    for (const [lo, hi] of s) {
      if (out.length && lo <= out[out.length - 1][1] + 1) out[out.length - 1][1] = Math.max(out[out.length - 1][1], hi);
      else out.push([lo, hi]);
    }
    return out;
  };
  const negate = (rs) => {
    const out = [];
    let at = 0;
    for (const [lo, hi] of norm(rs)) { if (lo > at) out.push([at, lo - 1]); at = hi + 1; }
    if (at <= MAXC) out.push([at, MAXC]);
    return out;
  };
  const has = (rs, c) => {
    let lo = 0, hi = rs.length - 1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (c < rs[m][0]) hi = m - 1; else if (c > rs[m][1]) lo = m + 1; else return true; }
    return false;
  };
  const intersect = (a, b) => {
    const out = [];
    let i = 0, j = 0;
    while (i < a.length && j < b.length) {
      const lo = Math.max(a[i][0], b[j][0]), hi = Math.min(a[i][1], b[j][1]);
      if (lo <= hi) out.push([lo, hi]);
      if (a[i][1] < b[j][1]) i++; else j++;
    }
    return out;
  };
  const sameSet = (a, b) => a.length === b.length && a.every((r, i) => r[0] === b[i][0] && r[1] === b[i][1]);
  const ALL = [[0, MAXC]];
  const DIGIT = [[48, 57]], WORD = [[48, 57], [65, 90], [95, 95], [97, 122]];
  const SPACE = norm([[9, 13], [32, 32], [0xa0, 0xa0], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000], [0xfeff, 0xfeff]]);
  const LT = [[10, 10], [13, 13], [0x2028, 0x2029]];
  const DOT = negate(LT);
  const isLT = (c) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;

  function fold(rs) {
    const extra = [];
    for (const [lo, hi] of rs) for (let c = lo; c <= Math.min(hi, 0x24f); c++) {
      const ch = String.fromCharCode(c), l = ch.toLowerCase(), u = ch.toUpperCase();
      if (l.length === 1) extra.push([l.charCodeAt(0), l.charCodeAt(0)]);
      if (u.length === 1) extra.push([u.charCodeAt(0), u.charCodeAt(0)]);
    }
    return norm(rs.concat(extra));
  }

  const chr = (c) => {
    if (c === 10) return "\\n"; if (c === 9) return "\\t"; if (c === 13) return "\\r"; if (c === 32) return "␣";
    if (c < 32 || (c > 126 && c < 0xa1)) return "\\x" + c.toString(16).padStart(2, "0");
    if (c > 0xff) return "\\u" + c.toString(16).padStart(4, "0");
    return String.fromCharCode(c);
  };
  function setLabel(rs) {
    if (rs.length === 0) return "∅";
    if (sameSet(rs, ALL)) return "any";
    if (sameSet(rs, DOT)) return ".";
    const total = rs.reduce((a, [l, h]) => a + h - l + 1, 0);
    if (total > 0x8000) return "[^" + negate(rs).map(([l, h]) => (l === h ? chr(l) : `${chr(l)}-${chr(h)}`)).join("") + "]";
    const parts = rs.map(([l, h]) => (l === h ? chr(l) : h === l + 1 ? chr(l) + chr(h) : `${chr(l)}-${chr(h)}`));
    return parts.length === 1 && rs[0][0] === rs[0][1] ? parts[0] : "[" + parts.join("") + "]";
  }

  // ── parser (JavaScript syntax). Options: flags ("ism"), lenient (ignore lookarounds and \b for analysis).
  function parse(input, opts = {}) {
    let src = input, flags = opts.flags || "";
    const lit = /^\/([\s\S]+)\/([a-z]*)$/.exec(input);
    if (lit) { src = lit[1]; flags = lit[2] + flags; }
    const fi = flags.includes("i"), fs = flags.includes("s");
    const warnings = [];
    let i = 0, groups = 0, size = 0;
    const peek = () => src[i], eat = (c) => { if (src[i] === c) { i++; return true; } return false; };
    const node = (n) => { if (++size > 6000) throw new RegexError("regex too large after expanding repetitions"); return n; };
    const cs = (rs, at) => node({ t: "char", set: fi ? fold(rs) : rs, span: [at, i] });

    function alt() {
      const parts = [cat()];
      while (eat("|")) parts.push(cat());
      return parts.length === 1 ? parts[0] : node({ t: "alt", a: parts });
    }
    function cat() {
      const parts = [];
      while (i < src.length && peek() !== "|" && peek() !== ")") parts.push(repeat());
      return parts.length === 0 ? node({ t: "empty" }) : parts.length === 1 ? parts[0] : node({ t: "cat", a: parts });
    }
    function repeat() {
      let x = atom();
      for (;;) {
        const at = i;
        let q = null;
        if (eat("*")) q = [0, Infinity];
        else if (eat("+")) q = [1, Infinity];
        else if (eat("?")) q = [0, 1];
        else if (peek() === "{" && /^\{\d+(,\d*)?\}/.test(src.slice(i))) {
          const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i));
          i += m[0].length;
          const lo = +m[1], hi = m[2] === undefined ? lo : m[3] === "" ? Infinity : +m[3];
          if (hi < lo) throw new RegexError("numbers out of order in {} quantifier", at);
          if (lo > 200 || (hi !== Infinity && hi > 200)) throw new RegexError("repetition counts above 200 are not supported", at);
          q = [lo, hi];
        } else break;
        if (x.t === "empty" || x.t === "bol" || x.t === "eol") throw new RegexError("nothing to repeat", at);
        const lazy = eat("?");
        const [lo, hi] = q;
        if (lo === 0 && hi === Infinity) x = node({ t: "star", x, lazy });
        else if (lo === 1 && hi === Infinity) x = node({ t: "plus", x, lazy });
        else if (lo === 0 && hi === 1) x = node({ t: "opt", x, lazy });
        else if (lo === 1 && hi === 1) { /* {1} */ }
        else x = node({ t: "rep", x, min: lo, max: hi, lazy });
      }
      return x;
    }
    function ignored(what, at) {
      if (!opts.lenient) throw new RegexError(`${what} is not supported in the automaton views`, at);
      if (!warnings.includes(what)) warnings.push(what);
      return node({ t: "empty" });
    }
    function atom() {
      const at = i, c = src[i++];
      if (c === "(") {
        let cap = true;
        if (src.startsWith("?:", i)) { i += 2; cap = false; }
        else if (/^\?<?[=!]/.test(src.slice(i))) {
          i += src[i + 1] === "<" ? 3 : 2;
          alt();
          if (!eat(")")) throw new RegexError("missing )", at);
          return ignored("lookaround", at);
        } else if (src.startsWith("?<", i)) {
          const close = src.indexOf(">", i);
          if (close < 0) throw new RegexError("bad group name", at);
          i = close + 1;
        } else if (src[i] === "?") throw new RegexError("unsupported group syntax", at);
        const n = cap ? ++groups : 0;
        const x = alt();
        if (!eat(")")) throw new RegexError("missing )", at);
        return node({ t: "group", x, cap: n });
      }
      if (c === ")") throw new RegexError("unmatched )", at);
      if (c === "*" || c === "+" || c === "?") throw new RegexError("nothing to repeat", at);
      if (c === "[") return cs(klass(at), at);
      if (c === ".") return cs(fs ? ALL : DOT, at);
      if (c === "^") return node({ t: "bol" });
      if (c === "$") return node({ t: "eol" });
      if (c === "\\") {
        const e = escape(at, false);
        if (e === "b") return ignored("word boundary \\b / \\B", at);
        return cs(e, at);
      }
      return cs([[c.charCodeAt(0), c.charCodeAt(0)]], at);
    }
    function hex(n, at) {
      const h = src.substr(i, n);
      if (!/^[0-9a-fA-F]+$/.test(h) || h.length !== n) throw new RegexError("bad hex escape", at);
      i += n;
      return parseInt(h, 16);
    }
    function escape(at, inClass) {
      if (i >= src.length) throw new RegexError("trailing backslash", at);
      const c = src[i++];
      const one = (x) => [[x, x]];
      switch (c) {
        case "d": return DIGIT; case "D": return negate(DIGIT);
        case "w": return WORD; case "W": return negate(WORD);
        case "s": return SPACE; case "S": return negate(SPACE);
        case "n": return one(10); case "t": return one(9); case "r": return one(13); case "f": return one(12); case "v": return one(11);
        case "0": return one(0);
        case "x": return one(hex(2, at));
        case "u":
          if (src[i] === "{") { const close = src.indexOf("}", i); const v = parseInt(src.slice(i + 1, close), 16); i = close + 1; if (!(v <= MAXC)) throw new RegexError("code points above U+FFFF are not supported", at); return one(v); }
          return one(hex(4, at));
        case "c": { const l = src[i++]; if (!/[a-zA-Z]/.test(l || "")) throw new RegexError("bad \\c escape", at); return one(l.charCodeAt(0) % 32); }
        case "b": return inClass ? one(8) : "b";
        case "B": if (inClass) return one(66); return "b";
        case "p": case "P": throw new RegexError("Unicode property escapes (\\p{…}) are not supported", at);
        case "k": if (src[i] === "<") throw new RegexError("backreferences are not regular, so no finite automaton can match them", at); return one(107);
        default:
          if (/[1-9]/.test(c)) throw new RegexError("backreferences are not regular, so no finite automaton can match them", at);
          return one(c.charCodeAt(0));
      }
    }
    function klass(at) {
      const neg = eat("^");
      const rs = [];
      while (i < src.length && src[i] !== "]") {
        let lo;
        if (src[i] === "\\") { i++; const s = escape(i - 1, true); if (s.length !== 1 || s[0][0] !== s[0][1]) { rs.push(...s); continue; } lo = s[0][0]; }
        else lo = src.charCodeAt(i++);
        if (src[i] === "-" && src[i + 1] !== undefined && src[i + 1] !== "]") {
          i++;
          let hi;
          if (src[i] === "\\") { i++; const s = escape(i - 1, true); if (s.length !== 1 || s[0][0] !== s[0][1]) { rs.push([lo, lo], [45, 45], ...s); continue; } hi = s[0][0]; }
          else hi = src.charCodeAt(i++);
          if (hi < lo) throw new RegexError("range out of order in character class", at);
          rs.push([lo, hi]);
        } else rs.push([lo, lo]);
      }
      if (!eat("]")) throw new RegexError("missing ]", at);
      const s = norm(rs);
      return neg ? negate(s) : s;
    }

    const ast = alt();
    if (i < src.length) throw new RegexError("unmatched )", i);
    return { ast, groups, size, flags, src, warnings };
  }

  const walk = (x, f) => { if (!x) return false; if (f(x)) return true; return (x.a && x.a.some((y) => walk(y, f))) || (x.x && walk(x.x, f)); };

  // Whole-string views: ^ at the very start and $ at the very end are redundant; anywhere else they are not supported.
  function stripEnds(ast) {
    let a = ast.t === "cat" ? ast.a.slice() : [ast];
    const bol = a[0].t === "bol", eol = a[a.length - 1].t === "eol";
    if (bol) a.shift();
    if (a.length && a[a.length - 1].t === "eol") a.pop();
    const r = a.length === 0 ? { t: "empty" } : a.length === 1 ? a[0] : { t: "cat", a };
    if (walk(r, (n) => n.t === "bol" || n.t === "eol")) throw new RegexError("the automaton views support ^ and $ only at the very start and end of the pattern");
    return { ast: r, bol, eol };
  }

  // ── backtracking matcher (how Perl, PCRE, Java, Python and JavaScript engines work)
  class StepLimit extends Error {}
  function backtrack(ast, input, budget = 5e7, opts = {}) {
    const s = Array.from(input, (ch) => ch.charCodeAt(0));
    const n = s.length, ml = !!opts.multiline;
    let steps = 0;
    function m(x, i, k) {
      if (++steps > budget) throw new StepLimit();
      switch (x.t) {
        case "empty": return k(i);
        case "bol": return (i === 0 || (ml && isLT(s[i - 1]))) && k(i);
        case "eol": return (i === n || (ml && isLT(s[i]))) && k(i);
        case "char": return i < n && has(x.set, s[i]) && k(i + 1);
        case "group": return m(x.x, i, k);
        case "cat": { const go = (j, idx) => (idx === x.a.length ? k(j) : m(x.a[idx], j, (j2) => go(j2, idx + 1))); return go(i, 0); }
        case "alt": for (const a of x.a) if (m(a, i, k)) return true; return false;
        case "opt": return x.lazy ? k(i) || m(x.x, i, k) : m(x.x, i, k) || k(i);
        case "star": {
          const more = () => m(x.x, i, (j) => j !== i && m(x, j, k));
          return x.lazy ? k(i) || more() : more() || k(i);
        }
        case "plus": return m(x.x, i, (j) => m({ t: "star", x: x.x, lazy: x.lazy }, j, k));
        case "rep": {
          const go = (j, c) => {
            if (c < x.min) return m(x.x, j, (j2) => go(j2, c + 1));
            if (c === x.max) return k(j);
            const more = () => m(x.x, j, (j2) => j2 !== j && go(j2, c + 1));
            return x.lazy ? k(j) || more() : more() || k(j);
          };
          return go(i, 0);
        }
      }
      throw new Error("unknown node " + x.t);
    }
    try {
      let ok = false;
      if (!opts.search) ok = !!m(ast, 0, (j) => j === n);
      else for (let st = 0; st <= n && !ok; st++) ok = !!m(ast, st, () => true);
      return { match: ok, steps, finished: true };
    } catch (e) {
      if (e instanceof StepLimit) return { match: null, steps, finished: false };
      if (e instanceof RangeError) return { match: null, steps, finished: false, overflow: true };
      throw e;
    }
  }

  // ── Thompson's construction
  function thompsonNFA(ast) {
    const states = [];
    const S = () => { const st = { id: states.length, eps: [], edges: [], cond: [] }; states.push(st); return st; };
    function build(x) {
      switch (x.t) {
        case "empty": { const a = S(), b = S(); a.eps.push(b.id); return [a, b]; }
        case "bol": case "eol": { const a = S(), b = S(); a.cond.push({ k: x.t, to: b.id }); return [a, b]; }
        case "char": { const a = S(), b = S(); a.edges.push({ set: x.set, to: b.id }); a.span = x.span; return [a, b]; }
        case "group": return build(x.x);
        case "cat": {
          const fs = x.a.map(build);
          for (let k = 0; k + 1 < fs.length; k++) fs[k][1].eps.push(fs[k + 1][0].id);
          return [fs[0][0], fs[fs.length - 1][1]];
        }
        case "alt": {
          const a = S(), b = S();
          for (const f of x.a.map(build)) { a.eps.push(f[0].id); f[1].eps.push(b.id); }
          return [a, b];
        }
        case "star": case "plus": case "opt": {
          const a = S(), f = build(x.x), b = S();
          a.eps.push(f[0].id);
          if (x.t !== "plus") a.eps.push(b.id);
          f[1].eps.push(b.id);
          if (x.t !== "opt") f[1].eps.push(f[0].id);
          return [a, b];
        }
        case "rep": {
          const parts = [];
          for (let k = 0; k < x.min; k++) parts.push(x.x);
          if (x.max === Infinity) parts.push({ t: "star", x: x.x });
          else for (let k = x.min; k < x.max; k++) parts.push({ t: "opt", x: x.x });
          return build(parts.length ? { t: "cat", a: parts } : { t: "empty" });
        }
      }
      throw new Error("unknown node " + x.t);
    }
    const [start, accept] = build(ast);
    return { states, start: start.id, accept: accept.id };
  }

  // ctx: which assertions hold here ({bol, eol}); without ctx, assertions block.
  function closure(nfa, set, ctx) {
    const out = new Set(set), stack = [...set];
    while (stack.length) {
      const st = nfa.states[stack.pop()];
      for (const t of st.eps) if (!out.has(t)) { out.add(t); stack.push(t); }
      if (ctx) for (const c of st.cond) if (ctx[c.k] && !out.has(c.to)) { out.add(c.to); stack.push(c.to); }
    }
    return out;
  }
  function nfaStep(nfa, set, c, ctx) {
    const next = new Set();
    for (const id of set) for (const e of nfa.states[id].edges) if (has(e.set, c)) next.add(e.to);
    return closure(nfa, next, ctx);
  }
  function nfaMatch(nfa, input, trace = false) {
    let cur = closure(nfa, [nfa.start]), work = cur.size;
    const sets = trace ? [cur] : null;
    for (let i = 0; i < input.length && cur.size; i++) {
      cur = nfaStep(nfa, cur, input.charCodeAt(i));
      work += cur.size;
      if (trace) sets.push(cur);
    }
    return { match: cur.has(nfa.accept), work, sets };
  }
  // RegExp.prototype.test semantics, for an NFA whose pattern already starts with a lazy [\s\S]*.
  function searchAccepts(nfa, s, ml) {
    const ctx = (p) => ({ bol: p === 0 || (ml && isLT(s.charCodeAt(p - 1))), eol: p === s.length || (ml && isLT(s.charCodeAt(p))) });
    let cur = closure(nfa, [nfa.start], ctx(0));
    if (cur.has(nfa.accept)) return true;
    for (let p = 0; p < s.length; p++) {
      cur = nfaStep(nfa, cur, s.charCodeAt(p), ctx(p + 1));
      if (cur.has(nfa.accept)) return true;
      if (!cur.size) return false;
    }
    return false;
  }

  function partition(nfa) {
    const cuts = new Set([0, MAXC + 1]);
    for (const st of nfa.states) for (const e of st.edges) for (const [lo, hi] of e.set) { cuts.add(lo); cuts.add(hi + 1); }
    const pts = [...cuts].sort((a, b) => a - b);
    const classes = [];
    for (let k = 0; k + 1 < pts.length; k++) classes.push([pts[k], pts[k + 1] - 1]);
    return classes;
  }

  // ── subset construction
  function toDFA(nfa, maxStates = 400) {
    const classes = partition(nfa);
    const key = (s) => [...s].sort((a, b) => a - b).join(",");
    const startSet = closure(nfa, [nfa.start]);
    const states = [{ id: 0, nfa: startSet, accept: startSet.has(nfa.accept), trans: [] }];
    const index = new Map([[key(startSet), 0]]);
    for (let q = 0; q < states.length; q++) {
      const st = states[q];
      for (let c = 0; c < classes.length; c++) {
        const nxt = nfaStep(nfa, st.nfa, classes[c][0]);
        if (!nxt.size) { st.trans[c] = -1; continue; }
        const k = key(nxt);
        let id = index.get(k);
        if (id === undefined) {
          if (states.length >= maxStates) return { blowup: true, explored: states.length, classes };
          id = states.length;
          index.set(k, id);
          states.push({ id, nfa: nxt, accept: nxt.has(nfa.accept), trans: [] });
        }
        st.trans[c] = id;
      }
    }
    return { states, start: 0, classes, blowup: false };
  }

  function classOf(classes, c) {
    let lo = 0, hi = classes.length - 1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (c < classes[m][0]) hi = m - 1; else if (c > classes[m][1]) lo = m + 1; else return m; }
    return -1;
  }
  function dfaMatch(dfa, input, trace = false) {
    let q = dfa.start;
    const path = trace ? [q] : null;
    for (let i = 0; i < input.length; i++) {
      q = dfa.states[q].trans[classOf(dfa.classes, input.charCodeAt(i))];
      if (trace) path.push(q);
      if (q < 0) break;
    }
    return { match: q >= 0 && dfa.states[q].accept, path };
  }

  // ── Moore's algorithm. States that cannot reach acceptance are first merged into the implicit dead state (-1).
  function minimize(dfa0) {
    const N0 = dfa0.states.length, C = dfa0.classes.length;
    const live = new Array(N0).fill(false);
    dfa0.states.forEach((s, q) => { if (s.accept) live[q] = true; });
    for (let changed = true; changed;) {
      changed = false;
      for (let q = 0; q < N0; q++) if (!live[q] && dfa0.states[q].trans.some((t) => t >= 0 && live[t])) { live[q] = true; changed = true; }
    }
    const dfa = { start: dfa0.start, classes: dfa0.classes, states: dfa0.states.map((s) => ({ accept: s.accept, trans: s.trans.map((t) => (t >= 0 && live[t] ? t : -1)) })) };
    const n = dfa.states.length;
    let cls = dfa.states.map((s) => (s.accept ? 1 : 0));
    let count = new Set(cls).size, rounds = 0;
    const history = [cls.slice()];
    for (;;) {
      rounds++;
      const sig = new Map(), next = new Array(n);
      for (let q = 0; q < n; q++) {
        const t = dfa.states[q].trans;
        let s = cls[q] + ":";
        for (let c = 0; c < C; c++) s += (t[c] < 0 ? "x" : cls[t[c]]) + ",";
        if (!sig.has(s)) sig.set(s, sig.size);
        next[q] = sig.get(s);
      }
      cls = next;
      history.push(cls.slice());
      if (sig.size === count) break;
      count = sig.size;
    }
    const order = new Map([[cls[dfa.start], 0]]), queue = [cls[dfa.start]], rep = new Map();
    for (let q = 0; q < n; q++) if (!rep.has(cls[q])) rep.set(cls[q], q);
    while (queue.length) {
      const k = queue.shift(), q = rep.get(k);
      for (let c = 0; c < C; c++) {
        const t = dfa.states[q].trans[c];
        if (t >= 0 && !order.has(cls[t])) { order.set(cls[t], order.size); queue.push(cls[t]); }
      }
    }
    const states = [];
    for (const [k, id] of order) {
      const q = rep.get(k);
      states[id] = { id, accept: dfa.states[q].accept, trans: dfa.states[q].trans.map((t) => (t < 0 ? -1 : order.get(cls[t]))), members: [] };
    }
    for (let q = 0; q < n; q++) if (order.has(cls[q]) && (live[q] || q === dfa.start)) states[order.get(cls[q])].members.push(q);
    return { states, start: 0, classes: dfa.classes, rounds, history };
  }

  function compile(src, opts = {}) {
    const P = parse(src, { flags: opts.flags });
    const { ast, bol, eol } = stripEnds(P.ast);
    const nfa = thompsonNFA(ast);
    const dfa = toDFA(nfa, opts.maxStates || 400);
    const min = dfa.blowup ? null : minimize(dfa);
    return { src, ast, groups: P.groups, flags: P.flags, nfa, dfa, min, bol, eol };
  }

  // Do two minimal DFAs accept the same language?
  function equivalent(a, b) {
    const cuts = new Set();
    for (const [lo] of a.classes) cuts.add(lo);
    for (const [lo] of b.classes) cuts.add(lo);
    const reps = [...cuts].sort((x, y) => x - y);
    const seen = new Set(["0,0"]), q = [[0, 0]];
    const acc = (m, s) => s >= 0 && m.states[s].accept;
    while (q.length) {
      const [p, r] = q.shift();
      if (acc(a, p) !== acc(b, r)) return false;
      for (const c of reps) {
        const p2 = p < 0 ? -1 : a.states[p].trans[classOf(a.classes, c)], r2 = r < 0 ? -1 : b.states[r].trans[classOf(b.classes, c)];
        const k = p2 + "," + r2;
        if (!seen.has(k)) { seen.add(k); q.push([p2, r2]); }
      }
    }
    return true;
  }

  // ── ReDoS analysis ────────────────────────────────────────────────────────────────────────────
  // ε-free automaton: one node per character-consuming NFA state, plus the initial node. An edge x→y
  // means "after x's character, y's character can come next", with multiplicity = the number of distinct
  // ε-paths (capped at 2), because a backtracking matcher tries each ε-path as a separate choice.
  function epsFree(nfa, ml) {
    const charIds = [];
    nfa.states.forEach((s) => { if (s.edges.length) charIds.push(s.id); });
    const nodeOf = new Map(charIds.map((id, k) => [id, k + 1]));
    const n = charIds.length + 1;
    const set = [null, ...charIds.map((id) => nfa.states[id].edges[0].set)];
    const span = [null, ...charIds.map((id) => nfa.states[id].span)];
    const out = Array.from({ length: n }, () => []);
    let budget = 400000;
    for (let x = 0; x < n; x++) {
      const origin = x === 0 ? nfa.start : nfa.states[charIds[x - 1]].edges[0].to;
      const count = new Map(), onPath = new Set();
      const dfs = (u) => {
        if (--budget < 0) return;
        const st = nfa.states[u];
        if (st.edges.length) { const y = nodeOf.get(u); count.set(y, Math.min(2, (count.get(y) || 0) + 1)); return; }
        onPath.add(u);
        for (const t of st.eps) if (!onPath.has(t)) dfs(t);
        for (const c of st.cond) if (!onPath.has(c.to) && (ml || (c.k === "bol" && x === 0))) dfs(c.to);
        onPath.delete(u);
      };
      dfs(origin);
      for (const [y, m] of count) out[x].push({ to: y, mult: m });
    }
    return { n, set, span, out, truncated: budget < 0 };
  }

  const PREFER = [[97, 122], [48, 57], [65, 90], [33, 126], [32, 32]];
  function pickChar(rs) {
    for (const p of PREFER) { const r = intersect(rs, [p]); if (r.length) return r[0][0]; }
    return rs[0][0];
  }

  // Product of the ε-free automaton with itself. Edges carry whether both components used the very same edge copy.
  function product2(A, cap) {
    const E = [];
    const outE = A.out.map(() => []);
    A.out.forEach((es, x) => es.forEach((e) => { for (let c = 0; c < e.mult; c++) { outE[x].push(E.length); E.push({ from: x, to: e.to }); } }));
    const n = A.n, adj = new Map(), nodes = [];
    const reach = new Set([0]), st = [0];
    while (st.length) { const x = st.pop(); for (const e of A.out[x]) if (!reach.has(e.to)) { reach.add(e.to); st.push(e.to); } }
    const q = [];
    for (const x of reach) { const k = x * n + x; adj.set(k, []); nodes.push(k); q.push(k); }
    let edges = 0;
    while (q.length) {
      const k = q.pop(), x = Math.floor(k / n), y = k % n, list = adj.get(k);
      for (const ei of outE[x]) for (const fi of outE[y]) {
        const a = E[ei].to, b = E[fi].to;
        const lab = a === b ? A.set[a] : intersect(A.set[a], A.set[b]);
        if (!lab.length) continue;
        const v = a * n + b;
        list.push({ v, diag: ei === fi, lab });
        if (++edges > cap) return null;
        if (!adj.has(v)) { adj.set(v, []); nodes.push(v); q.push(v); }
      }
    }
    return { n, adj, nodes, reach };
  }

  function scc(nodes, adj) {
    const index = new Map(), low = new Map(), comp = new Map(), onStack = new Set(), stack = [];
    let idx = 0, c = 0;
    for (const root of nodes) {
      if (index.has(root)) continue;
      const work = [[root, 0]];
      index.set(root, idx); low.set(root, idx); idx++; stack.push(root); onStack.add(root);
      while (work.length) {
        const top = work[work.length - 1], [v, i] = top, es = adj.get(v);
        if (i < es.length) {
          top[1]++;
          const w = es[i].v;
          if (!index.has(w)) { index.set(w, idx); low.set(w, idx); idx++; stack.push(w); onStack.add(w); work.push([w, 0]); }
          else if (onStack.has(w)) low.set(v, Math.min(low.get(v), index.get(w)));
        } else {
          work.pop();
          if (work.length) { const u = work[work.length - 1][0]; low.set(u, Math.min(low.get(u), low.get(v))); }
          if (low.get(v) === index.get(v)) { let w; do { w = stack.pop(); onStack.delete(w); comp.set(w, c); } while (w !== v); c++; }
        }
      }
    }
    return comp;
  }

  function bfsPath(adj, from, to, allowed) {
    if (from === to) return [];
    const prev = new Map([[from, null]]), q = [from];
    while (q.length) {
      const u = q.shift();
      for (const e of adj.get(u)) {
        if (prev.has(e.v) || (allowed && !allowed(e.v))) continue;
        prev.set(e.v, { u, e });
        if (e.v === to) {
          const path = [];
          for (let k = to; prev.get(k); k = prev.get(k).u) path.unshift(prev.get(k).e);
          return path;
        }
        q.push(e.v);
      }
    }
    return null;
  }

  function prefixTo(A, target) {
    if (target === 0) return "";
    const prev = new Map([[0, null]]), q = [0];
    while (q.length) {
      const u = q.shift();
      for (const e of A.out[u]) if (!prev.has(e.to)) {
        prev.set(e.to, u);
        if (e.to === target) { let s = ""; for (let k = target; k !== 0; k = prev.get(k)) s = String.fromCharCode(pickChar(A.set[k])) + s; return s; }
        q.push(e.to);
      }
    }
    return null;
  }

  // Exponential degree of ambiguity: a node q with two different paths q -w-> q.
  function findEDA(A, P2, limit = 8) {
    const comp = scc(P2.nodes, P2.adj), n = P2.n, found = [], seenComp = new Set();
    const diagOf = new Map();
    for (const k of P2.nodes) { const x = Math.floor(k / n); if (k % n === x && !diagOf.has(comp.get(k))) diagOf.set(comp.get(k), k); }
    for (const u of P2.nodes) for (const e of P2.adj.get(u)) {
      if (e.diag) continue;
      const c = comp.get(u);
      if (comp.get(e.v) !== c || !diagOf.has(c) || seenComp.has(c)) continue;
      seenComp.add(c);
      const d = diagOf.get(c), inC = (v) => comp.get(v) === c;
      const p1 = bfsPath(P2.adj, d, u, inC), p2 = bfsPath(P2.adj, e.v, d, inC);
      if (!p1 || !p2) continue;
      const cyc = [...p1, e, ...p2];
      const q = Math.floor(d / n);
      const nodesOnCycle = new Set([q]);
      let k = d;
      for (const s of cyc) { nodesOnCycle.add(Math.floor(s.v / n)); nodesOnCycle.add(s.v % n); k = s.v; }
      found.push({ kind: "exponential", q, pump: cyc.map((s) => String.fromCharCode(pickChar(s.lab))).join(""), nodes: [...nodesOnCycle] });
      if (found.length >= limit) break;
    }
    return found;
  }

  // Infinite (polynomial) degree of ambiguity: p ≠ q with p -w-> p, p -w-> q, q -w-> q. Searched in the triple product.
  function findIDA(A, P2, limit = 6, budget = 250000) {
    const comp = scc(P2.nodes, P2.adj), n = A.n, found = [];
    const cyclic = (k) => { const c = comp.get(k); return P2.adj.get(k).some((e) => comp.get(e.v) === c); };
    const cands = [];
    for (const k of P2.nodes) {
      const p = Math.floor(k / n), q = k % n;
      if (p === q || !cyclic(k)) continue;
      const pp = p * n + p;
      if (!P2.adj.has(pp) || !cyclic(pp)) continue;
      cands.push([p, q]);
    }
    const outs = A.out;
    for (const [p, q] of cands) {
      if (budget <= 0 || found.length >= limit) break;
      const start = [p, p, q], goal = (t) => t[0] === p && t[1] === q && t[2] === q;
      const key = (t) => (t[0] * n + t[1]) * n + t[2];
      const prev = new Map([[key(start), null]]), queue = [start];
      let hit = null;
      while (queue.length && !hit && budget > 0) {
        const t = queue.shift();
        for (const a of outs[t[0]]) for (const b of outs[t[1]]) {
          const ab = intersect(A.set[a.to], A.set[b.to]);
          if (!ab.length) continue;
          for (const c of outs[t[2]]) {
            const lab = intersect(ab, A.set[c.to]);
            if (!lab.length) continue;
            budget--;
            const nt = [a.to, b.to, c.to], kk = key(nt);
            if (prev.has(kk)) continue;
            prev.set(kk, { t, lab });
            if (goal(nt)) { hit = nt; break; }
            queue.push(nt);
          }
          if (hit) break;
        }
      }
      if (!hit) continue;
      let w = "";
      for (let t = hit; prev.get(key(t)); t = prev.get(key(t)).t) w = String.fromCharCode(pickChar(prev.get(key(t)).lab)) + w;
      found.push({ kind: "polynomial", q: p, pump: w, nodes: [p, q] });
    }
    return { found, exhausted: budget <= 0 };
  }

  // Measure a backtracking matcher on prefix + pump^n + suffix.
  function measure(ast, attack, ml, kind, budget = 2e6) {
    const series = [];
    const run = (n) => {
      const s = attack.prefix + attack.pump.repeat(n) + attack.suffix;
      const r = backtrack(ast, s, budget, { search: true, multiline: ml });
      return { n, len: s.length, steps: r.steps, finished: r.finished, overflow: !!r.overflow };
    };
    if (kind === "exponential") {
      for (let n = 1; n <= 40; n++) { const r = run(n); series.push(r); if (!r.finished || r.steps > budget / 2) break; }
      const ok = series.filter((r) => r.finished);
      const tail = ok.slice(-5);
      const ratio = tail.length >= 3 ? Math.pow(tail[tail.length - 1].steps / tail[0].steps, 1 / (tail[tail.length - 1].n - tail[0].n)) : 1;
      const gaveUp = series.some((r) => !r.finished && !r.overflow);
      return { series, ratio, confirmed: ratio >= 1.25 && (gaveUp || ok[ok.length - 1].steps > 20000) };
    }
    for (let n = 16; n <= 4096; n *= 2) { const r = run(n); series.push(r); if (!r.finished || r.steps > budget / 4) break; }
    const ok = series.filter((r) => r.finished);
    let degree = 1;
    if (ok.length >= 2) { const a = ok[ok.length - 2], b = ok[ok.length - 1]; degree = Math.log(b.steps / a.steps) / Math.log(b.len / a.len); }
    return { series, degree, confirmed: degree >= 1.6 };
  }

  function analyze(input, opts = {}) {
    const P = parse(input, { lenient: true, flags: opts.flags });
    const ml = P.flags.includes("m");
    const searchAst = { t: "cat", a: [{ t: "star", x: { t: "char", set: ALL }, lazy: true }, P.ast] };
    const nfa = thompsonNFA(searchAst);
    const A = epsFree(nfa, ml);
    const res = { input, src: P.src, flags: P.flags, warnings: P.warnings, ast: P.ast, multiline: ml, nfaStates: nfa.states.length, verdict: "safe", attack: null, growth: null, spans: [], checked: [] };
    const P2 = A.n <= 260 && !A.truncated ? product2(A, 3e6) : null;
    if (!P2) { res.verdict = "unknown"; res.reason = "the pattern is too large for the ambiguity analysis"; return res; }
    const alphabet = [...new Set([33, 120, 48, 32, 10, 95, 64, 45, 46, ...partition(nfa).map((r) => pickChar([r]))])].map((c) => String.fromCharCode(c));
    const rejected = (pre, pump, suf) => ![3, 4, 9].some((k) => searchAccepts(nfa, pre + pump.repeat(k) + suf, ml));
    let ambiguous = false;
    const tryWitnesses = (ws) => {
      if (ws.length) ambiguous = true;
      for (const w of ws) {
        const full = prefixTo(A, w.q);
        if (full === null) continue;
        // Shortest prefix first: often the loop is reachable straight from the search's own start.
        const prefixes = [];
        for (let cut = full.length; cut >= 0; cut--) prefixes.push(full.slice(cut));
        let best = null;
        for (const prefix of prefixes) {
          const suffix = ["", ...alphabet].find((sf) => rejected(prefix, w.pump, sf));
          if (suffix === undefined) continue;
          const attack = { prefix, pump: w.pump, suffix };
          const m = measure(P.ast, attack, ml, w.kind);
          res.checked.push({ kind: w.kind, attack, confirmed: m.confirmed });
          if (m.confirmed) { best = { attack, m }; break; }
        }
        if (best) {
          res.verdict = w.kind;
          res.attack = best.attack;
          res.growth = best.m;
          if (w.kind === "polynomial") res.degree = Math.max(2, Math.round(best.m.degree));
          res.spans = w.nodes.map((k) => A.span[k]).filter(Boolean);
          return true;
        }
      }
      return false;
    };
    if (tryWitnesses(findEDA(A, P2))) return res;
    const ida = findIDA(A, P2);
    if (tryWitnesses(ida.found)) return res;
    if (ida.exhausted) { res.verdict = "unknown"; res.reason = "the polynomial-ambiguity search ran out of budget"; }
    else if (ambiguous) res.note = "The pattern is ambiguous, but no input that reaches the ambiguity could be made to fail, and the backtracker stops at the first match, so the blow-up never happens.";
    return res;
  }

  // ── rewrite: state elimination on the minimal DFA. Every word has one run through a DFA, so the regex read back
  // from it has no ambiguity of its own. It is offered only if it's equivalent and analyze() finds it safe.
  function rewrite(input, opts = {}) {
    const C = compile(input, opts);
    if (!C.min) return null;
    const M = C.min;
    const g = {
      set: (rs) => ({ k: "set", rs }), eps: { k: "eps" },
      alt(a, b) {
        if (!a) return b; if (!b) return a;
        const items = [];
        for (const x of [a, b]) if (x.k === "alt") items.push(...x.a); else items.push(x);
        let set = null, eps = false;
        const rest = [], seen = new Set();
        for (const x of items) {
          if (x.k === "set") set = set ? norm(set.concat(x.rs)) : x.rs;
          else if (x.k === "eps") eps = true;
          else { const p = pr(x, 0); if (!seen.has(p)) { seen.add(p); rest.push(x); } }
        }
        const all = (set ? [g.set(set)] : []).concat(rest);
        if (eps && !all.some((x) => x.k === "star")) all.push(g.eps);
        return all.length === 1 ? all[0] : { k: "alt", a: all };
      },
      cat(...xs) {
        if (xs.some((x) => !x)) return null;
        const items = [];
        for (const x of xs) if (x.k === "cat") items.push(...x.a); else if (x.k !== "eps") items.push(x);
        return items.length === 0 ? g.eps : items.length === 1 ? items[0] : { k: "cat", a: items };
      },
      star(x) {
        if (!x || x.k === "eps") return g.eps;
        if (x.k === "star") return x;
        if (x.k === "alt" && x.a.some((y) => y.k === "eps")) { const r = x.a.filter((y) => y.k !== "eps"); return g.star(r.length === 1 ? r[0] : { k: "alt", a: r }); }
        return { k: "star", x };
      },
    };
    const SPECIAL = new Set("\\^$.|?*+()[]{}/");
    const escC = (c, inClass) => {
      if (c === 10) return "\\n"; if (c === 9) return "\\t"; if (c === 13) return "\\r";
      if (c < 32 || (c > 126 && c < 0xa0)) return "\\x" + c.toString(16).padStart(2, "0");
      if (c > 0xff) return "\\u" + c.toString(16).padStart(4, "0");
      const ch = String.fromCharCode(c);
      if (inClass ? "\\]^-[".includes(ch) : SPECIAL.has(ch)) return "\\" + ch;
      return ch;
    };
    const named = [[ALL, "[\\s\\S]"], [DOT, "."], [DIGIT, "\\d"], [WORD, "\\w"], [SPACE, "\\s"], [negate(DIGIT), "\\D"], [negate(WORD), "\\W"], [negate(SPACE), "\\S"]];
    const inner = (rs) => rs.map(([l, h]) => (l === h ? escC(l, true) : h === l + 1 ? escC(l, true) + escC(h, true) : escC(l, true) + "-" + escC(h, true))).join("");
    const printSet = (rs) => {
      for (const [s, name] of named) if (sameSet(rs, s)) return name;
      if (rs.length === 1 && rs[0][0] === rs[0][1]) return escC(rs[0][0], false);
      const total = rs.reduce((a, [l, h]) => a + h - l + 1, 0);
      return total > 0x8000 ? "[^" + inner(negate(rs)) + "]" : "[" + inner(rs) + "]";
    };
    const memo = new Map();
    function pr(x, prec) {
      const key = x;
      if (!memo.has(key)) memo.set(key, new Map());
      const mm = memo.get(key);
      if (mm.has(prec)) return mm.get(prec);
      let s;
      if (x.k === "set") s = printSet(x.rs);
      else if (x.k === "eps") s = "";
      else if (x.k === "star") s = unary(x.x) + "*";
      else if (x.k === "alt") {
        const ne = x.a.filter((y) => y.k !== "eps"), hasE = ne.length < x.a.length;
        if (hasE) s = ne.length === 1 ? unary(ne[0]) + "?" : "(?:" + ne.map((y) => pr(y, 0)).join("|") + ")?";
        else { s = ne.map((y) => pr(y, 0)).join("|"); if (prec > 0) s = "(?:" + s + ")"; }
      } else {
        const parts = [];
        for (let i = 0; i < x.a.length; i++) {
          const a = x.a[i], b = x.a[i + 1];
          if (b && b.k === "star" && pr(b.x, 2) === pr(a, 2)) { parts.push(unary(a) + "+"); i++; }
          else parts.push(pr(a, 1));
        }
        s = parts.join("");
        if (prec > 1) s = "(?:" + s + ")";
      }
      mm.set(prec, s);
      return s;
    }
    function unary(x) {
      if (x.k === "set") return printSet(x.rs);
      if (x.k === "alt" && x.a.some((y) => y.k === "eps")) return "(?:" + pr(x, 0) + ")";
      return pr(x, 2);
    }
    const k = M.states.length, S = k, F = k + 1;
    const R = Array.from({ length: k + 2 }, () => new Map());
    const add = (i, j, x) => R[i].set(j, g.alt(R[i].get(j), x));
    add(S, 0, g.eps);
    M.states.forEach((st, q) => {
      if (st.accept) add(q, F, g.eps);
      const by = new Map();
      st.trans.forEach((t, c) => { if (t >= 0) by.set(t, (by.get(t) || []).concat([M.classes[c]])); });
      for (const [t, rs] of by) add(q, t, g.set(norm(rs)));
    });
    const alive = new Set(M.states.map((_, q) => q));
    while (alive.size) {
      let best = -1, bestCost = Infinity;
      for (const q of alive) {
        let ins = 0, outs = R[q].size - (R[q].has(q) ? 1 : 0);
        for (let i = 0; i < k + 2; i++) if (i !== q && R[i].has(q)) ins++;
        if (ins * outs < bestCost) { bestCost = ins * outs; best = q; }
      }
      const q = best, loop = g.star(R[q].get(q));
      for (let i = 0; i < k + 2; i++) {
        if (i === q || !R[i].has(q)) continue;
        const iq = R[i].get(q);
        for (const [j, qj] of R[q]) if (j !== q) add(i, j, g.cat(iq, loop, qj));
        R[i].delete(q);
      }
      R[q].clear();
      alive.delete(q);
      if (memo.size > 200000) return null;
    }
    const res = R[S].get(F);
    if (!res) return { regex: "[]", empty: true };
    const body = pr(res, C.bol || C.eol ? 1 : 0);
    if (body.length > 4000) return null;
    const regex = (C.bol ? "^" : "") + body + (C.eol ? "$" : "");
    // Verify: the same whole-string language, and whether a backtracker is safe on it.
    let equal = false;
    try { const C2 = compile(regex); equal = !!C2.min && equivalent(M, C2.min); } catch { equal = false; }
    return { regex, equal };
  }

  return {
    parse, stripEnds, backtrack, thompsonNFA, nfaMatch, searchAccepts, toDFA, dfaMatch, minimize, compile, equivalent,
    analyze, rewrite, epsFree, setLabel, partition, classOf, has, intersect, RegexError, MAXC,
  };
}

if (typeof module !== "undefined" && module.exports) module.exports = ThompsonFactory();
else if (typeof self !== "undefined") self.Thompson = ThompsonFactory();
