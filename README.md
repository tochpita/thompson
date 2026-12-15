# ⟿ Thompson

**Will this regex hang your server? Paste it and find out. Thompson finds catastrophic backtracking (ReDoS) by analysing the regex's automaton, builds an input that triggers it, runs that input against your browser's own regex engine, and, where it can, gives you an equivalent regex that can't blow up.**

### ▶ [Check a regex](https://tochpita.github.io/thompson/) · [Run the test suite](https://tochpita.github.io/thompson/tests/)

![Thompson flags a "words and spaces" validator as exponential, shows the attack input, races the browser's RegExp against a linear-time NFA, and offers a safe rewrite](docs/demo.gif)

## Why

Most regex engines (JavaScript, Python, Java, Ruby, PCRE, .NET by default) **backtrack**. For some innocent-looking patterns that means exponential or polynomial time on the wrong input. One request can pin a CPU core for minutes. This has caused real outages, including Stack Overflow in 2016 and Cloudflare in 2019. Linters can flag suspicious shapes like `(a+)+`. Thompson answers the actual question: **is there an input that makes this specific regex slow, and what is it?**

These are real measurements from the live page in Microsoft Edge (V8) on an ordinary laptop:

| Regex | Verdict | Attack input | Browser's RegExp |
|---|---|---|---|
| `^(\w+\s?)*$` ("words and spaces") | exponential | `"a".repeat(n) + "!"` | **981 ms at 28 characters**, ×1.9 per extra character |
| OWASP's email example | exponential | `"aa-".repeat(n)` | **782 ms at 81 characters** |
| `^[\s‌]+\|[\s‌]+$` (Stack Overflow, 2016) | O(n²) | `"a" + " ".repeat(n) + "!"` | **1.7 s at 64 KB** |
| `.*(?:.*=.*)` (the core of Cloudflare's 2019 regex) | O(n³) | `"a".repeat(n)` | **1.8 s at 2,000 characters** |
| `^[0-9a-f]{8}-…-[0-9a-f]{12}$` (UUID) | safe | none | |

Thompson's own linear-time NFA simulation, in plain JavaScript, handles the same inputs in 0.04 ms (28 characters), 2.6 ms (2,000 characters) and 59 ms (64 KB).

## What you get

- **A verdict**: *exponential*, *polynomial O(nᵏ)* with k measured, or *safe*. The part of your regex responsible is highlighted.
- **A working attack string** as a JavaScript expression, e.g. `"a".repeat(n) + "!"`. Every reported attack is checked to fail to match (so the engine can't stop early), and its growth is measured with Thompson's own backtracking matcher before it's shown.
- **The proof in your own browser**: the attack runs against your browser's real `RegExp` in a Web Worker, with growing n, until it takes too long. Thompson then kills the worker and extrapolates (e.g. *"a 60-character input would take about 33 years"*).
- **A drop-in safe version** when one exists. The regex is read back from its minimal DFA, checked to accept **exactly the same strings** (the minimal DFAs are identical), and checked by the same analysis to be safe. For example, `^(\w+\s?)*$` becomes `^(?:\w+\s)*(?:\w+)?$`, and the OWASP email pattern gets an equivalent linear version.
- **Shareable links**: the URL holds the regex, so you can paste a result into a code review.

Everything runs in the browser; your regex never leaves the page.

## How it works

1. **Parse** JavaScript regex syntax: classes, escapes (`\d \w \s \xHH \uHHHH \cX`), groups (including named groups), alternation, `* + ? {m,n}`, lazy quantifiers, `^ $`, and the flags `i s m`.
2. **Thompson's construction** (Ken Thompson, 1968) turns it into an ε-NFA with O(|regex|) states. The pattern is prefixed with a lazy `[\s\S]*?` to model `.test()`'s search, which retries at every position.
3. **Remove ε-moves while counting paths.** A backtracking matcher explores *paths*, not states, so an ε-free edge records how many distinct ε-paths it stands for. This is what catches `(a*)*` and `(a|a?)+`.
4. **Ambiguity analysis** on the product of the automaton with itself:
   - **EDA** (exponential degree of ambiguity): a state with two different loops reading the same word ⇒ exponential backtracking.
   - **IDA** (infinite degree of ambiguity): states p ≠ q with p→p, p→q and q→q on the same word, found in the triple product ⇒ polynomial backtracking.
   This is the characterisation of Weideman, van der Merwe, Berglund and Watson (CIAA 2016).
5. **Build the attack**: a prefix that reaches the loop, the loop's word as the pump, and a suffix that makes the whole input fail. The suffix is checked with the NFA under real `.test()` semantics, including `^`, `$` and the `m` flag.
6. **Measure before reporting.** Thompson's backtracker runs the attack at growing sizes. Exponential needs a steady ratio above 1.25 per pump; polynomial needs a log-log slope of at least 1.6, which also gives k. Ambiguity that can't be exploited is reported as safe, with a note.
7. **Rewrite**: subset construction, then Moore minimisation, then state elimination on the minimal DFA. A word has exactly one run through a DFA, so the regex read back from it has no ambiguity of its own. It's offered only after both checks pass.

The **How it works** panel on the page draws the NFA, the DFA and the minimal DFA for your regex. You can step through an input, watch Moore's partition refinement round by round, and hover a DFA state to see the NFA states it stands for.

## Use it as a library

`regex.js` has no dependencies and works in browsers and in Node:

```js
const T = require("./regex.js");
const r = T.analyze("^(\\w+\\s?)*$");
r.verdict;         // "exponential"
r.attack;          // { prefix: "", pump: "a", suffix: "!" }
r.growth.ratio;    // 2.00 (steps multiply by 2 per pump)
T.rewrite("^(\\w+\\s?)*$").regex;   // "^(?:\\w+\\s)*(?:\\w+)?$"
```

## Tests

[`tests/`](https://tochpita.github.io/thompson/tests/) runs 22 tests in the browser (or `node tests/node.js`):
- **Differential testing against the real RegExp**:
  - 600 random regexes × 12 inputs, whole-string, across all four engines (backtracker, NFA, DFA, minimal DFA)
  - 500 random regexes × 10 inputs in search mode, with `^`/`$` anywhere
- **Automata theory**: the Dragon Book's `(a|b)*abb` has 4 minimal states; `(a|b)*a(a|b){3}` needs 2⁴ = 16; the subset construction blows up past 400 states at {9} while the NFA stays under 100; equivalent regexes minimise identically; minimal DFAs have no two equivalent states (checked independently on 200 random regexes).
- **Analyzer verdicts on 20 known patterns**: OWASP's examples, the Stack Overflow regex, `.*(?:.*=.*)`, UUID, IPv4, hex colour, email and others.
- **Attacks**: every generated attack is rejected by the real `RegExp`, and growth is measured: ×≥1.9 per pump for `(a+)+`, exponent 2 ± 0.15 for `\s+$`.
- **Rewrites**: equivalent by minimal DFA, analyzer-clean, and in agreement with the original on 400 random strings each.

## Limits

- **Not regular, so not analysed**: backreferences are rejected. Lookarounds and `\b` are ignored for the analysis; ignoring them can only add ambiguity, but a loop *inside* a lookaround isn't checked. `\p{…}` isn't supported.
- Repetition counts up to 200. Very large patterns (over ~260 character positions) are reported as "couldn't decide".
- V8 has optimisations that sometimes avoid a blow-up the theory predicts. The page shows your browser's real timing next to the verdict, and Python, Java or PCRE may still be vulnerable.
- Rewrites drop capture groups. Use them where you need a yes/no answer.

## References

- K. Thompson, *Regular expression search algorithm*, CACM 1968.
- N. Weideman, B. van der Merwe, M. Berglund, B. Watson, *Analyzing matching time behavior of backtracking regular expression matchers by using ambiguity of NFA*, CIAA 2016.
- R. Cox, *Regular Expression Matching Can Be Simple And Fast*, 2007.
- E. F. Moore, *Gedanken-experiments on sequential machines*, 1956.

MIT licensed.
