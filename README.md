# ReviewLens

**Free, offline, deterministic code reviewer — no paid LLM key required.**

ReviewLens reviews Python web code (Django / Flask / FastAPI) and JavaScript, Go, Java and PHP with a deterministic rules engine: real Python `ast` analysis plus regex patterns for cross-language issues. Every finding is positioned at `file:line` with a severity, a confidence score, a reason, and a suggested fix.

## How it improves on Open Code Review

ReviewLens is inspired by the *idea* behind [alibaba/open-code-review](https://github.com/alibaba/open-code-review) (Apache-2.0, Go, ~56,828 stars) — a hybrid deterministic-engineering + LLM-agent CLI (`ocr`) with precise file selection, smart bundling, template-based rule matching, comment positioning/reflection, and a built-in multi-language ruleset (NPE, thread-safety, XSS, SQL injection), benchmarked on 200 real PRs. All ReviewLens code and rules were written from scratch; no code or rules were copied from the original.

| | Open Code Review | ReviewLens |
|---|---|---|
| Cost to run | Native mode needs a paid LLM provider key | **Free** — deterministic engine is the default; no key, ever |
| Offline | Needs a model endpoint | **Fully offline** by default — zero network calls |
| Optional AI | Paid cloud LLM | **Optional local Ollama** (`--ollama`, localhost only) — falls back silently if absent |
| Python web rules | General multi-language ruleset | **Deep Django/Flask/FastAPI section**: SQLi, XSS, SSTI, SSRF, auth/session, secrets, deserialization |
| Language | Go | Python 3.12, stdlib only — no dependencies to install |
| Recall trade-off | Deliberately lower recall (precision over coverage) | Same honest trade-off: deterministic rules only fire on known patterns |

## Install

Python 3.12+, no dependencies (stdlib only):

```bash
git clone <your ReviewLens repo>
cd reviewlens
python3 --version   # 3.12+
```

No `pip install` step. No API key. No account.

## Usage

```bash
# Review a whole project (offline, the default)
python3 reviewlens.py review --path ./myapp

# Review a single file, JSON output (for CI)
python3 reviewlens.py review --path app.py --format json

# Review a git diff — only added lines are flagged
git diff main...HEAD > changes.diff
python3 reviewlens.py review --diff changes.diff --format markdown

# Stricter: extra rules + lower confidence threshold (0.35 instead of 0.50)
python3 reviewlens.py review --path ./myapp --strict

# Opt-in local model notes (requires Ollama running on localhost:11434)
python3 reviewlens.py review --path ./myapp --ollama --model llama3.1

# Save the report to a file
python3 reviewlens.py review --path ./myapp --format markdown --output report.md

# List all 53 rules
python3 reviewlens.py list-rules
```

Exit codes: `0` = no critical/high findings (or clean), `1` = critical/high findings exist, `2` = usage error (no reviewable files, unreadable diff).

### What it checks (53 rules)

- **Python web — SQL injection** (RL-PY-01/02/45): f-string / `%` / `+` / `.format()` in `execute()`, Django `.raw()`, f-string SQL statements
- **XSS** (RL-PY-03/04/05): `mark_safe()`, Jinja `|safe`, f-string `HttpResponse`
- **SSTI** (RL-PY-06/07): `render_template_string()` and Jinja `Template().render()` with user input
- **SSRF** (RL-PY-09/10/11): `requests` / `urlopen` with user-controlled URLs, `verify=False`
- **Auth / session / config** (RL-PY-12–17, 28): hardcoded `SECRET_KEY`, `DEBUG=True`, `ALLOWED_HOSTS=["*"]`, `app.run(debug=True)`, session-cookie flags off, MD5 passwords, JWT `alg=none` / unverified
- **Secrets** (RL-PY-18/19/37): hardcoded API keys/passwords, AWS/GitHub token patterns, hardcoded Fernet keys
- **Deserialization / code execution** (RL-PY-20–23, 44): `pickle`/`marshal`, `yaml.load()` without SafeLoader, `eval`/`exec`, `os.system` / `shell=True`, subprocess with user input
- **Path traversal / CORS / mass assignment** (RL-PY-25/26/27/29): `open()` / `send_file` with user paths, `CORS(app)`, `**request.json` into a model (strict-only)
- **Crypto / TLS** (RL-PY-30/38/40–43): `random` for tokens, MD5/SHA1, `0o777`, unverified SSL contexts, plain-HTTP requests, `tempfile.mktemp()`
- **Correctness — the NPE / thread-safety / error-handling equivalents** (RL-PY-31–36, 39): chained `.get().method()` on possibly-`None` values, bare `except:`, silent `except: pass`, mutable default arguments, global mutation in functions, `assert` for security checks (strict-only), `open()` without `with`
- **JavaScript/TypeScript, Go, Java, PHP, cross-language** (RL-JS-01–04, RL-GO-01, RL-JAVA-01, RL-GEN-01–04): `innerHTML`, `eval`, `document.write`, SQL concatenation, `fmt.Sprintf` SQL, JDBC concatenation, hardcoded passwords, embedded private keys, PHP `shell_exec`

Each rule carries a CWE, a severity, a base confidence (0.50 threshold by default, 0.35 with `--strict`), and a fix suggestion.

### Output formats

- `text` (default): readable per-finding comments with `file:line`, confidence, reason, code snippet and fix
- `json`: full machine-readable report (findings, summary, mode, disclaimer)
- `markdown`: report with a severity table, ready to paste into a PR

Smart file selection skips vendored/minified/generated code (`node_modules`, `venv`, `__pycache__`, `*.min.js`, `*.map`, files over 1 MB, unsupported extensions). In diff mode only added (`+`) lines are reviewed, and a reflection step drops any finding whose line no longer matches the flagged snippet — so reported positions don't drift.

## Tests

```bash
python3 -m unittest test_reviewlens -v
```

48 tests, all passing. They cover: every major rule firing on the vulnerable fixtures and staying silent on the clean ones, diff parsing and added-line-only flagging, comment positioning (finding line matches the file), all three report formats, file selection, strict mode, and offline mode making zero network calls (network entry points are patched to raise in the test).

Fixtures live in `fixtures/` (`vulnerable_app.py`, `clean_app.py`, `vulnerable_app.js`, `clean_app.js`, `sample.diff`) — intentionally vulnerable samples for testing only.

## Disclaimer

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## Remaining limits (honest)

- **Deterministic rules cannot reason like an LLM.** Recall is bounded by the 53-rule set: novel vulnerability patterns, business-logic flaws, and issues that need cross-file data-flow reasoning will be missed. A clean ReviewLens result means "no rule fired", not "the code is secure".
- **Regex rules can false-positive** on unusual-but-safe code (e.g. a hardcoded-looking string that is actually a placeholder). Confidence scores and `--strict`/`--min-confidence` exist to manage this; triage before acting.
- **No taint tracking.** A value that flows through several functions before reaching a sink (e.g. `execute()`) is only caught when the sink line itself shows interpolation.
- **No framework-version awareness.** Rules don't know which Django/Flask version you run; some findings may not apply to your version.
- **Diff mode needs the diff file** — it does not call `git` itself. Generate the diff with `git diff` first.
- **Local-model notes need Ollama** running on `localhost:11434`; without it ReviewLens silently falls back to deterministic-only review. Local-model notes are unreviewed model output — treat them as hints, not findings.
- **Precision over coverage, deliberately** — like the original's benchmark trade-off, ReviewLens prefers fewer, higher-confidence findings over noisy ones.

## License and credit

Licensed under the Apache License 2.0 — see [LICENSE](LICENSE).

ReviewLens is an original, from-scratch implementation by Jahanzaib Yousaf, inspired by the concept of [alibaba/open-code-review](https://github.com/alibaba/open-code-review) (Apache-2.0). No code, rules, or text were copied from the original project; the original's work is not presented as our own.
