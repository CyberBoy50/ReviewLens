"""ReviewLens rules engine — deterministic, offline code-review rules.

Original, independently written ruleset. Inspired in concept (not code) by
alibaba/open-code-review's built-in multi-language ruleset (NPE, thread
safety, XSS, SQL injection) — every rule, pattern and fix text here was
written from scratch for ReviewLens.

Each rule carries: id, name, category, language(s)/framework(s), CWE,
severity, base confidence, a fix suggestion, and either regex patterns
(scanned line by line, cross-language) or an AST check (real Python
analysis via the stdlib ``ast`` module).

Confidence is a base score per rule (0.0-1.0). The CLI drops findings
below its confidence threshold (0.50 default, 0.35 with --strict) and
--strict additionally enables ``strict_only`` rules.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

__version__ = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, "
    "or for anything that happens because of your use. Only test systems, "
    "code, and data you own or have explicit written permission to test — "
    "testing anything else may be illegal (for example, PECA 2016 in Pakistan)."
)


@dataclass
class Rule:
    """One deterministic review rule."""

    id: str
    name: str
    category: str
    languages: list  # e.g. ["python"] or ["javascript", "typescript"] or ["any"]
    frameworks: list = field(default_factory=list)
    cwe: str = "CWE-710"
    severity: str = "medium"  # critical | high | medium | low
    confidence: float = 0.8
    fix: str = ""
    description: str = ""
    kind: str = "regex"  # "regex" | "ast"
    patterns: list = field(default_factory=list)  # regex strings (kind == regex)
    ast_kind: str = ""  # checker name (kind == ast)
    strict_only: bool = False


@dataclass
class Finding:
    """One review comment, positioned at file:line."""

    rule_id: str
    name: str
    file: str
    line: int
    severity: str
    confidence: float
    reasoning: str
    fix: str
    cwe: str
    category: str
    snippet: str = ""

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "fix": self.fix,
            "cwe": self.cwe,
            "category": self.category,
            "snippet": self.snippet,
        }


# ---------------------------------------------------------------------------
# Ruleset (53 rules). IDs are stable: RL-PY-* Python/web, RL-JS-* JavaScript,
# RL-GO-* Go, RL-JAVA-* Java, RL-GEN-* cross-language.
# ---------------------------------------------------------------------------

RULES: list[Rule] = [
    # ---- Python web: SQL injection -------------------------------------
    Rule("RL-PY-01", "SQL query built with f-string / % / + / .format() in execute()",
         "sql-injection", ["python"], ["django", "flask", "fastapi"],
         "CWE-89", "critical", 0.92,
         "Use a parameterised query: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)). Never interpolate user input into SQL.",
         "A database execute() call builds SQL by interpolating values instead of using placeholders.",
         patterns=[r"\.execute\s*\(\s*f[\"']",
                    r"\.execute\s*\([^)]*\.format\s*\(",
                    r"\.execute\s*\([^)]*\+",
                    r"\.execute\s*\([^)]*[\"']\s*%"]),
    Rule("RL-PY-02", "Django .raw() / .extra() with interpolated SQL",
         "sql-injection", ["python"], ["django"],
         "CWE-89", "critical", 0.90,
         "Use Django ORM filters or raw() with params: Model.objects.raw('SELECT * FROM t WHERE id = %s', [user_id]).",
         "Django raw SQL built by interpolation instead of parameter binding.",
         patterns=[r"\.raw\s*\(\s*f[\"']",
                    r"\.raw\s*\([^)]*\+",
                    r"\.raw\s*\([^)]*\.format\s*\(",
                    r"\.extra\s*\("]),
    Rule("RL-PY-45", "SQL statement built as an f-string",
         "sql-injection", ["python"], ["django", "flask", "fastapi"],
         "CWE-89", "high", 0.85,
         "Build the query with placeholders and pass values as parameters, or use the ORM.",
         "An SQL statement (SELECT/INSERT/UPDATE/DELETE) is built with an f-string, so any interpolated value reaches the database unescaped.",
         patterns=[r"f[\"']\s*(SELECT|INSERT|UPDATE|DELETE)\b"]),
    # ---- Python web: XSS -------------------------------------------------
    Rule("RL-PY-03", "Django mark_safe() on untrusted content",
         "xss", ["python"], ["django"],
         "CWE-79", "high", 0.88,
         "Do not mark user-controlled content safe. Escape it (Django auto-escapes by default) or sanitise with a library such as bleach.",
         "mark_safe() disables Django's auto-escaping for the value passed to it.",
         kind="ast", ast_kind="mark_safe"),
    Rule("RL-PY-04", "Jinja2 |safe filter disables escaping",
         "xss", ["python"], ["flask", "django", "fastapi"],
         "CWE-79", "high", 0.85,
         "Remove the |safe filter for user-controlled data, or sanitise the value first (e.g. bleach.clean).",
         "The Jinja2 |safe filter turns off HTML escaping for this value.",
         patterns=[r"\|\s*safe\b"]),
    Rule("RL-PY-05", "HTML response built from user input (f-string HttpResponse)",
         "xss", ["python"], ["django", "flask"],
         "CWE-79", "high", 0.82,
         "Return data through a template with auto-escaping, or escape with html.escape() before embedding it in HTML.",
         "An HTML response is built by interpolating request data directly into markup.",
         patterns=[r"HttpResponse\s*\(\s*f[\"']",
                    r"return\s+f[\"']\s*<[^\"']*\{"]),
    # ---- Python web: SSTI ------------------------------------------------
    Rule("RL-PY-06", "Flask render_template_string() with user input",
         "ssti", ["python"], ["flask"],
         "CWE-94", "critical", 0.93,
         "Never render a user-controlled template string. Use render_template() with a fixed template file and pass user data as variables only.",
         "render_template_string() is called with request data or an f-string, so an attacker can inject Jinja2 template code.",
         patterns=[r"render_template_string\s*\([^)]*request\.",
                    r"render_template_string\s*\(\s*f[\"']",
                    r"render_template_string\s*\([^)]*\+"]),
    Rule("RL-PY-07", "Jinja2 Template().render() with user input",
         "ssti", ["python"], ["flask", "django", "fastapi"],
         "CWE-94", "critical", 0.90,
         "Do not build Jinja2 Template objects from user input. Use a fixed template and pass user data as render variables only.",
         "A Jinja2 Template is constructed/rendered with request-controlled data.",
         patterns=[r"Template\s*\([^)]*request\.",
                    r"\.render\s*\([^)]*request\."]),
    # ---- Python web: SSRF ------------------------------------------------
    Rule("RL-PY-09", "Server-side request to a user-controlled URL",
         "ssrf", ["python"], ["django", "flask", "fastapi"],
         "CWE-918", "high", 0.88,
         "Do not fetch arbitrary user-supplied URLs. Allowlist hosts/schemes (https only), resolve and validate the host, and block private/loopback ranges.",
         "An outbound HTTP request uses a URL built from request data.",
         patterns=[r"requests\.(get|post|put|delete|request)\s*\([^)]*request\.",
                    r"requests\.(get|post|put|delete|request)\s*\(\s*f[\"']",
                    r"requests\.(get|post|put|delete|request)\s*\([^)]*\+"]),
    Rule("RL-PY-10", "urllib urlopen() with user-controlled URL",
         "ssrf", ["python"], ["django", "flask", "fastapi"],
         "CWE-918", "high", 0.88,
         "Allowlist hosts/schemes and block private/loopback addresses before fetching any user-supplied URL.",
         "urllib urlopen() is called with request-controlled data.",
         patterns=[r"urlopen\s*\([^)]*request\.",
                    r"urlopen\s*\(\s*f[\"']",
                    r"urlopen\s*\([^)]*\+"]),
    Rule("RL-PY-11", "TLS certificate verification disabled (verify=False)",
         "tls", ["python"], ["django", "flask", "fastapi"],
         "CWE-295", "high", 0.90,
         "Remove verify=False. Keep TLS verification on; fix the certificate problem instead of disabling the check.",
         "An HTTP client call disables TLS certificate verification.",
         patterns=[r"verify\s*=\s*False\b"]),
    # ---- Python web: auth / session / config ----------------------------
    Rule("RL-PY-12", "Hardcoded Django SECRET_KEY",
         "auth", ["python"], ["django"],
         "CWE-798", "critical", 0.95,
         "Load SECRET_KEY from an environment variable or secret manager, e.g. SECRET_KEY = os.environ['SECRET_KEY']. Never commit a real key.",
         "A literal Django SECRET_KEY is committed in source code.",
         patterns=[r"SECRET_KEY\s*=\s*[\"'][^\"']{8,}[\"']"]),
    Rule("RL-PY-13", "Django DEBUG=True",
         "config", ["python"], ["django"],
         "CWE-489", "high", 0.92,
         "Set DEBUG = False in production (DEBUG = os.environ.get('DEBUG') == '1'). Debug pages leak settings, code and stack traces.",
         "Django debug mode is enabled, which exposes detailed error pages.",
         patterns=[r"^\s*DEBUG\s*=\s*True\b"]),
    Rule("RL-PY-14", "Django ALLOWED_HOSTS allows any host",
         "config", ["python"], ["django"],
         "CWE-639", "high", 0.90,
         "Set ALLOWED_HOSTS to the exact hostnames you serve, e.g. ALLOWED_HOSTS = ['example.com'].",
         "ALLOWED_HOSTS is ['*'], so Django accepts requests for any Host header (host-header attacks).",
         patterns=[r"ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*['\"]\s*\]"]),
    Rule("RL-PY-15", "Flask app.run(debug=True)",
         "config", ["python"], ["flask"],
         "CWE-489", "high", 0.90,
         "Never run with debug=True outside local development; the debugger allows remote code execution.",
         "A Flask app is started with the interactive debugger enabled.",
         patterns=[r"\.run\s*\([^)]*debug\s*=\s*True"]),
    Rule("RL-PY-16", "Session cookie security flags disabled",
         "auth", ["python"], ["flask", "django"],
         "CWE-614", "medium", 0.85,
         "Set SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True and SESSION_COOKIE_SAMESITE='Lax'.",
         "A session-cookie protection flag is explicitly turned off.",
         patterns=[r"SESSION_COOKIE_(SECURE|HTTPONLY|SAMESITE)\s*=\s*False"]),
    Rule("RL-PY-17", "Password hashed with MD5 (weak hash)",
         "auth", ["python"], ["django", "flask", "fastapi"],
         "CWE-327", "high", 0.88,
         "Hash passwords with a slow, salted algorithm (bcrypt, argon2 or PBKDF2) — never MD5/SHA1.",
         "A password value is hashed with MD5, which is trivially brute-forced.",
         kind="ast", ast_kind="md5_password"),
    Rule("RL-PY-28", "JWT with algorithm 'none' or signature verification disabled",
         "auth", ["python"], ["django", "flask", "fastapi"],
         "CWE-347", "critical", 0.93,
         "Always verify JWT signatures with a strong algorithm (e.g. HS256/RS256) and a server-side secret/key; never accept alg 'none'.",
         "A JWT is encoded/decoded without signature verification.",
         kind="ast", ast_kind="jwt_unsafe"),
    # ---- Python web: secrets ---------------------------------------------
    Rule("RL-PY-18", "Hardcoded API key / token / password literal",
         "secrets", ["python"], ["django", "flask", "fastapi"],
         "CWE-798", "critical", 0.93,
         "Move the credential to an environment variable or secret manager and rotate the exposed value — it is compromised once committed.",
         "A credential (api key, token or password) is assigned as a string literal in code.",
         patterns=[r"(?i)(api_key|apikey|access_token|client_secret)\s*=\s*[\"'][^\"']{6,}[\"']",
                    r"(?i)\bpassword\s*=\s*[\"'][^\"']{4,}[\"']"]),
    Rule("RL-PY-19", "Cloud / service credential pattern in code",
         "secrets", ["python"], ["django", "flask", "fastapi"],
         "CWE-798", "critical", 0.95,
         "Remove the credential, rotate it immediately, and load it from a secret manager instead.",
         "A recognisable cloud/service credential (e.g. AWS access key, GitHub token) appears in source.",
         patterns=[r"AKIA[0-9A-Z]{16}",
                    r"ghp_[A-Za-z0-9]{20,}",
                    r"xox[baprs]-[A-Za-z0-9-]{10,}"]),
    Rule("RL-PY-37", "Hardcoded encryption key (Fernet literal)",
         "secrets", ["python"], ["django", "flask", "fastapi"],
         "CWE-798", "high", 0.90,
         "Load encryption keys from an environment variable or KMS; never hardcode them.",
         "An encryption key is hardcoded as a literal.",
         patterns=[r"Fernet\s*\(\s*[\"']"]),
    # ---- Python: deserialization / code execution -------------------------
    Rule("RL-PY-20", "Unsafe deserialization: pickle / marshal loads",
         "deserialization", ["python"], [],
         "CWE-502", "critical", 0.94,
         "Never unpickle untrusted data. Use a safe format (JSON) or, if you must, verify a signature first.",
         "pickle/marshal loads() deserialises data, which can execute arbitrary code.",
         kind="ast", ast_kind="pickle_loads"),
    Rule("RL-PY-21", "yaml.load() without a SafeLoader",
         "deserialization", ["python"], [],
         "CWE-502", "high", 0.88,
         "Use yaml.safe_load() (or yaml.load(..., Loader=yaml.SafeLoader)).",
         "yaml.load() without SafeLoader can construct arbitrary Python objects.",
         kind="ast", ast_kind="yaml_load"),
    Rule("RL-PY-22", "eval() / exec() on dynamic code",
         "code-execution", ["python"], [],
         "CWE-95", "critical", 0.94,
         "Do not evaluate dynamic code. Parse/validate the input and dispatch to a fixed set of functions instead.",
         "eval()/exec() executes a string as Python code.",
         kind="ast", ast_kind="eval_exec"),
    Rule("RL-PY-23", "Command execution: os.system / os.popen / subprocess shell=True",
         "command-injection", ["python"], [],
         "CWE-78", "critical", 0.94,
         "Avoid the shell: pass arguments as a list to subprocess.run([...], shell=False) and never interpolate user input into a command.",
         "A shell command is executed (os.system/os.popen or subprocess with shell=True).",
         kind="ast", ast_kind="shell_exec"),
    Rule("RL-PY-44", "subprocess called with user-controlled input",
         "command-injection", ["python"], [],
         "CWE-78", "high", 0.86,
         "Pass arguments as a list with shell=False and validate/allowlist the input before using it in a command.",
         "A subprocess call receives request/user input as part of the command.",
         patterns=[r"subprocess\.(call|run|Popen|check_output)\s*\([^)]*request\.",
                    r"subprocess\.(call|run|Popen|check_output)\s*\(\s*f[\"']"]),
    # ---- Python web: path traversal / CORS / mass assignment --------------
    Rule("RL-PY-25", "File opened with a user-controlled path",
         "path-traversal", ["python"], ["django", "flask", "fastapi"],
         "CWE-22", "high", 0.86,
         "Resolve the path against an allowlisted base directory and reject '..' / absolute paths before opening the file.",
         "open() is called with a path built from request data.",
         patterns=[r"open\s*\([^)]*request\.",
                    r"open\s*\([^)]*args\.get",
                    r"open\s*\([^)]*form\s*\["]),
    Rule("RL-PY-26", "send_file / send_from_directory with user input",
         "path-traversal", ["python"], ["flask"],
         "CWE-22", "high", 0.86,
         "Use send_from_directory() with a fixed directory and validate the filename (no '..', no absolute paths).",
         "A file-download helper receives a user-controlled path.",
         patterns=[r"send_file\s*\([^)]*request\.",
                    r"send_from_directory\s*\([^)]*request\."]),
    Rule("RL-PY-27", "CORS allows any origin",
         "config", ["python"], ["flask", "fastapi"],
         "CWE-942", "medium", 0.84,
         "Restrict CORS to the exact origins you trust, e.g. CORS(app, origins=['https://example.com']).",
         "CORS is enabled for all origins (or allow_origins=['*']).",
         patterns=[r"CORS\s*\(\s*app\s*\)",
                    r"allow_origins\s*=\s*\[\s*[\"']\*['\"]\s*\]"]),
    Rule("RL-PY-29", "Mass assignment: request data unpacked into a model",
         "auth", ["python"], ["django", "flask", "fastapi"],
         "CWE-915", "medium", 0.75,
         "Allowlist the fields a client may set (serializer / schema / explicit kwargs); never unpack raw request data into a model.",
         "Raw request data is unpacked (**request.json) into a model/database call, so clients can set fields like is_admin.",
         patterns=[r"\*\*request\.(json|form|data)\b"],
         strict_only=True),
    # ---- Python: randomness / crypto ---------------------------------------
    Rule("RL-PY-30", "Insecure randomness (random module) for a secret/token",
         "crypto", ["python"], [],
         "CWE-338", "high", 0.85,
         "Use the secrets module for tokens/passwords/keys: secrets.token_urlsafe(32).",
         "The random module (not cryptographically secure) generates a token, password or secret.",
         kind="ast", ast_kind="random_secret"),
    Rule("RL-PY-38", "Weak hash: MD5 / SHA1",
         "crypto", ["python"], [],
         "CWE-327", "medium", 0.82,
         "Use SHA-256 or better for integrity, and bcrypt/argon2/PBKDF2 for passwords.",
         "MD5 or SHA1 is used; both are broken for security purposes.",
         kind="ast", ast_kind="weak_hash"),
    Rule("RL-PY-40", "File permissions set to world-writable (0o777)",
         "config", ["python"], [],
         "CWE-732", "medium", 0.88,
         "Use the least privilege needed, e.g. 0o600 for secrets and 0o755 for directories.",
         "os.chmod() sets permissions to 0o777 (world-readable/writable/executable).",
         patterns=[r"os\.chmod\s*\([^)]*0o777"]),
    Rule("RL-PY-41", "TLS verification disabled via ssl context",
         "tls", ["python"], [],
         "CWE-295", "high", 0.90,
         "Do not disable TLS verification. Use a proper CA bundle and fix the certificate.",
         "An unverified SSL context or CERT_NONE disables TLS certificate checks.",
         patterns=[r"ssl\._create_unverified_context",
                    r"ssl\.CERT_NONE",
                    r"check_hostname\s*=\s*False"]),
    Rule("RL-PY-42", "Sensitive request over plain HTTP",
         "tls", ["python"], ["django", "flask", "fastapi"],
         "CWE-319", "medium", 0.80,
         "Use https:// URLs for all requests carrying credentials or sensitive data.",
         "An HTTP (not HTTPS) URL is fetched with the requests library.",
         patterns=[r"requests\.(get|post|put|delete)\s*\(\s*[\"']http://"]),
    Rule("RL-PY-43", "Insecure temporary file (tempfile.mktemp)",
         "config", ["python"], [],
         "CWE-377", "medium", 0.85,
         "Use tempfile.NamedTemporaryFile() / mkstemp(), which create the file atomically and safely.",
         "tempfile.mktemp() is race-prone and deprecated; another process can hijack the path.",
         patterns=[r"tempfile\.mktemp\s*\("]),
    # ---- Python: correctness (NPE-equivalent, thread safety, errors) -------
    Rule("RL-PY-31", "Chained call on .get() result that may be None",
         "none-handling", ["python"], [],
         "CWE-476", "medium", 0.80,
         "Check for None first: value = d.get('k'); if value is None: handle it; then use value.",
         "A method is called directly on the result of .get(), which is None when the key is missing — the None-equivalent of a null dereference.",
         patterns=[r"\.get\([^)]*\)\s*\.\w+\s*\("]),
    Rule("RL-PY-32", "Bare except: swallows every error including KeyboardInterrupt",
         "error-handling", ["python"], [],
         "CWE-396", "medium", 0.88,
         "Catch the specific exception you expect, e.g. except ValueError:, and log or re-raise what you cannot handle.",
         "A bare except: clause catches everything, hiding bugs and control-flow exceptions.",
         patterns=[r"^\s*except\s*:"],
         kind="regex"),
    Rule("RL-PY-33", "Silent exception swallow (except: pass)",
         "error-handling", ["python"], [],
         "CWE-391", "medium", 0.85,
         "Log the exception (logging.exception(...)) or re-raise; never silently ignore a failure.",
         "An exception handler does nothing (pass), so failures disappear without a trace.",
         kind="ast", ast_kind="silent_except"),
    Rule("RL-PY-34", "Mutable default argument (shared list/dict)",
         "correctness", ["python"], [],
         "CWE-710", "medium", 0.90,
         "Use None as the default and create a fresh object inside: def f(items=None): items = items or [].",
         "A mutable default argument ([], {}) is shared across all calls to the function.",
         kind="ast", ast_kind="mutable_default"),
    Rule("RL-PY-35", "Global mutable state mutated inside a function",
         "thread-safety", ["python"], [],
         "CWE-362", "medium", 0.72,
         "Avoid shared mutable globals in concurrent code; use a lock, thread-local state, or pass state explicitly.",
         "A function mutates a module-level global, which is a race condition when threads/requests run concurrently.",
         kind="ast", ast_kind="global_mutation"),
    Rule("RL-PY-36", "assert used for a security check",
         "correctness", ["python"], [],
         "CWE-617", "low", 0.70,
         "Use a real check that raises (e.g. if not authorised: raise PermissionError) — asserts are stripped with python -O.",
         "assert is used to enforce a security condition; asserts vanish when Python runs with -O.",
         patterns=[r"assert\s+.*(password|auth|token|permission|admin|role)"],
         strict_only=True),
    Rule("RL-PY-39", "open() without a context manager (resource leak)",
         "correctness", ["python"], [],
         "CWE-404", "low", 0.75,
         "Use with open(...) as f: so the file is always closed, even on error.",
         "open() is called outside a with block, so the file may never be closed on an exception path.",
         kind="ast", ast_kind="open_no_with"),
    # ---- JavaScript / TypeScript -------------------------------------------
    Rule("RL-JS-01", "innerHTML assigned with untrusted data (XSS)",
         "xss", ["javascript", "typescript"], [],
         "CWE-79", "high", 0.85,
         "Use textContent or a sanitiser (DOMPurify) instead of innerHTML for user-controlled data.",
         "innerHTML is assigned a value, which executes any HTML/JS it contains.",
         patterns=[r"\.innerHTML\s*="]),
    Rule("RL-JS-02", "eval() in JavaScript",
         "code-execution", ["javascript", "typescript"], [],
         "CWE-95", "critical", 0.92,
         "Do not eval() dynamic strings. Parse data with JSON.parse() or dispatch to fixed functions.",
         "eval() executes a string as JavaScript code.",
         patterns=[r"(?<![\w$.])eval\s*\("]),
    Rule("RL-JS-03", "document.write() with dynamic content (XSS)",
         "xss", ["javascript", "typescript"], [],
         "CWE-79", "high", 0.82,
         "Build DOM nodes with createElement/textContent instead of document.write().",
         "document.write() injects raw markup into the page.",
         patterns=[r"document\.write\s*\("]),
    Rule("RL-JS-04", "SQL query concatenated with request data (JS/TS)",
         "sql-injection", ["javascript", "typescript"], [],
         "CWE-89", "critical", 0.88,
         "Use parameterised queries (placeholders + values array) instead of string concatenation.",
         "An SQL string is concatenated with request/user data.",
         patterns=[r"(query|execute)\s*\([^)]*\+[^)]*req\.",
                    r"[\"']SELECT.*?[\"']\s*\+"]),
    # ---- Go ------------------------------------------------------------------
    Rule("RL-GO-01", "SQL built with fmt.Sprintf (Go)",
         "sql-injection", ["go"], [],
         "CWE-89", "critical", 0.88,
         "Use database/sql placeholders ($1 / ?) with arguments instead of Sprintf.",
         "An SQL statement is built with fmt.Sprintf, so interpolated values reach the database unescaped.",
         patterns=[r"fmt\.Sprintf\s*\(\s*[\"'].*(SELECT|INSERT|UPDATE|DELETE)"]),
    # ---- Java ------------------------------------------------------------------
    Rule("RL-JAVA-01", "JDBC Statement with concatenated SQL (Java)",
         "sql-injection", ["java"], [],
         "CWE-89", "critical", 0.88,
         "Use PreparedStatement with ? placeholders and setString()/setInt() instead of concatenation.",
         "A JDBC query string is built by concatenating user input.",
         patterns=[r"(executeQuery|executeUpdate|execute)\s*\(\s*[\"'][^\"']*[\"']\s*\+",
                    r"Statement.*\+.*request"]),
    # ---- Cross-language --------------------------------------------------------
    Rule("RL-GEN-01", "Hardcoded password literal (any language)",
         "secrets", ["javascript", "typescript", "go", "java", "php", "ruby", "c", "cpp"], [],
         "CWE-798", "high", 0.88,
         "Load credentials from environment variables or a secret manager; rotate any exposed value.",
         "A password is assigned as a string literal.",
         patterns=[r"(?i)\bpassword\s*=\s*[\"'][^\"']{4,}[\"']"]),
    Rule("RL-GEN-02", "Private key embedded in source",
         "secrets", ["any"], [],
         "CWE-798", "critical", 0.97,
         "Remove the private key, revoke/rotate it, and load keys from a secret manager at runtime.",
         "A PEM private key block is embedded in the source file.",
         patterns=[r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"]),
    Rule("RL-GEN-03", "SQL string concatenated with a variable (any language)",
         "sql-injection", ["javascript", "typescript", "go", "java", "php", "ruby"], [],
         "CWE-89", "high", 0.80,
         "Use parameterised queries / prepared statements instead of concatenating values into SQL.",
         "An SQL string literal is concatenated with a variable.",
         patterns=[r"[\"']\s*(SELECT|INSERT|UPDATE|DELETE)\b.*?[\"']\s*\+"]),
    Rule("RL-GEN-04", "PHP shell execution function",
         "command-injection", ["php"], [],
         "CWE-78", "critical", 0.90,
         "Do not pass user input to shell functions. Use a fixed allowlist of commands with escapeshellarg() if a shell call is unavoidable.",
         "A PHP shell-execution function (shell_exec/passthru/system) is used.",
         patterns=[r"(shell_exec|passthru)\s*\(",
                    r"(?<![\w:])system\s*\(\s*\$"]),
]

RULES_BY_ID = {r.id: r for r in RULES}

EXTENSION_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".php": "php",
    ".rb": "ruby",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
}


def language_for_path(path: str) -> str:
    """Language tag for a file path, '' when unsupported."""
    import os

    return EXTENSION_LANGUAGE.get(os.path.splitext(path)[1].lower(), "")


def _applies(rule: Rule, language: str) -> bool:
    if "any" in rule.languages:
        return True
    return language in rule.languages


# ---------------------------------------------------------------------------
# AST checkers (Python only). Each returns (rule, line_no, snippet) hits.
# ---------------------------------------------------------------------------

def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _call_root(node):
    """Root Name of a call target, e.g. 'pickle' for pickle.loads()."""
    func = node.func
    while isinstance(func, ast.Attribute):
        func = func.value
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _check_ast(tree, lines, path, rule, findings):
    kind = rule.ast_kind
    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 0)
        snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
        if kind == "mark_safe":
            if isinstance(node, ast.Call) and _call_name(node.func) == "mark_safe":
                findings.append((rule, lineno, snippet))
        elif kind == "md5_password":
            if isinstance(node, ast.Call) and _call_name(node.func) == "md5" \
                    and _call_root(node) == "hashlib":
                src = "\n".join(lines[max(0, lineno - 3):lineno])
                if "password" in src.lower():
                    findings.append((rule, lineno, snippet))
        elif kind == "pickle_loads":
            if isinstance(node, ast.Call) and _call_name(node.func) in ("loads", "load") \
                    and _call_root(node) in ("pickle", "marshal", "dill"):
                findings.append((rule, lineno, snippet))
        elif kind == "yaml_load":
            if isinstance(node, ast.Call) and _call_name(node.func) == "load" \
                    and _call_root(node) == "yaml":
                safe = False
                for kw in node.keywords:
                    if kw.arg == "Loader" and _call_name(kw.value) == "SafeLoader":
                        safe = True
                if len(node.args) >= 2 and _call_name(node.args[1]) == "SafeLoader":
                    safe = True
                if not safe:
                    findings.append((rule, lineno, snippet))
        elif kind == "eval_exec":
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id in ("eval", "exec"):
                findings.append((rule, lineno, snippet))
        elif kind == "shell_exec":
            if isinstance(node, ast.Call):
                if _call_name(node.func) in ("system", "popen") and _call_root(node) == "os":
                    findings.append((rule, lineno, snippet))
                elif _call_name(node.func) in ("run", "call", "Popen", "check_output") \
                        and _call_root(node) == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                                and kw.value.value is True:
                            findings.append((rule, lineno, snippet))
        elif kind == "jwt_unsafe":
            if isinstance(node, ast.Call) and _call_root(node) == "jwt":
                name = _call_name(node.func)
                if name == "encode":
                    for kw in node.keywords:
                        if kw.arg == "algorithm":
                            val = _const_str(kw.value)
                            if val is not None and val.lower() == "none":
                                findings.append((rule, lineno, snippet))
                elif name == "decode":
                    for kw in node.keywords:
                        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                            for k, v in zip(kw.value.keys, kw.value.values):
                                if _const_str(k) == "verify_signature" \
                                        and isinstance(v, ast.Constant) and v.value is False:
                                    findings.append((rule, lineno, snippet))
                        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) \
                                and kw.value.value is False:
                            findings.append((rule, lineno, snippet))
        elif kind == "random_secret":
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and any(
                            w in target.id.lower() for w in ("token", "password", "secret", "key", "otp")):
                        if isinstance(node.value, ast.Call) and _call_root(node.value) == "random":
                            findings.append((rule, lineno, snippet))
        elif kind == "weak_hash":
            if isinstance(node, ast.Call) and _call_name(node.func) in ("md5", "sha1") \
                    and _call_root(node) == "hashlib":
                findings.append((rule, lineno, snippet))
        elif kind == "silent_except":
            if isinstance(node, ast.ExceptHandler) and len(node.body) == 1 \
                    and isinstance(node.body[0], ast.Pass):
                findings.append((rule, node.lineno, snippet))
        elif kind == "mutable_default":
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for default in node.args.defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        findings.append((rule, node.lineno, snippet))
        elif kind == "global_mutation":
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                globals_ = set()
                for child in ast.walk(node):
                    if isinstance(child, ast.Global):
                        globals_.update(child.names)
                if globals_:
                    for child in ast.walk(node):
                        if isinstance(child, ast.Assign):
                            for target in child.targets:
                                if isinstance(target, ast.Name) and target.id in globals_:
                                    line = lines[child.lineno - 1].strip() \
                                        if 0 < child.lineno <= len(lines) else ""
                                    findings.append((rule, child.lineno, line))
        elif kind == "open_no_with":
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "open":
                inside_with = False
                for parent in ast.walk(tree):
                    if isinstance(parent, ast.With):
                        for item in parent.items:
                            for sub in ast.walk(item.context_expr):
                                if sub is node:
                                    inside_with = True
                if not inside_with:
                    findings.append((rule, lineno, snippet))


def analyze_text(path: str, content: str, strict: bool = False,
                 min_confidence: float = 0.5) -> list[Finding]:
    """Run every applicable rule over file content. Pure/deterministic."""
    language = language_for_path(path)
    if not language:
        return []
    lines = content.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def add(rule, lineno, snippet, reasoning_extra=""):
        if lineno < 1 or lineno > len(lines):
            return
        key = (rule.id, lineno)
        if key in seen:
            return
        if rule.confidence < min_confidence:
            return
        seen.add(key)
        reasoning = rule.description
        if reasoning_extra:
            reasoning = f"{reasoning} {reasoning_extra}"
        findings.append(Finding(
            rule_id=rule.id, name=rule.name, file=path, line=lineno,
            severity=rule.severity, confidence=rule.confidence,
            reasoning=reasoning, fix=rule.fix, cwe=rule.cwe,
            category=rule.category, snippet=snippet.strip(),
        ))

    # Regex rules (all languages).
    for rule in RULES:
        if rule.kind != "regex" or not _applies(rule, language):
            continue
        if rule.strict_only and not strict:
            continue
        for pattern in rule.patterns:
            try:
                rx = re.compile(pattern)
            except re.error:
                continue
            for i, line in enumerate(lines, start=1):
                if rx.search(line):
                    add(rule, i, line)

    # AST rules (Python only).
    if language == "python":
        try:
            tree = ast.parse(content)
        except SyntaxError:
            tree = None
        if tree is not None:
            for rule in RULES:
                if rule.kind != "ast":
                    continue
                if rule.strict_only and not strict:
                    continue
                hits: list[tuple[Rule, int, str]] = []
                _check_ast(tree, lines, path, rule, hits)
                for hit_rule, lineno, snippet in hits:
                    add(hit_rule, lineno, snippet)

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings


def analyze_file(path: str, strict: bool = False,
                 min_confidence: float = 0.5) -> list[Finding]:
    """Read a file and run the ruleset over it. Returns [] on unreadable files."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except (OSError, UnicodeError):
        return []
    return analyze_text(path, content, strict=strict, min_confidence=min_confidence)


def list_rules(strict: bool = False) -> list[dict]:
    """Public ruleset listing (for --list-rules / docs)."""
    out = []
    for rule in RULES:
        if rule.strict_only and not strict:
            continue
        out.append({
            "id": rule.id, "name": rule.name, "category": rule.category,
            "languages": rule.languages, "frameworks": rule.frameworks,
            "cwe": rule.cwe, "severity": rule.severity,
            "confidence": rule.confidence, "fix": rule.fix,
            "description": rule.description, "kind": rule.kind,
            "strict_only": rule.strict_only,
        })
    return out
