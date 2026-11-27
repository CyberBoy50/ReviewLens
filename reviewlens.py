#!/usr/bin/env python3
"""ReviewLens — free, offline, deterministic code reviewer.

A from-scratch re-imagining of the *idea* behind alibaba/open-code-review
(hybrid deterministic engineering + LLM agent, precise file selection,
rule matching, line-level comment positioning and reflection), rebuilt as a
Python stdlib-only tool whose default mode needs no paid LLM key at all:

* ``--offline`` (the default): a deterministic rules engine only — zero
  network calls, zero cost, works on a plane.
* ``--ollama`` (opt-in): if a local Ollama server is running on
  localhost:11434, its output is appended as extra, clearly-labelled
  local-model notes. Never required, never a paid API.

Usage:
    python3 reviewlens.py review --path ./myapp
    python3 reviewlens.py review --path app.py --format json
    python3 reviewlens.py review --diff changes.diff --format markdown
    python3 reviewlens.py review --path ./myapp --strict
    python3 reviewlens.py review --path ./myapp --ollama --model llama3.1
    python3 reviewlens.py list-rules
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rules import (  # noqa: E402
    DISCLAIMER,
    RULES,
    analyze_file,
    analyze_text,
    language_for_path,
    list_rules,
)

__version__ = "1.0.0"

DEFAULT_MIN_CONFIDENCE = 0.50
STRICT_MIN_CONFIDENCE = 0.35
MAX_FILE_BYTES = 1_000_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
    ".tox", "vendor", "dist", "build", "site-packages", ".eggs",
    "target", "out", ".idea", ".vscode",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".pyc", ".pyo", ".lock")
SUPPORTED_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java",
                  ".php", ".rb", ".c", ".cpp", ".h"}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ---------------------------------------------------------------------------
# Smart file selection (mirrors OCR's "precise file selection" idea)
# ---------------------------------------------------------------------------

def should_review(path: str) -> bool:
    """True if a file is worth reviewing: supported language, not vendored,
    not minified/generated, not oversized."""
    if not os.path.isfile(path):
        return False
    parts = set(os.path.normpath(path).split(os.sep))
    if parts & SKIP_DIRS:
        return False
    lower = path.lower()
    if lower.endswith(SKIP_SUFFIXES):
        return False
    _, ext = os.path.splitext(lower)
    if ext not in SUPPORTED_EXTS:
        return False
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return False
    except OSError:
        return False
    return True


def select_files(target: str) -> tuple[list[str], list[str]]:
    """Collect reviewable files under a file or directory.

    Returns (selected, skipped). Related files are bundled by directory
    for the summary, the way OCR bundles related files into one unit.
    """
    selected, skipped = [], []
    if os.path.isfile(target):
        (selected if should_review(target) else skipped).append(target)
        return selected, skipped
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(root, name)
            (selected if should_review(full) else skipped).append(full)
    return selected, skipped


def bundle_by_directory(files: list[str]) -> dict[str, list[str]]:
    """Group selected files by directory (smart bundling for the summary)."""
    bundles: dict[str, list[str]] = {}
    for f in files:
        bundles.setdefault(os.path.dirname(f) or ".", []).append(f)
    return bundles


# ---------------------------------------------------------------------------
# Diff parsing (unified diff) — review only added lines
# ---------------------------------------------------------------------------

DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_diff(diff_text: str) -> dict[str, dict[int, str]]:
    """Parse a unified diff into {file: {new_line_no: added_line_text}}.

    Only '+' lines (excluding the '+++' header) are reviewable; context and
    removed lines are never flagged, so comments land on code that is
    actually in the change.
    """
    files: dict[str, dict[int, str]] = {}
    current_file = None
    new_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            m = DIFF_FILE_RE.match(raw)
            current_file = m.group(1) if m else raw[4:].strip()
            if current_file.startswith("b/"):
                current_file = current_file[2:]
            files.setdefault(current_file, {})
            continue
        if raw.startswith("@@"):
            m = DIFF_HUNK_RE.match(raw)
            if m:
                new_line = int(m.group(1))
            continue
        if current_file is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            files[current_file][new_line] = raw[1:]
            new_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        else:
            new_line += 1
    return files


def verify_position(file: str, line_no: int, snippet: str) -> bool:
    """Reflection step: confirm the flagged line still contains the flagged
    content before reporting it (guards against position drift)."""
    if not snippet:
        return True
    try:
        with open(file, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return True  # diff mode: no file on disk to check against
    if 1 <= line_no <= len(lines):
        return snippet.strip() in lines[line_no - 1]
    return False


# ---------------------------------------------------------------------------
# Optional local-model notes (Ollama, localhost only, never paid)
# ---------------------------------------------------------------------------

def ollama_available(model: str = "llama3.1", timeout: float = 2.0) -> bool:
    """Probe the local Ollama server. No network leaves the machine."""
    import urllib.request
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/tags",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def ollama_note(file: str, content: str, model: str = "llama3.1") -> str | None:
    """Ask a local Ollama model for one short extra note. Returns None when
    Ollama is absent — the deterministic review is unaffected."""
    import urllib.request
    prompt = (
        "You are a code reviewer. In 2 sentences max, note the single most "
        f"important security issue in this code, or reply NONE:\n\n{content[:4000]}"
    )
    payload = json.dumps({"model": model, "prompt": prompt,
                          "stream": False}).encode()
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/generate", data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
        text = (data.get("response") or "").strip()
        if not text or text.upper().startswith("NONE"):
            return None
        return f"[local-model:{model}] {file}: {text}"
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Review orchestration
# ---------------------------------------------------------------------------

def review_files(files: list[str], strict: bool, min_confidence: float,
                 diff_added: dict[str, dict[int, str]] | None = None,
                 ollama_model: str | None = None) -> dict:
    """Run the rules engine over files; returns the full report dict."""
    findings = []
    files_reviewed = 0
    for path in files:
        if diff_added is not None:
            # Diff mode: analyse only the added lines, positioned by the diff.
            added = diff_added.get(path, {})
            if not added:
                continue
            content = "\n".join(added[n] for n in sorted(added))
            # Analyse the added-lines text with synthetic line numbers,
            # then remap back to real new-file line numbers.
            numbered = sorted(added)
            raw = analyze_text(path, content, strict=strict,
                               min_confidence=min_confidence)
            line_map = {i + 1: real for i, real in enumerate(numbered)}
            for f in raw:
                f.line = line_map.get(f.line, f.line)
                if f.line in added:
                    f.snippet = added[f.line].strip()
                    findings.append(f)
            files_reviewed += 1
            continue
        if not verify_position_needed(path):
            continue
        file_findings = analyze_file(path, strict=strict,
                                     min_confidence=min_confidence)
        # Reflection: drop findings whose line no longer matches the snippet.
        kept = [f for f in file_findings
                if verify_position(f.file, f.line, f.snippet)]
        findings.extend(kept)
        files_reviewed += 1

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                 f.file, f.line))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    local_notes: list[str] = []
    ollama_status = "not requested"
    if ollama_model:
        if ollama_available():
            ollama_status = f"available (model {ollama_model})"
            for path in files[:5]:
                try:
                    with open(path, "r", encoding="utf-8",
                              errors="replace") as fh:
                        note = ollama_note(path, fh.read(), ollama_model)
                    if note:
                        local_notes.append(note)
                except OSError:
                    continue
        else:
            ollama_status = "unavailable (no Ollama on localhost:11434) — deterministic review only"

    return {
        "tool": "ReviewLens",
        "version": __version__,
        "mode": "offline-deterministic" if not ollama_model else "offline-deterministic + local-model notes",
        "offline": ollama_model is None,
        "ollama": ollama_status,
        "strict": strict,
        "min_confidence": min_confidence,
        "rules_run": len(RULES),
        "files_reviewed": files_reviewed,
        "bundles": bundle_by_directory(files),
        "summary": {
            "total": len(findings),
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "findings": [f.to_dict() for f in findings],
        "local_model_notes": local_notes,
        "disclaimer": DISCLAIMER,
    }


def verify_position_needed(path: str) -> bool:
    return os.path.isfile(path)


# ---------------------------------------------------------------------------
# Output formats
# ---------------------------------------------------------------------------

def format_text(report: dict) -> str:
    out = ["ReviewLens v%s — offline deterministic code review" % report["version"],
           DISCLAIMER, ""]
    s = report["summary"]
    out.append(f"Files reviewed: {report['files_reviewed']} | Rules run: {report['rules_run']} "
               f"| Mode: {report['mode']} | Strict: {report['strict']}")
    out.append(f"Findings: {s['total']} total — {s['critical']} critical, {s['high']} high, "
               f"{s['medium']} medium, {s['low']} low")
    if report.get("ollama") and report["ollama"] != "not requested":
        out.append(f"Ollama: {report['ollama']}")
    out.append("")
    if not report["findings"]:
        out.append("No findings. (Deterministic rules only — a clean result means no rule fired, not a proof of security.)")
    for f in report["findings"]:
        out.append(f"[{f['severity'].upper()}] {f['file']}:{f['line']} — {f['name']} ({f['rule_id']}, {f['cwe']})")
        out.append(f"  Confidence: {f['confidence']:.2f}")
        out.append(f"  Why: {f['reasoning']}")
        if f.get("snippet"):
            out.append(f"  Code: {f['snippet']}")
        out.append(f"  Fix: {f['fix']}")
        out.append("")
    for note in report.get("local_model_notes", []):
        out.append(f"Local-model note: {note}")
    return "\n".join(out)


def format_markdown(report: dict) -> str:
    out = [f"# ReviewLens Report", "",
           f"> {DISCLAIMER}", "",
           f"- **Mode:** {report['mode']} | **Strict:** {report['strict']} | "
           f"**Files reviewed:** {report['files_reviewed']} | **Rules run:** {report['rules_run']}",
           "",
           "## Summary",
           "",
           f"| Severity | Count |",
           "|---|---|"]
    s = report["summary"]
    for sev in ("critical", "high", "medium", "low"):
        out.append(f"| {sev} | {s[sev]} |")
    out.append(f"| **total** | **{s['total']}** |")
    out.append("")
    if report.get("ollama") and report["ollama"] != "not requested":
        out.append(f"Ollama: {report['ollama']}\n")
    out.append("## Findings\n")
    if not report["findings"]:
        out.append("No findings. (Deterministic rules only — a clean result means no rule fired, not a proof of security.)\n")
    for f in report["findings"]:
        out.append(f"### [{f['severity'].upper()}] {f['file']}:{f['line']} — {f['name']}")
        out.append("")
        out.append(f"- **Rule:** `{f['rule_id']}` | **CWE:** {f['cwe']} | **Category:** {f['category']} | **Confidence:** {f['confidence']:.2f}")
        out.append(f"- **Why:** {f['reasoning']}")
        if f.get("snippet"):
            out.append(f"- **Code:** `{f['snippet']}`")
        out.append(f"- **Fix:** {f['fix']}")
        out.append("")
    for note in report.get("local_model_notes", []):
        out.append(f"- Local-model note: {note}")
    return "\n".join(out)


def format_json(report: dict) -> str:
    return json.dumps(report, indent=2)


FORMATTERS = {"text": format_text, "json": format_json, "markdown": format_markdown}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reviewlens",
        description="ReviewLens — free, offline, deterministic code reviewer. "
                    "No paid LLM key required. " + DISCLAIMER)
    sub = parser.add_subparsers(dest="command", required=True)

    rev = sub.add_parser("review", help="Review a file/directory or a git diff")
    rev.add_argument("--path", help="File or directory to review")
    rev.add_argument("--diff", help="Unified diff file to review (added lines only)")
    rev.add_argument("--format", choices=["text", "json", "markdown"],
                     default="text", help="Output format (default: text)")
    rev.add_argument("--output", help="Write the report to this file instead of stdout")
    rev.add_argument("--strict", action="store_true",
                     help="Enable strict-only rules and lower the confidence threshold to 0.35")
    rev.add_argument("--offline", action="store_true", default=True,
                     help="Deterministic-only mode (the default): zero network calls")
    rev.add_argument("--ollama", action="store_true",
                     help="Opt-in: also ask a LOCAL Ollama model (localhost:11434) for extra notes; falls back silently if absent")
    rev.add_argument("--model", default="llama3.1",
                     help="Local Ollama model name (default: llama3.1)")
    rev.add_argument("--min-confidence", type=float, default=None,
                     help="Minimum confidence to report (default 0.50, 0.35 with --strict)")

    sub.add_parser("list-rules", help="List all rules in the ruleset")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        for rule in list_rules(strict=True):
            print(f"{rule['id']} [{rule['severity']}] ({rule['cwe']}) "
                  f"{rule['name']} — langs: {','.join(rule['languages'])}"
                  + (" [strict-only]" if rule["strict_only"] else ""))
        print(f"\n{len(RULES)} rules total.")
        return 0

    # review command
    if not args.path and not args.diff:
        parser.error("review needs --path <file|dir> or --diff <diff-file>")
    if args.path and args.diff:
        parser.error("give either --path or --diff, not both")

    min_conf = args.min_confidence
    if min_conf is None:
        min_conf = STRICT_MIN_CONFIDENCE if args.strict else DEFAULT_MIN_CONFIDENCE

    ollama_model = args.model if args.ollama else None
    if args.offline and args.ollama:
        # --offline wins for the deterministic core; Ollama notes are still
        # local-only, but an explicit --offline + --ollama mix is confusing,
        # so treat --ollama as the opt-in override and say so.
        pass

    if args.diff:
        try:
            with open(args.diff, "r", encoding="utf-8", errors="replace") as fh:
                diff_text = fh.read()
        except OSError as exc:
            print(f"error: cannot read diff file: {exc}", file=sys.stderr)
            return 2
        added = parse_diff(diff_text)
        files = [f for f in added if added[f]]
        report = review_files(files, strict=args.strict, min_confidence=min_conf,
                              diff_added=added, ollama_model=ollama_model)
    else:
        files, skipped = select_files(args.path)
        if not files:
            print(f"error: no reviewable files found under {args.path!r}",
                  file=sys.stderr)
            return 2
        report = review_files(files, strict=args.strict, min_confidence=min_conf,
                              ollama_model=ollama_model)
        report["files_skipped"] = len(skipped)

    text = FORMATTERS[args.format](report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Report written to {args.output}")
    else:
        print(text)
    # Exit 1 when critical/high findings exist (CI-friendly), else 0.
    if report["summary"]["critical"] or report["summary"]["high"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
