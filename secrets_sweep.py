"""Scan files for leaked secrets. Values are always redacted. Stdlib only."""
import argparse, json, pathlib, re, sys
PATTERNS = {
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "Generic secret assignment": re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}

def scan_text(text, path="<text>"):
    findings = []
    for i, line in enumerate(text.splitlines(), 1):
        for name, pat in PATTERNS.items():
            if pat.search(line):
                findings.append({"file": path, "line": i, "type": name, "value": "[REDACTED]"})
    return findings

def scan_path(root):
    findings = []
    for p in sorted(pathlib.Path(root).rglob("*")):
        if p.is_dir() or p.is_symlink() or any(part in SKIP_DIRS for part in p.parts):
            continue
        try:
            if p.stat().st_size > 5_000_000:
                continue
        except OSError:
            continue
        try:
            findings += scan_text(p.read_text(encoding="utf-8", errors="ignore"), str(p))
        except OSError:
            continue
    return findings

def main(argv=None):
    p = argparse.ArgumentParser(description="Scan a folder for leaked secrets (redacted output)")
    p.add_argument("path", nargs="?", default="."); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    findings = scan_path(a.path)
    if a.json:
        print(json.dumps({"findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"[FOUND] {f['type']} at {f['file']}:{f['line']} {f['value']}")
        print(f"{len(findings)} potential secret(s) found." if findings else "Clean. No secrets found.")
    return 1 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
