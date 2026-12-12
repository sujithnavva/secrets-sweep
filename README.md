# 🧹 secrets-sweep

**One leaked key can undo every other control you built. Sweep before you ship.**

`secrets-sweep` scans a folder for AWS keys, GitHub tokens, private keys
and hard-coded secrets — and reports them **redacted**, so the scan itself
never becomes the leak.

## Quick start

```bash
python secrets_sweep.py .
python secrets_sweep.py ./my-project --json
```

```text
[FOUND] AWS access key at config.py:12 [REDACTED]
1 potential secret(s) found.
```

Exit code `1` on findings, ready for a pre-commit hook or CI gate.
Python stdlib only, zero dependencies.

> Found a real secret? Rotate it first — deleting the line is not enough,
> it lives in git history.

## Tests

```bash
python -m unittest discover -s tests -v
```

Built by [Sujith Kumar Navva](https://github.com/sujithnavva) — Cybersecurity Engineer | Securing systems at scale.
