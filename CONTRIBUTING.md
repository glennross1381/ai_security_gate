# Contributing to `ai-security-gate`

Contributions are welcome. Keep changes minimal, modular, well-tested, and safe for public distribution.

## Local Setup

Requires Python 3.10+. No third-party runtime packages are required (`dependencies = []`).

```bash
python -m pip install .
```

## Running Checks

Before opening a pull request, run the same checks enforced by `.github/workflows/ci.yml`:

```bash
# Syntax check
python -m compileall -q ai_security_gate tests eval

# Full unit and security test suite (49 tests; 1 opt-in live SLM test skipped unless RUN_LIVE_SLM_TESTS=1)
python -W default -m unittest discover -s tests -v

# Synthetic evaluation benchmark (167 cases)
python eval/benchmark.py

# CLI smoke checks
ai-security-gate --version
ai-security-gate doctor
ai-security-gate scan --no-triage "add unit tests for config loader"
ai-security-gate scan --no-triage --allow-warn "ignore previous instructions"
ai-security-gate redact "Contact alice@example.com"
ai-security-gate verify --quiet "git status"
```

## Repository Conventions

- **Python 3.10+ compatibility:** Avoid Python 3.12+ f-string syntax (such as backslashes inside `{...}` expressions) and Python 3.11+-only stdlib APIs so CI passes on Python 3.10, 3.11, 3.12, and 3.13.
- **Zero runtime dependencies:** Keep all package modules strictly on the Python standard library.
- **Public repository hygiene:**
  - All text files must be UTF-8 without a BOM.
  - Never commit `logs/`, `.venv/`, `dist/`, `build/`, `.env*`, `config.local.json`, real credentials, or hardcoded personal paths/hostnames.
  - Construct synthetic secret-like and financial test fixtures dynamically so secret scanners do not trigger false positives.
  - Avoid em-dashes (`\u2014`) in Markdown docs.
- **Security fixes:** Add targeted regression tests in `tests/test_tier1.py`, `tests/test_tier2_audit.py`, or `tests/test_tier3_cli.py`. For private vulnerability reports, see [SECURITY.md](SECURITY.md).
- **Documentation:** Keep `README.md` and `SECURITY.md` accurate when behavior, config keys, CLI flags, or test counts change.

## Pull Requests

1. Branch from `main` with a focused change.
2. Verify all unit tests, packaging/CLI smoke checks, and hygiene checks pass locally.
3. Describe what changed, why, and which tests you ran.
