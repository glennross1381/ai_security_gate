---
name: Bug report
about: Report a reproducible bug (use SECURITY.md for security vulnerabilities)
title: "[Bug]: "
labels: bug
assignees: ""
---

> **Security notice:** Do **not** submit security vulnerabilities, real API keys, tokens, or private data in a public issue. Use [SECURITY.md](../../SECURITY.md) for private reporting.

## Summary
A clear, concise description of the bug.

## Steps to Reproduce
1. Command (`scan`, `redact`, `verify`, `doctor`) or Python API call used
2. Synthetic/dummy input text
3. Observed error or unexpected output (including exit code)

## Expected Behavior
What should have happened instead.

## Environment
- OS: (Windows 10/11, macOS, Linux)
- Python version: (e.g., 3.10, 3.11, 3.12, 3.13)
- Package version or commit SHA: (e.g., `v1.1.0`)
- Tier 2 backend (if applicable): (`auto`, `lmstudio`, `ollama`, `lan`, `deterministic`)

## Additional Context
Output from `ai-security-gate doctor` (redact anything private first) if relevant.
