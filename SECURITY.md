# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please do **not** open a public issue with exploit payloads, live credentials, or private data.

Submit reports through your repository host's private vulnerability reporting channel. If private reporting is unavailable, open a minimal placeholder issue requesting a private contact channel without including technical exploit details.

### What to Include

- Affected module (for example: `tier1_regex.py`, `tier2_local_llm.py`, `tier3_verifier.py`, `llm_backend.py`, `audit.py`, or `cli.py`)
- Operating system, Python version, and package version or commit SHA
- Minimal reproduction using synthetic test data only (never real keys, tokens, or personal data)
- Expected behavior versus observed behavior

## Security Boundaries & Guarantees

- **Deny-by-default policy:** `security.injection_policy` defaults to `"block"`. Passing `--allow-warn` on the CLI or `strict=False` in Python relaxes blocking for that call only.
- **LLM egress guards:** Local LM Studio and Ollama endpoints are restricted to loopback addresses (`127.0.0.1`, `localhost`, `::1`). Optional LAN endpoints (`llm.lan_lmstudio_url` / `LAN_LLM_URL`) are restricted to loopback, private LAN ranges, or `https://` unless `llm.allow_remote_http` is explicitly set to `true`. Bearer tokens from `LAN_LLM_API_KEY` are sent only to LAN endpoints.
- **Fail-closed Tier 2 triage:** Contradictory JSON verdicts, attack descriptions paired with `suspicious: false`, and malformed responses from an online SLM are promoted to suspicious, and deterministic Tier 1 high-risk rules cannot be downgraded by a model verdict.
- **Owner-only audit logs:** `logs/security_audit.jsonl` omits raw text/secret keys, scrubs accidental secrets and PII from string values, rotates automatically, and applies `0o600` on POSIX and best-effort `icacls` restrictions on Windows.
- **Heuristic limits:** Deterministic rules, HTML hidden-text checks, and optional SLM triage reduce prompt-injection and leak risk, but no guardrail can guarantee 100% immunity against novel semantic attacks or unknown secret formats.
- **No automatic command execution:** `ai-security-gate` inspects text and commands only; it never executes scanned or verified commands.
