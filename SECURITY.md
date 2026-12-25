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

- Affected module (for example: `tier1/normalization.py`, `tier1/redaction.py`, `tier1/html_smuggling.py`, `tier1/injections.py`, `tier1_regex.py`, `tier2_local_llm.py`, `tier3_verifier.py`, `llm_backend.py`, `audit.py`, or `cli.py`)
- Operating system, Python version, and package version or commit SHA
- Minimal reproduction using synthetic test data only (never real keys, tokens, or personal data)
- Expected behavior versus observed behavior

## Security Boundaries & Guarantees

- **Deny-by-default policy:** `security.injection_policy` defaults to `"block"`. Passing `--allow-warn` on the CLI or `strict=False` in Python relaxes blocking for that call only.
- **LLM egress guards & SSRF protections:** Local LM Studio and Ollama endpoints are restricted to loopback addresses (`127.0.0.1`, `localhost`, `::1`). Optional LAN endpoints (`llm.lan_lmstudio_url` / `LAN_LLM_URL`) are restricted to loopback, private LAN ranges, or `https://` unless `llm.allow_remote_http` is explicitly set to `true`. All HTTP redirects (`301`/`302`/`303`/`307`/`308`) are rejected fail-closed. Endpoint hosts are resolved once via `resolve_and_validate_llm_endpoint()` with every returned IP validated (including unwrapping IPv4-mapped IPv6 addresses), and both TCP probes and HTTP/HTTPS requests connect directly to the pinned IP while preserving the original `Host` header and TLS SNI/certificate hostname verification. Bearer tokens from `LAN_LLM_API_KEY` are sent only to LAN endpoints.
- **Fail-closed Tier 2 triage:** Contradictory JSON verdicts, attack descriptions paired with `suspicious: false`, and malformed responses from an online SLM are promoted to suspicious, and deterministic Tier 1 high-risk rules cannot be downgraded by a model verdict.
- **Owner-only audit logs:** By default, audit logs write to the OS user-data directory (`%LOCALAPPDATA%\ai_security_gate\security_audit.jsonl`, `~/Library/Application Support/ai_security_gate/security_audit.jsonl`, or `$XDG_STATE_HOME`/`~/.local/state/ai_security_gate/security_audit.jsonl`) rather than inside the repository tree; an explicit path inside a Git working tree triggers a warning on stderr and in `doctor`. Logs omit raw text/secret keys, scrub accidental secrets and PII from string values, rotate automatically, and apply `0o600` on POSIX and best-effort `icacls` restrictions (without `shell=True`) on Windows.
- **Heuristic limits:** Deterministic rules, HTML hidden-text checks, and optional SLM triage reduce prompt-injection and leak risk, but no guardrail can guarantee 100% immunity against novel semantic attacks or unknown secret formats.
- **No automatic command execution:** `ai-security-gate` inspects text and commands only; it never executes scanned or verified commands.
