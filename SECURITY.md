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

- **Deny-by-default policy & config hardening:** `security.injection_policy` defaults to `"block"`. Passing `--allow-warn` on the CLI or `strict=False` in Python relaxes blocking for that call only. Numeric config floats reject `NaN`/`Inf`, URL/model fields enforce string types, and `llm.lan_api_key_env` is allowlisted to `LAN_LLM_API_KEY` or non-cloud `*_API_KEY`/`*_TOKEN`/`*_AUTH_TOKEN` variables (rejecting `AWS_*`, `AZURE_*`, `GCP_*`, `GOOGLE_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `DATABASE_URL`, bare `*_KEY`, and other sensitive env vars). Repo-root `config.local.json` is skipped when `AI_SECURITY_GATE_CONFIG` (or an explicit `config_path`) is provided, and a malformed `config.local.json` fails closed (`injection_policy="block"`, `allow_remote_http=False`).
- **Bounded strict CLI and library input:** Both CLI reads (`--file`, `--html-file`, and stdin, decoded with strict UTF-8) and library entrypoints (`sanitize_untrusted_text()` and `verify_model_output()`) enforce `MAX_INPUT_BYTES` (2 MiB default, configurable via `max_input_bytes=...` or `None` to opt out). Oversized or invalid UTF-8 CLI inputs exit `1`; `sanitize_untrusted_text()` raises `SecurityGateError` even when `strict=False`, and `verify_model_output()` raises `ValueError`. `doctor` and LLM stderr warnings scrub `user:pass@` userinfo from displayed URLs.
- **LLM egress guards & SSRF protections:** Local LM Studio and Ollama endpoints are restricted to loopback addresses (`127.0.0.1`, `localhost`, `::1`). Optional LAN endpoints (`llm.lan_lmstudio_url` / `LAN_LLM_URL`) are restricted to loopback, private LAN ranges, or `https://` unless `llm.allow_remote_http` is explicitly set to `true`. Cloud metadata endpoints (`169.254.169.254`, `169.254.169.253`, `169.254.170.2`, `fd00:ec2::254`, `::ffff:169.254.169.254`, `metadata.google.internal`, `metadata.goog`, and `instance-data`) are denied across all scopes (including `lan` and `https://`). All HTTP redirects (`301`/`302`/`303`/`307`/`308`) are rejected fail-closed. Endpoint hosts are resolved once via `resolve_and_validate_llm_endpoint()` with every returned IP validated (including unwrapping IPv4-mapped IPv6 addresses), and both TCP probes and HTTP/HTTPS requests connect directly to the pinned IP with `ProxyHandler({})` enforced (refusing proxied tunnels unless `allow_unpinned_proxy=True`) while preserving the original `Host` header and TLS SNI/certificate hostname verification. Bearer tokens from an allowlisted `llm.lan_api_key_env` are sent only to LAN endpoints, and are withheld over plaintext `http://` to non-loopback hosts unless `llm.allow_plaintext_lan_auth` is explicitly set to `true` (default `false`).
- **Fail-closed Tier 2 triage:** Conflicting JSON verdicts (across fenced and inline candidates), attack descriptions paired with `suspicious: false`, ambiguous boolean strings/types, malformed responses, middle-chunk truncation (`N middle chunk(s) omitted`), and partial chunk failures fail closed as suspicious (at least `medium` risk, or `high` when conflicting or backed by high-risk Tier 1 triggers). Deterministic Tier 1 high-risk rules cannot be downgraded across online, malformed, partial-failure, offline, or disabled paths. When scanning with `--html-file` or detected inline HTML smuggling, sanitized hidden snippets are forwarded to Tier 2 triage.
- **Fail-closed truncation guards:** HTML hidden-text inspection caps at 256,000 chars and emits `html_inspection_truncated` when truncated (raising `SecurityGateError` in strict mode and surfacing in `injection_findings` in warn mode). Tier 3 command de-obfuscation caps at 256,000 chars and 12 quote-unwrapping passes and emits `verifier_deobf_truncated` (`medium` risk, `safe=False`) if either limit is hit.
- **Tier 3 output verification:** `verify_model_output()` emits `hidden_unicode_smuggling` findings (`high` for Unicode Tag or bidi override chars, `medium` otherwise) with redacted codepoint labels instead of echoing raw control/bidi characters. Shell de-obfuscation collapses Bash/PowerShell/cmd.exe line continuations, backticks, `${IFS}` separators, bounded quoted segments (up to 64 chars, 12 passes), Bash backslashes (without skipping tokens that contain Windows paths), and `cmd.exe` caret (`^`) obfuscation. Rules include `shutil.rmtree(path=...)`, `TRUNCATE` with or without `TABLE`/`ONLY`, and `find ... -delete` / `-exec rm -r`.
- **Owner-only audit logs:** By default, audit logs write to the OS user-data directory (`%LOCALAPPDATA%\ai_security_gate\security_audit.jsonl` when `LOCALAPPDATA` is absolute, `~/Library/Application Support/ai_security_gate/security_audit.jsonl`, or `$XDG_STATE_HOME`/`~/.local/state/ai_security_gate/security_audit.jsonl`) rather than inside the repository tree; any resolved path inside a Git working tree triggers a warning on stderr and in `doctor`. Logs omit raw text/secret keys, scrub accidental secrets and PII from string values, rotate automatically, use `O_NOFOLLOW` + `os.fchmod(fd, 0o600)` atomically on POSIX (and best-effort `icacls` without `shell=True` on Windows), and emit a one-time-per-error-type stderr warning on write/serialization failures (plus CLI stderr warnings when enabled audit logging returns `False`).
- **Heuristic limits:** Deterministic rules, HTML hidden-text checks, and optional SLM triage reduce prompt-injection and leak risk, but no guardrail can guarantee 100% immunity against novel semantic attacks or unknown secret formats.
- **No automatic command execution:** `ai-security-gate` inspects text and commands only; it never executes scanned or verified commands.
