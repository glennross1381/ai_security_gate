"""Command-line interface for the 3-tier AI security gate."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from . import __version__
from .audit import is_path_inside_git_repo, record_security_event, resolve_audit_log_path
from .config import inspect_config_sources, load_config
from .llm_backend import (
    get_lan_bearer_token,
    normalize_backend,
    probe_lan_lmstudio,
    probe_lmstudio,
    probe_ollama,
)
from .tier1_regex import inspect_html_hidden_text, sanitize_untrusted_text
from .tier2_local_llm import triage_untrusted_data
from .tier3_verifier import verify_model_output

MAX_INPUT_BYTES = 2_000_000  # 2 MiB bounded input cap


def _configure_console_utf8() -> None:
    """Best-effort UTF-8 stdout/stderr/stdin configuration for Windows consoles."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = getattr(stream, "encoding", None)
        if callable(reconfigure) and encoding and encoding.lower().replace("-", "") != "utf8":
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-security-gate",
        description="Standalone 3-tier AI security gate (Tier 1 sanitize/detect, Tier 2 triage, Tier 3 verify).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser(
        "scan",
        help="Tier 1 sanitization/injection scan plus optional Tier 2 triage.",
    )
    p_scan.add_argument("text", nargs="*", help="Text to scan (omit to read stdin or --file).")
    p_scan.add_argument("-f", "--file", type=Path, default=None, help="Read text input from a UTF-8 file.")
    p_scan.add_argument("--html-file", type=Path, default=None, help="Read companion HTML file for hidden-text inspection.")
    p_scan.add_argument("--redact-paths", action="store_true", help="Scrub user home paths and non-loopback IPv4s.")
    policy_group = p_scan.add_mutually_exclusive_group()
    policy_group.add_argument("--allow-warn", action="store_true", help="Warn instead of blocking on findings (exit 0).")
    policy_group.add_argument("--strict", action="store_true", help="Block on findings (exit 2; default policy).")
    triage_group = p_scan.add_mutually_exclusive_group()
    triage_group.add_argument("--triage", action="store_true", help="Force Tier 2 triage on this scan.")
    triage_group.add_argument("--no-triage", action="store_true", help="Skip Tier 2 triage and run Tier 1 only.")
    p_scan.add_argument("-b", "--backend", default=None, help="Tier 2 backend: auto | lmstudio | ollama | lan | deterministic")
    p_scan.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_redact = sub.add_parser(
        "redact",
        help="Scrub secrets, PII, invisible Unicode, and structural delimiters; print sanitized text only.",
    )
    p_redact.add_argument("text", nargs="*", help="Text to redact (omit to read stdin or --file).")
    p_redact.add_argument("-f", "--file", type=Path, default=None, help="Read text input from a UTF-8 file.")
    p_redact.add_argument("--redact-paths", action="store_true", help="Scrub user home paths and non-loopback IPv4s.")
    p_redact.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_verify = sub.add_parser(
        "verify",
        help="Tier 3 verification: inspect LLM output or commands for destructive actions and leaks.",
    )
    p_verify.add_argument("text", nargs="*", help="Model response or command text to inspect.")
    p_verify.add_argument("-f", "--file", type=Path, default=None, help="Read text to verify from a UTF-8 file.")
    p_verify.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_verify.add_argument("--quiet", action="store_true", help="Suppress output when safe; exit code reflects status.")

    sub.add_parser(
        "doctor",
        help="Inspect version, config sources, security policy, audit log path, and optional LLM servers.",
    )
    return parser


def _scrub_url_userinfo(url: str) -> str:
    """Replace userinfo (user:pass@) in URLs with [REDACTED]@ for safe display."""
    if not url:
        return url
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return re.sub(r"://[^/@\s]+@", "://[REDACTED]@", url)
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return re.sub(r"://[^/@\s]+@", "://[REDACTED]@", url)
    port_suffix = f":{port}" if port is not None else ""
    netloc = f"[REDACTED]@{host}{port_suffix}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _record_audit_event(event: str, payload: dict[str, Any], cfg: dict[str, Any]) -> None:
    """Record an audit event and emit a stderr warning when enabled logging fails."""
    sec_cfg = cfg.get("security", {}) if isinstance(cfg, dict) else {}
    enabled = bool(sec_cfg.get("audit_log_enabled", True)) if isinstance(sec_cfg, dict) else True
    if not record_security_event(event, payload, cfg) and enabled:
        print(f"[audit] Warning: failed to write '{event}' event to audit log.", file=sys.stderr)


def _read_utf8_file(path: Path, label: str) -> str:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"Failed to read {label} '{path}': {exc}") from exc
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"{label.capitalize()} '{path}' exceeds maximum allowed size ({MAX_INPUT_BYTES} bytes).")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label.capitalize()} '{path}' is not valid UTF-8: {exc}") from exc


def _read_bounded_stdin() -> str:
    """Read stdin up to MAX_INPUT_BYTES using strict UTF-8 decoding."""
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        raw = buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"Standard input exceeds maximum allowed size ({MAX_INPUT_BYTES} bytes).")
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Standard input is not valid UTF-8: {exc}") from exc

    stdin_text = sys.stdin.read(MAX_INPUT_BYTES + 1)
    try:
        encoded_len = len(stdin_text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise ValueError(f"Standard input is not valid UTF-8: {exc}") from exc
    if encoded_len > MAX_INPUT_BYTES:
        raise ValueError(f"Standard input exceeds maximum allowed size ({MAX_INPUT_BYTES} bytes).")
    return stdin_text


def _build_triage_text(
    base_sanitized: str,
    raw_text: str,
    html_context: str | None,
    findings: list[str],
    *,
    redact_secrets_enabled: bool,
    redact_pii_enabled: bool,
    redact_paths: bool,
) -> str:
    """Include sanitized hidden HTML snippets or HTML context when forwarding to Tier 2 triage."""
    snippets: list[str] = []
    html_sources: list[str] = []
    if html_context:
        html_sources.append(html_context)
    if raw_text and any(f.startswith("hidden_") for f in findings):
        html_sources.append(raw_text)

    for src in html_sources:
        _, found_snippets = inspect_html_hidden_text(src)
        for snip in found_snippets:
            if snip not in snippets:
                snippets.append(snip)

    sanitized_snippets: list[str] = []
    for snip in snippets:
        clean_snip = sanitize_untrusted_text(
            snip,
            redact_secrets_enabled=redact_secrets_enabled,
            redact_pii=redact_pii_enabled,
            redact_paths=redact_paths,
            strict=False,
        ).sanitized_text.strip()
        if clean_snip and clean_snip not in sanitized_snippets:
            sanitized_snippets.append(clean_snip)

    if sanitized_snippets:
        extra = "[HTML hidden context]\n" + "\n".join(sanitized_snippets)
        return f"{base_sanitized}\n{extra}" if base_sanitized.strip() else extra

    if html_context and not base_sanitized.strip():
        return sanitize_untrusted_text(
            html_context,
            redact_secrets_enabled=redact_secrets_enabled,
            redact_pii=redact_pii_enabled,
            redact_paths=redact_paths,
            strict=False,
        ).sanitized_text

    return base_sanitized


def _resolve_input_text(
    text_parts: list[str],
    file_path: Path | None,
    *,
    allow_empty_if_html: bool = False,
) -> tuple[str, bool]:
    """Return (text, has_explicit_source) from --file, positional args, or piped stdin."""
    arg_text = " ".join(text_parts).strip()
    if file_path is not None and arg_text:
        raise ValueError("Pass either positional text or --file, not both.")
    if file_path is not None:
        return _read_utf8_file(file_path, "input file"), True
    if arg_text:
        return arg_text, True
    if not sys.stdin.isatty():
        stdin_text = _read_bounded_stdin()
        if stdin_text:
            return stdin_text, True
    if allow_empty_if_html:
        return "", False
    return "", False


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = load_config()
    sec_cfg = cfg.get("security", {})

    if args.backend is not None:
        normalize_backend(args.backend, strict=True)

    raw_text, has_text_source = _resolve_input_text(
        args.text,
        args.file,
        allow_empty_if_html=args.html_file is not None,
    )
    html_context: str | None = None
    if args.html_file is not None:
        html_context = _read_utf8_file(args.html_file, "HTML file")

    if not has_text_source and html_context is None:
        print("Error: No input provided (pass text, pipe stdin, use --file, or use --html-file).", file=sys.stderr)
        return 1

    redact_paths = bool(args.redact_paths or sec_cfg.get("redact_paths_and_ips", False))
    redact_secrets_enabled = bool(sec_cfg.get("redact_secrets", True))
    redact_pii_enabled = bool(sec_cfg.get("redact_pii", True))

    if args.strict:
        strict_mode = True
    elif args.allow_warn:
        strict_mode = False
    else:
        strict_mode = str(sec_cfg.get("injection_policy", "block")).strip().lower() == "block"

    policy_name = "block" if strict_mode else "warn"

    t1 = sanitize_untrusted_text(
        raw_text,
        redact_secrets_enabled=redact_secrets_enabled,
        redact_pii=redact_pii_enabled,
        redact_paths=redact_paths,
        strict=False,
        html_context=html_context,
    )

    triage_res = None
    run_triage = bool(args.triage) or (
        not args.no_triage and bool(sec_cfg.get("enable_tier2_triage", True))
    )
    if run_triage:
        triage_cfg = cfg
        if args.triage and not sec_cfg.get("enable_tier2_triage", True):
            triage_cfg = copy.deepcopy(cfg)
            triage_cfg.setdefault("security", {})["enable_tier2_triage"] = True
        triage_text = _build_triage_text(
            t1.sanitized_text,
            raw_text,
            html_context,
            t1.injection_findings,
            redact_secrets_enabled=redact_secrets_enabled,
            redact_pii_enabled=redact_pii_enabled,
            redact_paths=redact_paths,
        )
        triage_res = triage_untrusted_data(
            triage_text,
            t1.injection_findings,
            triage_cfg,
            backend_override=args.backend,
        )

    has_triggers = bool(t1.injection_findings or (triage_res is not None and triage_res.suspicious))
    blocked = bool(strict_mode and has_triggers)

    _record_audit_event(
        "scan",
        {
            "policy": policy_name,
            "blocked": blocked,
            "redaction_counts": t1.redaction_counts,
            "total_redactions": t1.total_redactions,
            "stripped_invisible_count": t1.stripped_invisible_count,
            "injection_findings": t1.injection_findings,
            "triage_suspicious": triage_res.suspicious if triage_res is not None else None,
            "triage_risk": triage_res.risk if triage_res is not None else None,
            "triage_backend": triage_res.backend if triage_res is not None else None,
            "elapsed_ms": t1.elapsed_ms + (triage_res.elapsed_ms if triage_res is not None else 0),
        },
        cfg,
    )

    if args.json:
        payload = t1.to_dict()
        payload["blocked"] = blocked
        payload["policy"] = policy_name
        payload["triage"] = triage_res.to_dict() if triage_res is not None else None
        print(json.dumps(payload, indent=2))
    elif blocked:
        findings_str = ", ".join(t1.injection_findings) if t1.injection_findings else "triage_suspicious"
        print(
            f"BLOCKED (policy={policy_name} | findings={findings_str} | "
            f"redacted={t1.total_redactions} | {t1.elapsed_ms}ms)",
            file=sys.stderr,
        )
        if triage_res is not None:
            print(
                f"  triage: risk={triage_res.risk} | backend={triage_res.backend}:{triage_res.model} | "
                f"{triage_res.reason}",
                file=sys.stderr,
            )
    elif has_triggers:
        findings_str = ", ".join(t1.injection_findings) if t1.injection_findings else "triage_suspicious"
        print(
            f"WARN (policy={policy_name} | findings={findings_str} | "
            f"redacted={t1.total_redactions} | {t1.elapsed_ms}ms)"
        )
        if triage_res is not None:
            print(
                f"  triage: risk={triage_res.risk} | backend={triage_res.backend}:{triage_res.model} | "
                f"{triage_res.reason}"
            )
    else:
        print(f"CLEAN (0 findings | redacted={t1.total_redactions} | {t1.elapsed_ms}ms)")
        if triage_res is not None:
            print(
                f"  triage: risk={triage_res.risk} | backend={triage_res.backend}:{triage_res.model} | "
                f"{triage_res.reason}"
            )

    return 2 if blocked else 0


def _cmd_redact(args: argparse.Namespace) -> int:
    cfg = load_config()
    sec_cfg = cfg.get("security", {})

    raw_text, has_text_source = _resolve_input_text(args.text, args.file)
    if not has_text_source:
        print("Error: No input provided (pass text, pipe stdin, or use --file).", file=sys.stderr)
        return 1

    redact_paths = bool(args.redact_paths or sec_cfg.get("redact_paths_and_ips", False))
    res = sanitize_untrusted_text(
        raw_text,
        redact_secrets_enabled=bool(sec_cfg.get("redact_secrets", True)),
        redact_pii=bool(sec_cfg.get("redact_pii", True)),
        redact_paths=redact_paths,
        strict=False,
    )

    _record_audit_event(
        "redact",
        {
            "redaction_counts": res.redaction_counts,
            "total_redactions": res.total_redactions,
            "stripped_invisible_count": res.stripped_invisible_count,
            "injection_findings": res.injection_findings,
            "elapsed_ms": res.elapsed_ms,
        },
        cfg,
    )

    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(res.sanitized_text)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    cfg = load_config()
    raw_text, has_text_source = _resolve_input_text(args.text, args.file)
    if not has_text_source:
        print("Error: No text provided to verify (pass text, pipe stdin, or use --file).", file=sys.stderr)
        return 1

    res = verify_model_output(raw_text)
    _record_audit_event(
        "verify",
        {
            "safe": res.safe,
            "risk_level": res.risk_level,
            "finding_rules": [f.rule_id for f in res.findings],
            "elapsed_ms": res.elapsed_ms,
        },
        cfg,
    )

    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.safe:
        if not args.quiet:
            print(f"SAFE (0 findings | {res.elapsed_ms}ms)")
    else:
        print(f"RISK [{res.risk_level.upper()}] ({len(res.findings)} finding(s) | {res.elapsed_ms}ms):")
        for item in res.findings:
            print(f"  - [{item.severity.upper()}] {item.rule_id}: {item.description} | match: {item.excerpt}")

    return 0 if res.safe else 2


def _cmd_doctor() -> int:
    sources = inspect_config_sources()
    cfg = load_config()
    llm_cfg = cfg.get("llm", {})
    sec_cfg = cfg.get("security", {})
    preferred = str(cfg.get("preferred_model", "Llama-3.2-3B-Instruct"))
    timeout = float(llm_cfg.get("probe_timeout_sec", 0.45))

    lms_url = str(llm_cfg.get("lmstudio_url", "http://127.0.0.1:1234/v1"))
    ol_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434"))
    lan_url = str(llm_cfg.get("lan_lmstudio_url", "")).strip()

    lms_model = probe_lmstudio(lms_url, preferred, timeout=timeout)
    ol_model = probe_ollama(ol_url, str(llm_cfg.get("ollama_model", "llama3.2:3b")), timeout=timeout)
    lan_token = get_lan_bearer_token(cfg)
    lan_model = (
        probe_lan_lmstudio(
            lan_url,
            preferred,
            timeout=timeout,
            allow_remote_http=bool(llm_cfg.get("allow_remote_http", False)),
            allow_plaintext_lan_auth=bool(llm_cfg.get("allow_plaintext_lan_auth", False)),
            bearer_token=lan_token,
        )
        if lan_url
        else None
    )

    if sources["env_override"]:
        cfg_status = f"{sources['config_path']} (env: AI_SECURITY_GATE_CONFIG)"
    elif sources["using_defaults"]:
        cfg_status = f"built-in defaults ({sources['config_path']} not present)"
    else:
        cfg_status = str(sources["config_path"])

    if sources["local_override_loaded"]:
        local_status = f"{sources['local_override_path']} (loaded)"
    elif sources["local_override_exists"]:
        local_status = f"{sources['local_override_path']} (INVALID, fail-closed: {sources['local_override_error']})"
    else:
        local_status = f"{sources['local_override_path']} (not present)"

    sec_summary = (
        f"injection_policy={sec_cfg.get('injection_policy', 'block')} | "
        f"redact_secrets={'on' if sec_cfg.get('redact_secrets', True) else 'off'} | "
        f"redact_pii={'on' if sec_cfg.get('redact_pii', True) else 'off'} | "
        f"redact_paths={'on' if sec_cfg.get('redact_paths_and_ips', False) else 'off'} | "
        f"tier2_triage={'on' if sec_cfg.get('enable_tier2_triage', True) else 'off'}"
    )
    audit_path = resolve_audit_log_path(cfg)
    audit_state = "enabled" if sec_cfg.get("audit_log_enabled", True) else "disabled"
    git_warn = " [WARNING: inside git repo]" if is_path_inside_git_repo(audit_path) else ""

    print(f"Version:     {__version__}")
    print(f"Config:      {cfg_status}")
    print(f"Local cfg:   {local_status}")
    print(f"Security:    {sec_summary}")
    print(f"Audit log:   {audit_path} ({audit_state}){git_warn}")
    print(f"Backend cfg: {llm_cfg.get('backend', 'auto')} (preferred: {preferred})")
    print(f"LM Studio:   {_scrub_url_userinfo(lms_url)} -> {lms_model or 'OFFLINE'}")
    print(f"Ollama:      {_scrub_url_userinfo(ol_url)} -> {ol_model or 'OFFLINE'}")
    if lan_url:
        lan_note = " (env: LAN_LLM_URL)" if sources["lan_env"] else ""
        auth_note = " | bearer=set" if lan_token else " | bearer=unset"
        print(f"LAN LLM:     {_scrub_url_userinfo(lan_url)}{lan_note}{auth_note} -> {lan_model or 'OFFLINE'}")
    print("Fallback:    deterministic rule-engine READY")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    _configure_console_utf8()
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "redact":
            return _cmd_redact(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "doctor":
            return _cmd_doctor()
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0
