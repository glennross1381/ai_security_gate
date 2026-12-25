"""Thread-safe non-blocking JSONL security audit logger (counts and verdicts only, never raw secrets)."""

from __future__ import annotations

import getpass
import json
import os
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT
from .tier1_regex import redact_pii_text, redact_secrets

_AUDIT_LOCK = threading.Lock()
_DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB
_DEFAULT_BACKUP_COUNT = 3
_MAX_STRING_LEN = 512
_MAX_DEPTH = 6
_ACL_TIMEOUT_SEC = 2.0

# Keys that must never have their raw values persisted to the audit log.
_FORBIDDEN_RAW_KEYS = frozenset(
    {
        "raw_text",
        "raw_prompt",
        "prompt",
        "sanitized_text",
        "clipboard",
        "clipboard_text",
        "xml",
        "compiled_xml",
        "error_log",
        "explicit_error",
        "cleaned_input",
        "untrusted_text",
        "secret",
        "secrets",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "excerpt",
        "body",
        "content",
    }
)


def _get_security_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    if isinstance(cfg, dict) and isinstance(cfg.get("security"), dict):
        return cfg["security"]
    return {}


def resolve_audit_log_path(cfg: dict[str, Any]) -> Path:
    """Resolve configured audit log path, anchoring relative paths to the project root."""
    sec_cfg = _get_security_cfg(cfg)
    raw_path = str(sec_cfg.get("audit_log_path", "logs/security_audit.jsonl")).strip()
    path = Path(raw_path or "logs/security_audit.jsonl")
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def _sanitize_string(value: str) -> str:
    """Scrub any accidental secrets or PII from an audit string and cap its length."""
    cleaned, _ = redact_secrets(value)
    cleaned, _ = redact_pii_text(cleaned)
    if len(cleaned) > _MAX_STRING_LEN:
        cleaned = cleaned[:_MAX_STRING_LEN] + "..."
    return cleaned


def _sanitize_payload(value: Any, *, depth: int = 0) -> Any:
    """Recursively strip forbidden raw-content keys and scrub secrets/PII from audit values."""
    if depth >= _MAX_DEPTH:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _sanitize_string(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            is_numeric_count = isinstance(v, (int, float)) and not isinstance(v, bool)
            if key_str.strip().lower() in _FORBIDDEN_RAW_KEYS and not is_numeric_count:
                out[key_str] = "[OMITTED]"
            else:
                out[key_str] = _sanitize_payload(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_payload(item, depth=depth + 1) for item in list(value)[:128]]
    return _sanitize_string(str(value))


def _resolve_windows_principal() -> str:
    """Resolve current Windows user principal (DOMAIN\\User or User) safely."""
    username = os.environ.get("USERNAME", "").strip()
    if not username:
        try:
            username = getpass.getuser().strip()
        except Exception:
            username = ""
    if not username or username.startswith("/") or any(ord(ch) < 32 for ch in username):
        return ""
    domain = os.environ.get("USERDOMAIN", "").strip()
    if domain and not domain.startswith("/") and not any(ord(ch) < 32 for ch in domain):
        return f"{domain}\\{username}"
    return username


def _restrict_file_permissions(path: Path) -> None:
    """Apply best-effort owner-only permissions (POSIX 0o600 or Windows icacls)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return

    principal = _resolve_windows_principal()
    if not principal:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(F)"],
            capture_output=True,
            text=True,
            timeout=_ACL_TIMEOUT_SEC,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _rotate_if_needed(log_path: Path, max_bytes: int, backup_count: int) -> bool:
    """Rotate audit JSONL file when it reaches max_bytes (best-effort, non-throwing)."""
    if max_bytes <= 0 or not log_path.exists():
        return False
    try:
        if log_path.stat().st_size < max_bytes:
            return False
        if backup_count <= 0:
            log_path.unlink(missing_ok=True)
            return True
        oldest = log_path.with_name(f"{log_path.name}.{backup_count}")
        oldest.unlink(missing_ok=True)
        for idx in range(backup_count - 1, 0, -1):
            src = log_path.with_name(f"{log_path.name}.{idx}")
            dst = log_path.with_name(f"{log_path.name}.{idx + 1}")
            if src.exists():
                os.replace(src, dst)
        rotated = log_path.with_name(f"{log_path.name}.1")
        os.replace(log_path, rotated)
        _restrict_file_permissions(rotated)
        return True
    except OSError:
        return False


def _parse_int_setting(sec_cfg: dict[str, Any], key: str, default: int) -> int:
    try:
        return int(sec_cfg.get(key, default))
    except (TypeError, ValueError):
        return default


def record_security_event(
    event: str,
    payload: dict[str, Any],
    cfg: dict[str, Any],
) -> bool:
    """Append a thread-safe, sanitized, bounded JSONL audit event if audit logging is enabled."""
    sec_cfg = _get_security_cfg(cfg)
    if not sec_cfg.get("audit_log_enabled", True):
        return False

    log_path = resolve_audit_log_path(cfg)
    safe_event = _sanitize_string(str(event or "unknown"))
    safe_payload = _sanitize_payload(payload if isinstance(payload, dict) else {})
    if not isinstance(safe_payload, dict):
        safe_payload = {}

    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": safe_event,
        **safe_payload,
    }
    max_bytes = _parse_int_setting(sec_cfg, "audit_log_max_bytes", _DEFAULT_MAX_BYTES)
    backup_count = max(0, _parse_int_setting(sec_cfg, "audit_log_backup_count", _DEFAULT_BACKUP_COUNT))

    try:
        line = json.dumps(entry, ensure_ascii=True) + "\n"
        with _AUDIT_LOCK:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            _rotate_if_needed(log_path, max_bytes, backup_count)
            is_new = not log_path.exists()
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
            if is_new:
                _restrict_file_permissions(log_path)
        return True
    except (OSError, TypeError, ValueError):
        return False
