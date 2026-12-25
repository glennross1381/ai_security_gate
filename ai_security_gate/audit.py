"""Thread-safe non-blocking JSONL security audit logger (counts and verdicts only, never raw secrets)."""

from __future__ import annotations

import contextlib
import getpass
import json
import os
import stat
import subprocess
import sys
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT
from .tier1_regex import redact_pii_text, redact_secrets

if os.name == "nt":
    import msvcrt
else:
    import fcntl

_AUDIT_LOCK = threading.Lock()
_WARNED_GIT_AUDIT_PATHS: set[Path] = set()
_WARNED_AUDIT_ERRORS: set[str] = set()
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


def default_audit_log_path() -> Path:
    """Return the default OS user-data path for the JSONL security audit log."""
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data and Path(local_app_data).is_absolute():
            return Path(local_app_data) / "ai_security_gate" / "security_audit.jsonl"
        return Path.home() / "AppData" / "Local" / "ai_security_gate" / "security_audit.jsonl"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ai_security_gate" / "security_audit.jsonl"
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state and Path(xdg_state).is_absolute():
        return Path(xdg_state) / "ai_security_gate" / "security_audit.jsonl"
    return Path.home() / ".local" / "state" / "ai_security_gate" / "security_audit.jsonl"


def is_path_inside_git_repo(path: Path) -> bool:
    """Return True if path resides inside a Git working tree (any ancestor has `.git`)."""
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    for candidate in (resolved, *resolved.parents):
        try:
            if (candidate / ".git").exists():
                return True
        except OSError:
            continue
    return False


def _get_configured_raw_audit_path(cfg: dict[str, Any]) -> str:
    sec_cfg = _get_security_cfg(cfg)
    raw = sec_cfg.get("audit_log_path", "")
    return str(raw).strip() if raw is not None else ""


def resolve_audit_log_path(cfg: dict[str, Any]) -> Path:
    """Resolve configured audit log path, defaulting to OS user-data when unset."""
    raw_path = _get_configured_raw_audit_path(cfg)
    if not raw_path:
        return default_audit_log_path()
    path = Path(raw_path)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def _warn_if_git_audit_path(log_path: Path) -> None:
    """Warn once on stderr whenever the resolved audit log path sits inside a Git repo."""
    if not is_path_inside_git_repo(log_path):
        return
    try:
        key = log_path.resolve(strict=False)
    except OSError:
        key = log_path
    with _AUDIT_LOCK:
        if key in _WARNED_GIT_AUDIT_PATHS:
            return
        _WARNED_GIT_AUDIT_PATHS.add(key)
    print(
        f"[audit] Warning: audit_log_path '{log_path}' is inside a Git working tree.",
        file=sys.stderr,
    )


def _warn_audit_error_once(exc: BaseException) -> None:
    """Emit a one-time-per-error-type warning to stderr when audit logging fails."""
    err_type = type(exc).__name__
    with _AUDIT_LOCK:
        if err_type in _WARNED_AUDIT_ERRORS:
            return
        _WARNED_AUDIT_ERRORS.add(err_type)
    print(
        f"[audit] Warning: failed to record security audit event ({err_type}): {_sanitize_string(str(exc))}",
        file=sys.stderr,
    )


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


def _restrict_file_permissions(path: Path, *, fd: int | None = None) -> None:
    """Apply best-effort owner-only permissions (POSIX fchmod 0o600 or Windows icacls)."""
    if os.name != "nt":
        if fd is not None and hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if hasattr(os, "fchmod") and nofollow:
            try:
                rfd = os.open(path, os.O_RDONLY | nofollow)
                try:
                    os.fchmod(rfd, 0o600)
                finally:
                    os.close(rfd)
            except OSError:
                pass
            return
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return

    principal = _resolve_windows_principal()
    if not principal:
        return
    try:
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(F)"],
            capture_output=True,
            text=True,
            timeout=_ACL_TIMEOUT_SEC,
            check=False,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0:
            return
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        return


@contextlib.contextmanager
def _cross_process_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory lock on a sidecar file across processes."""
    if os.name == "nt":
        is_new_lock = False
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        try:
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            is_new_lock = True
        except FileExistsError:
            lstat_res = os.lstat(lock_path)
            if stat.S_ISLNK(lstat_res.st_mode) or (
                getattr(lstat_res, "st_file_attributes", 0) & reparse_flag
            ):
                raise OSError(f"Audit lock path is a symlink or reparse point: {lock_path}")
            if not stat.S_ISREG(lstat_res.st_mode):
                raise OSError(f"Audit lock path is not a regular file: {lock_path}")
            fd = os.open(str(lock_path), os.O_RDWR, 0o600)
            try:
                fd_stat = os.fstat(fd)
                if not stat.S_ISREG(fd_stat.st_mode):
                    raise OSError(f"Audit lock path is not a regular file: {lock_path}")
                if (
                    getattr(lstat_res, "st_ino", 0)
                    and getattr(fd_stat, "st_ino", 0)
                    and (lstat_res.st_dev, lstat_res.st_ino) != (fd_stat.st_dev, fd_stat.st_ino)
                ):
                    raise OSError(f"Audit lock path changed while opening: {lock_path}")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
        locked = False
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            locked = True
            if is_new_lock:
                _restrict_file_permissions(lock_path)
            yield
        finally:
            if locked:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
        return

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | nofollow, 0o600)
    locked = False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Audit lock path is not a regular file.")
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        locked = True
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def _rotate_if_needed(log_path: Path, max_bytes: int, backup_count: int) -> bool:
    """Rotate audit JSONL file when it reaches max_bytes (caller holds thread + process locks)."""
    if max_bytes <= 0:
        return False
    try:
        # Re-stat under lock so concurrent processes never rotate back-to-back.
        st = log_path.stat()
    except OSError:
        return False
    if st.st_size < max_bytes:
        return False
    try:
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


def _open_audit_file_append(log_path: Path) -> tuple[Any, bool, int | None]:
    """Open audit log safely for append; on POSIX reject symlinks atomically via O_NOFOLLOW."""
    if os.name == "nt":
        is_new = not os.path.lexists(log_path)
        if not is_new:
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            lstat_res = os.lstat(log_path)
            if stat.S_ISLNK(lstat_res.st_mode) or (
                getattr(lstat_res, "st_file_attributes", 0) & reparse_flag
            ):
                raise OSError(f"Audit log path is a symlink or reparse point: {log_path}")
            if not stat.S_ISREG(lstat_res.st_mode):
                raise OSError(f"Audit log path is not a regular file: {log_path}")
        handle = log_path.open("a", encoding="utf-8")
        return handle, is_new, None

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        fd = os.open(
            log_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | nofollow,
            0o600,
        )
        created = True
    except FileExistsError:
        fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | nofollow, 0o600)

    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise OSError("Audit log path is not a regular file.")
        handle = os.fdopen(fd, "a", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return handle, created, handle.fileno()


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
    _warn_if_git_audit_path(log_path)
    safe_event = _sanitize_string(str(event or "unknown"))
    safe_payload = _sanitize_payload(payload if isinstance(payload, dict) else {})
    if not isinstance(safe_payload, dict):
        safe_payload = {}
    safe_payload.pop("timestamp_utc", None)
    safe_payload.pop("event", None)

    entry = {
        **safe_payload,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": safe_event,
    }
    max_bytes = _parse_int_setting(sec_cfg, "audit_log_max_bytes", _DEFAULT_MAX_BYTES)
    backup_count = max(0, _parse_int_setting(sec_cfg, "audit_log_backup_count", _DEFAULT_BACKUP_COUNT))

    try:
        line = json.dumps(entry, ensure_ascii=True) + "\n"
        lock_path = log_path.with_name(f"{log_path.name}.lock")
        with _AUDIT_LOCK:
            if log_path.exists() and log_path.is_dir():
                raise PermissionError(f"Audit log path is a directory: {log_path}")
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with _cross_process_lock(lock_path):
                _rotate_if_needed(log_path, max_bytes, backup_count)
                handle, is_new, fd = _open_audit_file_append(log_path)
                with handle:
                    if is_new and fd is not None:
                        _restrict_file_permissions(log_path, fd=fd)
                    handle.write(line)
                    handle.flush()
                if is_new and fd is None:
                    _restrict_file_permissions(log_path)
        return True
    except (OSError, TypeError, ValueError) as exc:
        _warn_audit_error_once(exc)
        return False
