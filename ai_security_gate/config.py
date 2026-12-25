"""Minimal security and optional LAN LLM configuration loader with safe defaults."""

from __future__ import annotations

import copy
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"
LOCAL_OVERRIDE_PATH = PROJECT_ROOT / "config.local.json"

VALID_BACKENDS = ("auto", "lmstudio", "ollama", "lan", "deterministic")
OFFLINE_BACKEND_ALIASES = ("deterministic", "none", "offline", "fast")
ALL_BACKEND_CHOICES = frozenset(VALID_BACKENDS + OFFLINE_BACKEND_ALIASES)

_ALLOWED_INJECTION_POLICIES = frozenset({"warn", "block"})
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_ALLOWED_LAN_KEY_ENV_RE = re.compile(
    r"^(?:LAN_LLM_API_KEY|[A-Z0-9_]{1,50}_(?:API_KEY|TOKEN|AUTH_TOKEN))$"
)
_DENIED_LAN_KEY_ENV_PREFIXES = (
    "AWS_", "AZURE_", "GCP_", "GOOGLE_", "GEMINI_", "GITHUB_", "GH_", "GITLAB_",
    "STRIPE_", "TWILIO_", "SENDGRID_", "SLACK_", "DISCORD_",
    "OPENAI_", "ANTHROPIC_", "HF_", "HUGGING_FACE_",
    "DOCKER_", "NPM_", "PYPI_", "TWINE_", "VAULT_",
    "CLOUDFLARE_", "DIGITALOCEAN_", "DATABASE_", "DB_",
    "REDIS_", "POSTGRES_", "MYSQL_", "MONGO_",
    "SSH_", "GPG_", "PGP_", "KMS_", "TLS_", "SSL_",
    "PRIVATE_", "SIGNING_", "SESSION_", "SECRET_",
)


def is_allowed_lan_api_key_env(env_name: str) -> bool:
    """Return True if env_name is an allowlisted non-sensitive key/token env var for LAN LLM auth."""
    if not env_name or not _ENV_VAR_NAME_RE.match(env_name):
        return False
    if not _ALLOWED_LAN_KEY_ENV_RE.match(env_name):
        return False
    return not env_name.startswith(_DENIED_LAN_KEY_ENV_PREFIXES)

DEFAULT_CONFIG: dict[str, Any] = {
    "preferred_model": "Llama-3.2-3B-Instruct",
    "llm": {
        "backend": "auto",
        "lmstudio_url": "http://127.0.0.1:1234/v1",
        "ollama_url": "http://127.0.0.1:11434",
        "ollama_model": "llama3.2:3b",
        "lan_lmstudio_url": "",
        "lan_api_key_env": "LAN_LLM_API_KEY",
        "allow_remote_http": False,
        "allow_plaintext_lan_auth": False,
        "probe_timeout_sec": 0.45,
        "inference_timeout_sec": 12.0,
        "temperature": 0.0,
        "max_tokens": 160,
    },
    "security": {
        "injection_policy": "block",
        "redact_secrets": True,
        "redact_pii": True,
        "redact_paths_and_ips": False,
        "enable_tier2_triage": True,
        "audit_log_enabled": True,
        "audit_log_path": "",
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override keys into a copy of base."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _resolve_primary_config_path(config_path: Path | None = None) -> tuple[Path, bool, bool]:
    """Return (path, from_env, explicitly_specified) for the base config file."""
    if config_path is not None:
        return Path(config_path), False, True
    env_cfg = os.environ.get("AI_SECURITY_GATE_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg), True, True
    return DEFAULT_CONFIG_PATH, False, False


def _coerce_bool(
    mapping: dict[str, Any],
    key: str,
    default: bool,
    warnings: list[str] | None = None,
) -> bool:
    raw = mapping.get(key, default)
    if not isinstance(raw, bool):
        if key in mapping and warnings is not None:
            warnings.append(f"Invalid boolean for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    return raw


def _coerce_float(
    mapping: dict[str, Any],
    key: str,
    default: float,
    *,
    min_val: float | None = None,
    max_val: float | None = None,
    warnings: list[str] | None = None,
) -> float:
    raw = mapping.get(key, default)
    if isinstance(raw, bool):
        if warnings is not None:
            warnings.append(f"Invalid boolean for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        if warnings is not None:
            warnings.append(f"Invalid numeric value for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    if not math.isfinite(val):
        if warnings is not None:
            warnings.append(f"Non-finite numeric value for '{key}' ({raw}); using default {default}.")
        mapping[key] = default
        return default
    if (min_val is not None and val < min_val) or (max_val is not None and val > max_val):
        if warnings is not None:
            warnings.append(f"Out-of-range value for '{key}' ({val}); using default {default}.")
        mapping[key] = default
        return default
    mapping[key] = val
    return val


def _coerce_int(
    mapping: dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
    warnings: list[str] | None = None,
) -> int:
    raw = mapping.get(key, default)
    if isinstance(raw, bool):
        if warnings is not None:
            warnings.append(f"Invalid boolean for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        if warnings is not None:
            warnings.append(f"Invalid integer value for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    if (min_val is not None and val < min_val) or (max_val is not None and val > max_val):
        if warnings is not None:
            warnings.append(f"Out-of-range value for '{key}' ({val}); using default {default}.")
        mapping[key] = default
        return default
    mapping[key] = val
    return val


def _normalize_config(
    data: dict[str, Any],
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Validate and normalize security and LLM config sections in place."""
    for section in ("llm", "security"):
        if not isinstance(data.get(section), dict):
            if section in data and warnings is not None:
                warnings.append(f"Section '{section}' must be an object; reset to defaults.")
            data[section] = copy.deepcopy(DEFAULT_CONFIG[section])

    llm_defaults = DEFAULT_CONFIG["llm"]
    llm_cfg = data["llm"]
    raw_backend = llm_cfg.get("backend", llm_defaults["backend"])
    backend_str = str(raw_backend).strip().lower() if isinstance(raw_backend, str) else ""
    if not backend_str or backend_str not in ALL_BACKEND_CHOICES:
        if "backend" in llm_cfg and warnings is not None:
            warnings.append(f"Invalid llm.backend '{raw_backend}'; defaulting to 'auto'.")
        llm_cfg["backend"] = "auto"
    else:
        llm_cfg["backend"] = backend_str

    for str_key, allow_empty in (
        ("lmstudio_url", False),
        ("ollama_url", False),
        ("ollama_model", False),
        ("lan_lmstudio_url", True),
    ):
        raw_str = llm_cfg.get(str_key, llm_defaults[str_key])
        if not isinstance(raw_str, str) or (not allow_empty and not raw_str.strip()):
            if str_key in llm_cfg and warnings is not None:
                warnings.append(
                    f"Invalid string for 'llm.{str_key}'; using default '{llm_defaults[str_key]}'."
                )
            llm_cfg[str_key] = llm_defaults[str_key]
        else:
            llm_cfg[str_key] = raw_str.strip()

    _coerce_float(llm_cfg, "probe_timeout_sec", 0.45, min_val=0.02, max_val=30.0, warnings=warnings)
    _coerce_float(llm_cfg, "inference_timeout_sec", 12.0, min_val=0.5, max_val=300.0, warnings=warnings)
    _coerce_float(llm_cfg, "temperature", 0.0, min_val=0.0, max_val=2.0, warnings=warnings)
    _coerce_int(llm_cfg, "max_tokens", 160, min_val=16, max_val=32768, warnings=warnings)
    _coerce_bool(llm_cfg, "allow_remote_http", False, warnings=warnings)
    _coerce_bool(llm_cfg, "allow_plaintext_lan_auth", False, warnings=warnings)

    raw_key_env = llm_cfg.get("lan_api_key_env", "LAN_LLM_API_KEY")
    if not isinstance(raw_key_env, str):
        if "lan_api_key_env" in llm_cfg and warnings is not None:
            warnings.append("Invalid llm.lan_api_key_env; defaulting to 'LAN_LLM_API_KEY'.")
        llm_cfg["lan_api_key_env"] = "LAN_LLM_API_KEY"
    else:
        cleaned_key_env = raw_key_env.strip()
        if cleaned_key_env and not is_allowed_lan_api_key_env(cleaned_key_env):
            if warnings is not None:
                warnings.append(
                    f"Disallowed llm.lan_api_key_env '{cleaned_key_env}'; defaulting to 'LAN_LLM_API_KEY'."
                )
            llm_cfg["lan_api_key_env"] = "LAN_LLM_API_KEY"
        else:
            llm_cfg["lan_api_key_env"] = cleaned_key_env

    sec_defaults = DEFAULT_CONFIG["security"]
    sec_cfg = data["security"]
    raw_policy = sec_cfg.get("injection_policy", sec_defaults["injection_policy"])
    policy_str = str(raw_policy).strip().lower() if isinstance(raw_policy, str) else ""
    if policy_str not in _ALLOWED_INJECTION_POLICIES:
        if "injection_policy" in sec_cfg and warnings is not None:
            warnings.append(
                f"Invalid security.injection_policy '{raw_policy}'; defaulting to 'block'."
            )
        sec_cfg["injection_policy"] = "block"
    else:
        sec_cfg["injection_policy"] = policy_str

    _coerce_bool(sec_cfg, "redact_secrets", True, warnings=warnings)
    _coerce_bool(sec_cfg, "redact_pii", True, warnings=warnings)
    _coerce_bool(sec_cfg, "redact_paths_and_ips", False, warnings=warnings)
    _coerce_bool(sec_cfg, "enable_tier2_triage", True, warnings=warnings)
    _coerce_bool(sec_cfg, "audit_log_enabled", True, warnings=warnings)

    raw_audit_path = sec_cfg.get("audit_log_path", sec_defaults["audit_log_path"])
    if not isinstance(raw_audit_path, str):
        if "audit_log_path" in sec_cfg and warnings is not None:
            warnings.append(
                "Invalid security.audit_log_path; resetting to OS user-data default."
            )
        sec_cfg["audit_log_path"] = ""
    else:
        sec_cfg["audit_log_path"] = raw_audit_path.strip()

    raw_preferred = data.get("preferred_model", DEFAULT_CONFIG["preferred_model"])
    if not isinstance(raw_preferred, str) or not raw_preferred.strip():
        if "preferred_model" in data and warnings is not None:
            warnings.append(
                f"Invalid preferred_model; using default '{DEFAULT_CONFIG['preferred_model']}'."
            )
        data["preferred_model"] = DEFAULT_CONFIG["preferred_model"]
    else:
        data["preferred_model"] = raw_preferred.strip()

    return data


def _read_json_object(path: Path) -> dict[str, Any]:
    """Read a JSON file and ensure its top-level structure is a dict."""
    with path.open("r", encoding="utf-8") as handle:
        parsed = json.load(handle)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected a JSON object at top level, got {type(parsed).__name__}.")
    return parsed


def inspect_config_sources(config_path: Path | None = None) -> dict[str, Any]:
    """Inspect active config file, default fallback, local override, and env overrides."""
    primary_path, env_override, explicit = _resolve_primary_config_path(config_path)
    config_exists = primary_path.exists()
    using_defaults = (not explicit) and (not config_exists)

    local_exists = (not explicit) and LOCAL_OVERRIDE_PATH.exists()
    local_loaded = False
    local_error: str | None = None

    if local_exists:
        try:
            _read_json_object(LOCAL_OVERRIDE_PATH)
            local_loaded = True
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            local_error = str(exc)

    return {
        "config_path": primary_path,
        "config_exists": config_exists,
        "using_defaults": using_defaults,
        "env_override": env_override,
        "local_override_path": LOCAL_OVERRIDE_PATH,
        "local_override_exists": local_exists,
        "local_override_loaded": local_loaded,
        "local_override_error": local_error,
        "lan_env": bool(os.environ.get("LAN_LLM_URL", "").strip()),
    }


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load config merged onto safe defaults, applying optional local and env overrides."""
    path, _, explicit = _resolve_primary_config_path(config_path)
    data = copy.deepcopy(DEFAULT_CONFIG)

    if explicit or path.exists():
        try:
            file_data = _read_json_object(path)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Failed to load configuration from {path}: {exc}") from exc
        data = _deep_merge(data, file_data)

    warnings: list[str] = []
    local_override_failed = False

    if not explicit and LOCAL_OVERRIDE_PATH.exists():
        try:
            local_data = _read_json_object(LOCAL_OVERRIDE_PATH)
            data = _deep_merge(data, local_data)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            local_override_failed = True
            warnings.append(
                f"Malformed local override {LOCAL_OVERRIDE_PATH}: {exc}; "
                "failing closed (injection_policy='block', allow_remote_http=False)."
            )

    env_lan = os.environ.get("LAN_LLM_URL", "").strip()
    if env_lan:
        if not isinstance(data.get("llm"), dict):
            data["llm"] = {}
        data["llm"]["lan_lmstudio_url"] = env_lan

    _normalize_config(data, warnings=warnings)
    if local_override_failed:
        data["security"]["injection_policy"] = "block"
        data["llm"]["allow_remote_http"] = False
    for note in warnings:
        print(f"[config] {note}", file=sys.stderr)

    return data
