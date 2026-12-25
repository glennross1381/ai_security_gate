"""Egress-guarded local/private-LAN/HTTPS LLM client for optional Tier 2 triage."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import urllib.parse
import urllib.request
from typing import Any

from .config import ALL_BACKEND_CHOICES, OFFLINE_BACKEND_ALIASES, VALID_BACKENDS

_MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_IPV4_PRIVATE_LAN_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT / private overlays
)
_IPV6_PRIVATE_LAN_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_loopback_host(host: str) -> bool:
    """Return True only for localhost or loopback IP literals (127.0.0.0/8, ::1)."""
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _is_private_lan_host(host: str) -> bool:
    """Return True for localhost, loopback, RFC1918, link-local, CGNAT, or IPv6 ULA IPs."""
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if ip.version == 4:
        return any(ip in net for net in _IPV4_PRIVATE_LAN_NETS)
    return any(ip in net for net in _IPV6_PRIVATE_LAN_NETS)


def validate_llm_endpoint(
    base_url: str,
    *,
    scope: str = "local",
    allow_remote_http: bool = False,
    allow_non_loopback: bool = False,
) -> tuple[bool, str | None]:
    """Validate LLM endpoint egress policy for local loopback vs LAN endpoints."""
    if not isinstance(base_url, str) or not base_url.strip():
        return False, "Endpoint URL is empty."

    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, f"Unsupported or invalid endpoint URL: {base_url}"
    try:
        _ = parsed.port
    except ValueError:
        return False, f"Invalid port in endpoint URL: {base_url}"

    host = parsed.hostname
    if scope == "local":
        if _is_loopback_host(host) or allow_non_loopback:
            return True, None
        return (
            False,
            f"Local LLM endpoint must use a loopback host (127.0.0.1/localhost/::1); blocked '{host}'.",
        )

    if scope == "lan":
        if _is_private_lan_host(host) or parsed.scheme == "https" or allow_remote_http:
            return True, None
        return (
            False,
            f"LAN LLM endpoint '{base_url}' blocked: plaintext HTTP is restricted to loopback/private LAN IPs "
            "(use https:// or set llm.allow_remote_http=true).",
        )

    return False, f"Unknown endpoint scope '{scope}'."


def get_lan_bearer_token(cfg: dict[str, Any]) -> str | None:
    """Read optional Bearer token for lan_lmstudio_url from the configured environment variable."""
    llm_cfg = cfg.get("llm") if isinstance(cfg, dict) and isinstance(cfg.get("llm"), dict) else {}
    env_name = str(llm_cfg.get("lan_api_key_env", "LAN_LLM_API_KEY")).strip()
    if not env_name:
        return None
    token = os.environ.get(env_name, "").strip()
    return token or None


def normalize_backend(
    backend: str | None,
    *,
    default: str = "auto",
    strict: bool = True,
) -> str:
    """Validate and normalize a requested LLM backend name."""
    if backend is None:
        return default
    cleaned = str(backend).strip().lower()
    if not cleaned:
        return default
    if cleaned in ALL_BACKEND_CHOICES:
        return cleaned
    if strict:
        valid = ", ".join(VALID_BACKENDS)
        raise ValueError(f"Unknown backend '{cleaned}'. Valid backends: {valid}")
    print(f"[llm] Unknown configured backend '{cleaned}'; defaulting to '{default}'.", file=sys.stderr)
    return default


def _resolve_backend_choice(
    cfg: dict[str, Any],
    backend_override: str | None = None,
) -> str:
    """Resolve effective backend choice, strictly validating explicit overrides."""
    if backend_override is not None and str(backend_override).strip():
        return normalize_backend(backend_override, strict=True)
    llm_cfg = cfg.get("llm") if isinstance(cfg, dict) and isinstance(cfg.get("llm"), dict) else {}
    return normalize_backend(llm_cfg.get("backend"), default="auto", strict=False)


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 1.0,
    *,
    bearer_token: str | None = None,
) -> dict[str, Any]:
    """Perform a bounded GET or POST JSON request using Python stdlib urllib."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid HTTP URL: {url}")

    data = None
    headers = {"Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    method = "GET"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    safe_timeout = max(0.05, float(timeout))
    opener = (
        _DIRECT_OPENER.open
        if _is_private_lan_host(parsed.hostname)
        else urllib.request.urlopen
    )
    with opener(req, timeout=safe_timeout) as resp:
        raw_bytes = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
    if len(raw_bytes) > _MAX_HTTP_RESPONSE_BYTES:
        raise ValueError("HTTP JSON response exceeded maximum allowed size.")
    raw = raw_bytes.decode("utf-8", errors="replace")
    parsed_json = json.loads(raw)
    if not isinstance(parsed_json, dict):
        raise ValueError(f"Expected JSON object response, got {type(parsed_json).__name__}.")
    return parsed_json


def _pick_preferred_model(models: list[str], preferred: str) -> str | None:
    """Choose a loaded model matching preferred name, falling back to first non-embedding model."""
    if not models:
        return None
    pref_lower = preferred.lower()
    for m in models:
        if pref_lower in m.lower():
            return m
    for m in models:
        if "llama-3.2-3b" in m.lower() or "llama3.2:3b" in m.lower():
            return m
    for m in models:
        if "embed" not in m.lower():
            return m
    return models[0]


def _is_tcp_open(base_url: str, timeout: float) -> bool:
    """Fast TCP pre-check so closed localhost ports fail in milliseconds."""
    if not base_url or not base_url.strip():
        return False
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    if _is_loopback_host(host):
        local_timeout = max(0.02, min(float(timeout), 0.08))
    else:
        local_timeout = max(0.05, float(timeout))
    try:
        with socket.create_connection((host, port), timeout=local_timeout):
            return True
    except OSError:
        return False


def probe_lmstudio(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
    allow_remote_http: bool = False,
    bearer_token: str | None = None,
) -> str | None:
    """Return selected model id if an LM Studio OpenAI-compatible server is reachable."""
    clean_base = base_url.strip().rstrip("/")
    if not clean_base:
        return None
    scope = "lan" if allow_non_loopback else "local"
    ok, reason = validate_llm_endpoint(
        clean_base,
        scope=scope,
        allow_remote_http=allow_remote_http,
        allow_non_loopback=allow_non_loopback,
    )
    if not ok:
        print(f"[llm] {reason}", file=sys.stderr)
        return None
    if not _is_tcp_open(clean_base, timeout):
        return None
    try:
        if bearer_token:
            resp = _http_json(f"{clean_base}/models", timeout=timeout, bearer_token=bearer_token)
        else:
            resp = _http_json(f"{clean_base}/models", timeout=timeout)
    except Exception:
        return None
    if not isinstance(resp, dict):
        return None
    data = resp.get("data")
    if not isinstance(data, list):
        return None
    model_ids = [
        str(item.get("id", "")).strip()
        for item in data
        if isinstance(item, dict) and item.get("id")
    ]
    return _pick_preferred_model(model_ids, preferred_model)


def probe_lan_lmstudio(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_remote_http: bool = False,
    bearer_token: str | None = None,
) -> str | None:
    """Probe a LAN/remote OpenAI-compatible LM Studio endpoint under LAN egress policy."""
    return probe_lmstudio(
        base_url,
        preferred_model,
        timeout=timeout,
        allow_non_loopback=True,
        allow_remote_http=allow_remote_http,
        bearer_token=bearer_token,
    )


def probe_ollama(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
) -> str | None:
    """Return selected Ollama model name if an Ollama daemon is reachable."""
    clean_base = base_url.strip().rstrip("/")
    if not clean_base:
        return None
    ok, reason = validate_llm_endpoint(
        clean_base,
        scope="local",
        allow_non_loopback=allow_non_loopback,
    )
    if not ok:
        print(f"[llm] {reason}", file=sys.stderr)
        return None
    if not _is_tcp_open(clean_base, timeout):
        return None
    try:
        resp = _http_json(f"{clean_base}/api/tags", timeout=timeout)
    except Exception:
        return None
    if not isinstance(resp, dict):
        return None
    models = resp.get("models")
    if not isinstance(models, list):
        return None
    names = [
        str(item.get("name", "")).strip()
        for item in models
        if isinstance(item, dict) and item.get("name")
    ]
    return _pick_preferred_model(names, preferred_model)


def _chat_openai_compat(
    base_url: str,
    preferred_model: str,
    messages: list[dict[str, str]],
    probe_timeout: float,
    inf_timeout: float,
    temperature: float,
    max_tokens: int,
    *,
    allow_non_loopback: bool = False,
    allow_remote_http: bool = False,
    bearer_token: str | None = None,
) -> tuple[str, str] | None:
    """Probe and execute a chat completion against an OpenAI-compatible server."""
    clean_base = base_url.strip().rstrip("/")
    model_id = probe_lmstudio(
        clean_base,
        preferred_model,
        timeout=probe_timeout,
        allow_non_loopback=allow_non_loopback,
        allow_remote_http=allow_remote_http,
        bearer_token=bearer_token,
    )
    if not model_id:
        return None
    try:
        payload = {
            "model": model_id,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if bearer_token:
            resp = _http_json(
                f"{clean_base}/chat/completions",
                payload=payload,
                timeout=inf_timeout,
                bearer_token=bearer_token,
            )
        else:
            resp = _http_json(
                f"{clean_base}/chat/completions",
                payload=payload,
                timeout=inf_timeout,
            )
        if not isinstance(resp, dict):
            return None
        choices = resp.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return None
        message = choices[0].get("message")
        if not isinstance(message, dict):
            return None
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            return None
        return content, model_id
    except Exception:
        return None


def _chat_ollama(
    base_url: str,
    preferred_model: str,
    messages: list[dict[str, str]],
    probe_timeout: float,
    inf_timeout: float,
    temperature: float,
    max_tokens: int,
) -> tuple[str, str] | None:
    """Probe and execute a chat completion against a local Ollama server."""
    clean_base = base_url.strip().rstrip("/")
    model_name = probe_ollama(clean_base, preferred_model, timeout=probe_timeout)
    if not model_name:
        return None
    try:
        resp = _http_json(
            f"{clean_base}/api/chat",
            payload={
                "model": model_name,
                "messages": messages,
                "stream": False,
                "options": {"temperature": temperature, "num_predict": max_tokens},
            },
            timeout=inf_timeout,
        )
        if not isinstance(resp, dict):
            return None
        message = resp.get("message")
        if not isinstance(message, dict):
            return None
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            return None
        return content, model_name
    except Exception:
        return None


def request_chat_completion(
    messages: list[dict[str, str]],
    cfg: dict[str, Any],
    backend_override: str | None = None,
    temperature_override: float | None = None,
    max_tokens_override: int | None = None,
) -> tuple[str, str, str] | None:
    """Run chat completion across LM Studio -> Ollama -> LAN LM Studio failover chain."""
    llm_cfg = cfg.get("llm") if isinstance(cfg, dict) and isinstance(cfg.get("llm"), dict) else {}
    choice = _resolve_backend_choice(cfg, backend_override=backend_override)
    if choice in OFFLINE_BACKEND_ALIASES:
        return None

    preferred = str(cfg.get("preferred_model", "Llama-3.2-3B-Instruct")) if isinstance(cfg, dict) else "Llama-3.2-3B-Instruct"
    probe_timeout = float(llm_cfg.get("probe_timeout_sec", 0.45))
    inf_timeout = float(llm_cfg.get("inference_timeout_sec", 12.0))
    temperature = (
        float(llm_cfg.get("temperature", 0.0))
        if temperature_override is None
        else float(temperature_override)
    )
    max_tokens = (
        int(llm_cfg.get("max_tokens", 160))
        if max_tokens_override is None
        else int(max_tokens_override)
    )

    lms_url = str(llm_cfg.get("lmstudio_url", "http://127.0.0.1:1234/v1"))
    ol_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434"))
    ol_pref = str(llm_cfg.get("ollama_model", "llama3.2:3b"))
    lan_url = str(llm_cfg.get("lan_lmstudio_url", "")).strip()
    allow_remote_http = bool(llm_cfg.get("allow_remote_http", False))

    if choice in ("auto", "lmstudio"):
        res = _chat_openai_compat(
            lms_url, preferred, messages, probe_timeout, inf_timeout, temperature, max_tokens
        )
        if res is not None:
            return res[0], "lmstudio", res[1]
        if choice == "lmstudio":
            return None

    if choice in ("auto", "ollama"):
        res = _chat_ollama(
            ol_url, ol_pref, messages, probe_timeout, inf_timeout, temperature, max_tokens
        )
        if res is not None:
            return res[0], "ollama", res[1]
        if choice == "ollama":
            return None

    if choice in ("auto", "lan") and lan_url:
        lan_token = get_lan_bearer_token(cfg)
        res = _chat_openai_compat(
            lan_url,
            preferred,
            messages,
            probe_timeout,
            inf_timeout,
            temperature,
            max_tokens,
            allow_non_loopback=True,
            allow_remote_http=allow_remote_http,
            bearer_token=lan_token,
        )
        if res is not None:
            return res[0], "lmstudio-lan", res[1]

    return None
