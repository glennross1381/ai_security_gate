"""Egress-guarded local/private-LAN/HTTPS LLM client for optional Tier 2 triage."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import ALL_BACKEND_CHOICES, OFFLINE_BACKEND_ALIASES, VALID_BACKENDS

_MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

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

_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.169.253"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_SAFE_TOKEN_ENV_RE = re.compile(r"^(?:LAN_LLM_API_KEY|[A-Z0-9_]{1,50}_(?:API_KEY|TOKEN|AUTH_TOKEN))$")
_DENIED_TOKEN_ENV_NAMES = frozenset(
    {
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "HF_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "STRIPE_API_KEY",
        "SLACK_TOKEN",
        "SLACK_BOT_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "DATABASE_URL",
        "PATH",
        "HOME",
        "USER",
        "USERNAME",
        "SHELL",
        "COMSPEC",
        "LD_PRELOAD",
        "PYTHONPATH",
        "SSH_AUTH_SOCK",
    }
)
_DENIED_TOKEN_ENV_PREFIXES = ("AWS_", "AZURE_", "GCP_", "GOOGLE_")


def _scrub_url_userinfo(url: str) -> str:
    """Mask embedded user:pass@ credentials before writing any URL to stderr."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    if "@" not in parsed.netloc:
        return url
    _, hostport = parsed.netloc.rsplit("@", 1)
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"[REDACTED]@{hostport}", parsed.path, parsed.query, parsed.fragment)
    )


def _is_allowed_token_env_name(env_name: str) -> bool:
    """Allowlist LAN Bearer token env var names to prevent arbitrary env exfiltration."""
    if not env_name or not _ENV_NAME_RE.match(env_name):
        return False
    if env_name in _DENIED_TOKEN_ENV_NAMES:
        return False
    if env_name.startswith(_DENIED_TOKEN_ENV_PREFIXES):
        return False
    return bool(_SAFE_TOKEN_ENV_RE.match(env_name))


class _NoRedirectError(urllib.error.HTTPError):
    """Raised when an LLM endpoint responds with an HTTP redirect."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed handler rejecting all HTTP 301/302/303/307/308 redirects."""

    def _reject(self, req: Any, fp: Any, code: int, msg: Any, headers: Any, newurl: str = "") -> Any:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        target = newurl or (headers.get("Location", "") if headers is not None else "")
        detail = f" to '{_scrub_url_userinfo(target)}'" if target else ""
        raise _NoRedirectError(
            req.full_url,
            code,
            f"Blocked HTTP redirect ({code}) from LLM endpoint{detail}.",
            headers,
            None,
        )

    def redirect_request(self, req: Any, fp: Any, code: int, msg: Any, headers: Any, newurl: str) -> Any:
        return self._reject(req, fp, code, msg, headers, newurl)

    http_error_301 = _reject
    http_error_302 = _reject
    http_error_303 = _reject
    http_error_307 = _reject
    http_error_308 = _reject


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to a pre-validated pinned IP (preserves Host)."""

    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        if self._tunnel_host:
            raise urllib.error.URLError(
                "Refusing unpinned proxy tunnel for SSRF-validated LLM endpoint."
            )
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection dialing a pinned IP while keeping TLS SNI and cert hostname verification."""

    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        if self._tunnel_host:
            raise urllib.error.URLError(
                "Refusing unpinned proxy tunnel for SSRF-validated LLM endpoint."
            )
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        context = self._context if self._context is not None else ssl.create_default_context()
        self.sock = context.wrap_socket(raw_sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req: urllib.request.Request) -> Any:
        pinned_ip = self._pinned_ip
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=pinned_ip, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, pinned_ip: str, context: ssl.SSLContext | None = None) -> None:
        super().__init__(context=context)
        self._pinned_ip = pinned_ip

    def https_open(self, req: urllib.request.Request) -> Any:
        pinned_ip = self._pinned_ip
        ctx = self._context if self._context is not None else ssl.create_default_context()
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ip=pinned_ip, **kw),
            req,
            context=ctx,
        )


_DIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)
_REMOTE_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _build_pinned_opener(
    pinned_ip: str,
    *,
    allow_unpinned_proxy: bool = False,
) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [
        _NoRedirectHandler(),
        _PinnedHTTPHandler(pinned_ip=pinned_ip),
        _PinnedHTTPSHandler(pinned_ip=pinned_ip),
    ]
    if not allow_unpinned_proxy:
        handlers.insert(0, urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _unwrap_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _parse_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = raw_ip.strip().lower().strip("[]").split("%", 1)[0]
    if not cleaned:
        return None
    try:
        return _unwrap_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _is_metadata_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]").rstrip(".")
    return cleaned in _METADATA_HOSTS


def _is_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return _unwrap_ip(ip) in _METADATA_IPS


def _is_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return _unwrap_ip(ip).is_loopback


def _is_private_lan_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    unwrapped = _unwrap_ip(ip)
    if unwrapped in _METADATA_IPS:
        return False
    if unwrapped.version == 4:
        return any(unwrapped in net for net in _IPV4_PRIVATE_LAN_NETS)
    return any(unwrapped in net for net in _IPV6_PRIVATE_LAN_NETS)


def _is_loopback_host(host: str) -> bool:
    """Return True only for localhost or loopback IP literals (127.0.0.0/8, ::1)."""
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    parsed_ip = _parse_ip(cleaned)
    return _is_loopback_ip(parsed_ip) if parsed_ip is not None else False


def _is_private_lan_host(host: str) -> bool:
    """Return True for localhost, loopback, RFC1918, non-IMDS link-local, CGNAT, or IPv6 ULA IPs."""
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    parsed_ip = _parse_ip(cleaned)
    return _is_private_lan_ip(parsed_ip) if parsed_ip is not None else False


def _can_send_bearer_token(
    base_url: str,
    *,
    allow_plaintext_lan_auth: bool = False,
    pinned_ip: str | None = None,
) -> bool:
    """Allow Bearer tokens on HTTPS, loopback, or explicitly opted-in plaintext LAN HTTP."""
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme == "https":
        return True
    host = parsed.hostname or ""
    if _is_loopback_host(host):
        if pinned_ip is None:
            return True
        parsed_pin = _parse_ip(pinned_ip)
        return parsed_pin is not None and _is_loopback_ip(parsed_pin)
    return bool(allow_plaintext_lan_auth)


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

    safe_url = _scrub_url_userinfo(base_url.strip())
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, f"Unsupported or invalid endpoint URL: {safe_url}"
    try:
        _ = parsed.port
    except ValueError:
        return False, f"Invalid port in endpoint URL: {safe_url}"

    host = parsed.hostname
    parsed_ip = _parse_ip(host)
    if _is_metadata_host(host) or (parsed_ip is not None and _is_metadata_ip(parsed_ip)):
        return (
            False,
            f"Cloud metadata endpoint '{safe_url}' is blocked across all scopes.",
        )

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
            f"LAN LLM endpoint '{safe_url}' blocked: plaintext HTTP is restricted to loopback/private LAN IPs "
            "(use https:// or set llm.allow_remote_http=true).",
        )

    return False, f"Unknown endpoint scope '{scope}'."


def resolve_and_validate_llm_endpoint(
    base_url: str,
    *,
    scope: str = "local",
    allow_remote_http: bool = False,
    allow_non_loopback: bool = False,
) -> tuple[bool, str | None, str | None]:
    """Resolve endpoint host once, validate every IP against policy, and return (ok, reason, pinned_ip)."""
    if not isinstance(base_url, str) or not base_url.strip():
        return False, "Endpoint URL is empty.", None

    safe_url = _scrub_url_userinfo(base_url.strip())
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, f"Unsupported or invalid endpoint URL: {safe_url}", None
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False, f"Invalid port in endpoint URL: {safe_url}", None

    host = parsed.hostname
    if scope not in ("local", "lan"):
        return False, f"Unknown endpoint scope '{scope}'.", None

    parsed_host_ip = _parse_ip(host)
    if _is_metadata_host(host) or (parsed_host_ip is not None and _is_metadata_ip(parsed_host_ip)):
        return (
            False,
            f"Cloud metadata endpoint '{safe_url}' is blocked across all scopes.",
            None,
        )

    if scope == "local" and not allow_non_loopback and not _is_loopback_host(host):
        return (
            False,
            f"Local LLM endpoint must use a loopback host (127.0.0.1/localhost/::1); blocked '{host}'.",
            None,
        )

    try:
        addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"Failed to resolve LLM endpoint host '{host}': {exc}", None

    resolved_ips: list[str] = []
    seen_ips: set[str] = set()
    for entry in addrinfo:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).strip()
        if raw_ip and raw_ip not in seen_ips:
            seen_ips.add(raw_ip)
            resolved_ips.append(raw_ip)

    if not resolved_ips:
        return False, f"LLM endpoint host '{host}' resolved to no IP addresses.", None

    for raw_ip in resolved_ips:
        parsed_ip = _parse_ip(raw_ip)
        if parsed_ip is None:
            return False, f"Invalid resolved IP '{raw_ip}' for LLM endpoint host '{host}'.", None
        if _is_metadata_ip(parsed_ip):
            return (
                False,
                f"LLM endpoint '{safe_url}' resolved to blocked cloud metadata IP '{raw_ip}'.",
                None,
            )
        if parsed_ip.is_unspecified or parsed_ip.is_multicast:
            return False, f"LLM endpoint '{host}' resolved to disallowed IP '{raw_ip}'.", None
        if scope == "local" and not allow_non_loopback and not _is_loopback_ip(parsed_ip):
            return (
                False,
                f"Local LLM endpoint '{host}' resolved to non-loopback IP '{raw_ip}'.",
                None,
            )
        if (
            scope == "lan"
            and parsed.scheme == "http"
            and not allow_remote_http
            and not _is_private_lan_ip(parsed_ip)
        ):
            return (
                False,
                f"LAN LLM endpoint '{safe_url}' blocked: host '{host}' resolved to public IP '{raw_ip}' "
                "(use https:// or set llm.allow_remote_http=true).",
                None,
            )

    return True, None, resolved_ips[0]


def get_lan_bearer_token(cfg: dict[str, Any]) -> str | None:
    """Read optional Bearer token for lan_lmstudio_url from an allowlisted env var."""
    llm_cfg = cfg.get("llm") if isinstance(cfg, dict) and isinstance(cfg.get("llm"), dict) else {}
    env_name = str(llm_cfg.get("lan_api_key_env", "LAN_LLM_API_KEY")).strip()
    if not env_name:
        return None
    if not _is_allowed_token_env_name(env_name):
        print(
            f"[llm] Refusing disallowed llm.lan_api_key_env '{env_name}'; "
            "use LAN_LLM_API_KEY or a non-cloud *_API_KEY / *_TOKEN / *_AUTH_TOKEN variable.",
            file=sys.stderr,
        )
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
    pinned_ip: str | None = None,
    allow_unpinned_proxy: bool = False,
) -> dict[str, Any]:
    """Perform a bounded, no-redirect, no-proxy JSON request using Python stdlib urllib."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid HTTP URL: {_scrub_url_userinfo(url)}")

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
    if pinned_ip is not None:
        open_fn = _build_pinned_opener(
            pinned_ip,
            allow_unpinned_proxy=allow_unpinned_proxy,
        ).open
    elif _is_private_lan_host(parsed.hostname):
        open_fn = _DIRECT_OPENER.open
    else:
        open_fn = _REMOTE_OPENER.open

    with open_fn(req, timeout=safe_timeout) as resp:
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


def _is_tcp_open(base_url: str, timeout: float, *, pinned_ip: str | None = None) -> bool:
    """Fast TCP pre-check using pinned IP when provided so closed ports fail fast."""
    if not base_url or not base_url.strip():
        return False
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname
    dial_host = pinned_ip if pinned_ip is not None else host
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    parsed_dial = _parse_ip(dial_host)
    is_loop = (parsed_dial is not None and _is_loopback_ip(parsed_dial)) or _is_loopback_host(host)
    if is_loop:
        local_timeout = max(0.02, min(float(timeout), 0.08))
    else:
        local_timeout = max(0.05, float(timeout))
    try:
        with socket.create_connection((dial_host, port), timeout=local_timeout):
            return True
    except OSError:
        return False


def _probe_lmstudio_pinned(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
    allow_remote_http: bool = False,
    allow_plaintext_lan_auth: bool = False,
    bearer_token: str | None = None,
) -> tuple[str, str] | None:
    """Resolve once, validate policy, probe `/models`, and return (model_id, pinned_ip)."""
    clean_base = base_url.strip().rstrip("/")
    if not clean_base:
        return None
    safe_base = _scrub_url_userinfo(clean_base)
    scope = "lan" if allow_non_loopback else "local"
    ok, reason, pinned_ip = resolve_and_validate_llm_endpoint(
        clean_base,
        scope=scope,
        allow_remote_http=allow_remote_http,
        allow_non_loopback=allow_non_loopback,
    )
    if not ok or pinned_ip is None:
        print(f"[llm] {reason}", file=sys.stderr)
        return None
    if not _is_tcp_open(clean_base, timeout, pinned_ip=pinned_ip):
        return None
    effective_token = bearer_token
    if effective_token and not _can_send_bearer_token(
        clean_base,
        allow_plaintext_lan_auth=allow_plaintext_lan_auth,
        pinned_ip=pinned_ip,
    ):
        print(
            f"[llm] Withholding Bearer token over plaintext HTTP to '{safe_base}' "
            "(use https:// or set llm.allow_plaintext_lan_auth=true).",
            file=sys.stderr,
        )
        effective_token = None
    try:
        if effective_token:
            resp = _http_json(
                f"{clean_base}/models",
                timeout=timeout,
                bearer_token=effective_token,
                pinned_ip=pinned_ip,
            )
        else:
            resp = _http_json(
                f"{clean_base}/models",
                timeout=timeout,
                pinned_ip=pinned_ip,
            )
    except urllib.error.HTTPError as exc:
        if exc.code in _REDIRECT_STATUS_CODES:
            print(f"[llm] Blocked HTTP redirect ({exc.code}) probing '{safe_base}'.", file=sys.stderr)
        exc.close()
        return None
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
    model_id = _pick_preferred_model(model_ids, preferred_model)
    if not model_id:
        return None
    return model_id, pinned_ip


def probe_lmstudio(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
    allow_remote_http: bool = False,
    allow_plaintext_lan_auth: bool = False,
    bearer_token: str | None = None,
) -> str | None:
    """Return selected model id if an LM Studio OpenAI-compatible server is reachable."""
    res = _probe_lmstudio_pinned(
        base_url,
        preferred_model,
        timeout=timeout,
        allow_non_loopback=allow_non_loopback,
        allow_remote_http=allow_remote_http,
        allow_plaintext_lan_auth=allow_plaintext_lan_auth,
        bearer_token=bearer_token,
    )
    return res[0] if res is not None else None


def probe_lan_lmstudio(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_remote_http: bool = False,
    allow_plaintext_lan_auth: bool = False,
    bearer_token: str | None = None,
) -> str | None:
    """Probe a LAN/remote OpenAI-compatible LM Studio endpoint under LAN egress policy."""
    return probe_lmstudio(
        base_url,
        preferred_model,
        timeout=timeout,
        allow_non_loopback=True,
        allow_remote_http=allow_remote_http,
        allow_plaintext_lan_auth=allow_plaintext_lan_auth,
        bearer_token=bearer_token,
    )


def _probe_ollama_pinned(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
) -> tuple[str, str] | None:
    """Resolve once, validate policy, probe `/api/tags`, and return (model_name, pinned_ip)."""
    clean_base = base_url.strip().rstrip("/")
    if not clean_base:
        return None
    safe_base = _scrub_url_userinfo(clean_base)
    ok, reason, pinned_ip = resolve_and_validate_llm_endpoint(
        clean_base,
        scope="local",
        allow_non_loopback=allow_non_loopback,
    )
    if not ok or pinned_ip is None:
        print(f"[llm] {reason}", file=sys.stderr)
        return None
    if not _is_tcp_open(clean_base, timeout, pinned_ip=pinned_ip):
        return None
    try:
        resp = _http_json(
            f"{clean_base}/api/tags",
            timeout=timeout,
            pinned_ip=pinned_ip,
        )
    except urllib.error.HTTPError as exc:
        if exc.code in _REDIRECT_STATUS_CODES:
            print(f"[llm] Blocked HTTP redirect ({exc.code}) probing '{safe_base}'.", file=sys.stderr)
        exc.close()
        return None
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
    model_name = _pick_preferred_model(names, preferred_model)
    if not model_name:
        return None
    return model_name, pinned_ip


def probe_ollama(
    base_url: str,
    preferred_model: str,
    timeout: float = 0.45,
    *,
    allow_non_loopback: bool = False,
) -> str | None:
    """Return selected Ollama model name if an Ollama daemon is reachable."""
    res = _probe_ollama_pinned(
        base_url,
        preferred_model,
        timeout=timeout,
        allow_non_loopback=allow_non_loopback,
    )
    return res[0] if res is not None else None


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
    allow_plaintext_lan_auth: bool = False,
    bearer_token: str | None = None,
) -> tuple[str, str] | None:
    """Probe and execute a chat completion against an OpenAI-compatible server using one pinned IP."""
    clean_base = base_url.strip().rstrip("/")
    safe_base = _scrub_url_userinfo(clean_base)
    probed = _probe_lmstudio_pinned(
        clean_base,
        preferred_model,
        timeout=probe_timeout,
        allow_non_loopback=allow_non_loopback,
        allow_remote_http=allow_remote_http,
        allow_plaintext_lan_auth=allow_plaintext_lan_auth,
        bearer_token=bearer_token,
    )
    if not probed:
        return None
    model_id, pinned_ip = probed
    effective_token = bearer_token
    if effective_token and not _can_send_bearer_token(
        clean_base,
        allow_plaintext_lan_auth=allow_plaintext_lan_auth,
        pinned_ip=pinned_ip,
    ):
        effective_token = None
    try:
        payload = {
            "model": model_id,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if effective_token:
            resp = _http_json(
                f"{clean_base}/chat/completions",
                payload=payload,
                timeout=inf_timeout,
                bearer_token=effective_token,
                pinned_ip=pinned_ip,
            )
        else:
            resp = _http_json(
                f"{clean_base}/chat/completions",
                payload=payload,
                timeout=inf_timeout,
                pinned_ip=pinned_ip,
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
    except urllib.error.HTTPError as exc:
        if exc.code in _REDIRECT_STATUS_CODES:
            print(f"[llm] Blocked HTTP redirect ({exc.code}) calling '{safe_base}'.", file=sys.stderr)
        exc.close()
        return None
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
    """Probe and execute a chat completion against a local Ollama server using one pinned IP."""
    clean_base = base_url.strip().rstrip("/")
    safe_base = _scrub_url_userinfo(clean_base)
    probed = _probe_ollama_pinned(clean_base, preferred_model, timeout=probe_timeout)
    if not probed:
        return None
    model_name, pinned_ip = probed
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
            pinned_ip=pinned_ip,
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
    except urllib.error.HTTPError as exc:
        if exc.code in _REDIRECT_STATUS_CODES:
            print(f"[llm] Blocked HTTP redirect ({exc.code}) calling '{safe_base}'.", file=sys.stderr)
        exc.close()
        return None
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
    allow_plaintext_lan_auth = bool(llm_cfg.get("allow_plaintext_lan_auth", False))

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
            allow_plaintext_lan_auth=allow_plaintext_lan_auth,
            bearer_token=lan_token,
        )
        if res is not None:
            return res[0], "lmstudio-lan", res[1]

    return None
