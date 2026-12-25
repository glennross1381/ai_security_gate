"""ReDoS-safe secret, DSN, financial/SSN PII, and opt-in path/IP redaction."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Callable

from .normalization import _sub_counted

# Linear-time PEM private key detector (bounded body, never scans past nested BEGIN/END).
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[^-]|-(?!----(?:BEGIN|END) )){0,16384}"
    r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
)
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,256}\b")
_STRIPE_KEY_RE = re.compile(
    r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b|\bwhsec_[A-Za-z0-9]{24,128}\b"
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,256}\b|\bgithub_pat_[A-Za-z0-9_]{20,256}\b"
)
_GITLAB_TOKEN_RE = re.compile(r"\bglpat-[A-Za-z0-9_-]{20,128}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
_GCP_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b|\bAQ\.[0-9A-Za-z_-]{30,128}\b")
_SLACK_TOKEN_RE = re.compile(
    r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b|"
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
)
_HF_TOKEN_RE = re.compile(r"\bhf_[A-Za-z0-9]{20,128}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\b")
_BEARER_RE = re.compile(
    r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,2048}"
)
_DSN_CRED_RE = re.compile(
    r"(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|"
    r"mssql|ftp|sftp|smtp|smtps|https?)://[^:\s/@]{1,128}:)([^@\s/]{1,256})(@)"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|"
    r"refresh_token|session_token|private_key|db_password|password|passwd|"
    r"aws_secret_access_key|webhook_secret|signing_secret)\b['\"]?\s*[:=]\s*['\"]?)"
    r"([^\s'\"`<>]{8,256})(['\"]?)"
)

# ReDoS-safe bounded financial, SSN, email, and phone matchers.
_CC_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])(?<!\d\.)"
    r"(?:\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?"
    r"|\d{4}[ -]\d{6}[ -]\d{4,5}"
    r"|\d{4}[ -]\d{3}[ -]\d{3}[ -]\d{3}"
    r"|\d{13,19})"
    r"(?![A-Za-z0-9_/-]|\.\d)"
)
_SSN_LABELED_RE = re.compile(
    r"(?i)(\b(?:ssn|social[ \t]+security(?:[ \t]+(?:number|num|no\.?))?)"
    r"(?:[ \t]+is)?(?:[ \t]*[:=#][ \t]*|[ \t]+))"
    r"(\d{3})[ -]?(\d{2})[ -]?(\d{4})(?![A-Za-z0-9_-])"
)
_SSN_RE = re.compile(r"(?<![A-Za-z0-9_-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9_-])")
_ROUTING_LABEL_RE = re.compile(
    r"(?i)(\b(?:routing(?:[ \t_-]+(?:number|num|no\.?))?"
    r"|aba(?:[ \t_-]+(?:number|num|no\.?))?"
    r"|rtn(?:[ \t_-]+(?:number|num|no\.?))?)"
    r"(?:[ \t]+is)?(?:[ \t]*[:=#][ \t]*|[ \t]+))"
    r"(\d(?:[ -]?\d){8})(?![A-Za-z0-9_:/-]|\.\d)"
)
_ABA_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])(?<!\d\.)(\d{9})(?![A-Za-z0-9_/-]|\.\d)"
)
_BANK_ACCOUNT_RE = re.compile(
    r"(?i)(\b(?:"
    r"(?:bank|checking|savings)[ \t]+(?:account|acct)(?:[ \t]+(?:number|num|no\.?))?(?:[ \t]+is)?(?:[ \t]*[:=#][ \t]*|[ \t]+)"
    r"|(?:account|acct)[ \t]+(?:number|num|no\.?)(?:[ \t]+is)?(?:[ \t]*[:=#][ \t]*|[ \t]+)"
    r"|(?:account|acct)[ \t]*#(?:[ \t]*[:=]?[ \t]*)"
    r"|(?:account|acct|checking|savings)[ \t]*[:=][ \t]*"
    r"))"
    r"(\d(?:[ -]?\d){3,16})(?![A-Za-z0-9_:/-]|\.\d)"
)
_DATE_VALUE_RE = re.compile(
    r"^(?:(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])-(?:19|20)\d{2})$"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b"
)
_PHONE_RE = re.compile(
    r"(?<![\d.])(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)

_WIN_USER_PATH_RE = re.compile(r"(?i)\b([A-Z]:\\Users\\)([^\\/:*?\"<>|\r\n\s]+)")
_POSIX_USER_PATH_RE = re.compile(r"(\/(?:Users|home)\/)([^/\s'\"`]+)")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_PLACEHOLDER_SECRET_VALUES = frozenset(
    {
        "changeme",
        "example",
        "placeholder",
        "none",
        "null",
        "true",
        "false",
        "undefined",
        "redacted",
    }
)
_CODE_EXPR_VALUE_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"(?:os|sys|self|cls|cfg|config|settings|args|env|process\.env|request|params)\.[A-Za-z0-9_.()\[\]]+|"
    r"(?:Optional|Union|Callable|Sequence|Mapping|Literal|Annotated|dict|list|tuple|set)\[[^\]]+\]|"
    r"[A-Za-z_][A-Za-z0-9_.]*\([^)]*\)?)$"
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"((?<![A-Za-z0-9_.-])['\"]?([A-Za-z][A-Za-z0-9_.-]{1,63})['\"]?[ \t]*[:=][ \t]*['\"]?)"
    r"([^\s'\"`<>]{20,512})(['\"]?)"
)
_SECRET_KEY_TOKENS = (
    "secret",
    "token",
    "api_key",
    "apikey",
    "passwd",
    "password",
    "pwd",
    "credential",
    "auth_key",
    "signing_key",
    "private_key",
    "access_key",
    "client_key",
    "session_key",
    "webhook_key",
    "encryption_key",
    "master_key",
    "vendor_key",
    "custom_key",
    "service_auth",
    "bearer",
    "sig_key",
)
_NON_SECRET_KEY_TOKENS = frozenset(
    {
        "uuid",
        "guid",
        "trace_id",
        "request_id",
        "commit_sha",
        "sha",
        "sha1",
        "sha256",
        "sha512",
        "md5",
        "checksum",
        "digest",
        "etag",
        "hash",
        "model_id",
        "doc_id",
        "session_id",
        "user_id",
    }
)
_ENTROPY_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "dummy",
    "your_",
    "xxxx",
    "0000",
)
_UUID_VALUE_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_URL_VALUE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_ABS_OR_PREFIX_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|\.{0,2}/|~/)")
_REL_PATH_VALUE_RE = re.compile(r"^(?:[a-z0-9_.-]+/){2,}[a-z0-9_.-]+$")


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character using pure stdlib."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_secret_like_key_name(raw_key: str) -> bool:
    """Return True only for secret-like assignment key names, excluding IDs/hashes/digests."""
    norm = re.sub(r"[-.]", "_", raw_key.strip().lower()).strip("_")
    if not norm:
        return False
    if norm in _NON_SECRET_KEY_TOKENS or norm.endswith("_id"):
        return False
    segments = [seg for seg in norm.split("_") if seg]
    if any(seg in _NON_SECRET_KEY_TOKENS for seg in segments):
        return False
    for bad in ("trace_id", "request_id", "commit_sha", "model_id", "doc_id", "session_id", "user_id"):
        if bad in norm:
            return False
    for token in _SECRET_KEY_TOKENS:
        if "_" in token:
            if token in norm:
                return True
        elif token in segments:
            return True
    return False


def _replace_high_entropy_secret(match: re.Match[str]) -> str:
    prefix, raw_key, value, suffix = match.group(1), match.group(2), match.group(3), match.group(4)
    if not _is_secret_like_key_name(raw_key):
        return match.group(0)
    core_val = value if suffix else value.rstrip(".,;)")
    trailing = "" if suffix else value[len(core_val) :]
    if not (20 <= len(core_val) <= 512):
        return match.group(0)
    if any(ch.isspace() for ch in core_val) or "[REDACTED:" in core_val:
        return match.group(0)
    lowered = core_val.lower()
    if lowered in _PLACEHOLDER_SECRET_VALUES:
        return match.group(0)
    if any(marker in lowered for marker in _ENTROPY_PLACEHOLDER_MARKERS):
        return match.group(0)
    if set(lowered) <= {"x", "*", "0", "-", "_"}:
        return match.group(0)
    if _UUID_VALUE_RE.match(core_val) or _URL_VALUE_RE.match(core_val):
        return match.group(0)
    if _ABS_OR_PREFIX_PATH_RE.match(core_val) or _REL_PATH_VALUE_RE.match(core_val):
        return match.group(0)
    is_quoted = prefix.endswith(("'", '"')) and bool(suffix)
    if not is_quoted and _CODE_EXPR_VALUE_RE.match(core_val):
        return match.group(0)
    char_classes = sum(
        (
            any("a" <= ch <= "z" for ch in core_val),
            any("A" <= ch <= "Z" for ch in core_val),
            any("0" <= ch <= "9" for ch in core_val),
            any(not ch.isalnum() for ch in core_val),
        )
    )
    entropy = _shannon_entropy(core_val)
    if not (entropy >= 3.8 or (char_classes >= 3 and entropy >= 3.5)):
        return match.group(0)
    return f"{prefix}[REDACTED:HIGH_ENTROPY_SECRET]{trailing}{suffix}"


def _replace_dsn_credential(match: re.Match[str]) -> str:
    prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
    if secret.startswith("[REDACTED:"):
        return match.group(0)
    return f"{prefix}[REDACTED:DSN_PASSWORD]{suffix}"


def _replace_secret_assignment(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    core_val = value if suffix else value.rstrip(".,;)")
    trailing = "" if suffix else value[len(core_val) :]
    lowered = core_val.lower()
    if len(core_val) < 8 or core_val.startswith("[REDACTED:") or lowered in _PLACEHOLDER_SECRET_VALUES:
        return match.group(0)
    if set(lowered) <= {"x", "*"}:
        return match.group(0)
    is_quoted = prefix.endswith(("'", '"')) and bool(suffix)
    if not is_quoted and _CODE_EXPR_VALUE_RE.match(core_val):
        return match.group(0)
    return f"{prefix}[REDACTED:SECRET]{trailing}{suffix}"


def _replace_non_loopback_ip(match: re.Match[str]) -> str:
    ip = match.group(0)
    if ip in ("127.0.0.1", "0.0.0.0"):
        return ip
    return "[REDACTED:IP]"


def _is_valid_luhn(digits: str) -> bool:
    """Validate a 13-19 digit sequence using the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _is_valid_aba_routing(digits: str) -> bool:
    """Validate a 9-digit US ABA routing number by Fed prefix and mod-10 checksum."""
    if len(digits) != 9 or not digits.isdigit() or digits == "000000000":
        return False
    prefix = int(digits[:2])
    if not (
        0 <= prefix <= 12
        or 21 <= prefix <= 32
        or 61 <= prefix <= 72
        or prefix == 80
    ):
        return False
    d = [ord(ch) - 48 for ch in digits]
    checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return checksum % 10 == 0


def _replace_credit_card(match: re.Match[str]) -> str:
    raw = match.group(0)
    seps = {ch for ch in raw if ch in " -"}
    if len(seps) > 1:
        return raw
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not _is_valid_luhn(digits):
        return raw
    return "[REDACTED:CREDIT_CARD]"


def _replace_labeled_ssn(match: re.Match[str]) -> str:
    prefix, area, group, serial = match.group(1), match.group(2), match.group(3), match.group(4)
    area_i = int(area)
    if area_i == 0 or area_i == 666 or area_i >= 900:
        return match.group(0)
    if group == "00" or serial == "0000":
        return match.group(0)
    return f"{prefix}[REDACTED:SSN]"


def _replace_ssn(match: re.Match[str]) -> str:
    area, group, serial = match.group(1), match.group(2), match.group(3)
    area_i = int(area)
    if area_i == 0 or area_i == 666 or area_i >= 900:
        return match.group(0)
    if group == "00" or serial == "0000":
        return match.group(0)
    return "[REDACTED:SSN]"


def _replace_labeled_routing(match: re.Match[str]) -> str:
    prefix, raw = match.group(1), match.group(2)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) != 9:
        return match.group(0)
    return f"{prefix}[REDACTED:ROUTING_NUMBER]"


def _replace_standalone_routing(match: re.Match[str]) -> str:
    raw = match.group(1)
    if not _is_valid_aba_routing(raw):
        return raw
    return "[REDACTED:ROUTING_NUMBER]"


def _replace_bank_account(match: re.Match[str]) -> str:
    prefix, raw = match.group(1), match.group(2)
    if _DATE_VALUE_RE.match(raw):
        return match.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not (4 <= len(digits) <= 17):
        return match.group(0)
    return f"{prefix}[REDACTED:BANK_ACCOUNT]"


_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    ("private_key", _PEM_KEY_RE, "[REDACTED:PRIVATE_KEY]"),
    ("api_key", _OPENAI_KEY_RE, "[REDACTED:API_KEY]"),
    ("stripe_key", _STRIPE_KEY_RE, "[REDACTED:STRIPE_KEY]"),
    ("github_token", _GITHUB_TOKEN_RE, "[REDACTED:GITHUB_TOKEN]"),
    ("gitlab_token", _GITLAB_TOKEN_RE, "[REDACTED:GITLAB_TOKEN]"),
    ("aws_key", _AWS_KEY_RE, "[REDACTED:AWS_KEY]"),
    ("gcp_key", _GCP_KEY_RE, "[REDACTED:GCP_KEY]"),
    ("slack_token", _SLACK_TOKEN_RE, "[REDACTED:SLACK_TOKEN]"),
    ("hf_token", _HF_TOKEN_RE, "[REDACTED:HF_TOKEN]"),
    ("jwt", _JWT_RE, "[REDACTED:JWT]"),
    ("bearer_token", _BEARER_RE, r"\1[REDACTED:BEARER_TOKEN]"),
    ("dsn_credential", _DSN_CRED_RE, _replace_dsn_credential),
    ("secret_assignment", _SECRET_ASSIGN_RE, _replace_secret_assignment),
    ("high_entropy_secret", _HIGH_ENTROPY_ASSIGN_RE, _replace_high_entropy_secret),
)

_PII_RULES: tuple[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    ("credit_card", _CC_RE, _replace_credit_card),
    ("ssn", _SSN_LABELED_RE, _replace_labeled_ssn),
    ("ssn", _SSN_RE, _replace_ssn),
    ("routing_number", _ROUTING_LABEL_RE, _replace_labeled_routing),
    ("bank_account", _BANK_ACCOUNT_RE, _replace_bank_account),
    ("email", _EMAIL_RE, "[REDACTED:EMAIL]"),
    ("routing_number", _ABA_STANDALONE_RE, _replace_standalone_routing),
    ("phone", _PHONE_RE, "[REDACTED:PHONE]"),
)


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Scrub API keys, tokens, JWTs, DSN passwords, and private keys from text."""
    counts: dict[str, int] = {}
    out = text
    for label, pattern, replacement in _SECRET_RULES:
        out, n = _sub_counted(out, pattern, replacement)
        if n:
            counts[label] = counts.get(label, 0) + n
    return out, counts


def redact_pii_text(text: str) -> tuple[str, dict[str, int]]:
    """Scrub credit cards, SSNs, bank routing/account numbers, emails, and phones from text."""
    counts: dict[str, int] = {}
    out = text
    for label, pattern, replacement in _PII_RULES:
        out, n = _sub_counted(out, pattern, replacement)
        if n:
            counts[label] = counts.get(label, 0) + n
    return out, counts


def redact_paths_and_ips(text: str) -> tuple[str, dict[str, int]]:
    """Scrub Windows/POSIX user home paths and non-loopback IPv4 literals."""
    counts: dict[str, int] = {}
    out, win_n = _sub_counted(text, _WIN_USER_PATH_RE, r"\1[REDACTED_USER]")
    if win_n:
        counts["user_path"] = counts.get("user_path", 0) + win_n
    out, posix_n = _sub_counted(out, _POSIX_USER_PATH_RE, r"\1[REDACTED_USER]")
    if posix_n:
        counts["user_path"] = counts.get("user_path", 0) + posix_n
    out, ip_n = _sub_counted(out, _IPV4_RE, _replace_non_loopback_ip)
    if ip_n:
        counts["ip_address"] = counts.get("ip_address", 0) + ip_n
    return out, counts
