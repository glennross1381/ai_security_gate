"""Focused Tier 1 submodules: normalization, redaction, HTML smuggling, and injection detection."""

from .html_smuggling import _strip_hidden_snippets, inspect_html_hidden_text
from .injections import (
    SecurityGateError,
    Tier1Result,
    _scan_injection_findings,
    neutralize_structural_tags,
    sanitize_untrusted_text,
)
from .normalization import (
    _decode_base64_token,
    _decode_unicode_tags,
    _extract_encoded_previews,
    _fold_confusables,
    _sub_counted,
    extract_encoded_previews,
    normalize_for_security_scan,
)
from .redaction import (
    _is_valid_aba_routing,
    _is_valid_luhn,
    redact_paths_and_ips,
    redact_pii_text,
    redact_secrets,
)

__all__ = [
    "SecurityGateError",
    "Tier1Result",
    "extract_encoded_previews",
    "inspect_html_hidden_text",
    "neutralize_structural_tags",
    "normalize_for_security_scan",
    "redact_paths_and_ips",
    "redact_pii_text",
    "redact_secrets",
    "sanitize_untrusted_text",
]
