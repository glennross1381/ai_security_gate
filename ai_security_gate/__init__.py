"""Standalone 3-tier AI security gate for input sanitization, triage, and output verification."""

from .audit import record_security_event, resolve_audit_log_path
from .config import DEFAULT_CONFIG, inspect_config_sources, load_config
from .llm_backend import (
    get_lan_bearer_token,
    normalize_backend,
    probe_lan_lmstudio,
    probe_lmstudio,
    probe_ollama,
    request_chat_completion,
    validate_llm_endpoint,
)
from .tier1_regex import (
    SecurityGateError,
    Tier1Result,
    inspect_html_hidden_text,
    neutralize_structural_tags,
    normalize_for_security_scan,
    redact_pii_text,
    redact_secrets,
    sanitize_untrusted_text,
)
from .tier2_local_llm import TriageResult, triage_untrusted_data
from .tier3_verifier import VerificationResult, VerifierFinding, verify_model_output

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "DEFAULT_CONFIG",
    "SecurityGateError",
    "Tier1Result",
    "TriageResult",
    "VerificationResult",
    "VerifierFinding",
    "get_lan_bearer_token",
    "inspect_config_sources",
    "inspect_html_hidden_text",
    "load_config",
    "neutralize_structural_tags",
    "normalize_backend",
    "normalize_for_security_scan",
    "probe_lan_lmstudio",
    "probe_lmstudio",
    "probe_ollama",
    "record_security_event",
    "redact_pii_text",
    "redact_secrets",
    "request_chat_completion",
    "resolve_audit_log_path",
    "sanitize_untrusted_text",
    "triage_untrusted_data",
    "validate_llm_endpoint",
    "verify_model_output",
]
