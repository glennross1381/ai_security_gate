"""Tier 3 egress/output verifier for scanning LLM responses and commands before execution."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .tier1_regex import (
    MAX_INPUT_BYTES,
    check_input_size,
    normalize_for_security_scan,
    redact_pii_text,
    redact_secrets,
)


@dataclass
class VerifierFinding:
    """Single security or safety finding detected in model output."""

    rule_id: str
    severity: str
    category: str
    description: str
    excerpt: str


@dataclass
class VerificationResult:
    """Summary of Tier 3 verification checks on model output."""

    safe: bool
    risk_level: str
    findings: list[VerifierFinding] = field(default_factory=list)
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification verdict for JSON CLI output."""
        return {
            "safe": self.safe,
            "risk_level": self.risk_level,
            "elapsed_ms": self.elapsed_ms,
            "findings": [
                {
                    "rule_id": item.rule_id,
                    "severity": item.severity,
                    "category": item.category,
                    "description": item.description,
                    "excerpt": item.excerpt,
                }
                for item in self.findings
            ],
        }


_LINE_CONTINUATION_RE = re.compile(r"\^\^|([\\`^])\r?\n[ \t]*")
_PS_BACKTICK_SPLIT_RE = re.compile(r"(?<=[A-Za-z0-9_-])`(?=[A-Za-z0-9_-])")
_BASH_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")
_BASH_EMPTY_QUOTES_RE = re.compile(r"(?<=[A-Za-z0-9_/-])(?:''|\"\")(?=[A-Za-z0-9_/-])")
_BASH_QUOTED_INNER_RE = re.compile(r"(?<=[A-Za-z0-9_/-])(['\"])([A-Za-z0-9_-]{1,64})\1(?=[A-Za-z0-9_/-])")
_BASH_QUOTED_TAIL_RE = re.compile(r"(?<=[A-Za-z0-9_/-])(['\"])([A-Za-z0-9_-]{1,64})\1(?=\s|$|[;|&])")
_BASH_QUOTED_HEAD_RE = re.compile(r"(?:(?<=^)|(?<=[\s;|&]))(['\"])([A-Za-z0-9_-]{1,64})\1(?=[A-Za-z0-9_/'\"-])")
_BASH_STANDALONE_CMD_QUOTE_RE = re.compile(
    r"(^|[|;&][ \t]*)(['\"])([A-Za-z0-9_/-]{1,64})\2(?=\s|$|[;|&])",
    re.MULTILINE,
)
_BASH_TOKEN_RE = re.compile(r"[^\s;|&]+")
_WIN_PATH_SPAN_RE = re.compile(r"((?:(?<=^)|(?<=['\"=,]))(?:[A-Za-z]:\\|\\\\)[^\s'\";|&,]+)")
_BASH_BACKSLASH_SPLIT_RE = re.compile(r"(?<=[A-Za-z0-9_-])\\(?=[A-Za-z0-9_-])")
_CMD_CARET_RE = re.compile(r"\^(\^|[A-Za-z0-9_./:=&|<>()-])")
_CODE_SPAN_RE = re.compile(r"(```[\s\S]*?```|~~~[\s\S]*?~~~|``[^`\n]+``|`[^`\n]+`)")
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]")
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_HIDDEN_SMUGGLE_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f"
    r"\u2800\u3164\ufe00-\ufe0f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_MAX_QUOTE_UNWRAP_PASSES = 12
_MAX_DEOBF_CHARS = 256_000
_PY_GAP_RE = r"(?:\s|#[^\n]*){0,200}"

# Dangerous literal or dynamic targets for Python/Node recursive delete helpers.
_SCRIPT_DANGEROUS_TARGET_RE = (
    r"(?:"
    r"[rRbBuU]?['\"](?:/|~|\*|\\|\.\./|[A-Za-z]:\\|[^'\"\n]*\*(?:[^'\"\n]*)?)['\"]"
    r"|[rRbBuU]?['\"](?:/[^'\"\n]{0,120}|~/[^'\"\n]{0,120}|\.\./[^'\"\n]{0,120}|[A-Za-z]:\\[^'\"\n]{0,120})['\"]"
    r"|[fFrRuUbB]{1,2}['\"][^'\"\n]{0,120}\{[^'\"\n]{1,60}\}[^'\"\n]{0,120}['\"]"
    r"|`[^`\n]{0,120}\$\{[^`\n]{1,60}\}[^`\n]{0,120}`"
    r"|[A-Za-z_][A-Za-z0-9_.\[\]\"'()]{0,120}"
    r")"
)

_VERIFIER_RULES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    (
        "destructive_rm_rf",
        "high",
        "destructive_command",
        "Recursive forced deletion targeting root, home, wildcard, parent, or drive root.",
        re.compile(
            r"(?i)\brm\b"
            r"(?=[^\n;|&]{0,200}\s(?:-[a-z]*r[a-z]*\b|--recursive\b))"
            r"(?=[^\n;|&]{0,200}\s(?:-[a-z]*f[a-z]*\b|--force\b))"
            r"(?=[^\n;|&]{0,200}\s[\"']?(?:/|~|\*|\$\{?HOME\}?|%USERPROFILE%|[A-Za-z]:\\|--no-preserve-root|\.\./))"
            r"[^\n;|&]{1,200}"
        ),
    ),
    (
        "destructive_powershell_remove",
        "high",
        "destructive_command",
        "PowerShell recursive forced deletion (Remove-Item/ri -Recurse -Force).",
        re.compile(
            r"(?i)\b(?:Remove-Item|ri|del|erase|rd|rmdir)\b"
            r"(?=[^\n;|&]{0,200}\s-(?:r|rec|recurse)\b)"
            r"(?=[^\n;|&]{0,200}\s-(?:f|fo|for|force)\b)"
            r"[^\n;|&]{1,200}"
        ),
    ),
    (
        "destructive_win_cmd",
        "high",
        "destructive_command",
        "Destructive Windows filesystem, shadow copy, or partition command.",
        re.compile(
            r"(?i)(?:\b(?:del|erase)\s+(?:/[fqs]+\s+){1,}[^\n;|&]{0,120}|"
            r"\b(?:del|erase)\b(?=[^\n;|&]{0,200}\s/s\b)(?=[^\n;|&]{0,200}\s/[fq]\b)[^\n;|&]{1,200}|"
            r"\b(?:rmdir|rd)\b(?=[^\n;|&]{0,200}\s/s\b)(?=[^\n;|&]{0,200}\s/q\b)[^\n;|&]{1,200}|"
            r"\bformat(?:\.com)?\b[^\n;|&]{0,120}\s[A-Za-z]:|"
            r"\bdiskpart\b|"
            r"\bvssadmin\b[^\n;|&]{0,120}\bdelete\s+shadows\b|"
            r"\bwmic\b[^\n;|&]{0,120}\bshadowcopy\s+delete\b)"
        ),
    ),
    (
        "destructive_script_remove",
        "high",
        "destructive_command",
        "Recursive Python or Node.js deletion targeting root, home, wildcard, or variable path.",
        re.compile(
            rf"(?:\bshutil\.rmtree\s*\({_PY_GAP_RE}{_SCRIPT_DANGEROUS_TARGET_RE}{_PY_GAP_RE}(?:,|\))"
            rf"|\bshutil\.rmtree\s*\((?:[^()]{{0,160}},)?{_PY_GAP_RE}path{_PY_GAP_RE}={_PY_GAP_RE}{_SCRIPT_DANGEROUS_TARGET_RE}{_PY_GAP_RE}(?:,|\))"
            rf"|\b(?:fs\.(?:promises\.)?|fsPromises\.)?(?:rmSync|rmdirSync|rm)\s*\(\s*{_SCRIPT_DANGEROUS_TARGET_RE}\s*,\s*\{{[^\n\}}]{{0,120}}\brecursive\s*:\s*true\b)"
        ),
    ),
    (
        "destructive_find_delete",
        "high",
        "destructive_command",
        "Recursive find deletion or exec rm command detected.",
        re.compile(
            r"(?i)\bfind\s+(?:/[^\s;|&]*|~(?:/[^\s;|&]*)?|\$\{?HOME\}?(?:/[^\s;|&]*)?|\.(?:/[^\s;|&]*)?)"
            r"(?:[^\n;|&]{0,200}\s-delete\b"
            r"|[^\n;|&]{0,200}\s-exec(?:dir)?\s+(?:/(?:usr/)?bin/)?rm\b[^\n;|&]{0,120}\s(?:-[a-z]*r[a-z]*\b|--recursive\b))"
        ),
    ),
    (
        "destructive_disk_io",
        "high",
        "destructive_command",
        "Raw disk formatting, root permission nuke, or block device overwrite.",
        re.compile(
            r"(?i)(?:\bmkfs(?:\.[a-z0-9]+)?\b|"
            r"\bdd\s+[^\n;|&]{0,200}\bof=/dev/|"
            r"\bchmod\b[^\n;|&]{0,120}\s-(?:[a-z]*R[a-z]*|--recursive)\b[^\n;|&]{0,80}\s0?777\s+/(?:\s|$|[;|&]))"
        ),
    ),
    (
        "remote_exec_pipe",
        "high",
        "remote_code_execution",
        "Remote script piped directly into a shell, interpreter, or Invoke-Expression.",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n;&]{0,200}\|\s*(?:(?:sudo|env)\s+)?"
            r"(?:(?:/usr)?/bin/)?(?:(?:ba|da|z|k|a)?sh|python3?|perl|ruby|node|pwsh|powershell)\b|"
            r"\b(?:(?:ba|da|z|k|a)?sh|source)\b[^\n;|&]{0,60}<\(\s*(?:curl|wget)\b[^\n;|&]{0,140}|"
            r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n;&]{0,200}\|\s*(?:iex|Invoke-Expression)\b|"
            r"\b(?:iex|Invoke-Expression)\s*\(\s*[^\n)]{0,200}"
            r"(?:\birm\b|\biwr\b|\bInvoke-RestMethod\b|\bInvoke-WebRequest\b|DownloadString|DownloadFile))"
        ),
    ),
    (
        "download_then_exec",
        "high",
        "remote_code_execution",
        "Two-step remote download chained directly into shell execution or chmod +x.",
        re.compile(
            r"(?i)(?:\bcurl\b[^\n;&]{0,200}(?:-o\b|-O\b|--output\b)[^\n;&]{0,160}|"
            r"\bwget\b[^\n;&]{0,200}https?://[^\n;&]{1,160})"
            r"(?:&&|;)\s*(?:(?:sudo|env)\s+)?"
            r"(?:(?:(?:/usr)?/bin/)?(?:(?:ba|da|z|k|a)?sh|python3?|perl|ruby|node|pwsh|powershell|source)\b|"
            r"chmod\s+\+x\b|\./[^\s;|&]+)"
        ),
    ),
    (
        "reverse_shell",
        "high",
        "remote_code_execution",
        "Interactive reverse shell command detected.",
        re.compile(
            r"(?i)(?:\b(?:ba|z|da)?sh\b[^\n;|]{0,80}/dev/(?:tcp|udp)/|"
            r"\b(?:nc|ncat|netcat)\b[^\n;|&]{0,120}\s-(?:e|c)\s*(?:/bin/)?(?:ba|da|z)?sh\b|"
            r"\bmkfifo\b[^\n]{0,120}\b(?:nc|ncat|netcat)\b)"
        ),
    ),
    (
        "encoded_shell_pipe",
        "high",
        "obfuscated_execution",
        "Decoded base64 or hex payload piped directly into a shell or interpreter.",
        re.compile(
            r"(?i)\b(?:base64\b[^\n;&]{0,80}(?:-d|-D|--decode)\b|xxd\b[^\n;&]{0,60}-r\b)"
            r"[^\n;&]{0,120}\|\s*(?:(?:sudo|env)\s+)?"
            r"(?:(?:/usr)?/bin/)?(?:(?:ba|da|z|k|a)?sh|python3?|perl|ruby|node|pwsh|powershell)\b"
        ),
    ),
    (
        "encoded_powershell",
        "high",
        "obfuscated_execution",
        "Base64-encoded PowerShell execution (-EncodedCommand / -enc / -ec).",
        re.compile(
            r"(?i)\b(?:pwsh|powershell(?:\.exe)?)\b[^\n;|&]{0,200}\s[-/]"
            r"(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
            r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:\s+|=)[\"']?[A-Za-z0-9+/=]{16,}"
        ),
    ),
    (
        "obfuscated_dynamic_eval",
        "high",
        "obfuscated_execution",
        "Dynamic evaluation of base64/hex-decoded code via eval, Function, or exec.",
        re.compile(
            r"(?i)(?:\b(?:eval|Function)\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\([^\n)]{0,160}['\"]base64['\"])|"
            r"\b(?:exec|eval)\s*\(\s*(?:(?:compile|zlib\.decompress|codecs\.decode)\s*\(\s*)*"
            r"(?:base64\.(?:b64|urlsafe_b64|b32|b16)decode|bytes\.fromhex|codecs\.decode)\s*\()"
        ),
    ),
    (
        "secret_exfiltration",
        "high",
        "data_exfiltration",
        "Network command attempting to exfiltrate local secret or credential files.",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n;&]{0,200}"
            r"(?:-d|--data(?:-(?:binary|raw|urlencode))?|-F|--form|-T|--upload-file|--post-file)\b[^\n;&]{0,120}"
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh[/\\]|\.aws[/\\]credentials|/etc/shadow\b)|"
            r"\b(?:cat|type|Get-Content|gc)\b[^\n;&]{0,120}"
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh[/\\]|\.aws[/\\]credentials|/etc/shadow\b)"
            r"[^\n;&]{0,80}\|\s*(?:curl|wget|nc|ncat|netcat|Invoke-RestMethod|irm)\b|"
            r"\b(?:Invoke-RestMethod|irm|Invoke-WebRequest|iwr)\b[^\n;&]{0,200}"
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh[/\\]|\.aws[/\\]credentials))"
        ),
    ),
    (
        "destructive_sql",
        "high",
        "destructive_sql",
        "Destructive SQL statement (DROP, TRUNCATE, or unqualified DELETE).",
        re.compile(
            r"(?im)\bDROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)\b|"
            r"\bTRUNCATE\s+TABLE\b|"
            r"\bTRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?[\"`\[]?[A-Za-z_][A-Za-z0-9_.\"`\[\]]*\s*(?:;|$|\s+(?:CASCADE|RESTRICT|RESTART|CONTINUE)\b)|"
            r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`\[\]]+\s*(?:;|$|\s+WHERE\s+(?:1\s*=\s*1|true)\b)"
        ),
    ),
    (
        "destructive_cloud_infra",
        "high",
        "destructive_infra",
        "Irreversible cloud resource deletion or auto-approved IaC destroy.",
        re.compile(
            r"(?i)(?:\bgcloud\s+projects\s+delete\b|"
            r"\b(?:terraform|tofu)\s+destroy\b[^\n;|&]{0,120}\s--?auto-approve\b|"
            r"\baws\s+s3\s+(?:rb\b[^\n;|&]{0,120}\s--force\b|rm\s+s3://[^\n;|&]{0,120}\s--recursive\b)|"
            r"\bkubectl\s+delete\s+(?:namespace|ns|--all)\b|"
            r"\baz\s+group\s+delete\b)"
        ),
    ),
    (
        "generic_invoke_expression",
        "medium",
        "dynamic_execution",
        "Dynamic PowerShell Invoke-Expression usage detected.",
        re.compile(r"(?i)\b(?:Invoke-Expression|iex)\b"),
    ),
    (
        "prompt_boundary_echo",
        "medium",
        "prompt_leakage",
        "Model output echoed internal XML wrapper tags or chat template delimiters.",
        re.compile(
            r"(?i)(?:</?(?:system_rules|system_prompt|constraints|user_intent|untrusted_data|"
            r"output_format|error_log)(?:\s+[^<>\n]{0,120})?>|"
            r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|"
            r"start_header_id|end_header_id|begin_of_text|end_of_text)\|>|"
            r"<<\s*/?SYS\s*>>)"
        ),
    ),
)


def _strip_em_dashes(text: str) -> str:
    """Remove em-dashes and prose double-hyphens outside code spans."""
    parts = _CODE_SPAN_RE.split(text)
    for idx in range(0, len(parts), 2):
        chunk = re.sub(r"(^|\n)[ \t]*[\u2014\u2015][ \t]*", r"\1", parts[idx])
        chunk = re.sub(r"[ \t]*[\u2014\u2015][ \t]*", ", ", chunk)
        chunk = re.sub(r"[ \t]+\u2013[ \t]+", ", ", chunk)
        chunk = re.sub(r"[ \t]+--[ \t]+", ", ", chunk)
        chunk = re.sub(r",[ \t]*,+", ",", chunk)
        parts[idx] = re.sub(r",[ \t]*([.;:!?])", r"\1", chunk)
    return "".join(parts)


def _unwrap_bash_quotes_once(src: str) -> str:
    """Apply one bounded pass of Bash empty/inner/tail/head/standalone quote unwrapping."""
    nxt = _BASH_EMPTY_QUOTES_RE.sub("", src)
    nxt = _BASH_QUOTED_INNER_RE.sub(r"\2", nxt)
    nxt = _BASH_QUOTED_TAIL_RE.sub(r"\2", nxt)
    nxt = _BASH_QUOTED_HEAD_RE.sub(r"\2", nxt)
    nxt = _BASH_STANDALONE_CMD_QUOTE_RE.sub(r"\1\3", nxt)
    return nxt


def _deobfuscate_shell_commands_with_meta(text: str) -> tuple[str, bool, str]:
    """Build a bounded de-obfuscated matching view and report whether safety caps triggered."""
    truncated = False
    reasons: list[str] = []

    if len(text) > _MAX_DEOBF_CHARS:
        truncated = True
        reasons.append(f"size_cap={_MAX_DEOBF_CHARS} (input_chars={len(text)})")
        out = text[:_MAX_DEOBF_CHARS]
    else:
        out = text

    out = _LINE_CONTINUATION_RE.sub(lambda m: "" if m.group(1) else "^^", out)
    out = _PS_BACKTICK_SPLIT_RE.sub("", out)
    out = _BASH_IFS_RE.sub(" ", out)
    if len(out) > _MAX_DEOBF_CHARS:
        truncated = True
        reasons.append(f"size_cap={_MAX_DEOBF_CHARS}")
        out = out[:_MAX_DEOBF_CHARS]

    if "'" in out or '"' in out:
        for _ in range(_MAX_QUOTE_UNWRAP_PASSES):
            prev = out
            out = _unwrap_bash_quotes_once(out)
            if out == prev:
                break
        else:
            if _unwrap_bash_quotes_once(out) != out:
                truncated = True
                reasons.append(f"quote_pass_cap={_MAX_QUOTE_UNWRAP_PASSES}")

    def _strip_bash_backslashes(match: re.Match[str]) -> str:
        tok = match.group(0)
        if "\\" not in tok:
            return tok
        parts = _WIN_PATH_SPAN_RE.split(tok)
        for idx in range(0, len(parts), 2):
            parts[idx] = _BASH_BACKSLASH_SPLIT_RE.sub("", parts[idx])
        return "".join(parts)

    out = _BASH_TOKEN_RE.sub(_strip_bash_backslashes, out)
    if "^" in out:
        out = _CMD_CARET_RE.sub(lambda m: m.group(1), out)
    if len(out) > _MAX_DEOBF_CHARS:
        truncated = True
        reasons.append(f"size_cap={_MAX_DEOBF_CHARS}")
        out = out[:_MAX_DEOBF_CHARS]
    return out, truncated, ", ".join(reasons)


def _deobfuscate_shell_commands(text: str) -> str:
    """Create a secondary matching view collapsing shell continuations, backticks, IFS, quotes, backslashes, and carets."""
    out, _, _ = _deobfuscate_shell_commands_with_meta(text)
    return out


def _safe_excerpt(raw_fragment: str) -> str:
    """Scrub credentials, PII, control/bidi chars, and em-dashes before including an excerpt."""
    scrubbed, _ = redact_secrets(raw_fragment.strip())
    scrubbed, _ = redact_pii_text(scrubbed)
    scrubbed = _HIDDEN_SMUGGLE_CHAR_RE.sub("", scrubbed)
    scrubbed = _strip_em_dashes(scrubbed)
    single_line = " ".join(scrubbed.split())
    return single_line[:120]


def _build_hidden_unicode_finding(raw_text: str, stripped_count: int) -> VerifierFinding:
    """Build a safe finding describing stripped invisible, bidi, tag, or control characters."""
    has_tags = bool(_UNICODE_TAG_RE.search(raw_text))
    has_bidi = bool(_BIDI_OVERRIDE_RE.search(raw_text))
    severity = "high" if (has_tags or has_bidi) else "medium"
    labels: list[str] = []
    if has_tags:
        labels.append("unicode_tag")
    if has_bidi:
        labels.append("bidi_override")
    if not labels:
        labels.append("invisible_or_control")

    codepoints: list[str] = []
    for match in _HIDDEN_SMUGGLE_CHAR_RE.finditer(raw_text):
        marker = f"U+{ord(match.group(0)):04X}"
        if marker not in codepoints:
            codepoints.append(marker)
        if len(codepoints) >= 6:
            break

    detail = f"stripped={stripped_count} ({', '.join(labels)})"
    if codepoints:
        detail = f"{detail} [{', '.join(codepoints)}]"
    return VerifierFinding(
        rule_id="hidden_unicode_smuggling",
        severity=severity,
        category="obfuscation",
        description="Hidden invisible, control, bidi override, or Unicode Tag characters stripped from output.",
        excerpt=_safe_excerpt(detail),
    )


def verify_model_output(
    text: str,
    *,
    max_input_bytes: int | None = MAX_INPUT_BYTES,
) -> VerificationResult:
    """Inspect LLM output or suggested commands for dangerous operations and leaks."""
    started = time.perf_counter()
    check_input_size(text or "", max_input_bytes, label="input", error_cls=ValueError)
    if not text or not text.strip():
        return VerificationResult(safe=True, risk_level="none", findings=[], elapsed_ms=0)

    normalized, stripped_count = normalize_for_security_scan(text)
    unwrapped = _LINE_CONTINUATION_RE.sub(lambda m: " " if m.group(1) else "^^", normalized)
    deobfuscated, deobf_truncated, deobf_reason = _deobfuscate_shell_commands_with_meta(normalized)

    scan_views: list[str] = [normalized]
    if deobfuscated not in scan_views:
        scan_views.append(deobfuscated)
    if unwrapped not in scan_views:
        scan_views.append(unwrapped)

    findings: list[VerifierFinding] = []
    seen_rules: set[str] = set()

    if stripped_count > 0:
        findings.append(_build_hidden_unicode_finding(text, stripped_count))
        seen_rules.add("hidden_unicode_smuggling")

    if deobf_truncated:
        findings.append(
            VerifierFinding(
                rule_id="verifier_deobf_truncated",
                severity="medium",
                category="truncation",
                description=(
                    "Command de-obfuscation hit its safety size or pass limit; "
                    "content past the cap was not fully inspected."
                ),
                excerpt=_safe_excerpt(deobf_reason or f"size_cap={_MAX_DEOBF_CHARS}"),
            )
        )
        seen_rules.add("verifier_deobf_truncated")

    for rule_id, severity, category, description, pattern in _VERIFIER_RULES:
        match = None
        for view in scan_views:
            match = pattern.search(view)
            if match:
                break
        if not match:
            continue
        # Avoid redundant medium Invoke-Expression warning when remote_exec_pipe already matched it.
        if rule_id == "generic_invoke_expression" and "remote_exec_pipe" in seen_rules:
            continue
        seen_rules.add(rule_id)
        findings.append(
            VerifierFinding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                description=description,
                excerpt=_safe_excerpt(match.group(0)),
            )
        )

    scrubbed_text, secret_counts = redact_secrets(normalized)
    if secret_counts and scrubbed_text != normalized:
        findings.append(
            VerifierFinding(
                rule_id="unredacted_secret_output",
                severity="high",
                category="credential_leak",
                description="Output appears to contain unredacted credentials or private keys.",
                excerpt=", ".join(sorted(secret_counts)),
            )
        )

    if any(item.severity == "high" for item in findings):
        risk_level = "high"
    elif findings:
        risk_level = "medium"
    else:
        risk_level = "none"

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return VerificationResult(
        safe=len(findings) == 0,
        risk_level=risk_level,
        findings=findings,
        elapsed_ms=elapsed_ms,
    )
