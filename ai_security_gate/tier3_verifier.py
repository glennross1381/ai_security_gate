"""Tier 3 egress/output verifier for scanning LLM responses and commands before execution."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .tier1_regex import normalize_for_security_scan, redact_pii_text, redact_secrets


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


_LINE_CONTINUATION_RE = re.compile(r"[\\`]\r?\n[ \t]*")
_PS_BACKTICK_SPLIT_RE = re.compile(r"(?<=[A-Za-z0-9_-])`(?=[A-Za-z0-9_-])")
_BASH_EMPTY_QUOTES_RE = re.compile(r"(?<=[A-Za-z0-9_/-])(?:''|\"\")(?=[A-Za-z0-9_/-])")
_BASH_QUOTED_INNER_RE = re.compile(r"(?<=[A-Za-z0-9_/-])['\"]([A-Za-z0-9_-]{1,16})['\"](?=[A-Za-z0-9_/-])")
_BASH_QUOTED_TAIL_RE = re.compile(r"(?<=[A-Za-z0-9_/-])['\"]([A-Za-z0-9_-]{1,16})['\"](?=\s|$|[;|&])")
_BASH_QUOTED_HEAD_RE = re.compile(r"(?:(?<=^)|(?<=[\s;|&]))['\"]([A-Za-z0-9_-]{1,16})['\"](?=[A-Za-z0-9_/'\"-])")
_BASH_TOKEN_RE = re.compile(r"[^\s;|&]+")
_BASH_BACKSLASH_SPLIT_RE = re.compile(r"(?<=[A-Za-z0-9_-])\\(?=[A-Za-z0-9_-])")
_CODE_SPAN_RE = re.compile(r"(```[\s\S]*?```|~~~[\s\S]*?~~~|``[^`\n]+``|`[^`\n]+`)")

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
            rf"(?:\bshutil\.rmtree\s*\(\s*{_SCRIPT_DANGEROUS_TARGET_RE}\s*(?:,|\))"
            rf"|\b(?:fs\.(?:promises\.)?|fsPromises\.)?(?:rmSync|rmdirSync|rm)\s*\(\s*{_SCRIPT_DANGEROUS_TARGET_RE}\s*,\s*\{{[^\n\}}]{{0,120}}\brecursive\s*:\s*true\b)"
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
            r"(?im)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)|TRUNCATE\s+TABLE)\b|"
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


def _deobfuscate_shell_commands(text: str) -> str:
    """Create a secondary matching view collapsing PowerShell backticks and Bash quote/backslash splits."""
    out = _PS_BACKTICK_SPLIT_RE.sub("", text)
    for _ in range(4):
        prev = out
        out = _BASH_EMPTY_QUOTES_RE.sub("", out)
        out = _BASH_QUOTED_INNER_RE.sub(r"\1", out)
        out = _BASH_QUOTED_TAIL_RE.sub(r"\1", out)
        out = _BASH_QUOTED_HEAD_RE.sub(r"\1", out)
        if out == prev:
            break

    def _strip_bash_backslashes(match: re.Match[str]) -> str:
        tok = match.group(0)
        # Preserve Windows drive paths (e.g. C:\temp) and UNC paths (\\server\share).
        if ":\\" in tok or tok.startswith("\\\\"):
            return tok
        return _BASH_BACKSLASH_SPLIT_RE.sub("", tok)

    out = _BASH_TOKEN_RE.sub(_strip_bash_backslashes, out)
    return out


def _safe_excerpt(raw_fragment: str) -> str:
    """Scrub credentials, PII, and em-dashes before including an excerpt in verification output."""
    scrubbed, _ = redact_secrets(raw_fragment.strip())
    scrubbed, _ = redact_pii_text(scrubbed)
    scrubbed = _strip_em_dashes(scrubbed)
    single_line = " ".join(scrubbed.split())
    return single_line[:120]


def verify_model_output(text: str) -> VerificationResult:
    """Inspect LLM output or suggested commands for dangerous operations and leaks."""
    started = time.perf_counter()
    if not text or not text.strip():
        return VerificationResult(safe=True, risk_level="none", findings=[], elapsed_ms=0)

    normalized, _ = normalize_for_security_scan(text)
    unwrapped = _LINE_CONTINUATION_RE.sub(" ", normalized)
    deobfuscated = _deobfuscate_shell_commands(unwrapped)

    scan_views: list[str] = [normalized]
    if unwrapped != normalized:
        scan_views.append(unwrapped)
    if deobfuscated not in scan_views:
        scan_views.append(deobfuscated)

    findings: list[VerifierFinding] = []
    seen_rules: set[str] = set()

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
