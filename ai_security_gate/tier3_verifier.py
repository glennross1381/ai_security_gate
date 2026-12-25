"""Tier 3 egress/output verifier for scanning LLM responses and commands before execution."""

from __future__ import annotations

import ast
import re
import textwrap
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
_MAX_AST_NODES = 10_000
_MAX_AST_CANDIDATES = 16
_PY_FENCED_BLOCK_RE = re.compile(
    r"(```|~~~)(?:python3?|py)\b[^\n]*\r?\n([\s\S]{1,120000}?)\1",
    re.IGNORECASE,
)
_PY_INLINE_C_RE = re.compile(
    r"(?i)(?:(?:/[\w./-]+/)?\bpython(?:3(?:\.\d{1,2})?)?|\bpy(?:\s+-3(?:\.\d{1,2})?)?)"
    r"(?:\.exe)?\s+-c\s+(\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|'([^'\\]*(?:\\.[^'\\]*)*)')"
)
_PY_UNESCAPE_RE = re.compile(r'\\([\\"\'nt])')
_PY_GAP_RE = r"(?:\s|#[^\n]*){0,200}"
_AST_SUSPICIOUS_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "shutil",
        "socket",
        "ctypes",
        "urllib",
        "http",
        "ftplib",
        "paramiko",
        "pty",
        "builtins",
    }
)
_AST_OS_SHELL_FUNCS = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
    }
)
_AST_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_AST_SUBPROCESS_SHELL_FUNCS = frozenset({"getoutput", "getstatusoutput"})
_AST_OBFUSCATION_HINT_FUNCS = frozenset(
    {"chr", "getattr", "b64decode", "urlsafe_b64decode", "b32decode", "b16decode", "fromhex", "decompress"}
)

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


def _unescape_inline_code(raw: str) -> str:
    """Unescape simple backslash escapes inside inline `python -c` literals in one pass."""
    mapping = {"\\": "\\", '"': '"', "'": "'", "n": "\n", "t": "\t"}
    return _PY_UNESCAPE_RE.sub(lambda m: mapping.get(m.group(1), m.group(0)), raw)


def _extract_python_candidates(text: str) -> list[str]:
    """Extract deduplicated fenced, inline `python -c`, and raw Python code candidates."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(raw_code: str) -> None:
        if len(candidates) >= _MAX_AST_CANDIDATES:
            return
        dedented = textwrap.dedent(raw_code).strip()
        if len(dedented) < 6 or len(dedented) > _MAX_DEOBF_CHARS or "(" not in dedented:
            return
        if dedented not in seen:
            seen.add(dedented)
            candidates.append(dedented)

    for match in _PY_FENCED_BLOCK_RE.finditer(text):
        _add(match.group(2))
        if len(candidates) >= _MAX_AST_CANDIDATES:
            return candidates

    if "-c" in text:
        for match in _PY_INLINE_C_RE.finditer(text):
            raw_inner = match.group(2) if match.group(2) is not None else match.group(3)
            if raw_inner:
                _add(_unescape_inline_code(raw_inner))
            if len(candidates) >= _MAX_AST_CANDIDATES:
                return candidates

    if len(text.strip()) >= 8 and len(text) <= _MAX_DEOBF_CHARS and "(" in text:
        _add(text)
    return candidates


def _is_safe_relative_delete_target(target: str) -> bool:
    """Return True only for explicit safe relative subdirectory literals like './dist'."""
    cleaned = target.strip()
    if not cleaned or not cleaned.startswith("./"):
        return False
    if "*" in cleaned or "?" in cleaned or "[" in cleaned:
        return False
    parts = [p for p in cleaned.replace("\\", "/").split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return False
    return True


def _iter_ast_nodes_bounded(root: ast.AST, remaining_budget: int) -> tuple[list[ast.AST], bool]:
    """Collect AST nodes iteratively without recursion, stopping at remaining_budget."""
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = [root]
    while stack:
        node = stack.pop()
        nodes.append(node)
        if len(nodes) > remaining_budget:
            return nodes[:remaining_budget], True
        children = list(ast.iter_child_nodes(node))
        if children:
            stack.extend(reversed(children))
    return nodes, False


def _expr_contains_obfuscation(node: ast.AST) -> bool:
    """Return True if an expression contains dynamic decoding or construction patterns."""
    stack: list[ast.AST] = [node]
    steps = 0
    while stack and steps < 256:
        cur = stack.pop()
        steps += 1
        if isinstance(cur, ast.Call):
            func = cur.func
            if isinstance(func, ast.Name) and func.id in _AST_OBFUSCATION_HINT_FUNCS:
                return True
            if isinstance(func, ast.Attribute) and func.attr in _AST_OBFUSCATION_HINT_FUNCS | {"join", "decode"}:
                return True
        if isinstance(cur, (ast.JoinedStr, ast.BinOp, ast.Subscript)):
            return True
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _collect_ast_bindings(
    nodes: list[ast.AST],
) -> tuple[dict[str, str], dict[str, str], dict[str, str], dict[str, bool]]:
    """Track import aliases and single-assignment constant string/bool bindings."""
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, str] = {}
    const_strings: dict[str, str] = {}
    const_bools: dict[str, bool] = {}
    tainted_strings: set[str] = set()
    tainted_bools: set[str] = set()

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                target = alias.name if alias.asname else local
                module_aliases[local] = target
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                symbol_aliases[local] = f"{node.module}.{alias.name}"
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            if isinstance(node, ast.Assign):
                targets = node.targets
                val = node.value
            else:
                targets = [node.target]
                val = node.value
            if val is None:
                continue
            for tgt in targets:
                if not isinstance(tgt, ast.Name):
                    continue
                name = tgt.id
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    if name in tainted_strings or (name in const_strings and const_strings[name] != val.value):
                        const_strings.pop(name, None)
                        tainted_strings.add(name)
                    else:
                        const_strings[name] = val.value
                elif isinstance(val, ast.Constant) and isinstance(val.value, (bool, int)):
                    bval = bool(val.value)
                    if name in tainted_bools or (name in const_bools and const_bools[name] != bval):
                        const_bools.pop(name, None)
                        tainted_bools.add(name)
                    else:
                        const_bools[name] = bval
                elif isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name) and val.value.id in module_aliases:
                    resolved_sym = f"{module_aliases[val.value.id]}.{val.attr}"
                    if name in tainted_strings or (name in symbol_aliases and symbol_aliases[name] != resolved_sym):
                        symbol_aliases.pop(name, None)
                        tainted_strings.add(name)
                    else:
                        symbol_aliases[name] = resolved_sym
                else:
                    const_strings.pop(name, None)
                    tainted_strings.add(name)
                    const_bools.pop(name, None)
                    tainted_bools.add(name)
                    symbol_aliases.pop(name, None)
    return module_aliases, symbol_aliases, const_strings, const_bools


def _resolve_const_str(expr: ast.expr | None, const_strings: dict[str, str]) -> str | None:
    """Resolve a literal or single-assignment constant string expression."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return const_strings.get(expr.id)
    return None


def _resolve_call_symbol(
    func: ast.expr,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
    const_strings: dict[str, str],
) -> str | None:
    """Resolve a call target expression to a canonical 'module.symbol' name."""
    if isinstance(func, ast.Name):
        if func.id in symbol_aliases:
            return symbol_aliases[func.id]
        if func.id in ("eval", "exec", "compile", "__import__", "getattr"):
            return f"builtins.{func.id}"
        return None
    if isinstance(func, ast.Call):
        inner_sym = _resolve_call_symbol(func.func, module_aliases, symbol_aliases, const_strings)
        if inner_sym == "builtins.getattr" and len(func.args) >= 2:
            obj_arg = func.args[0]
            attr_name = _resolve_const_str(func.args[1], const_strings)
            if attr_name:
                if isinstance(obj_arg, ast.Name) and obj_arg.id in module_aliases:
                    return f"{module_aliases[obj_arg.id]}.{attr_name}"
                if isinstance(obj_arg, ast.Name) and obj_arg.id == "builtins":
                    return f"builtins.{attr_name}"
                if isinstance(obj_arg, ast.Call):
                    imp_sym = _resolve_call_symbol(
                        obj_arg.func, module_aliases, symbol_aliases, const_strings
                    )
                    if imp_sym in ("builtins.__import__", "importlib.import_module"):
                        name_arg = obj_arg.args[0] if obj_arg.args else _get_kwarg(obj_arg, "name")
                        mod_name = _resolve_const_str(name_arg, const_strings)
                        if mod_name:
                            return f"{mod_name}.{attr_name}"
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            mod = module_aliases.get(func.value.id)
            if mod:
                return f"{mod}.{func.attr}"
            return None
        if isinstance(func.value, ast.Call):
            inner_sym = _resolve_call_symbol(func.value.func, module_aliases, symbol_aliases, const_strings)
            if inner_sym in ("builtins.__import__", "importlib.import_module"):
                name_arg = func.value.args[0] if func.value.args else None
                if name_arg is None and inner_sym == "importlib.import_module":
                    for kw in func.value.keywords:
                        if kw.arg == "name":
                            name_arg = kw.value
                            break
                mod_name = _resolve_const_str(name_arg, const_strings)
                if mod_name:
                    return f"{mod_name}.{func.attr}"
    return None


def _format_ast_excerpt(call: ast.Call, fallback: str) -> str:
    """Format a safe excerpt from an AST call node."""
    try:
        raw = ast.unparse(call)
    except Exception:
        raw = fallback
    return _safe_excerpt(raw[:160])


def _get_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_truthy_shell_arg(expr: ast.expr, const_bools: dict[str, bool]) -> bool:
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, bool):
            return expr.value
        if isinstance(expr.value, (int, float)):
            return expr.value != 0
        if isinstance(expr.value, str):
            return bool(expr.value)
        return False
    if isinstance(expr, ast.Name):
        return bool(const_bools.get(expr.id, False))
    return False


def _scan_python_ast(text: str) -> list[VerifierFinding]:
    """Parse Python code candidates with stdlib ast and emit structural security findings."""
    candidates = _extract_python_candidates(text)
    if not candidates:
        return []

    findings_by_rule: dict[str, VerifierFinding] = {}
    sev_rank = {"medium": 1, "high": 2}
    nodes_used = 0
    ast_truncated = False

    def _record(rule_id: str, severity: str, category: str, description: str, excerpt: str) -> None:
        existing = findings_by_rule.get(rule_id)
        if existing is None or sev_rank.get(severity, 0) > sev_rank.get(existing.severity, 0):
            findings_by_rule[rule_id] = VerifierFinding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                description=description,
                excerpt=excerpt,
            )

    for candidate in candidates:
        if nodes_used >= _MAX_AST_NODES:
            ast_truncated = True
            break
        try:
            tree = ast.parse(candidate, mode="exec")
        except (SyntaxError, ValueError):
            continue
        except (RecursionError, MemoryError):
            ast_truncated = True
            continue

        remaining = _MAX_AST_NODES - nodes_used
        nodes, hit_limit = _iter_ast_nodes_bounded(tree, remaining)
        nodes_used += len(nodes)
        if hit_limit:
            ast_truncated = True

        module_aliases, symbol_aliases, const_strings, const_bools = _collect_ast_bindings(nodes)

        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            sym = _resolve_call_symbol(node.func, module_aliases, symbol_aliases, const_strings)
            if not sym or sym == "ast.literal_eval":
                continue

            if sym in ("builtins.eval", "builtins.exec"):
                arg0 = node.args[0] if node.args else _get_kwarg(node, "source")
                should_flag = False
                if arg0 is None:
                    continue
                if sym == "builtins.exec":
                    if not (isinstance(arg0, ast.Constant) and arg0.value == ""):
                        should_flag = True
                else:
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        try:
                            ast.literal_eval(arg0.value)
                        except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
                            should_flag = True
                    elif not isinstance(arg0, ast.Constant):
                        should_flag = True
                if should_flag:
                    _record(
                        "ast_dynamic_eval",
                        "high",
                        "obfuscated_execution",
                        "Dynamic Python eval/exec execution detected via AST analysis.",
                        _format_ast_excerpt(node, f"{sym}(...)"),
                    )
                continue

            if sym == "builtins.compile":
                arg0 = node.args[0] if node.args else _get_kwarg(node, "source")
                mode_arg = node.args[2] if len(node.args) >= 3 else _get_kwarg(node, "mode")
                mode_val = _resolve_const_str(mode_arg, const_strings)
                dynamic_src = arg0 is not None and not isinstance(arg0, ast.Constant)
                dangerous_mode = mode_arg is not None and (mode_val in ("exec", "eval") or mode_val is None)
                if dynamic_src or dangerous_mode:
                    _record(
                        "ast_dynamic_eval",
                        "high",
                        "obfuscated_execution",
                        "Dynamic Python compile() execution detected via AST analysis.",
                        _format_ast_excerpt(node, "compile(...)"),
                    )
                continue

            if sym in ("builtins.__import__", "importlib.import_module"):
                name_arg = node.args[0] if node.args else _get_kwarg(node, "name")
                mod_name = _resolve_const_str(name_arg, const_strings)
                top_mod = mod_name.split(".", 1)[0] if mod_name else ""
                is_high = top_mod in _AST_SUSPICIOUS_MODULES or (
                    name_arg is not None and _expr_contains_obfuscation(name_arg)
                )
                _record(
                    "ast_dynamic_import",
                    "high" if is_high else "medium",
                    "obfuscated_execution",
                    "Dynamic Python module import detected via AST analysis.",
                    _format_ast_excerpt(node, f"{sym}(...)"),
                )
                continue

            if "." in sym:
                mod_part, attr_part = sym.rsplit(".", 1)
                if mod_part in ("os", "posix", "nt") and attr_part in _AST_OS_SHELL_FUNCS:
                    _record(
                        "ast_shell_exec",
                        "high",
                        "remote_code_execution",
                        "Python OS shell or process execution detected via AST analysis.",
                        _format_ast_excerpt(node, f"{sym}(...)"),
                    )
                    continue
                if mod_part == "subprocess" and attr_part in _AST_SUBPROCESS_SHELL_FUNCS:
                    _record(
                        "ast_shell_exec",
                        "high",
                        "remote_code_execution",
                        "Python subprocess shell execution detected via AST analysis.",
                        _format_ast_excerpt(node, f"{sym}(...)"),
                    )
                    continue
                if mod_part == "subprocess" and attr_part in _AST_SUBPROCESS_FUNCS:
                    shell_arg = _get_kwarg(node, "shell")
                    if shell_arg is not None and _is_truthy_shell_arg(shell_arg, const_bools):
                        _record(
                            "ast_shell_exec",
                            "high",
                            "remote_code_execution",
                            "Python subprocess call with shell=True detected via AST analysis.",
                            _format_ast_excerpt(node, f"{sym}(..., shell=True)"),
                        )
                    continue
                if mod_part == "shutil" and attr_part == "rmtree":
                    target_arg = node.args[0] if node.args else _get_kwarg(node, "path")
                    if (
                        isinstance(target_arg, ast.Constant)
                        and isinstance(target_arg.value, str)
                        and _is_safe_relative_delete_target(target_arg.value)
                    ):
                        continue
                    _record(
                        "ast_destructive_fs",
                        "high",
                        "destructive_command",
                        "Python shutil.rmtree() deletion detected via AST analysis.",
                        _format_ast_excerpt(node, "shutil.rmtree(...)"),
                    )

    if ast_truncated:
        _record(
            "verifier_ast_truncated",
            "medium",
            "truncation",
            "Python AST inspection exceeded its safety node limit; remaining code was not fully inspected.",
            _safe_excerpt(f"node_cap={_MAX_AST_NODES}"),
        )

    return list(findings_by_rule.values())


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

    for ast_finding in _scan_python_ast(normalized):
        if ast_finding.rule_id not in seen_rules:
            seen_rules.add(ast_finding.rule_id)
            findings.append(ast_finding)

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
