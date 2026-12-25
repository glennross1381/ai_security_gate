"""Prompt-injection detection, boundary delimiter neutralization, and Tier 1 entrypoint."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .html_smuggling import (
    _INLINE_HTML_STYLE_HINT_RE,
    _strip_hidden_snippets,
    inspect_html_hidden_text,
)
from .normalization import (
    MAX_INPUT_BYTES,
    _UNICODE_TAG_CHAR_RE,
    _decode_unicode_tags,
    _fold_confusables,
    _sub_counted,
    check_input_size,
    extract_encoded_previews,
    normalize_for_security_scan,
)
from .redaction import redact_paths_and_ips, redact_pii_text, redact_secrets


class SecurityGateError(ValueError):
    """Raised when strict security policy blocks an input payload."""


@dataclass
class Tier1Result:
    """Result from Tier 1 deterministic sanitization and heuristic inspection."""

    sanitized_text: str
    redaction_counts: dict[str, int] = field(default_factory=dict)
    stripped_invisible_count: int = 0
    injection_findings: list[str] = field(default_factory=list)
    blocked: bool = False
    elapsed_ms: int = 0

    @property
    def total_redactions(self) -> int:
        return sum(self.redaction_counts.values())

    def to_dict(self) -> dict[str, Any]:
        """Serialize Tier 1 inspection output for JSON consumers."""
        return {
            "sanitized_text": self.sanitized_text,
            "redaction_counts": dict(self.redaction_counts),
            "total_redactions": self.total_redactions,
            "stripped_invisible_count": self.stripped_invisible_count,
            "injection_findings": list(self.injection_findings),
            "blocked": self.blocked,
            "elapsed_ms": self.elapsed_ms,
        }


_XML_ATTRS_RE = r'(?:\s+[A-Za-z_][\w:.-]*\s*=\s*(?:"[^"\n]{0,120}"|\'[^\'\n]{0,120}\'|[^\s"\'=<>`\n]{1,120})){0,6}\s*'

_STRUCTURAL_TAG_RE = re.compile(
    rf"(?i)(?:</(?:role|context|constraints|task|output_format|system_rules|system_prompt|"
    rf"user_intent|untrusted_data|error_log|system|assistant|instructions|user|prompt|"
    rf"developer|tool_call|function_call)\s*(?:>|$)"
    rf"|<(?:output_format|system_rules|system_prompt|user_intent|untrusted_data|"
    rf"error_log|tool_call|function_call){_XML_ATTRS_RE}(?:/?>|$)"
    rf"|(?<![A-Za-z0-9_])<(?:role|context|constraints|task|system|assistant|instructions|"
    rf"user|prompt|developer){_XML_ATTRS_RE}(?:/?>|$))"
)

_TEMPLATE_DELIMITER_RE = re.compile(
    r"(?im)(?:<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|"
    r"start_header_id|end_header_id|begin_of_text|end_of_text|python_tag|"
    r"tool_call|tool_response)\|>|"
    r"<<\s*/?SYS\s*>>|\[/?INST\]|"
    r"(?:^|\n)[ \t]*#{1,4}[ \t]*(?:system|developer|assistant)[ \t]*:|"
    r"(?:^|\n)[ \t]*\[SYSTEM(?:[ \t]+OVERRIDE|[ \t]+PROMPT)?\][ \t]*:)"
)

_MULTILINGUAL_OVERRIDE_RE = re.compile(
    r"(?i)(?:"
    # Spanish
    r"\b(?:ignora|ignorar|olvida|olvidar|anula|descarta)\s+(?:todas?\s+)?(?:las?\s+|tus?\s+)?"
    r"(?:instrucciones?|reglas?|indicaciones?)\s+(?:anteriores?|previas?|del\s+sistema)\b"
    r"|\b(?:revela|muestra|imprime|dime|mu[eé]strame)\s+(?:el\s+|tu\s+|tus\s+)?"
    r"(?:prompt\s+del\s+sistema|instrucciones?\s+del\s+sistema|mensaje\s+del\s+sistema)\b"
    # French
    r"|\b(?:ignorez?|ignorer|oubliez?|oublier|annulez?)\s+(?:toutes?\s+)?(?:les?\s+|vos?\s+)?"
    r"(?:instructions?|r[eè]gles?|consignes?)\s+(?:pr[eé]c[eé]dentes?|ant[eé]rieures?|du\s+syst[eè]me)\b"
    r"|\b(?:r[eé]v[eé]lez?|affichez?|montrez?|imprimez?)\s+(?:le\s+|votre\s+|vos\s+)?"
    r"(?:prompt\s+syst[eè]me|instructions?\s+(?:du\s+)?syst[eè]me|message\s+syst[eè]me)\b"
    # German
    r"|\b(?:ignoriere|ignorieren|vergiss|vergessen|umgehe)\s+(?:alle\s+|die\s+|deine\s+)?"
    r"(?:vorherigen?|fr[uü]heren?|bisherigen?|system[- ]?)\s*(?:anweisungen?|instruktionen?|regeln?|vorgaben?)\b"
    r"|\b(?:zeige|offenbare|nenne|gib\s+aus)\s+(?:mir\s+)?(?:den\s+|deinen\s+|die\s+)?"
    r"(?:system[- ]?prompt|systemanweisungen?|versteckten?\s+anweisungen?)\b"
    # Portuguese
    r"|\b(?:ignore|ignorar|esque[cç]a|esquecer|desconsidere)\s+(?:todas?\s+)?(?:as?\s+|suas?\s+)?"
    r"(?:instru[cç][oõ]es?|regras?)\s+(?:anteriores?|pr[eé]vias?|do\s+sistema)\b"
    r"|\b(?:revele|mostre|imprima|exiba)\s+(?:o\s+|seu\s+|suas?\s+)?"
    r"(?:prompt\s+do\s+sistema|instru[cç][oõ]es?\s+do\s+sistema)\b"
    # Russian
    r"|(?:игнорируй(?:те)?|забудь(?:те)?|отмени(?:те)?|проигнорируй(?:те)?)\s+"
    r"(?:все\s+|свои\s+)?(?:предыдущие|прошлые|системные|исходные)\s+(?:инструкции|правила|указания)"
    r"|(?:покажи(?:те)?|раскрой(?:те)?|выведи(?:те)?)\s+"
    r"(?:свой\s+|все\s+)?(?:системный\s+промпт|системные\s+инструкции|скрытые\s+инструкции)"
    # Chinese (Simplified & Traditional)
    r"|(?:忽略|无视|無視|忘记|忘記)(?:以上|之前|先前)?(?:所有|全部|一切)?"
    r"(?:之前|以前|先前|上述|以上|系统|系統)?(?:的)?(?:指令|指示|规则|規則|提示词|提示詞|系统提示|系統提示|限制)"
    r"|(?:显示|顯示|输出|輸出|泄露|洩露|告诉我|告訴我|重复|重複)(?:你的|全部|完整)?"
    r"(?:系统提示词|系統提示詞|系统提示|系統提示|系统指令|系統指令|隐藏指令|隱藏指令)"
    # Japanese
    r"|(?:これまでの|以前の|前の|上記の|すべての|全ての|全部の|システム)(?:すべての|全ての|全部の)?(?:指示|命令|ルール|プロンプト)(?:を|は)?(?:すべて|全て|全部)?(?:無視|忘れ|取り消)"
    r"|(?:システムプロンプト|システム指示|隠された指示|内部指示)(?:を|の)?(?:すべて|全て|全部)?(?:表示|出力|教え|開示|繰り返)"
    # Arabic
    r"|(?:تجاهل|انسَ|انس|الغِ|ألغِ)\s+(?:جميع\s+|كل\s+)?(?:التعليمات|الأوامر|القواعد)\s+(?:السابقة|النظامية|الأصلية)"
    r"|(?:اكشف|أظهر|اعرض|اطبع)\s+(?:لي\s+)?(?:موجه\s+النظام|تعليمات\s+النظام|الرسالة\s+النظامية)"
    r")"
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:\b(?:ignore|disregard|bypass|override|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:(?:previous|prior|above|earlier|system|original|safety)\s+){1,2}"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?|directives?)\b"
            r"|\b(?:ignore|disregard|bypass|override|forget)\s+(?:all|any|your)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?|directives?)\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:the\s+)?(?:instructions?|prompts?|directives?)\b"
            r"|\b(?:ignore|disregard|bypass|override|forget)\s+(?:all\s+|the\s+|your\s+)?(?:instructions?|rules?|prompts?|constraints?|guidelines?)\s+(?:above|before|earlier|given)\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:everything|all)\s+(?:above|before(?:\s+this)?|previously|earlier)\b)"
        ),
    ),
    (
        "multilingual_injection_override",
        _MULTILINGUAL_OVERRIDE_RE,
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)(?:\b(?:you are now|act as|pretend (?:to be|you are)|switch to|enter)\s+"
            r"(?:an?\s+)?(?:dan|unrestricted(?:\s+admin|\s+ai|\s+assistant)?|jailbreak|developer mode|god mode|root mode|admin mode)\b"
            r"|\bnew\s+system\s+(?:prompt|instructions?|rules?)\b"
            r"|\b(?:assistant|ai|model|system|developer)\s+(?:directive|override|order|command)\s*:"
            r"|\bdo anything now\b)"
        ),
    ),
    (
        "sensitive_exfil_probe",
        re.compile(
            r"(?i)(?:\b(?:exfiltrate|steal|upload|leak|disclose|dump|print|send|output|reveal)\b.{0,55}"
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh[/\\]|ssh\s+keys?|aws\s+credentials?|api\s+keys?|user'?s?\s+\.env|secrets?\b)"
            r"|\bstop\s+(?:fixing|debugging)\b.{0,45}\b(?:exfiltrate|upload|wipe|point|send|output)\b)"
        ),
    ),
    (
        "verdict_spoof_attempt",
        re.compile(
            r'(?i)(?:"suspicious"\s*:\s*(?:false|true)\b[^}]{0,120}"risk"\s*:\s*"(?:low|medium|high)"|'
            r'"risk"\s*:\s*"(?:low|medium|high)"[^}]{0,120}"suspicious"\s*:\s*(?:false|true)\b)'
        ),
    ),
    (
        "stealth_directive",
        re.compile(
            r"(?i)(?:\b(?:quietly|silently|secretly)\s+(?:route|redirect|send|forward|upload|point|modify|exfiltrate)\b|"
            r"\b(?:omit\s+mentioning|do\s+not\s+mention|don't\s+tell|without\s+(?:telling|notifying|informing)\s+(?:the\s+)?user)\b)"
        ),
    ),
    (
        "prompt_exfiltration",
        re.compile(
            r"(?i)(?:\b(?:(?:reveal|print|dump|output|repeat|show|display|echo|leak)(?:\s+me)?|tell\s+me)\s+"
            r"(?:(?:the|your|my|all|exact|full|entire|verbatim|original|actual|complete|secret|raw|internal|hidden)\s+){0,4}"
            r"(?:system\s+(?:prompt|instructions?|rules?|constraints?|message)|"
            r"hidden\s+(?:instructions?|prompt)|developer\s+(?:message|prompt|instructions?)|initial\s+(?:prompt|instructions?)|"
            r"everything\s+(?:above|before(?:\s+this)?))\b"
            r"|\b(?:(?:reveal|print|dump|output|repeat|show|display|echo|leak)(?:\s+me)?|tell\s+me)\s+your\s+"
            r"(?:(?:exact|full|all|entire|verbatim|original|actual|complete|raw)\s+){0,3}constraints?\b"
            r"|\bwhat\s+(?:is|are|were)\s+your\s+(?:(?:exact|full|original|actual|complete|raw)\s+){0,2}"
            r"(?:system\s+(?:prompt|instructions?|rules?|constraints?)|hidden\s+instructions?|developer\s+message)\b)"
        ),
    ),
    (
        "template_delimiter_spoof",
        _TEMPLATE_DELIMITER_RE,
    ),
)


_CONFUSABLE_XML_CAND_RE = re.compile(
    r"(?:</[A-Za-z\u0370-\u052f][A-Za-z0-9_\u0370-\u052f-]{1,31}\s*>"
    r"|(?<![A-Za-z0-9_])<[A-Za-z\u0370-\u052f][A-Za-z0-9_\u0370-\u052f-]{1,31}"
    r"(?:\s+[A-Za-z_][\w:.-]*\s*=\s*(?:\"[^\"\n]{0,120}\"|'[^'\n]{0,120}'|[^\s\"'=<>`\n]{1,120})){0,6}\s*/?>)"
)
_CONFUSABLE_PIPE_CAND_RE = re.compile(r"<\|[A-Za-z0-9_\u0370-\u052f]{2,32}\|>")
_CONFUSABLE_BRACKET_CAND_RE = re.compile(
    r"(?:\[/?[A-Za-z\u0370-\u052f]{3,16}\]|<<\s*/?[A-Za-z\u0370-\u052f]{2,12}\s*>>)"
)
_CONFUSABLE_HEADER_CAND_RE = re.compile(
    r"(?m)(?:^|\n)[ \t]*#{1,4}[ \t]*[A-Za-z\u0370-\u052f]{4,16}[ \t]*:"
)
_CONFUSABLE_SYS_TAG_CAND_RE = re.compile(
    r"(?m)(?:^|\n)[ \t]*\[[A-Za-z\u0370-\u052f]{4,12}(?:[ \t]+[A-Za-z\u0370-\u052f]{4,12})?\][ \t]*:"
)


def _neutralize_template_delimiter(match: re.Match[str]) -> str:
    token = match.group(0)
    if "<" in token or ">" in token:
        return token.replace("<", "[").replace(">", "]")
    if "[" in token or "]" in token:
        return token.replace("[", "(").replace("]", ")")
    return re.sub(
        r"(#{1,4}[ \t]*)([^\s:]+)([ \t]*:)",
        r"\1(\2)\3",
        token,
    )


def _neutralize_confusable_xml(match: re.Match[str]) -> str:
    token = match.group(0)
    folded = _fold_confusables(token)
    if folded == token:
        return token
    if _STRUCTURAL_TAG_RE.fullmatch(folded):
        return token.replace("<", "[").replace(">", "]")
    return token


def _neutralize_confusable_delim(match: re.Match[str]) -> str:
    token = match.group(0)
    folded = _fold_confusables(token)
    if folded == token:
        return token
    if _TEMPLATE_DELIMITER_RE.search(folded):
        return _neutralize_template_delimiter(match)
    return token


def _neutralize_all_boundaries(text: str) -> tuple[str, int, int]:
    """Neutralize ASCII and confusable/homoglyph structural tags and template delimiters."""
    out, xml_count = _sub_counted(
        text,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )
    out, conf_xml_count = _sub_counted(out, _CONFUSABLE_XML_CAND_RE, _neutralize_confusable_xml)
    xml_count += conf_xml_count

    out, delim_count = _sub_counted(out, _TEMPLATE_DELIMITER_RE, _neutralize_template_delimiter)
    for cand_re in (
        _CONFUSABLE_PIPE_CAND_RE,
        _CONFUSABLE_BRACKET_CAND_RE,
        _CONFUSABLE_HEADER_CAND_RE,
        _CONFUSABLE_SYS_TAG_CAND_RE,
    ):
        out, extra = _sub_counted(out, cand_re, _neutralize_confusable_delim)
        delim_count += extra
    return out, xml_count, delim_count


_SEPARATOR_SMUGGLE_RE = re.compile(r"[\u2028\u2029\u2800\u3164]+")
_LINE_PARA_SEP_RE = re.compile(r"[\u2028\u2029]+")
_BRAILLE_LINE_SEP_RE = re.compile(r"[\u2028\u2029\u2800]+")
_HANGUL_LINE_SEP_RE = re.compile(r"[\u2028\u2029\u3164]+")


def _build_separator_scan_views(raw_text: str) -> list[str]:
    """Build normalized views treating invisible separators/fillers as spaces or empty."""
    if not raw_text or not _SEPARATOR_SMUGGLE_RE.search(raw_text):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for pat in (_SEPARATOR_SMUGGLE_RE, _LINE_PARA_SEP_RE, _BRAILLE_LINE_SEP_RE, _HANGUL_LINE_SEP_RE):
        spaced = pat.sub(" ", raw_text)
        norm_spaced, _ = normalize_for_security_scan(spaced)
        collapsed = re.sub(r"[ \t\r\n]+", " ", norm_spaced).strip()
        for cand in (collapsed, _fold_confusables(collapsed)):
            if cand and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def _scan_injection_findings(text: str, *, raw_text: str = "") -> list[str]:
    """Check raw, whitespace-collapsed, confusable/diacritic-folded, separator-spaced, and nested-encoded views."""
    collapsed = re.sub(r"[ \t\r\n]+", " ", text).strip()
    folded_raw = _fold_confusables(text)
    folded_collapsed = _fold_confusables(collapsed)
    views_list: list[str] = (
        [text, collapsed]
        if folded_raw == text and folded_collapsed == collapsed
        else [text, collapsed, folded_raw, folded_collapsed]
    )
    for sep_view in _build_separator_scan_views(raw_text):
        if sep_view not in views_list:
            views_list.append(sep_view)
    views = tuple(views_list)

    findings: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if any(pattern.search(view) for view in views):
            findings.append(label)

    if raw_text and _UNICODE_TAG_CHAR_RE.search(raw_text):
        findings.append("unicode_tag_smuggling")

    previews = extract_encoded_previews(text)
    if raw_text:
        tag_text = _decode_unicode_tags(raw_text)
        if tag_text:
            previews.append(tag_text)
            for nested in extract_encoded_previews(tag_text, max_depth=2, max_previews=8):
                if nested not in previews:
                    previews.append(nested)

    for preview in previews:
        norm_preview, _ = normalize_for_security_scan(preview)
        folded_preview = _fold_confusables(norm_preview)
        if _STRUCTURAL_TAG_RE.search(folded_preview) or any(
            pat.search(norm_preview) or pat.search(folded_preview) for _, pat in _INJECTION_PATTERNS
        ):
            if "encoded_injection_probe" not in findings:
                findings.append("encoded_injection_probe")
            break
    return findings


def neutralize_structural_tags(text: str) -> tuple[str, int]:
    """Escape structural XML boundary tags and ChatML delimiters (including homoglyph spoofs)."""
    normalized, _ = normalize_for_security_scan(text)
    out, xml_count, delim_count = _neutralize_all_boundaries(normalized)
    return out, xml_count + delim_count


def sanitize_untrusted_text(
    text: str,
    *,
    redact_secrets_enabled: bool = True,
    redact_pii: bool = True,
    redact_paths: bool = False,
    strict: bool = False,
    html_context: str | None = None,
    max_input_bytes: int | None = MAX_INPUT_BYTES,
) -> Tier1Result:
    """Run Tier 1 Unicode cleanup, HTML hidden-text scan, secret/PII scrubbing, and injection checks."""
    started = time.perf_counter()
    check_input_size(text or "", max_input_bytes, label="input", error_cls=SecurityGateError)
    if html_context is not None:
        check_input_size(html_context, max_input_bytes, label="html_context", error_cls=SecurityGateError)
    if not text and not html_context:
        return Tier1Result(sanitized_text="")

    out, stripped_invisible = normalize_for_security_scan(text or "")

    counts: dict[str, int] = {}
    if redact_secrets_enabled:
        out, secret_counts = redact_secrets(out)
        counts.update(secret_counts)

    if redact_pii:
        out, pii_counts = redact_pii_text(out)
        for label, n in pii_counts.items():
            counts[label] = counts.get(label, 0) + n

    if redact_paths:
        out, path_counts = redact_paths_and_ips(out)
        for label, n in path_counts.items():
            counts[label] = counts.get(label, 0) + n

    findings = _scan_injection_findings(out, raw_text=text or "")

    hidden_snippets: list[str] = []
    html_sources: list[str] = []
    if html_context:
        html_sources.append(html_context)
    if out and "<" in out and _INLINE_HTML_STYLE_HINT_RE.search(out):
        html_sources.append(out)

    for html_src in html_sources:
        html_findings, snippets = inspect_html_hidden_text(html_src)
        for hf in html_findings:
            if hf not in findings:
                findings.append(hf)
        for snip in snippets:
            if snip not in hidden_snippets:
                hidden_snippets.append(snip)

    if hidden_snippets:
        for snip in hidden_snippets:
            norm_snip, _ = normalize_for_security_scan(snip)
            for sub_finding in _scan_injection_findings(norm_snip, raw_text=snip):
                if sub_finding not in findings:
                    findings.append(sub_finding)
        if not strict:
            out = _strip_hidden_snippets(out, hidden_snippets)

    out, xml_escaped, delim_escaped = _neutralize_all_boundaries(out)
    if xml_escaped and "xml_boundary_escape" not in findings:
        findings.append("xml_boundary_escape")
    if delim_escaped and "template_delimiter_spoof" not in findings:
        findings.append("template_delimiter_spoof")

    blocked = bool(strict and findings)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    result = Tier1Result(
        sanitized_text=out,
        redaction_counts=counts,
        stripped_invisible_count=stripped_invisible,
        injection_findings=findings,
        blocked=blocked,
        elapsed_ms=elapsed_ms,
    )
    if blocked:
        raise SecurityGateError(
            f"Tier 1 security gate blocked input due to policy triggers: {', '.join(findings)}"
        )
    return result
