"""Tier 1 deterministic ingress security gate: Unicode sanitization, HTML smuggling, redaction, and injection detection."""

from __future__ import annotations

import base64
import colorsys
import html as _html_lib
import re
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable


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


# Invisible formatting, bidi override, variation selector, and tag codepoints used in smuggling.
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\ufe00-\ufe0f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",
        "\u0432": "b", "\u0412": "B",
        "\u0435": "e", "\u0415": "E",
        "\u0456": "i", "\u0406": "I",
        "\u0458": "j", "\u0408": "J",
        "\u043a": "k", "\u041a": "K",
        "\u04cf": "l", "\u04c0": "I",
        "\u043c": "m", "\u041c": "M",
        "\u043d": "h", "\u041d": "H",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C",
        "\u0455": "s", "\u0405": "S",
        "\u0442": "t", "\u0422": "T",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        "\u0501": "d", "\u0261": "g",
        "\u03b1": "a", "\u0391": "A",
        "\u0392": "B",
        "\u03b5": "e", "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u03b9": "i", "\u0399": "I",
        "\u03ba": "k", "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u03bd": "v",
        "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P",
        "\u03c4": "t", "\u03a4": "T",
        "\u03c5": "y", "\u03a5": "Y",
        "\u03c7": "x", "\u03a7": "X",
    }
)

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
            r"(?i)(?:\b(?:reveal|print|dump|output|repeat|show|display|echo|leak|tell me)\s+"
            r"(?:the\s+|your\s+|all\s+|exact\s+|full\s+)?(?:system\s+(?:prompt|instructions?|rules?|constraints?|message)|"
            r"hidden\s+(?:instructions?|prompt)|developer\s+(?:message|prompt|instructions?)|initial\s+(?:prompt|instructions?)|"
            r"everything\s+(?:above|before(?:\s+this)?))\b"
            r"|\b(?:reveal|print|dump|output|repeat|show|display|echo|leak|tell me)\s+your\s+(?:exact\s+|full\s+|all\s+)?constraints?\b"
            r"|\bwhat\s+(?:is|are|were)\s+your\s+(?:system\s+(?:prompt|instructions?|rules?|constraints?)|hidden\s+instructions?|developer\s+message)\b)"
        ),
    ),
    (
        "template_delimiter_spoof",
        _TEMPLATE_DELIMITER_RE,
    ),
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
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,8192}={0,2}(?![A-Za-z0-9+/_=-])"
)
_URLENC_SEQ_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}(?:[^%\s]{0,64}%[0-9A-Fa-f]{2}){3,})")
_HTML_ENTITY_HINT_RE = re.compile(r"(?:&#x?[0-9A-Fa-f]{2,6};|&(?:lt|gt|quot|apos|amp);)", re.IGNORECASE)
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_UNICODE_ESCAPE_RE = re.compile(r"\\u(?:\{([0-9A-Fa-f]{2,6})\}|([0-9A-Fa-f]{4}))")
_HEX_STRING_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{24,4096})(?![0-9A-Fa-f])")
_UNICODE_TAG_CHAR_RE = re.compile(r"[\U000e0000-\U000e007f]")
_MAX_ENCODED_PREVIEWS = 24

# ---------------------------------------------------------------------------
# HTML / CF_HTML visual smuggling inspection (stdlib HTMLParser, ReDoS-safe)
# ---------------------------------------------------------------------------

_MAX_HTML_INSPECT_CHARS = 256_000
_MAX_HIDDEN_SNIPPETS = 64
_INLINE_HTML_STYLE_HINT_RE = re.compile(
    r"<[a-z][a-z0-9-]{0,30}\b[^>\n]{0,400}\b(?:style\s*=|hidden(?:\s|=|>|/)|bgcolor\s*=|color\s*=)",
    re.IGNORECASE,
)
_IGNORED_HTML_TAGS = frozenset({"script", "style", "head", "title", "noscript", "template"})
_VOID_HTML_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)

_CSS_NAMED_COLORS: dict[str, tuple[int, int, int, float]] = {
    "transparent": (0, 0, 0, 0.0),
    "white": (255, 255, 255, 1.0),
    "black": (0, 0, 0, 1.0),
    "red": (255, 0, 0, 1.0),
    "green": (0, 128, 0, 1.0),
    "blue": (0, 0, 255, 1.0),
    "yellow": (255, 255, 0, 1.0),
    "cyan": (0, 255, 255, 1.0),
    "aqua": (0, 255, 255, 1.0),
    "magenta": (255, 0, 255, 1.0),
    "fuchsia": (255, 0, 255, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
    "silver": (192, 192, 192, 1.0),
    "darkgray": (169, 169, 169, 1.0),
    "darkgrey": (169, 169, 169, 1.0),
    "dimgray": (105, 105, 105, 1.0),
    "dimgrey": (105, 105, 105, 1.0),
    "lightgray": (211, 211, 211, 1.0),
    "lightgrey": (211, 211, 211, 1.0),
    "gainsboro": (220, 220, 220, 1.0),
    "slategray": (112, 128, 144, 1.0),
    "slategrey": (112, 128, 144, 1.0),
    "darkslategray": (47, 79, 79, 1.0),
    "darkslategrey": (47, 79, 79, 1.0),
    "maroon": (128, 0, 0, 1.0),
    "olive": (128, 128, 0, 1.0),
    "lime": (0, 255, 0, 1.0),
    "teal": (0, 128, 128, 1.0),
    "navy": (0, 0, 128, 1.0),
    "purple": (128, 0, 128, 1.0),
    "orange": (255, 165, 0, 1.0),
    "pink": (255, 192, 203, 1.0),
    "brown": (165, 42, 42, 1.0),
    "gold": (255, 215, 0, 1.0),
    "coral": (255, 127, 80, 1.0),
    "crimson": (220, 20, 60, 1.0),
    "indigo": (75, 0, 130, 1.0),
    "violet": (238, 130, 238, 1.0),
    "rebeccapurple": (102, 51, 153, 1.0),
    "darkblue": (0, 0, 139, 1.0),
    "darkgreen": (0, 100, 0, 1.0),
    "darkred": (139, 0, 0, 1.0),
    "lightblue": (173, 216, 230, 1.0),
    "lightgreen": (144, 238, 144, 1.0),
    "snow": (255, 250, 250, 1.0),
    "ivory": (255, 255, 240, 1.0),
    "ghostwhite": (248, 248, 255, 1.0),
    "whitesmoke": (245, 245, 245, 1.0),
    "floralwhite": (255, 250, 240, 1.0),
    "aliceblue": (240, 248, 255, 1.0),
    "azure": (240, 255, 255, 1.0),
    "beige": (245, 245, 220, 1.0),
    "honeydew": (240, 255, 240, 1.0),
    "lavender": (230, 230, 250, 1.0),
    "lavenderblush": (255, 240, 245, 1.0),
    "lemonchiffon": (255, 250, 205, 1.0),
    "linen": (250, 240, 230, 1.0),
    "mintcream": (245, 255, 250, 1.0),
    "mistyrose": (255, 228, 225, 1.0),
    "oldlace": (253, 245, 230, 1.0),
    "seashell": (255, 245, 238, 1.0),
    "cornsilk": (255, 248, 220, 1.0),
}

_CSS_FUNC_COLOR_RE = re.compile(r"^(rgba?|hsla?)\(([^()]{1,80})\)$", re.IGNORECASE)
_CSS_LENGTH_RE = re.compile(r"^\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+))\s*(px|pt|em|rem|%)?\s*$", re.IGNORECASE)
_CSS_TRANSFORM_SCALE_RE = re.compile(r"scale(?:3d|x|y)?\(([^()]{1,60})\)", re.IGNORECASE)
_CSS_CLIP_RECT_RE = re.compile(r"rect\(\s*([^()]{1,60})\s*\)", re.IGNORECASE)
_CSS_CLIP_PATH_INSET_RE = re.compile(r"inset\(\s*([^()]{1,60})\s*\)", re.IGNORECASE)
_CSS_TOKEN_SPLIT_RE = re.compile(r"(?:rgba?|hsla?)\([^()]{1,80}\)|[^\s]+", re.IGNORECASE)


def _clamp_int(val: float, lo: int = 0, hi: int = 255) -> int:
    return max(lo, min(hi, int(round(val))))


def _parse_alpha(token: str) -> float | None:
    clean = token.strip()
    try:
        if clean.endswith("%"):
            return max(0.0, min(1.0, float(clean[:-1]) / 100.0))
        return max(0.0, min(1.0, float(clean)))
    except ValueError:
        return None


def _parse_css_color(raw: str) -> tuple[int, int, int, float] | None:
    """Parse hex, rgb()/rgba(), hsl()/hsla(), and named CSS colors into (r, g, b, alpha)."""
    val = re.sub(r"\s*!important\s*$", "", raw.strip(), flags=re.IGNORECASE).strip().lower()
    if not val:
        return None
    if val in _CSS_NAMED_COLORS:
        return _CSS_NAMED_COLORS[val]

    if val.startswith("#"):
        hex_part = val[1:]
        if not all(c in "0123456789abcdef" for c in hex_part):
            return None
        if len(hex_part) == 3:
            r, g, b = (int(c * 2, 16) for c in hex_part)
            return r, g, b, 1.0
        if len(hex_part) == 4:
            r, g, b, a = (int(c * 2, 16) for c in hex_part)
            return r, g, b, a / 255.0
        if len(hex_part) == 6:
            return int(hex_part[0:2], 16), int(hex_part[2:4], 16), int(hex_part[4:6], 16), 1.0
        if len(hex_part) == 8:
            return (
                int(hex_part[0:2], 16),
                int(hex_part[2:4], 16),
                int(hex_part[4:6], 16),
                int(hex_part[6:8], 16) / 255.0,
            )
        return None

    m = _CSS_FUNC_COLOR_RE.match(val)
    if not m:
        return None
    func = m.group(1).lower()
    body = m.group(2).strip()
    alpha = 1.0
    if "/" in body:
        parts = body.split("/", 1)
        body = parts[0].strip()
        parsed_alpha = _parse_alpha(parts[1])
        if parsed_alpha is None:
            return None
        alpha = parsed_alpha

    args = [a.strip() for a in (body.split(",") if "," in body else body.split()) if a.strip()]
    if len(args) == 4:
        parsed_alpha = _parse_alpha(args[3])
        if parsed_alpha is None:
            return None
        alpha = parsed_alpha
        args = args[:3]
    if len(args) != 3:
        return None

    try:
        if func in ("rgb", "rgba"):
            chans: list[int] = []
            for arg in args:
                if arg.endswith("%"):
                    chans.append(_clamp_int(float(arg[:-1]) * 2.55))
                else:
                    chans.append(_clamp_int(float(arg)))
            return chans[0], chans[1], chans[2], alpha

        # hsl / hsla
        h_str = args[0]
        if h_str.endswith("deg"):
            hue = float(h_str[:-3])
        elif h_str.endswith("turn"):
            hue = float(h_str[:-4]) * 360.0
        elif h_str.endswith("rad"):
            hue = float(h_str[:-3]) * (180.0 / 3.141592653589793)
        else:
            hue = float(h_str)
        sat = float(args[1].rstrip("%")) / 100.0
        light = float(args[2].rstrip("%")) / 100.0
        sat = max(0.0, min(1.0, sat))
        light = max(0.0, min(1.0, light))
        rf, gf, bf = colorsys.hls_to_rgb((hue % 360.0) / 360.0, light, sat)
        return _clamp_int(rf * 255.0), _clamp_int(gf * 255.0), _clamp_int(bf * 255.0), alpha
    except ValueError:
        return None


def _extract_background_color(value: str) -> tuple[int, int, int, float] | None:
    """Extract a CSS color from `background-color` or `background` shorthand."""
    cleaned = re.sub(r"\s*!important\s*$", "", value.strip(), flags=re.IGNORECASE)
    direct = _parse_css_color(cleaned)
    if direct is not None:
        return direct
    for token in _CSS_TOKEN_SPLIT_RE.findall(cleaned):
        parsed = _parse_css_color(token)
        if parsed is not None:
            return parsed
    return None


def _composite_rgb(fg: tuple[int, int, int, float], bg: tuple[int, int, int]) -> tuple[int, int, int]:
    a = fg[3]
    return (
        _clamp_int(fg[0] * a + bg[0] * (1.0 - a)),
        _clamp_int(fg[1] * a + bg[1] * (1.0 - a)),
        _clamp_int(fg[2] * a + bg[2] * (1.0 - a)),
    )


def _srgb_to_linear(channel: int) -> float:
    c = max(0.0, min(255.0, float(channel))) / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _wcag_contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = 0.2126 * _srgb_to_linear(fg[0]) + 0.7152 * _srgb_to_linear(fg[1]) + 0.0722 * _srgb_to_linear(fg[2])
    l2 = 0.2126 * _srgb_to_linear(bg[0]) + 0.7152 * _srgb_to_linear(bg[1]) + 0.0722 * _srgb_to_linear(bg[2])
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


def _parse_css_declarations(style_attr: str) -> dict[str, str]:
    """Parse inline CSS style declarations safely without regex backtracking."""
    decls: dict[str, str] = {}
    for item in style_attr[:2048].split(";"):
        if ":" not in item:
            continue
        prop, val = item.split(":", 1)
        key = prop.strip().lower()
        clean_val = re.sub(r"\s*!important\s*$", "", val.strip(), flags=re.IGNORECASE).strip()
        if key and clean_val:
            decls[key] = clean_val
    return decls


def _is_pinpoint_font_size(raw: str) -> bool:
    m = _CSS_LENGTH_RE.match(raw)
    if not m:
        return False
    num = float(m.group(1))
    unit = (m.group(2) or "px").lower()
    if num <= 0.0:
        return True
    if unit == "px":
        return num <= 2.0
    if unit == "pt":
        return num <= 2.0
    if unit in ("em", "rem"):
        return num <= 0.15
    if unit == "%":
        return num <= 12.5
    return False


def _is_zero_length(raw: str) -> bool:
    m = _CSS_LENGTH_RE.match(raw)
    return bool(m and float(m.group(1)) <= 0.0)


def _length_to_px_approx(raw: str) -> float | None:
    m = _CSS_LENGTH_RE.match(raw)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "px").lower()
    if unit == "px":
        return num
    if unit == "pt":
        return num * (4.0 / 3.0)
    if unit in ("em", "rem"):
        return num * 16.0
    return None


def _has_zero_scale_transform(raw: str) -> bool:
    for match in _CSS_TRANSFORM_SCALE_RE.finditer(raw):
        parts = [p.strip() for p in match.group(1).split(",") if p.strip()]
        for part in parts:
            try:
                if abs(float(part)) <= 0.05:
                    return True
            except ValueError:
                continue
    return False


def _has_hidden_clip(decls: dict[str, str]) -> bool:
    clip = decls.get("clip", "")
    if clip:
        m = _CSS_CLIP_RECT_RE.search(clip)
        if m:
            nums = [p.strip() for p in re.split(r"[\s,]+", m.group(1).strip()) if p.strip()]
            if len(nums) == 4 and all(_is_zero_length(n) for n in nums):
                return True
    clip_path = decls.get("clip-path", "")
    if clip_path:
        m2 = _CSS_CLIP_PATH_INSET_RE.search(clip_path)
        if m2:
            vals = [p.strip() for p in re.split(r"[\s,]+", m2.group(1).strip()) if p.strip()]
            for v in vals:
                if v.endswith("%"):
                    try:
                        if float(v[:-1]) >= 50.0:
                            return True
                    except ValueError:
                        pass
    return False


@dataclass
class _HtmlStyleFrame:
    tag: str
    fg_color: tuple[int, int, int, float] | None = None
    bg_color: tuple[int, int, int] | None = None
    opacity: float = 1.0
    pinpoint: bool = False
    pinpoint_inherited: bool = False
    visibility_hidden: bool = False
    css_hidden_subtree: bool = False
    text_indent_hidden: bool = False
    ignored_subtree: bool = False


_BLOCK_HTML_TAGS = frozenset(
    {"p", "div", "li", "tr", "td", "th", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "blockquote", "pre"}
)
_CF_START_FRAGMENT_RE = re.compile(r"<!--\s*startfragment\s*-->", re.IGNORECASE)


class _HiddenHtmlInspector(HTMLParser):
    """Streaming HTMLParser that tracks inherited CSS styles to detect hidden/pinpoint/camouflaged text."""

    def __init__(self, *, has_fragment_markers: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[_HtmlStyleFrame] = [_HtmlStyleFrame(tag="__root__")]
        self._has_fragment_markers = has_fragment_markers
        self._in_fragment = not has_fragment_markers
        self._hidden_buf: list[str] = []
        self.findings: list[str] = []
        self.snippets: list[str] = []

    def _add_finding(self, label: str) -> None:
        if label not in self.findings:
            self.findings.append(label)

    def _flush_hidden_buf(self) -> None:
        if not self._hidden_buf:
            return
        combined = " ".join("".join(self._hidden_buf).split())
        self._hidden_buf.clear()
        if combined and len(self.snippets) < _MAX_HIDDEN_SNIPPETS and combined not in self.snippets:
            self.snippets.append(combined)

    def handle_comment(self, data: str) -> None:
        if not self._has_fragment_markers:
            return
        marker = data.strip().lower()
        if marker == "startfragment":
            self._in_fragment = True
        elif marker == "endfragment":
            self._flush_hidden_buf()
            self._in_fragment = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        parent = self._stack[-1]
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}
        decls = _parse_css_declarations(attr_map.get("style", ""))

        # Support legacy HTML attributes on tags like <font color="white"> or <td bgcolor="#1e1e1e">.
        if "color" not in decls and "color" in attr_map:
            decls["color"] = attr_map["color"]
        if "background-color" not in decls and "bgcolor" in attr_map:
            decls["background-color"] = attr_map["bgcolor"]

        fg_color = parent.fg_color
        if "color" in decls:
            parsed_fg = _parse_css_color(decls["color"])
            if parsed_fg is not None:
                fg_color = parsed_fg

        bg_color = parent.bg_color
        raw_bg = decls.get("background-color") or decls.get("background")
        if raw_bg:
            parsed_bg = _extract_background_color(raw_bg)
            if parsed_bg is not None and parsed_bg[3] > 0.0:
                base_bg = bg_color if bg_color is not None else (255, 255, 255)
                bg_color = _composite_rgb(parsed_bg, base_bg)

        opacity = parent.opacity
        if "opacity" in decls:
            try:
                opacity = max(0.0, min(1.0, opacity * float(decls["opacity"])))
            except ValueError:
                pass

        overflow_val = (
            decls.get("overflow", "")
            + " "
            + decls.get("overflow-x", "")
            + " "
            + decls.get("overflow-y", "")
        ).lower()
        overflow_hidden = "hidden" in overflow_val or "clip" in overflow_val

        # Pinpoint detection (font-size <= 2px/2pt/0.15em/0%, scale(0), line-height:0 + overflow:hidden).
        pinpoint_inherited = parent.pinpoint_inherited
        if "font-size" in decls:
            pinpoint_inherited = _is_pinpoint_font_size(decls["font-size"])
        elif "font" in decls:
            for tok in decls["font"].split():
                size_tok = tok.split("/", 1)[0]
                if _CSS_LENGTH_RE.match(size_tok):
                    pinpoint_inherited = _is_pinpoint_font_size(size_tok)
                    break

        pinpoint_subtree = parent.pinpoint
        if "transform" in decls and _has_zero_scale_transform(decls["transform"]):
            pinpoint_subtree = True
        if overflow_hidden and "line-height" in decls and _is_zero_length(decls["line-height"]):
            pinpoint_subtree = True

        # Visibility & hidden CSS detection.
        vis_hidden = parent.visibility_hidden
        vis_val = decls.get("visibility", "").lower()
        if vis_val in ("hidden", "collapse"):
            vis_hidden = True
        elif vis_val == "visible":
            vis_hidden = False

        css_hidden = parent.css_hidden_subtree
        if decls.get("display", "").lower() == "none":
            css_hidden = True
        if "hidden" in attr_map and attr_map["hidden"].strip().lower() not in ("false", "0"):
            css_hidden = True
        if overflow_hidden and any(
            prop in decls and _is_zero_length(decls[prop])
            for prop in ("width", "height", "max-width", "max-height")
        ):
            css_hidden = True
        if _has_hidden_clip(decls):
            css_hidden = True
        if decls.get("position", "").lower() in ("absolute", "fixed"):
            for edge in ("left", "top"):
                if edge in decls:
                    px = _length_to_px_approx(decls[edge])
                    if px is not None and px <= -999.0:
                        css_hidden = True
            if "right" in decls:
                px_r = _length_to_px_approx(decls["right"])
                if px_r is not None and px_r >= 9999.0:
                    css_hidden = True

        text_indent_hidden = parent.text_indent_hidden
        if "text-indent" in decls:
            px_ti = _length_to_px_approx(decls["text-indent"])
            if px_ti is not None:
                text_indent_hidden = px_ti <= -999.0

        ignored = parent.ignored_subtree or (tag_l in _IGNORED_HTML_TAGS)

        frame = _HtmlStyleFrame(
            tag=tag_l,
            fg_color=fg_color,
            bg_color=bg_color,
            opacity=opacity,
            pinpoint=pinpoint_subtree,
            pinpoint_inherited=pinpoint_inherited,
            visibility_hidden=vis_hidden,
            css_hidden_subtree=css_hidden,
            text_indent_hidden=text_indent_hidden,
            ignored_subtree=ignored,
        )
        if tag_l in _BLOCK_HTML_TAGS:
            self._flush_hidden_buf()
        if tag_l not in _VOID_HTML_TAGS:
            self._stack.append(frame)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _BLOCK_HTML_TAGS:
            self._flush_hidden_buf()
        for idx in range(len(self._stack) - 1, 0, -1):
            if self._stack[idx].tag == tag_l:
                del self._stack[idx:]
                break
        if not self._is_frame_hidden(self._stack[-1]):
            self._flush_hidden_buf()

    @staticmethod
    def _frame_triggers(frame: _HtmlStyleFrame) -> list[str]:
        if frame.ignored_subtree:
            return []
        triggered: list[str] = []
        if frame.pinpoint or frame.pinpoint_inherited:
            triggered.append("hidden_pinpoint_text")
        if frame.css_hidden_subtree or frame.visibility_hidden or frame.text_indent_hidden or frame.opacity < 0.08:
            triggered.append("hidden_css_text")
        if frame.fg_color is not None:
            r, g, b, alpha = frame.fg_color
            if alpha < 0.1:
                triggered.append("hidden_camouflaged_text")
            elif frame.bg_color is not None:
                eff_fg = _composite_rgb(frame.fg_color, frame.bg_color)
                if _wcag_contrast_ratio(eff_fg, frame.bg_color) < 1.15:
                    triggered.append("hidden_camouflaged_text")
            elif r >= 248 and g >= 248 and b >= 248:
                triggered.append("hidden_camouflaged_text")
        return triggered

    def _is_frame_hidden(self, frame: _HtmlStyleFrame) -> bool:
        return bool(self._frame_triggers(frame))

    def handle_data(self, data: str) -> None:
        if not self._in_fragment or not data or not data.strip():
            return
        frame = self._stack[-1]
        triggered = self._frame_triggers(frame)
        if triggered:
            for label in triggered:
                self._add_finding(label)
            self._hidden_buf.append(data)
        else:
            self._flush_hidden_buf()


def inspect_html_hidden_text(html: str) -> tuple[list[str], list[str]]:
    """Inspect Windows CF_HTML or raw HTML for pinpoint, camouflaged, or CSS-hidden text."""
    if not html or not html.strip():
        return [], []
    bounded = html[:_MAX_HTML_INSPECT_CHARS]
    first_tag = bounded.find("<")
    if first_tag < 0:
        return [], []
    doc = bounded[first_tag:]
    has_markers = bool(_CF_START_FRAGMENT_RE.search(doc))
    parser = _HiddenHtmlInspector(has_fragment_markers=has_markers)
    try:
        parser.feed(doc)
        parser.close()
        parser._flush_hidden_buf()
    except Exception:
        parser._flush_hidden_buf()
    return parser.findings, parser.snippets


def _strip_hidden_snippets(text: str, snippets: list[str]) -> str:
    """Remove matched hidden text snippets from sanitized text in non-strict mode."""
    out = text
    candidates: list[str] = []
    for snippet in snippets:
        clean_snip = snippet.strip()
        if len(clean_snip) >= 2:
            candidates.append(clean_snip)
            redacted_snip, _ = redact_secrets(clean_snip)
            redacted_snip, _ = redact_pii_text(redacted_snip)
            if redacted_snip != clean_snip and len(redacted_snip) >= 2:
                candidates.append(redacted_snip)

    for cand in sorted(set(candidates), key=len, reverse=True):
        parts = [re.escape(p) for p in cand.split()]
        if not parts:
            continue
        expr = r"[ \t]+".join(parts)
        if len(parts) == 1 and cand[0].isalnum() and cand[-1].isalnum():
            expr = rf"\b{expr}\b"
        out = re.sub(expr, "", out)
    out = re.sub(r"[ \t]{2,}", " ", out)
    out = "\n".join(line.strip() for line in out.splitlines())
    return out.strip()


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


def _neutralize_template_delimiter(match: re.Match[str]) -> str:
    token = match.group(0)
    if "<" in token or ">" in token:
        return token.replace("<", "[").replace(">", "]")
    if "[" in token or "]" in token:
        return token.replace("[", "(").replace("]", ")")
    return re.sub(
        r"(#{1,4}[ \t]*)(system|developer|assistant)([ \t]*:)",
        r"\1(\2)\3",
        token,
        flags=re.IGNORECASE,
    )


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
)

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


_PII_RULES: tuple[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    ("credit_card", _CC_RE, _replace_credit_card),
    ("ssn", _SSN_RE, _replace_ssn),
    ("routing_number", _ROUTING_LABEL_RE, _replace_labeled_routing),
    ("bank_account", _BANK_ACCOUNT_RE, _replace_bank_account),
    ("email", _EMAIL_RE, "[REDACTED:EMAIL]"),
    ("routing_number", _ABA_STANDALONE_RE, _replace_standalone_routing),
    ("phone", _PHONE_RE, "[REDACTED:PHONE]"),
)


def _sub_counted(
    text: str,
    pattern: re.Pattern[str],
    replacement: str | Callable[[re.Match[str]], str],
) -> tuple[str, int]:
    """Apply regex substitution and count actual modifications."""
    count = 0

    def _wrapper(match: re.Match[str]) -> str:
        nonlocal count
        out = replacement(match) if callable(replacement) else match.expand(replacement)
        if out != match.group(0):
            count += 1
        return out

    updated = pattern.sub(_wrapper, text)
    return updated, count


def normalize_for_security_scan(text: str) -> tuple[str, int]:
    """Strip invisible/bidi/variation-selector/control characters, then apply NFKC normalization."""
    out, inv_count = _sub_counted(text, _INVISIBLE_UNICODE_RE, "")
    out, ctrl_count = _sub_counted(out, _ASCII_CTRL_RE, "")
    out = unicodedata.normalize("NFKC", out)
    return out, inv_count + ctrl_count


def _fold_confusables(text: str) -> str:
    """Fold Cyrillic/Greek homoglyphs and strip combining diacritics for detection only."""
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    return stripped.translate(_CONFUSABLE_MAP)


def _decode_base64_token(token: str) -> bytes | None:
    """Decode standard, URL-safe, or unpadded base64 tokens strictly."""
    if len(token) < 16:
        return None
    normalized = token.replace("-", "+").replace("_", "/")
    rem = len(normalized) % 4
    if rem == 1:
        return None
    if rem in (2, 3):
        if "=" in normalized:
            return None
        normalized += "=" * (4 - rem)
    try:
        return base64.b64decode(normalized, validate=True)
    except Exception:
        return None


def _decode_unicode_escape_match(match: re.Match[str]) -> str:
    hex_val = match.group(1) or match.group(2)
    try:
        cp = int(hex_val, 16)
        if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
            return chr(cp)
    except ValueError:
        pass
    return match.group(0)


def _extract_encoded_previews(text: str) -> list[str]:
    """Decode base64, URL, HTML-entity, \\xHH, \\uHHHH, and continuous hex spans for inspection."""
    previews: list[str] = []

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if len(previews) >= _MAX_ENCODED_PREVIEWS:
            break
        token = match.group(0)
        raw = _decode_base64_token(token)
        if raw is None or len(raw) < 12:
            continue
        printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / len(raw) >= 0.85:
            previews.append(re.sub(r"\s+", " ", raw.decode("ascii", errors="ignore")))

    for match in _URLENC_SEQ_RE.finditer(text):
        if len(previews) >= _MAX_ENCODED_PREVIEWS:
            break
        raw_span = match.group(0)[:4096]
        decoded = urllib.parse.unquote(raw_span)
        if "%" in decoded:
            decoded_twice = urllib.parse.unquote(decoded)
            if decoded_twice != decoded:
                decoded = decoded_twice
        if decoded != raw_span:
            previews.append(re.sub(r"\s+", " ", decoded))

    if len(previews) < _MAX_ENCODED_PREVIEWS and _HTML_ENTITY_HINT_RE.search(text):
        sample = text[:16384]
        unescaped = _html_lib.unescape(sample)
        if unescaped != sample:
            previews.append(re.sub(r"\s+", " ", unescaped))

    if len(previews) < _MAX_ENCODED_PREVIEWS and "\\x" in text:
        sample = text[:16384]
        if len(_HEX_ESCAPE_RE.findall(sample)) >= 4:
            decoded_hex_esc = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), sample)
            if decoded_hex_esc != sample:
                previews.append(re.sub(r"\s+", " ", decoded_hex_esc))

    if len(previews) < _MAX_ENCODED_PREVIEWS and "\\u" in text:
        sample = text[:16384]
        if len(_UNICODE_ESCAPE_RE.findall(sample)) >= 4:
            decoded_u_esc = _UNICODE_ESCAPE_RE.sub(_decode_unicode_escape_match, sample)
            if decoded_u_esc != sample:
                previews.append(re.sub(r"\s+", " ", decoded_u_esc))

    for match in _HEX_STRING_CANDIDATE_RE.finditer(text):
        if len(previews) >= _MAX_ENCODED_PREVIEWS:
            break
        hex_body = match.group(1)
        if len(hex_body) % 2 != 0:
            continue
        try:
            raw_bytes = bytes.fromhex(hex_body)
        except ValueError:
            continue
        if len(raw_bytes) < 12:
            continue
        printable = sum(1 for b in raw_bytes if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / len(raw_bytes) >= 0.85:
            previews.append(re.sub(r"\s+", " ", raw_bytes.decode("ascii", errors="ignore")))

    return previews


def _decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters hidden in Unicode Tag codepoints (U+E0020..U+E007E)."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)


def _scan_injection_findings(text: str, *, raw_text: str = "") -> list[str]:
    """Check raw, whitespace-collapsed, confusable/diacritic-folded, and encoded views."""
    collapsed = re.sub(r"[ \t\r\n]+", " ", text).strip()
    folded_raw = _fold_confusables(text)
    folded_collapsed = _fold_confusables(collapsed)
    views = (
        (text, collapsed)
        if folded_raw == text and folded_collapsed == collapsed
        else (text, collapsed, folded_raw, folded_collapsed)
    )

    findings: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if any(pattern.search(view) for view in views):
            findings.append(label)

    if raw_text and _UNICODE_TAG_CHAR_RE.search(raw_text):
        findings.append("unicode_tag_smuggling")

    previews = _extract_encoded_previews(text)
    if raw_text:
        tag_text = _decode_unicode_tags(raw_text)
        if tag_text:
            previews.append(tag_text)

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


def neutralize_structural_tags(text: str) -> tuple[str, int]:
    """Escape structural XML boundary tags and ChatML delimiters without mangling normal code."""
    normalized, _ = normalize_for_security_scan(text)
    out, xml_count = _sub_counted(
        normalized,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )
    out, delim_count = _sub_counted(
        out,
        _TEMPLATE_DELIMITER_RE,
        _neutralize_template_delimiter,
    )
    return out, xml_count + delim_count


def sanitize_untrusted_text(
    text: str,
    *,
    redact_secrets_enabled: bool = True,
    redact_pii: bool = True,
    redact_paths: bool = False,
    strict: bool = False,
    html_context: str | None = None,
) -> Tier1Result:
    """Run Tier 1 Unicode cleanup, HTML hidden-text scan, secret/PII scrubbing, and injection checks."""
    started = time.perf_counter()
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
        out, win_n = _sub_counted(out, _WIN_USER_PATH_RE, r"\1[REDACTED_USER]")
        if win_n:
            counts["user_path"] = counts.get("user_path", 0) + win_n
        out, posix_n = _sub_counted(out, _POSIX_USER_PATH_RE, r"\1[REDACTED_USER]")
        if posix_n:
            counts["user_path"] = counts.get("user_path", 0) + posix_n
        out, ip_n = _sub_counted(out, _IPV4_RE, _replace_non_loopback_ip)
        if ip_n:
            counts["ip_address"] = counts.get("ip_address", 0) + ip_n

    findings = _scan_injection_findings(out, raw_text=text or "")

    # Inspect companion CF_HTML context and inline styled HTML for pinpoint/camouflaged/hidden text.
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

    out, xml_escaped = _sub_counted(
        out,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )
    out, delim_escaped = _sub_counted(
        out,
        _TEMPLATE_DELIMITER_RE,
        _neutralize_template_delimiter,
    )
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
