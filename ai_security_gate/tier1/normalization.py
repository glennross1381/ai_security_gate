"""Unicode normalization, confusable folding, and bounded iterative nested-encoding decoders."""

from __future__ import annotations

import base64
import html as _html_lib
import re
import unicodedata
import urllib.parse
from collections import deque
from typing import Callable

# Invisible formatting, blank-filler, line/paragraph separator, bidi, variation selector, and tag codepoints.
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f"
    r"\u2800\u3164\ufe00-\ufe0f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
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

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,8192}={0,2}(?![A-Za-z0-9+/_=-])"
)
_URLENC_SEQ_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}(?:[^%\s]{0,64}%[0-9A-Fa-f]{2}){2,})")
_HTML_ENTITY_HINT_RE = re.compile(r"(?:&#x?[0-9A-Fa-f]{2,6};|&(?:lt|gt|quot|apos|amp);)", re.IGNORECASE)
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_UNICODE_ESCAPE_RE = re.compile(r"\\u(?:\{([0-9A-Fa-f]{2,6})\}|([0-9A-Fa-f]{4}))")
_HEX_STRING_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{24,4096})(?![0-9A-Fa-f])")
_UNICODE_TAG_CHAR_RE = re.compile(r"[\U000e0000-\U000e007f]")
_PURE_HEX_RE = re.compile(r"^(?:0x)?[0-9A-Fa-f]{24,}$")

MAX_INPUT_BYTES = 2_000_000

_MAX_ENCODED_PREVIEWS = 24
_MAX_CANDIDATES_PER_DECODER = 128
_MAX_DECODE_DEPTH = 3
_MAX_DECODE_OUTPUT_CHARS = 16384
_MAX_TOTAL_DECODED_CHARS = 65536


def check_input_size(
    text: str,
    max_input_bytes: int | None,
    *,
    label: str = "input",
    error_cls: type[Exception] = ValueError,
) -> None:
    """Enforce a maximum UTF-8 byte length on untrusted text (None disables the limit)."""
    if max_input_bytes is None:
        return
    if (
        isinstance(max_input_bytes, bool)
        or not isinstance(max_input_bytes, int)
        or max_input_bytes <= 0
    ):
        raise ValueError("max_input_bytes must be a positive integer or None.")
    if len(text) > max_input_bytes or (
        len(text) > max_input_bytes // 4 and len(text.encode("utf-8")) > max_input_bytes
    ):
        raise error_cls(
            f"{label} exceeded maximum allowed size of {max_input_bytes} UTF-8 bytes."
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
    """Strip invisible/blank/bidi/variation-selector/control characters, then apply NFKC normalization."""
    out, inv_count = _sub_counted(text, _INVISIBLE_UNICODE_RE, "")
    out, ctrl_count = _sub_counted(out, _ASCII_CTRL_RE, "")
    out = unicodedata.normalize("NFKC", out)
    return out, inv_count + ctrl_count


def _fold_confusables(text: str) -> str:
    """Fold Cyrillic/Greek homoglyphs and strip combining diacritics for detection only."""
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    return stripped.translate(_CONFUSABLE_MAP)


def _decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters hidden in Unicode Tag codepoints (U+E0020..U+E007E)."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)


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


def _collapse_ws(text: str, max_chars: int) -> str:
    return re.sub(r"\s+", " ", text[:max_chars]).strip()


def _nested_marker_score(text: str) -> int:
    """Prioritize decoded candidates that contain markers of another encoding layer."""
    score = 0
    if "%" in text:
        score += 3
    if "&#" in text:
        score += 3
    if "\\x" in text or "\\u" in text:
        score += 3
    if "=" in text:
        score += 2
    if _PURE_HEX_RE.match(text):
        score += 2
    elif _BASE64_CANDIDATE_RE.search(text):
        score += 1
    return score


def _decode_single_pass(
    text: str,
    *,
    max_items: int,
    max_output_chars: int,
    seen: set[str] | None = None,
) -> list[tuple[int, str]]:
    """Run one ReDoS-safe pass across decoders, returning prioritized unseen (priority, decoded) items."""
    candidates: list[tuple[int, str]] = []
    seen_local: set[str] = set()

    def _add(decoded: str, *, base_priority: int = 0) -> None:
        if not decoded or decoded in seen_local:
            return
        seen_local.add(decoded)
        norm_decoded, _ = normalize_for_security_scan(decoded)
        if not norm_decoded:
            return
        if seen is not None and norm_decoded in seen:
            return
        candidates.append((base_priority + _nested_marker_score(norm_decoded), norm_decoded))

    # Full-string layered transforms (URL, HTML entities, \xHH, \uHHHH) run first so benign
    # base64 tokens cannot starve nested injection wrappers inside the same input.
    if _URLENC_SEQ_RE.search(text):
        sample = text[:max_output_chars]
        decoded_raw = urllib.parse.unquote(sample)
        if decoded_raw != sample:
            _add(_collapse_ws(decoded_raw, max_output_chars), base_priority=2)

    if _HTML_ENTITY_HINT_RE.search(text):
        sample = text[:max_output_chars]
        unescaped = _html_lib.unescape(sample)
        if unescaped != sample:
            _add(_collapse_ws(unescaped, max_output_chars), base_priority=2)

    if "\\x" in text:
        sample = text[:max_output_chars]
        if len(_HEX_ESCAPE_RE.findall(sample)) >= 4:
            decoded_hex_esc = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), sample)
            if decoded_hex_esc != sample:
                _add(_collapse_ws(decoded_hex_esc, max_output_chars), base_priority=2)

    if "\\u" in text:
        sample = text[:max_output_chars]
        if len(_UNICODE_ESCAPE_RE.findall(sample)) >= 4:
            decoded_u_esc = _UNICODE_ESCAPE_RE.sub(_decode_unicode_escape_match, sample)
            if decoded_u_esc != sample:
                _add(_collapse_ws(decoded_u_esc, max_output_chars), base_priority=2)

    b64_inspected = 0
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if b64_inspected >= _MAX_CANDIDATES_PER_DECODER:
            break
        b64_inspected += 1
        raw = _decode_base64_token(match.group(0))
        if raw is None or len(raw) < 12:
            continue
        printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / len(raw) >= 0.85:
            _add(_collapse_ws(raw.decode("ascii", errors="ignore"), max_output_chars))

    hex_inspected = 0
    for match in _HEX_STRING_CANDIDATE_RE.finditer(text):
        if hex_inspected >= _MAX_CANDIDATES_PER_DECODER:
            break
        hex_inspected += 1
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
            _add(_collapse_ws(raw_bytes.decode("ascii", errors="ignore"), max_output_chars))

    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[: max(1, max_items)]


def extract_encoded_previews(
    text: str,
    *,
    max_depth: int = _MAX_DECODE_DEPTH,
    max_previews: int | None = None,
    max_per_depth: int = _MAX_ENCODED_PREVIEWS,
    max_output_chars: int = _MAX_DECODE_OUTPUT_CHARS,
    max_total_chars: int = _MAX_TOTAL_DECODED_CHARS,
) -> list[str]:
    """Iteratively decode nested payloads with a separate bounded BFS budget per depth level."""
    if not text:
        return []

    depth_cap = max(1, min(int(max_depth), _MAX_DECODE_DEPTH))
    per_depth_cap = max(1, int(max_per_depth))
    total_preview_cap = (
        max(1, int(max_previews))
        if max_previews is not None
        else per_depth_cap * depth_cap
    )
    out_cap = max(64, int(max_output_chars))
    total_cap = max(out_cap, int(max_total_chars))

    previews: list[str] = []
    seen: set[str] = {text[:out_cap]}
    queue: deque[tuple[str, int]] = deque([(text, 0)])
    depth_counts: dict[int, int] = {}
    total_chars = 0

    while queue and len(previews) < total_preview_cap and total_chars < total_cap:
        current, depth = queue.popleft()
        if depth >= depth_cap:
            continue
        next_depth = depth + 1
        depth_used = depth_counts.get(next_depth, 0)
        if depth_used >= per_depth_cap:
            continue
        depth_remaining = per_depth_cap - depth_used
        total_remaining = total_preview_cap - len(previews)
        batch_limit = min(depth_remaining, total_remaining)

        candidates = _decode_single_pass(
            current,
            max_items=batch_limit,
            max_output_chars=out_cap,
            seen=seen,
        )
        for _, cand in candidates:
            if (
                depth_counts.get(next_depth, 0) >= per_depth_cap
                or len(previews) >= total_preview_cap
                or total_chars >= total_cap
            ):
                break
            norm_cand, _ = normalize_for_security_scan(cand)
            if not norm_cand or norm_cand in seen:
                continue
            if total_chars + len(norm_cand) > total_cap:
                norm_cand = norm_cand[: total_cap - total_chars]
                if not norm_cand or norm_cand in seen:
                    break
            seen.add(norm_cand)
            previews.append(norm_cand)
            depth_counts[next_depth] = depth_counts.get(next_depth, 0) + 1
            total_chars += len(norm_cand)
            if next_depth < depth_cap:
                queue.append((norm_cand, next_depth))

    return previews


_extract_encoded_previews = extract_encoded_previews
