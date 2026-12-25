"""HTML / CF_HTML visual smuggling inspection using stdlib HTMLParser and WCAG 2.1 contrast."""

from __future__ import annotations

import colorsys
import re
from dataclasses import dataclass
from html.parser import HTMLParser

from .redaction import redact_pii_text, redact_secrets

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

        h_str = args[0]
        if h_str.endswith("deg"):
            hue = float(h_str[:-3])
        elif h_str.endswith("turn"):
            hue = float(h_str[:-4]) * 360.0
        elif h_str.endswith("rad"):
            hue = float(h_str[:-3]) * (180.0 / 3.141592653589793)
        else:
            hue = float(h_str)
        sat = max(0.0, min(1.0, float(args[1].rstrip("%")) / 100.0))
        light = max(0.0, min(1.0, float(args[2].rstrip("%")) / 100.0))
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
    if unit in ("px", "pt"):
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
    truncated = len(html) > _MAX_HTML_INSPECT_CHARS
    bounded = html[:_MAX_HTML_INSPECT_CHARS]
    first_tag = bounded.find("<")
    if first_tag < 0:
        return (["html_inspection_truncated"], []) if truncated else ([], [])
    doc = bounded[first_tag:]
    has_markers = bool(_CF_START_FRAGMENT_RE.search(doc))
    parser = _HiddenHtmlInspector(has_fragment_markers=has_markers)
    try:
        parser.feed(doc)
        parser.close()
        parser._flush_hidden_buf()
    except Exception:
        parser._flush_hidden_buf()
    findings = parser.findings
    if truncated and "html_inspection_truncated" not in findings:
        findings.append("html_inspection_truncated")
    return findings, parser.snippets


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
