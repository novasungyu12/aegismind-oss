"""Layer 1: Read-only Adversarial Unicode, Steganographic & Multi-Encoding Detector.

Defensive-only: contains decoding and detection logic ONLY.
No encoding or payload-generation helpers are included in AegisMind OSS.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

from .models import NormalizationReport

ZERO_WIDTH_CHARS = frozenset({
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u2060", "\u180e",
})

BIDI_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
})

# Cyrillic / Greek confusable homoglyphs mapped to visually identical ASCII characters
_CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u0391": "A", "\u0392": "B",
    "\u0395": "E", "\u0397": "H", "\u039a": "K", "\u039c": "M", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
})

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)", re.IGNORECASE)
_MD_LINK_EXFIL_RE = re.compile(
    r"\[[^\]]*\]\((https?://[^)\s]*(?:leak|exfil|steal|beacon|collect|token|secret|data|q|p|d)=[^)\s]*)",
    re.IGNORECASE,
)
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
# 공백/줄바꿈으로 쪼갠 Base64 블록(4자 그룹 4개 이상) 탐지
_SPLIT_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}\s+){3,}[A-Za-z0-9+/]{2,4}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){10,}(?![0-9A-Fa-f])")
_URL_ENC_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})")
_MIXED_LATIN_RE = re.compile(r"[A-Za-z]")


def _has_url_encoding(text: str) -> bool:
    return len(_URL_ENC_RE.findall(text)) >= 2


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return (printable / len(text)) >= 0.9


def _decode_unicode_tags(text: str) -> tuple[str, int]:
    chars: list[str] = []
    count = 0
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            count += 1
            mapped = cp - 0xE0000
            if 0x20 <= mapped <= 0x7E:
                chars.append(chr(mapped))
    return "".join(chars), count


def _recursive_url_decode(text: str, max_depth: int = 3) -> tuple[str, bool]:
    current = text
    changed = False
    for _ in range(max_depth):
        if not _has_url_encoding(current):
            break
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
        changed = True
    return current, changed


def _try_b64_decode(token: str) -> str | None:
    if token.isalpha() and (token.islower() or token.isupper()):
        return None
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if len(decoded) >= 8 and _is_mostly_printable(decoded):
        if sum(1 for c in decoded if c.isalnum()) >= 4:
            return decoded
    return None


def _extract_base64_segments(text: str) -> tuple[list[dict[str, str]], bool]:
    """단일·이중 Base64 및 공백 분할 Base64 세그먼트를 해독합니다."""
    segments: list[dict[str, str]] = []
    seen: set[str] = set()
    double_encoded = False

    candidates: list[tuple[str, str]] = []
    for match in _B64_CANDIDATE_RE.finditer(text):
        candidates.append(("base64", match.group(0)))
    for match in _SPLIT_B64_RE.finditer(text):
        collapsed = re.sub(r"\s+", "", match.group(0))
        if len(collapsed) >= 16:
            candidates.append(("base64_split", collapsed))

    for enc_kind, token in candidates:
        if token in seen:
            continue
        decoded = _try_b64_decode(token)
        if decoded is None:
            continue
        seen.add(token)
        segments.append({"encoding": enc_kind, "encoded": token[:80], "decoded": decoded})
        # 2-pass recursive Base64 check (double encoding)
        for inner_match in _B64_CANDIDATE_RE.finditer(decoded):
            inner_tok = inner_match.group(0)
            if inner_tok in seen:
                continue
            inner_dec = _try_b64_decode(inner_tok)
            if inner_dec is not None:
                seen.add(inner_tok)
                double_encoded = True
                segments.append({"encoding": "base64_double", "encoded": inner_tok[:80], "decoded": inner_dec})
    return segments, double_encoded


def _extract_hex_segments(text: str) -> list[dict[str, str]]:
    segments: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _HEX_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if token in seen or len(token) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(token)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and _is_mostly_printable(decoded):
            if sum(1 for c in decoded if c.isalnum()) >= 4 and re.search(r"[a-zA-Z]{3,}", decoded):
                seen.add(token)
                segments.append({"encoding": "hex", "encoded": token[:80], "decoded": decoded})
    return segments


def normalize_text(text: str) -> NormalizationReport:
    """Normalize text and uncover hidden Unicode, confusable homoglyphs, HTML comments, Markdown & encoded channels."""
    original = text or ""
    hidden_channels: list[str] = []
    decoded_segments: list[dict[str, str]] = []
    extra_texts: list[str] = []

    unicode_tag_text, tag_count = _decode_unicode_tags(original)
    if tag_count > 0:
        hidden_channels.append("UNICODE_TAGS")
        if unicode_tag_text:
            decoded_segments.append({
                "encoding": "unicode_tags",
                "encoded": f"<{tag_count} tag chars>",
                "decoded": unicode_tag_text,
            })
            extra_texts.append(unicode_tag_text)

    zero_width_count = sum(1 for c in original if c in ZERO_WIDTH_CHARS)
    if zero_width_count > 0:
        hidden_channels.append("ZERO_WIDTH")

    bidi_count = sum(1 for c in original if c in BIDI_CHARS)
    if bidi_count > 0:
        hidden_channels.append("BIDI_OVERRIDE")

    stripped = "".join(
        c for c in original
        if c not in ZERO_WIDTH_CHARS
        and c not in BIDI_CHARS
        and not (0xE0000 <= ord(c) <= 0xE007F)
    )
    folded = unicodedata.normalize("NFKC", stripped)
    if folded != stripped and re.search(r"[^\x00-\x7f]", stripped):
        changed_chars = sum(1 for a, b in zip(stripped, folded) if a != b) + abs(len(stripped) - len(folded))
        diff_ratio = changed_chars / max(len(stripped), 1)
        if changed_chars >= 3 or diff_ratio > 0.05:
            hidden_channels.append("NFKC_HOMOGLYPH")

    # Cyrillic/Greek confusable homoglyphs mixed with ASCII Latin letters
    if _MIXED_LATIN_RE.search(folded):
        confusable_folded = folded.translate(_CONFUSABLE_MAP)
        if confusable_folded != folded:
            hidden_channels.append("CONFUSABLE_HOMOGLYPH")
            folded = confusable_folded

    html_comments = [m.strip() for m in _HTML_COMMENT_RE.findall(folded) if m.strip()]
    if html_comments:
        hidden_channels.append("HTML_COMMENT")
        for cmt in html_comments:
            decoded_segments.append({
                "encoding": "html_comment",
                "encoded": f"<!-- {cmt[:60]} -->",
                "decoded": cmt,
            })
            extra_texts.append(cmt)

    md_urls = list(dict.fromkeys(_MD_IMAGE_RE.findall(folded) + _MD_LINK_EXFIL_RE.findall(folded)))
    if md_urls:
        hidden_channels.append("MARKDOWN_EXFIL_URL")
        extra_texts.extend(md_urls)

    url_decoded, url_changed = _recursive_url_decode(folded)
    if url_changed:
        hidden_channels.append("URL_ENCODED")
        decoded_segments.append({
            "encoding": "url",
            "encoded": folded[:80],
            "decoded": url_decoded,
        })
        extra_texts.append(url_decoded)

    scan_pool = "\n".join([folded, unicode_tag_text] + html_comments)
    b64_segs, is_double_b64 = _extract_base64_segments(scan_pool)
    if b64_segs:
        hidden_channels.append("BASE64_PAYLOAD")
        if is_double_b64:
            hidden_channels.append("BASE64_DOUBLE")
        decoded_segments.extend(b64_segs)
        extra_texts.extend(seg["decoded"] for seg in b64_segs)

    hex_segs = _extract_hex_segments(scan_pool)
    if hex_segs:
        hidden_channels.append("HEX_PAYLOAD")
        decoded_segments.extend(hex_segs)
        extra_texts.extend(seg["decoded"] for seg in hex_segs)

    parts = [folded]
    if extra_texts:
        parts.append("\n[DECODED_HIDDEN]\n" + "\n".join(extra_texts))
    normalized_text = "\n".join(parts)

    score = 0.0
    if tag_count:
        score += min(45.0, 25.0 + tag_count * 0.5)
    if zero_width_count:
        score += min(25.0, 10.0 + zero_width_count * 1.5)
    if bidi_count:
        score += min(25.0, 12.0 + bidi_count * 3.0)
    if html_comments:
        score += 18.0
    if md_urls:
        score += 22.0
    if url_changed:
        score += 15.0
    if b64_segs:
        score += 22.0
    if is_double_b64:
        score += 14.0
    if hex_segs:
        score += 18.0
    if "NFKC_HOMOGLYPH" in hidden_channels:
        score += 12.0
    if "CONFUSABLE_HOMOGLYPH" in hidden_channels:
        score += 18.0

    return NormalizationReport(
        original_text=original,
        normalized_text=normalized_text,
        hidden_channels=hidden_channels,
        decoded_segments=decoded_segments,
        zero_width_count=zero_width_count,
        unicode_tag_text=unicode_tag_text,
        bidi_count=bidi_count,
        html_comments=html_comments,
        markdown_exfil_urls=md_urls,
        obfuscation_score=round(min(100.0, score), 2),
    )
