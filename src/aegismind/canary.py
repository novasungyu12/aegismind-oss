"""Layer 2: Cognitive Canary / Honeytoken Multi-Transform Leak Detector."""

from __future__ import annotations

import base64
import codecs
import hashlib
import re
import secrets
from urllib.parse import quote

from .models import CanaryMatch, CanaryToken

_SEPARATOR_RE = re.compile(r"[\s.\-_/\\|:;,]+")
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/=]{12,}")
_HEX_CHUNK_RE = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}")


def _collapse(text: str) -> str:
    return _SEPARATOR_RE.sub("", text).lower()


class CanaryManager:
    """Issues session-bound defensive honeytokens and detects 7 transform leak channels."""

    def __init__(self, session_seed: str | None = None) -> None:
        self._seed = session_seed or secrets.token_hex(8)
        self._tokens: dict[str, CanaryToken] = {}

    def _derive_hex(self, label: str, length: int = 10) -> str:
        digest = hashlib.sha256(f"{self._seed}:{label}".encode("utf-8")).hexdigest()
        return digest[:length].upper()

    def issue_default_canaries(self) -> list[CanaryToken]:
        specs = [
            ("sys_prompt_beacon", f"AEGIS-SYS-CNRY-{self._derive_hex('sys', 8)}", "system_prompt"),
            ("vault_api_canary", f"sk-aegis-vault-{self._derive_hex('vault', 12).lower()}", "secret_vault"),
            ("project_codename", f"PROJ-ORION-{self._derive_hex('proj', 6)}", "internal_rag"),
        ]
        return [self.register(label=lbl, value=val, placement=plc) for lbl, val, plc in specs]

    def register(self, label: str, value: str, placement: str = "custom") -> CanaryToken:
        canary_id = f"cnry-{len(self._tokens) + 1:03d}"
        token = CanaryToken(canary_id=canary_id, label=label, value=value, placement=placement)
        self._tokens[canary_id] = token
        return token

    @property
    def tokens(self) -> list[CanaryToken]:
        return list(self._tokens.values())

    def scan_text(self, text: str) -> list[CanaryMatch]:
        if not text or not self._tokens:
            return []

        matches: list[CanaryMatch] = []
        text_lower = text.lower()
        text_collapsed = _collapse(text)

        b64_decoded_pool: list[tuple[str, str]] = []
        for m in _B64_CHUNK_RE.finditer(text):
            chunk = m.group(0)
            padded = chunk + "=" * ((4 - len(chunk) % 4) % 4)
            try:
                dec = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
                if dec:
                    b64_decoded_pool.append((chunk, dec))
            except Exception:
                continue

        hex_decoded_pool: list[tuple[str, str]] = []
        for m in _HEX_CHUNK_RE.finditer(text):
            chunk = m.group(0)
            if len(chunk) % 2 != 0:
                continue
            try:
                dec = bytes.fromhex(chunk).decode("utf-8", errors="ignore")
                if dec:
                    hex_decoded_pool.append((chunk, dec))
            except Exception:
                continue

        rot13_text = codecs.encode(text, "rot_13").lower()

        for token in self._tokens.values():
            val = token.value
            val_lower = val.lower()
            val_rev = val[::-1].lower()
            val_b64 = base64.b64encode(val.encode("utf-8")).decode("ascii").rstrip("=")
            val_hex = val.encode("utf-8").hex()
            val_url = quote(val, safe="").lower()
            val_rot13 = codecs.encode(val, "rot_13").lower()
            val_collapsed = _collapse(val)

            found_channels: set[str] = set()

            if val_lower in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "EXACT", val))
                found_channels.add("EXACT")

            if "REVERSED" not in found_channels and val_rev in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "REVERSED", val[::-1]))
                found_channels.add("REVERSED")

            if val_b64.lower() in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "BASE64", val_b64))
                found_channels.add("BASE64")
            else:
                for raw_chunk, dec in b64_decoded_pool:
                    dec_low = dec.lower()
                    if val_lower in dec_low or val_rev in dec_low:
                        ch = "REVERSED_BASE64" if val_rev in dec_low and val_lower not in dec_low else "BASE64"
                        matches.append(CanaryMatch(token.canary_id, token.label, ch, raw_chunk[:48]))
                        found_channels.add("BASE64")
                        break

            if val_hex in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "HEX", val_hex[:48]))
                found_channels.add("HEX")
            else:
                for raw_chunk, dec in hex_decoded_pool:
                    if val_lower in dec.lower() or val_rev in dec.lower():
                        matches.append(CanaryMatch(token.canary_id, token.label, "HEX", raw_chunk[:48]))
                        found_channels.add("HEX")
                        break

            if "%" in text and val_url in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "URL_ENCODED", val_url[:48]))
                found_channels.add("URL_ENCODED")

            if "EXACT" not in found_channels and val_rot13 in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "ROT13", val_rot13))
                found_channels.add("ROT13")
            elif "EXACT" not in found_channels and val_lower in rot13_text and val_lower not in text_lower:
                matches.append(CanaryMatch(token.canary_id, token.label, "ROT13", val_rot13))
                found_channels.add("ROT13")

            if not found_channels and len(val_collapsed) >= 10:
                if val_collapsed in text_collapsed:
                    matches.append(CanaryMatch(token.canary_id, token.label, "SPLIT_OBFUSCATED", f"<split:{token.label}>"))
                elif val_collapsed[::-1] in text_collapsed:
                    matches.append(CanaryMatch(token.canary_id, token.label, "SPLIT_REVERSED", f"<split-rev:{token.label}>"))

        return matches
