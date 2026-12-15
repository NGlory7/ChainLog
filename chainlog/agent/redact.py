"""Veri minimizasyonu: şifrelemeden ÖNCE sırları maskele.

Loglar denetçiye şifreli gider; ama parola/token gibi sırların denetçi tarafından da
görülmemesi gerekir (en az yetki ilkesi). Maskeleme agent üzerinde, şifrelemeden önce
yapılır; maskelenmiş değer hiçbir yere ulaşmaz.
"""

from __future__ import annotations

import re
from typing import Any

MASK = "[REDACTED]"

DEFAULT_PATTERNS: list[tuple[str, str]] = [
    # Önce Bearer: aksi halde "Authorization: Bearer x" içinde yalnızca "Bearer" maskelenip token açıkta kalır
    (r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 " + MASK),
    # anahtar=değer biçimindeki sırlar: password=..., "token": "...", api_key: ...
    (r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|authorization)"
     r"(\"?\s*[:=]\s*\"?)([^\s\"',;&]+)", r"\1\2" + MASK),
    (r"clk_(?:ing|aud|adm|age)_[A-Za-z0-9_-]{20,}", MASK),  # ChainLog token'ları
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", MASK),
    (r"(?i)\b(AKIA|ASIA)[A-Z0-9]{16}\b", MASK),  # AWS erişim anahtarı
]

_CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _mask_cards(text: str) -> str:
    def repl(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[REDACTED-CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    return _CARD.sub(repl, text)


class Redactor:
    def __init__(self, enabled: bool = True, extra_patterns: list[str] | None = None) -> None:
        self.enabled = enabled
        self.rules = [(re.compile(p), r) for p, r in DEFAULT_PATTERNS]
        self.rules += [(re.compile(p), MASK) for p in (extra_patterns or [])]
        self.count = 0

    def text(self, value: str) -> str:
        if not self.enabled or not value:
            return value
        out = value
        for rx, repl in self.rules:
            out = rx.sub(repl, out)
        out = _mask_cards(out)
        if out != value:
            self.count += 1
        return out

    def value(self, v: Any) -> Any:
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, dict):
            return {k: self.value(x) for k, x in v.items()}
        if isinstance(v, list):
            return [self.value(x) for x in v]
        return v
