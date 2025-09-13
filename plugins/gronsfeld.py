# plugins/gronsfeld.py
from core.registry import register

ALPHA = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
M = 26

def _enc_char(ch: int, k: int) -> int:
    # ch is uppercase ASCII; k is 0..9
    if 65 <= ch <= 90:
        return 65 + ((ch - 65 + k) % M)
    return ch

def _dec_char(ch: int, k: int) -> int:
    if 65 <= ch <= 90:
        return 65 + ((ch - 65 - k) % M)
    return ch

def _normalize_keepcase(src: bytes, out_upper: bytes, keepcase: bool) -> bytes:
    if not keepcase:
        return out_upper
    res = bytearray(len(out_upper))
    for i, (orig, upc) in enumerate(zip(src, out_upper)):
        if 97 <= orig <= 122 and 65 <= upc <= 90:  # orig was lowercase letter
            res[i] = upc + 32
        else:
            res[i] = upc
    return bytes(res)

def _key_digits(key: str) -> list[int]:
    ks = [int(c) for c in key if c.isdigit()]
    if not ks:
        raise ValueError("gronsfeld: key must contain at least one digit (0-9)")
    return ks

@register("gronsfeld", kind="cipher", hints=["numeric key", "Vigenère-variant"])
def gronsfeld(data: bytes, mode="enc", key="123", keepcase="false", **_):
    """
    Gronsfeld cipher (Vigenère with a numeric key).
      - mode: enc | dec
      - key: digits like '314159'
      - keepcase: 'true' to preserve original case
    Only A–Z letters are shifted; other bytes pass through.
    """
    s_raw = bytes(data)
    s = s_raw.upper()
    keepcase = str(keepcase).lower() == "true"
    digits = _key_digits(str(key))
    klen = len(digits)

    out = bytearray()
    ki = 0
    for ch in s:
        if 65 <= ch <= 90:
            k = digits[ki % klen]
            out.append(_enc_char(ch, k) if mode.startswith("enc") else _dec_char(ch, k))
            ki += 1
        else:
            out.append(ch)

    return _normalize_keepcase(s_raw, bytes(out), keepcase)
