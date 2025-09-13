# plugins/keyword_sub.py
from core.registry import register

ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"

def _norm_key(key):
    if key is None:
        raise ValueError("keyword_sub: key is required")
    k = key.encode() if isinstance(key, str) else key
    k = bytes(ch for ch in k.upper() if 65 <= ch <= 90)
    if not k:
        raise ValueError("keyword_sub: key must contain A–Z letters")
    return k

def _build_subst_alphabet(key_bytes: bytes) -> bytes:
    seen = set()
    out = bytearray()
    for ch in key_bytes:
        if ch not in seen:
            seen.add(ch); out.append(ch)
    for ch in ALPH:
        if ch not in seen:
            out.append(ch)
    return bytes(out)  # 26 bytes

def _enc_byte(ch: int, subst: bytes) -> int:
    if 65 <= ch <= 90:
        return subst[ch - 65]
    if 97 <= ch <= 122:
        return subst[ch - 97] + 32
    return ch

def _dec_byte(ch: int, subst: bytes) -> int:
    if 65 <= ch <= 90:
        pos = subst.find(ch)
        return 65 + pos if pos >= 0 else ch
    if 97 <= ch <= 122:
        pos = subst.find(ch - 32)
        return 97 + pos if pos >= 0 else ch
    return ch

@register("keyword_sub", kind="substitution", hints=["key=WORD", "monoalphabetic"])
def keyword_sub(data: bytes, mode="enc", key=None, **_):
    """
    Keyword substitution cipher (A–Z). Builds a 26-letter alphabet from the key,
    then substitutes letters; preserves case; non-letters pass through.
      - mode: enc | dec
      - key: keyword (e.g., SECRET)
    """
    s = bytes(data)
    k = _norm_key(key)
    subst = _build_subst_alphabet(k)
    if str(mode).startswith("dec"):
        return bytes(_dec_byte(b, subst) for b in s)
    else:
        return bytes(_enc_byte(b, subst) for b in s)
