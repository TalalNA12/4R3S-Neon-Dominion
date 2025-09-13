# plugins/runningkey.py
from core.registry import register

ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"

def _is_alpha(b): return (65 <= b <= 90) or (97 <= b <= 122)
def _to_upper(b): return b & ~32  # fast ASCII upper
def _is_lower(b): return 97 <= b <= 122

def _norm_key(key):
    # keep letters only; must have at least 1
    if isinstance(key, str):
        key = key.encode()
    key = bytes([b for b in key if _is_alpha(b)])
    if not key:
        raise ValueError("runningkey: key must contain at least one letter A–Z")
    return key

def _rk_enc(data: bytes, key: bytes, keepcase: bool) -> bytes:
    out = bytearray(len(data))
    j = 0
    klen = len(key)
    for i, ch in enumerate(data):
        if _is_alpha(ch):
            p = _to_upper(ch) - 65
            k = _to_upper(key[j % klen]) - 65
            c = (p + k) % 26 + 65
            if keepcase and _is_lower(ch):
                c += 32
            out[i] = c
            j += 1
        else:
            out[i] = ch
    return bytes(out)

def _rk_dec(data: bytes, key: bytes, keepcase: bool) -> bytes:
    out = bytearray(len(data))
    j = 0
    klen = len(key)
    for i, ch in enumerate(data):
        if _is_alpha(ch):
            c = _to_upper(ch) - 65
            k = _to_upper(key[j % klen]) - 65
            p = (c - k) % 26 + 65
            if keepcase and _is_lower(ch):
                p += 32
            out[i] = p
            j += 1
        else:
            out[i] = ch
    return bytes(out)

@register("runningkey", kind="cipher", hints=["book cipher", "key is long text", "A–Z only"])
def runningkey(data: bytes, mode="enc", key="", keepcase="false", **_):
    """
    Running-Key Vigenère (book cipher).
      - mode: enc | dec
      - key: the long key text (letters only are used; others ignored)
      - keepcase: true/false (preserve input letter case)
    Only letters A–Z are shifted; others pass through and don't consume key.
    """
    s = bytes(data)
    keep = str(keepcase).lower() == "true"
    key_b = _norm_key(key)

    if str(mode).startswith("dec"):
        return _rk_dec(s, key_b, keep)
    else:
        return _rk_enc(s, key_b, keep)
