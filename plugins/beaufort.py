# plugins/beaufort.py
from core.registry import register

ALPH_A, ALPH_Z = 65, 90

def _clean_key(key: bytes) -> bytes:
    return bytes(ch for ch in key.upper() if ALPH_A <= ch <= ALPH_Z)

def _beaufort_process(data: bytes, key: bytes) -> bytes:
    """
    Beaufort: C = K - P (mod 26) ; Decrypt is the same formula with C as input.
    Only letters consume key; non-letters pass through.
    """
    key = _clean_key(key)
    if not key:
        raise ValueError("beaufort: key must contain A–Z letters")
    out = bytearray()
    ki = 0
    for ch in data:
        if ALPH_A <= ch <= ALPH_Z:                # uppercase letter
            k = key[ki % len(key)] - ALPH_A
            p = ch - ALPH_A
            c = (k - p) % 26
            out.append(ALPH_A + c)
            ki += 1
        elif 97 <= ch <= 122:                      # lowercase letter
            k = key[ki % len(key)] - ALPH_A
            p = (ch - 97)
            c = (k - p) % 26
            out.append(97 + c)
            ki += 1
        else:
            out.append(ch)
    return bytes(out)

@register("beaufort", kind="polyalphabetic", hints=["enc/dec same", "letters only advance key"])
def beaufort(data: bytes, mode="enc", key="", keepcase="true", **_):
    """
    Beaufort cipher.
      - mode: enc | dec   (both do the same transform)
      - key:  keyword (A–Z; case-insensitive)
      - keepcase: preserve original case (default true)
    """
    # keepcase is inherent here (we map per original case), param kept for parity.
    s = bytes(data)
    if not key:
        raise ValueError("beaufort: key required")
    key_b = key.encode() if isinstance(key, str) else key
    return _beaufort_process(s, key_b)
