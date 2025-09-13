# plugins/porta.py
from core.registry import register

ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Porta uses 13 fixed pairings per key letter pair: (A/B)->0, (C/D)->1, ... (Y/Z)->12
# For each pairing k, letters map in disjoint pairs like:
#   k=0:  A<->N, B<->O, C<->P, ..., M<->Z
#   k=1:  A<->Z, B<->M, C<->N, ..., M<->Y
# (This makes the cipher reciprocal: same transform for enc/dec.)

# Precompute 13 translation tables (bytes->bytes for uppercase)
def _build_tables():
    tables = []
    for k in range(13):
        # left = A..M rotated by k; right = N..Z rotated by k
        left  = [ord('A') + ((i + 0) % 13) for i in range(13)]  # 0..12
        right = [ord('N') + ((i + 0) % 13) for i in range(13)]  # 13..25
        # For k>0, rotate both halves by k (cyclic within their 13-letter halves)
        if k:
            left  = left[k:]  + left[:k]
            right = right[k:] + right[:k]
        # Build a 26-byte identity then plug pair mappings
        tbl = list(range(256))
        # Map A..M <-> N..Z according to current k-alignment
        for i in range(13):
            a = left[i]
            b = right[i]
            tbl[a] = b
            tbl[b] = a
        tables.append(bytes(tbl))
    return tables

_TABLES = _build_tables()

def _porta_shift_for_keybyte(kb: int) -> int:
    # Accept key letter A..Z (case-insensitive). Groups:
    # (A,B)->0, (C,D)->1, ... (Y,Z)->12
    if 65 <= kb <= 90:   # 'A'..'Z'
        idx = kb - 65
    elif 97 <= kb <= 122:  # 'a'..'z'
        idx = kb - 97
    else:
        return 0
    return idx // 2  # integer 0..12

def _apply_porta(pt: bytes, key: bytes, keepcase: bool) -> bytes:
    out = bytearray(len(pt))
    klen = len(key)
    j = 0
    for i, ch in enumerate(pt):
        if 65 <= ch <= 90 or 97 <= ch <= 122:  # alphabetic
            kb = key[j % klen]
            k = _porta_shift_for_keybyte(kb)
            up = ch & ~32  # uppercase version
            mapped = _TABLES[k][up]
            # restore case if needed
            if keepcase and 97 <= ch <= 122:
                mapped += 32
            out[i] = mapped
            j += 1
        else:
            out[i] = ch
    return bytes(out)

@register("porta", kind="cipher", hints=["reciprocal", "A–Z only", "key letters group by pairs"])
def porta(data: bytes, mode="enc", key="", keepcase="false", **_):
    """
    Porta cipher (reciprocal, enc==dec).
      - key: required (letters A–Z); non-letters in key ignored
      - keepcase: true/false (default false)
      - mode: enc | dec (identical transform)
    Non-letters in input pass through.
    """
    if not key:
        raise ValueError("porta: 'key' is required")
    key_b = key.encode() if isinstance(key, str) else key
    # Keep only letters in key; must have at least 1
    key_b = bytes([c for c in key_b if (65 <= c <= 90) or (97 <= c <= 122)])
    if not key_b:
        raise ValueError("porta: key must contain at least one letter A–Z")
    keep = str(keepcase).lower() == "true"

    s = bytes(data)
    return _apply_porta(s, key_b, keep)
