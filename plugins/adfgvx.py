# plugins/adfgvx.py
from core.registry import register

AXIS = b"ADFGVX"  # 6 symbols

def _dedup(seq: bytes) -> bytes:
    seen = set()
    out = bytearray()
    for ch in seq:
        if ch not in seen:
            out.append(ch); seen.add(ch)
    return bytes(out)

def _clean_pt_36(data: bytes) -> bytes:
    """Keep A–Z and 0–9 only, uppercase."""
    out = []
    for ch in data:
        if 97 <= ch <= 122:  # a-z -> A-Z
            ch -= 32
        if 65 <= ch <= 90 or 48 <= ch <= 57:
            out.append(ch)
    return bytes(out)

def _build_square_6x6(key) -> bytes:
    """
    Build keyed 6x6 (A-Z + 0-9). Returns 36-byte sequence row-major.
    key may be str/bytes; we keep alphanumerics only, uppercase.
    """
    if key in (None, "", b""):
        key_bytes = b""
    else:
        key_bytes = key.encode() if isinstance(key, str) else key
    kb = _clean_pt_36(key_bytes)
    ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    sq = _dedup(kb + ALPH)
    if len(sq) != 36:
        raise ValueError("adfgvx: failed to build 6x6 square")
    return sq

def _make_maps(square: bytes):
    pos = {}
    rc2sym = {}
    for idx, ch in enumerate(square):
        r, c = divmod(idx, 6)
        pos[ch] = (r, c)
        rc2sym[(r, c)] = ch
    return pos, rc2sym

def _rank_key(key: bytes):
    pairs = [(ch, i) for i, ch in enumerate(key.upper())]
    pairs_sorted = sorted(pairs)  # stable, so equal letters keep order
    order = [None] * len(key)
    for rank, (_, orig_i) in enumerate(pairs_sorted):
        order[orig_i] = rank
    return order  # col_index -> rank

def _col_enc(text: bytes, key: bytes) -> bytes:
    C = len(key)
    if C <= 1:
        return text
    rows = [text[i:i+C] for i in range(0, len(text), C)]
    order = _rank_key(key)
    inv = [order.index(k) for k in range(C)]  # rank -> col
    out = bytearray()
    for rank in range(C):
        c = inv[rank]
        for r in rows:
            if c < len(r):
                out.append(r[c])
    return bytes(out)

def _col_dec(cipher: bytes, key: bytes) -> bytes:
    C = len(key)
    if C <= 1:
        return cipher
    n = len(cipher)
    rows = (n + C - 1) // C
    r = n % C
    lengths = [rows if c < r else rows - 1 for c in range(C)] if r != 0 else [rows] * C
    order = _rank_key(key)
    inv = [order.index(k) for k in range(C)]  # rank -> col
    idx = 0
    cols_data = [b""] * C
    for rank in range(C):
        c = inv[rank]
        L = lengths[c]
        cols_data[c] = cipher[idx:idx+L]
        idx += L
    out = bytearray()
    for row in range(rows):
        for c in range(C):
            col = cols_data[c]
            if row < len(col):
                out.append(col[row])
    return bytes(out)

def _frac_enc(pt: bytes, pos_map, axis: bytes = AXIS) -> bytes:
    out = bytearray()
    for ch in pt:
        r, c = pos_map[ch]
        out.append(axis[r]); out.append(axis[c])
    return bytes(out)

def _frac_dec(frac: bytes, rc2sym, axis: bytes = AXIS) -> bytes:
    axis_set = set(axis)
    seq = [ch for ch in frac if ch in axis_set]
    if len(seq) % 2 != 0:
        raise ValueError("adfgvx: odd number of fractionation symbols")
    idx_map = {axis[i]: i for i in range(6)}
    it = iter(seq)
    out = bytearray()
    for a in it:
        b = next(it)
        r = idx_map[a]; c = idx_map[b]
        out.append(rc2sym[(r, c)])
    return bytes(out)

@register("adfgvx", kind="fractionation", hints=["key=alnum", "trans=columnar-key"])
def adfgvx(data: bytes, mode="enc", key=None, trans=None, **_):
    """
    ADFGVX cipher (6x6 Polybius with A-Z0-9; axis ADFGVX) + columnar transposition.
      - mode: enc | dec
      - key: Polybius keyword (alphanumeric), optional (default straight A–Z0–9)
      - trans: columnar transposition key (required)
    Enc: clean A–Z0–9 -> fractionate -> columnar.
    Dec: inverse columnar -> defractionate.
    Output is uppercase alphanumerics (no spaces).
    """
    if trans in (None, "", b""):
        raise ValueError("adfgvx: 'trans' (columnar key) is required")

    trans_b = trans.encode() if isinstance(trans, str) else trans
    square = _build_square_6x6(key)
    pos, rc2sym = _make_maps(square)

    s = bytes(data)
    if str(mode).startswith("dec"):
        frac = _col_dec(s.upper(), trans_b.upper())
        pt = _frac_dec(frac, rc2sym, AXIS)
        return pt
    else:
        pt = _clean_pt_36(s)
        frac = _frac_enc(pt, pos, AXIS)
        ct = _col_enc(frac, trans_b.upper())
        return ct
