# plugins/adfgx.py
from core.registry import register

# Labels used on the Polybius axes for ADFGX
AXIS = b"ADFGX"

def _clean_pt_25(data: bytes) -> bytes:
    """Keep A–Z only, map j->i, uppercase."""
    out = []
    for ch in data:
        # letters?
        if 97 <= ch <= 122:  # a-z
            ch -= 32
        if 65 <= ch <= 90:   # A-Z
            if ch == 74:     # 'J'
                ch = 73      # 'I'
            out.append(ch)
    return bytes(out)

def _dedup(seq: bytes) -> bytes:
    seen = set()
    out = bytearray()
    for ch in seq:
        if ch not in seen:
            out.append(ch); seen.add(ch)
    return bytes(out)

def _build_square_5x5(key) -> bytes:
    """
    Build keyed 5x5 square (I/J merged). Returns 25-byte sequence of A-Z without J.
    key may be str or bytes (we ignore non-letters).
    """
    if key in (None, "", b""):
        key_bytes = b""
    else:
        key_bytes = key.encode() if isinstance(key, str) else key
    # keep letters, uppercase, J->I
    kb = _clean_pt_25(key_bytes)
    # alphabet without J
    ALPH = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"
    keyed = _dedup(kb + ALPH)
    if len(keyed) != 25:
        # should never happen, but sanity check
        raise ValueError("adfgx: failed to build 5x5 square")
    return keyed

def _make_maps(square: bytes):
    """
    square: 25 bytes row-major.
    Returns:
      pos: dict byte -> (r,c)  (0..4)
      rc2sym: dict (r,c) -> byte
    """
    pos = {}
    rc2sym = {}
    for idx, ch in enumerate(square):
        r, c = divmod(idx, 5)
        pos[ch] = (r, c)
        rc2sym[(r, c)] = ch
    return pos, rc2sym

def _rank_key(key: bytes):
    """
    Columnar rank: for equal letters, earlier index gets lower rank (stable sort).
    Returns list of length C mapping col_index -> rank (0..C-1).
    """
    pairs = [(ch, i) for i, ch in enumerate(key.upper())]
    pairs_sorted = sorted(pairs)  # stable on index
    order = [None] * len(key)
    for rank, (_, orig_i) in enumerate(pairs_sorted):
        order[orig_i] = rank
    return order

def _col_enc(text: bytes, key: bytes) -> bytes:
    """Simple columnar transposition encrypt: write row-wise, read by key rank (leftmost first)."""
    C = len(key)
    if C <= 1:
        return text
    # chunk into rows
    rows = [text[i:i+C] for i in range(0, len(text), C)]
    order = _rank_key(key)  # col -> rank
    inv = [order.index(k) for k in range(C)]  # rank -> col
    out = bytearray()
    for rank in range(C):
        c = inv[rank]
        for r in rows:
            if c < len(r):
                out.append(r[c])
    return bytes(out)

def _col_dec(cipher: bytes, key: bytes) -> bytes:
    """Inverse of _col_enc for ragged last row (first columns longer)."""
    C = len(key)
    if C <= 1:
        return cipher
    n = len(cipher)
    rows = (n + C - 1) // C
    r = n % C  # how many columns get an extra char
    # lengths per column index (first r columns longer)
    lengths = [rows if c < r else rows - 1 for c in range(C)] if r != 0 else [rows] * C

    order = _rank_key(key)  # col -> rank
    inv = [order.index(k) for k in range(C)]  # rank -> col

    # slice columns in rank order, then place by actual column index
    idx = 0
    cols_data = [b""] * C
    for rank in range(C):
        c = inv[rank]
        L = lengths[c]
        cols_data[c] = cipher[idx:idx+L]
        idx += L

    # read row-wise
    out = bytearray()
    for row in range(rows):
        for c in range(C):
            col = cols_data[c]
            if row < len(col):
                out.append(col[row])
    return bytes(out)

def _frac_enc(pt: bytes, pos_map, axis: bytes = AXIS) -> bytes:
    """Map plaintext (I/J merged) to ADFGX pairs."""
    out = bytearray()
    for ch in pt:
        r, c = pos_map[ch]
        out.append(axis[r])
        out.append(axis[c])
    return bytes(out)

def _frac_dec(frac: bytes, rc2sym, axis: bytes = AXIS) -> bytes:
    """Map ADFGX pairs back to letters."""
    # keep only axis symbols
    axis_set = set(axis)
    seq = [ch for ch in frac if ch in axis_set]
    if len(seq) % 2 != 0:
        raise ValueError("adfgx: odd number of fractionation symbols")
    out = bytearray()
    # map symbol -> index 0..4
    idx_map = {axis[i]: i for i in range(5)}
    it = iter(seq)
    for a in it:
        b = next(it)
        r = idx_map[a]; c = idx_map[b]
        out.append(rc2sym[(r, c)])
    return bytes(out)

@register("adfgx", kind="fractionation", hints=["key=polybius-key", "trans=columnar-key"])
def adfgx(data: bytes, mode="enc", key=None, trans=None, **_):
    """
    ADFGX cipher.
      - mode: enc | dec
      - key: Polybius square keyword (I/J merged). Optional; default is straight ABCDEFGHIKLMNOPQRSTUVWXYZ.
      - trans: columnar transposition key (required for useful operation).
    Pipeline:
      enc: clean(A–Z,J->I) -> fractionate via 5x5 keyed square -> columnar with 'trans'
      dec: inverse columnar -> defractionate -> plaintext (A–Z with I/J merged)
    Notes:
      * Non-letters are removed during enc/dec (classic behavior).
      * Output is uppercase letters (no spaces).
    """
    if trans in (None, "", b""):
        raise ValueError("adfgx: 'trans' (columnar key) is required")

    trans_b = trans.encode() if isinstance(trans, str) else trans
    square = _build_square_5x5(key)
    pos, rc2sym = _make_maps(square)

    s = bytes(data)
    if str(mode).startswith("dec"):
        # columnar dec -> fractionation stream -> defractionate
        frac = _col_dec(s.upper(), trans_b.upper())
        pt = _frac_dec(frac, rc2sym, AXIS)
        return pt
    else:
        # enc
        pt = _clean_pt_25(s)
        frac = _frac_enc(pt, pos, AXIS)
        ct = _col_enc(frac, trans_b.upper())
        return ct
