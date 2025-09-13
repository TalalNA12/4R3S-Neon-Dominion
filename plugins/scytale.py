# plugins/scytale.py
from core.registry import register

def _chunks(data: bytes, n: int):
    return [data[i:i+n] for i in range(0, len(data), n)]

def _enc_cols(data: bytes, cols: int) -> bytes:
    """
    Write the plaintext row-wise across `cols` columns,
    then read down the columns (classic scytale effect).
    """
    if cols <= 1:
        return bytes(data)
    rows = _chunks(data, cols)
    out = bytearray()
    for c in range(cols):
        for r in rows:
            if c < len(r):
                out.append(r[c])
    return bytes(out)

def _column_lengths_left(n: int, C: int):
    # first (n % C) columns are longer by 1
    rows = (n + C - 1) // C
    r = n % C
    if r == 0:
        return [rows] * C
    return [rows if c < r else rows - 1 for c in range(C)]

def _dec_cols(data: bytes, cols: int) -> bytes:
    """
    Inverse of _enc_cols. Slice the ciphertext into column chunks
    using the left-long ragged rule, then read row-wise.
    """
    if cols <= 1:
        return bytes(data)
    n = len(data)
    lens = _column_lengths_left(n, cols)
    idx = 0
    cols_data = []
    for L in lens:
        cols_data.append(data[idx:idx+L])
        idx += L
    rows = max(lens) if lens else 0
    out = bytearray()
    for r in range(rows):
        for c in range(cols):
            col = cols_data[c]
            if r < len(col):
                out.append(col[r])
    return bytes(out)

@register("scytale", kind="transposition", hints=["cols (circumference)", "simple row/column"])
def scytale(data: bytes, mode="enc", cols="auto", **_):
    """
    Scytale transposition.
      - mode: enc | dec
      - cols: number of columns (the rod circumference); required (or defaults to 5)
    Non-letters are preserved; no padding is added/removed.
    """
    s = bytes(data)
    C = 5 if cols in ("auto", None, "") else max(2, int(cols))
    if str(mode).startswith("dec"):
        return _dec_cols(s, C)
    else:
        return _enc_cols(s, C)
