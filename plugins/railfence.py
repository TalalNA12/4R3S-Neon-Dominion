# plugins/railfence.py
from core.registry import register

def _zigzag_rows(n: int, rails: int):
    """Yield the rail index (row) for each character position 0..n-1."""
    if rails <= 1 or rails >= n:
        return [0] * n
    rows = []
    r, step = 0, 1
    for _ in range(n):
        rows.append(r)
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    return rows

def _encode(pt: bytes, rails: int) -> bytes:
    n = len(pt)
    if rails <= 1 or rails >= n:
        return pt
    rows = _zigzag_rows(n, rails)
    # collect chars row-wise
    buckets = [[] for _ in range(rails)]
    for ch, rr in zip(pt, rows):
        buckets[rr].append(ch)
    out = bytearray()
    for b in buckets:
        out.extend(b)
    return bytes(out)

def _decode(ct: bytes, rails: int) -> bytes:
    n = len(ct)
    if rails <= 1 or rails >= n:
        return ct
    rows = _zigzag_rows(n, rails)
    # count how many chars per row
    counts = [rows.count(i) for i in range(rails)]
    # slice ciphertext into per-row chunks
    slices, idx = [], 0
    for c in counts:
        slices.append(ct[idx:idx + c])
        idx += c
    # rebuild by following the zigzag order
    pos = [0] * rails
    out = bytearray()
    for rr in rows:
        out.append(slices[rr][pos[rr]])
        pos[rr] += 1
    return bytes(out)

@register("railfence", kind="cipher", hints=["zigzag"])
def railfence(data: bytes, rails="auto", mode="auto", maxrails="10", **_):
    """
    rails: number of rails (int or "auto")
    mode:  "enc" | "dec" | "auto"
    maxrails: upper bound for auto-decode search
    """
    s = bytes(data)
    # normalize params
    mode = (mode or "auto").lower()
    if rails != "auto":
        rails = int(rails)
    maxrails = max(2, int(maxrails))

    # explicit encode/decode
    if mode.startswith("enc"):
        if rails == "auto":
            raise ValueError("railfence enc requires rails (e.g., rails=3)")
        return _encode(s, rails)

    if mode.startswith("dec"):
        if rails == "auto":
            # if rails not given, fall back to auto-decoding
            mode = "auto"
        else:
            return _decode(s, rails)

    # auto: try decoding for rails in 2..maxrails, choose most 'Englishy'
    best = (s, -1, 0)
    english_hits = [b" THE ", b" AND ", b" TO ", b" OF ", b" YOU ", b" FOR "]
    for r in range(2, min(maxrails, max(2, len(s)))):
        pt = _decode(s, r)
        score = pt.count(b" ") + sum(pt.upper().count(x) for x in english_hits)
        if score > best[1]:
            best = (pt, score, r)
    return best[0]
