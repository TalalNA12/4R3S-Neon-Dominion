# plugins/trifid.py
from core.registry import register

# Default 27-symbol alphabet (classic Trifid uses 3x3x3 = 27 slots).
# Many references use A–Z plus '.' as the 27th.
DEFAULT_ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ."

def _build_alphabet(key, alphabet):
    """
    Build a 27-char alphabet. If key is provided, we make a keyed alphabet:
      - start with key (dedup, keep order), then the rest of symbols in 'alphabet'
    If no key, just return 'alphabet'.
    """
    alph = alphabet
    if isinstance(alph, str):
        alph = alph.encode()
    if len(alph) != 27 or len(set(alph)) != 27:
        raise ValueError("trifid: alphabet must be 27 unique symbols")

    if key in (None, "", b""):
        return alph

    k = key.encode() if isinstance(key, str) else key
    # keep only symbols that are in alph (ignore spaces/punct not present)
    k = bytes(ch for ch in k if ch in set(alph))
    seen = set()
    out = bytearray()
    for ch in k:
        if ch not in seen:
            out.append(ch); seen.add(ch)
    for ch in alph:
        if ch not in seen:
            out.append(ch); seen.add(ch)
    return bytes(out)

def _coords_map(alph: bytes):
    """
    Build maps between symbol <-> (a,b,c) with a,b,c in {1,2,3}.
    Order by layers of 3x3x3 in row-major (z,y,x): index 0..26.
    """
    sym2coord = {}
    coord2sym = {}
    for idx, ch in enumerate(alph):
        a = (idx // 9) + 1        # layer 1..3
        b = ((idx % 9) // 3) + 1  # row   1..3
        c = (idx % 3) + 1         # col   1..3
        sym2coord[ch] = (a, b, c)
        coord2sym[(a, b, c)] = ch
    return sym2coord, coord2sym

def _filter_text(data: bytes, alph: bytes):
    # Keep only symbols in the 27-char alphabet; uppercase if letters
    upper = []
    aset = set(alph)
    for ch in data:
        up = ch
        if 97 <= ch <= 122:  # a-z
            up = ch - 32
        if up in aset:
            upper.append(up)
    return bytes(upper)

def _trifid_enc(data: bytes, period: int, alph: bytes):
    sym2coord, coord2sym = _coords_map(alph)
    text = _filter_text(data, alph)

    if not text:
        return b""

    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        blk = text[i:i+period]
        i += len(blk)

        # 1) map to coords
        A, B, C = [], [], []
        for ch in blk:
            a, b, c = sym2coord[ch]
            A.append(a); B.append(b); C.append(c)

        # 2) concatenate coordinates A+B+C
        stream = A + B + C

        # 3) regroup in triplets and map back to symbols
        for t in range(0, len(stream), 3):
            a, b, c = stream[t], stream[t+1], stream[t+2]
            out.append(coord2sym[(a, b, c)])
    return bytes(out)

def _trifid_dec(data: bytes, period: int, alph: bytes):
    sym2coord, coord2sym = _coords_map(alph)
    text = _filter_text(data, alph)

    if not text:
        return b""

    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        blk = text[i:i+period]
        i += len(blk)
        m = len(blk)

        # 1) coords of block
        coords = []
        for ch in blk:
            coords.extend(sym2coord[ch])  # a,b,c
        # 2) split the 3*m numbers into A,B,C
        A = coords[0:m]
        B = coords[m:2*m]
        C = coords[2*m:3*m]

        # 3) interleave back into triplets
        for j in range(m):
            a, b, c = A[j], B[j], C[j]
            out.append(coord2sym[(a, b, c)])
    return bytes(out)

@register("trifid", kind="fractionation", hints=["period", "27-symbol alphabet", "key optional"])
def trifid(data: bytes, mode="enc", period="5", key=None, alphabet=None, **_):
    """
    Trifid cipher (classic 3x3x3 fractionating cipher).
      - mode: enc | dec
      - period: block size (default 5)
      - key: optional keyword to permute the 27-symbol alphabet
      - alphabet: 27 unique symbols; default is A–Z + '.'
    Notes:
      * Non-alphabet symbols are dropped (classic behavior).
      * Output is uppercase with only alphabet symbols.
    """
    per = int(period) if period else 5
    if per < 1:
        raise ValueError("trifid: period must be >= 1")
    alph = DEFAULT_ALPH if not alphabet else (alphabet.encode() if isinstance(alphabet, str) else alphabet)
    alph = _build_alphabet(key, alph)

    s = bytes(data)
    if str(mode).startswith("dec"):
        return _trifid_dec(s, per, alph)
    else:
        return _trifid_enc(s, per, alph)
