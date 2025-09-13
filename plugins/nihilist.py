# plugins/nihilist.py
from core.registry import register

# We use a Playfair-style 5x5 Polybius (I/J merged) with row/col digits 1..5
DIGS = b"12345"

def _clean_az(text: bytes) -> bytes:
    out = []
    for ch in text:
        # normalize to uppercase A-Z, merge J->I
        if 97 <= ch <= 122:
            ch -= 32
        if 65 <= ch <= 90:
            if ch == 74:  # 'J'
                ch = 73    # 'I'
            out.append(ch)
    return bytes(out)

def _dedup(b: bytes) -> bytes:
    seen = set()
    o = bytearray()
    for ch in b:
        if ch not in seen:
            seen.add(ch); o.append(ch)
    return bytes(o)

def _build_square(key) -> bytes:
    """
    Build 25-letter square (I/J merged). key may be str/bytes.
    Returns 25 bytes row-major.
    """
    if key in (None, "", b""):
        kb = b""
    else:
        kb = key.encode() if isinstance(key, str) else key
    kb = _clean_az(kb)
    ALPH = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"  # no J
    sq = _dedup(kb + ALPH)
    if len(sq) != 25:
        raise ValueError("nihilist: failed to build 5x5 square")
    return sq

def _maps(square: bytes):
    pos = {}
    rc2sym = {}
    for idx, ch in enumerate(square):
        r, c = divmod(idx, 5)
        pos[ch] = (r, c)
        rc2sym[(r, c)] = ch
    return pos, rc2sym

def _to_pairs(s: bytes, pos_map) -> list[bytes]:
    pairs = []
    for ch in s:
        r,c = pos_map[ch]
        pairs.append(bytes((DIGS[r], DIGS[c])))
    return pairs  # list of b"rc"

def _from_pairs(pairs: list[bytes], rc2sym) -> bytes:
    out = bytearray()
    for pr in pairs:
        r = pr[0] - 49  # '1' -> 0
        c = pr[1] - 49
        if not (0 <= r < 5 and 0 <= c < 5):
            raise ValueError("nihilist: bad digit pair in ciphertext")
        out.append(rc2sym[(r,c)])
    return bytes(out)

def _parse_numbers(s: bytes):
    """
    Parse a stream of numbers for Nihilist decode.
    - Accepts bytes/str.
    - Keeps only digits; normalizes any non-digit to a space.
    - If whitespace exists -> split on it.
    - If no whitespace -> chunk into 2-digit pairs (e.g., '2315...' -> 23,15,...).
    """
    if not isinstance(s, (bytes, bytearray)):
        s = bytes(s)

    # Normalize: digits kept; everything else becomes a space
    buf = bytearray()
    for ch in s:
        if 48 <= ch <= 57:  # '0'..'9'
            buf.append(ch)
        else:
            buf.append(32)  # space

    cleaned = bytes(buf).strip()

    # If we have any whitespace, split on it
    if any(c == 32 for c in cleaned):
        parts = cleaned.split()
        return [int(p) for p in parts if p]

    # Otherwise, it's a flat digit string: require even length and chunk by 2
    if len(cleaned) % 2 != 0:
        raise ValueError("nihilist: concatenated digits length must be even")
    return [int(cleaned[i:i+2]) for i in range(0, len(cleaned), 2)]

def _numbers_to_pairs(nums: list[int]) -> list[bytes]:
    pairs = []
    for n in nums:
        if not (11 <= n <= 55):
            raise ValueError("nihilist: numbers must be in 11..55")
        r = n // 10; c = n % 10
        if not (1 <= r <= 5 and 1 <= c <= 5):
            raise ValueError("nihilist: digits must be 1..5")
        pairs.append(bytes((48 + r, 48 + c)))
    return pairs

@register("nihilist", kind="fractionation", hints=["key=polybius", "additive key optional"])
def nihilist(data: bytes, mode="enc", key=None, addkey=None, sep=" ", **_):
    """
    Nihilist cipher (5×5 Polybius with I/J merged) with optional additive key.
      - mode: enc | dec
      - key: Polybius keyword for the square (optional; default straight A–Z w/o J)
      - addkey: additive keyword (Vigenère-style) (optional; if omitted, pure Polybius numbers)
      - sep: separator when emitting numbers (default single space). Use "" for a digit run.
    Encryption:
      1) Clean A–Z (J→I), look up as Polybius pairs (11..55).
      2) If addkey provided, turn addkey into its Polybius pairs and add pairwise (as integers) modulo no wrap (classic Nihilist is plain addition, typically staying in 11..55 range due to common keys). We implement true classical: numeric addition without wrap.
    Decryption:
      - If addkey provided, subtract the additive pairs first, then map back via Polybius.
      - If no addkey, interpret input as numbers and map back directly.
    """
    square = _build_square(key)
    pos, rc2sym = _maps(square)
    sep_b = sep.encode() if isinstance(sep, str) else (sep or b" ")

    if str(mode).startswith("dec"):
        nums = _parse_numbers(bytes(data))
        if addkey in (None, "", b""):
            # pure Polybius decode
            pairs = _numbers_to_pairs(nums)
            pt = _from_pairs(pairs, rc2sym)
            return pt
        # with additive key
        add = _to_pairs(_clean_az(addkey.encode() if isinstance(addkey, str) else addkey), pos) or [b"11"]
        add_nums = [int(p) for p in (ap.decode() for ap in add)]
        out_pairs = []
        for i, n in enumerate(nums):
            k = add_nums[i % len(add_nums)]
            val = n - k
            # Historically result should still be 11..55; we sanity-clamp/raise if not.
            if not (11 <= val <= 55):
                raise ValueError("nihilist: subtraction left range 11..55 — check addkey/key")
            r = val // 10; c = val % 10
            out_pairs.append(bytes((48 + r, 48 + c)))
        pt = _from_pairs(out_pairs, rc2sym)
        return pt

    # ENC
    pt = _clean_az(bytes(data))
    base_pairs = _to_pairs(pt, pos)  # list of b"rc"
    if addkey in (None, "", b""):
        # emit raw numbers
        nums = [bp.decode() for bp in base_pairs]
        return sep_b.join(n.encode() for n in nums)
    # with additive key
    add = _to_pairs(_clean_az(addkey.encode() if isinstance(addkey, str) else addkey), pos) or [b"11"]
    add_nums = [int(p) for p in (ap.decode() for ap in add)]
    out_nums = []
    for i, bp in enumerate(base_pairs):
        n = int(bp.decode())
        k = add_nums[i % len(add_nums)]
        out_nums.append(str(n + k).encode())  # classical: straight addition
    return sep_b.join(out_nums)
