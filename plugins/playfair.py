# plugins/playfair.py
from core.registry import register

ALPH = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"  # J merged into I

def _prep_key(key: bytes) -> bytes:
    k = bytearray()
    seen = set()
    key = key.upper().replace(b"J", b"I")
    for ch in key:
        if 65 <= ch <= 90:  # A-Z
            if ch == ord("J"):
                ch = ord("I")
            if ch not in seen and ch != ord("J"):
                seen.add(ch)
                k.append(ch)
    for ch in ALPH:
        if ch not in seen:
            seen.add(ch)
            k.append(ch)
    return bytes(k)  # 25 bytes

def _square_pos(square: bytes):
    pos = {}
    for i, ch in enumerate(square):
        pos[ch] = (i // 5, i % 5)
    return pos  # ch -> (r,c)

def _pairs_only_letters(data: bytes):
    # keep only A-Z, map J->I
    s = bytearray()
    for ch in data.upper():
        if 65 <= ch <= 90:
            s.append(ord('I') if ch == ord('J') else ch)
    # make digraphs, inserting X between doubles and padding X at end if needed
    out = []
    i = 0
    while i < len(s):
        a = s[i]
        if i + 1 >= len(s):
            b = ord('X')
            i += 1
        else:
            b = s[i + 1]
            if a == b:
                b = ord('X')
                i += 1
            else:
                i += 2
        out.append((a, b))
    return out  # list of tuples of ints

def _enc_pair(a, b, pos, sq):
    ra, ca = pos[a]
    rb, cb = pos[b]
    if ra == rb:
        return sq[ra*5 + ((ca+1)%5)], sq[rb*5 + ((cb+1)%5)]
    if ca == cb:
        return sq[((ra+1)%5)*5 + ca], sq[((rb+1)%5)*5 + cb]
    return sq[ra*5 + cb], sq[rb*5 + ca]

def _dec_pair(a, b, pos, sq):
    ra, ca = pos[a]
    rb, cb = pos[b]
    if ra == rb:
        return sq[ra*5 + ((ca-1)%5)], sq[rb*5 + ((cb-1)%5)]
    if ca == cb:
        return sq[((ra-1)%5)*5 + ca], sq[((rb-1)%5)*5 + cb]
    return sq[ra*5 + cb], sq[rb*5 + ca]

@register("playfair", kind="digraph-substitution", hints=["key required", "I/J merged", "no auto"])
def playfair(data: bytes, mode="enc", key="", **_):
    """
    Playfair cipher (I/J merged). Non-letters pass through unchanged; only A–Z are enc/dec.
      - mode: enc | dec
      - key: keyword/phrase (bytes/str). Required.
    """
    if not key:
        raise ValueError("playfair: 'key' is required")
    key_b = key.encode() if isinstance(key, str) else key
    square = _prep_key(key_b)
    pos = _square_pos(square)

    # build pairs from letters only
    pairs = _pairs_only_letters(data)

    # enc/dec letters
    out_letters = bytearray()
    for a, b in pairs:
        if mode.startswith("dec"):
            x, y = _dec_pair(a, b, pos, square)
        else:
            x, y = _enc_pair(a, b, pos, square)
        out_letters.extend((x, y))

    # now re-insert all non-letters unchanged, mapping letters from out_letters sequentially
    out = bytearray()
    li = 0
    for ch in data:
        if 65 <= ch <= 90 or 97 <= ch <= 122 or ch == ord('J') or ch == ord('j'):
            # take next output letter; keep original case
            mapped = out_letters[li]
            li += 1
            if 97 <= ch <= 122:  # original was lowercase
                out.append(mapped + 32)  # to lowercase
            else:
                out.append(mapped)
        else:
            out.append(ch)
    return bytes(out)
