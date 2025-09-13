# plugins/foursquare.py
from core.registry import register

ALPH = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J merged

def _clean_key(k):
    if isinstance(k, str):
        k = k.encode()
    k = k.upper().replace(b"J", b"I")
    seen = set()
    out = bytearray()
    for b in k:
        if 65 <= b <= 90 and b != 74:
            if b not in seen:
                seen.add(b)
                out.append(b)
    for b in ALPH:
        if b not in seen:
            seen.add(b)
            out.append(b)
    return bytes(out)

def _coords(square: bytes):
    pos = {}
    for i, b in enumerate(square):
        pos[b] = (i // 5, i % 5)
    return pos

def _pair_iter_plain(letters: bytes):
    # Four-Square does NOT insert X for duplicate letters; only pad if odd.
    res = []
    i = 0
    n = len(letters)
    while i < n:
        a = letters[i]
        if i + 1 < n:
            b = letters[i + 1]
            res.append((a, b))
            i += 2
        else:
            res.append((a, 88))  # pad 'X'
            i += 1
    return res

def _prep_stream(data: bytes):
    raw = data
    up = bytearray()
    case = []
    for b in raw:
        if 97 <= b <= 122:
            up.append(b - 32)
            case.append(1)
        else:
            up.append(b)
            case.append(0)
    return bytes(up), case, raw

def _restore_case(case, out_up, keepcase: bool):
    if not keepcase:
        return out_up
    res = bytearray(len(out_up))
    for i, (cflag, u) in enumerate(zip(case, out_up)):
        if cflag == 1 and 65 <= u <= 90:
            res[i] = u + 32
        else:
            res[i] = u
    return bytes(res)

@register("foursquare", kind="digraph", hints=["two keys", "I/J merged"])
def foursquare(data: bytes, mode="enc", key1="EXAMPLE", key2="KEYWORD", keepcase="false", **_):
    """
    Four-Square cipher (I/J merged). Non-letters pass through.
      - key1: top-right square key
      - key2: bottom-left square key
      - mode: enc | dec
      - keepcase=true preserves case
    """
    keepcase = str(keepcase).lower() == "true"
    s_up, case, _raw = _prep_stream(bytes(data))

    base = ALPH
    sq_tr = _clean_key(key1)
    sq_bl = _clean_key(key2)
    pos_base = _coords(base)
    pos_tr = _coords(sq_tr)
    pos_bl = _coords(sq_bl)

    # collect letters (J->I) and their positions
    letters = bytearray()
    idx_map = []
    for i, b in enumerate(s_up):
        if 65 <= b <= 90:
            letters.append(73 if b == 74 else b)
            idx_map.append(i)

    pairs = _pair_iter_plain(bytes(letters))
    out_letters = bytearray()

    if mode.startswith("dec"):
        # cipher pair a from TR, b from BL -> plaintext from base squares
        for a, b in pairs:
            ra, ca = pos_tr[a]
            rb, cb = pos_bl[b]
            p1 = base[ra * 5 + cb]
            p2 = base[rb * 5 + ca]
            out_letters.extend((p1, p2))
    else:
        # plaintext pair a,b from base -> cipher from TR and BL
        for a, b in pairs:
            ra, ca = pos_base[a]
            rb, cb = pos_base[b]
            c1 = sq_tr[ra * 5 + cb]
            c2 = sq_bl[rb * 5 + ca]
            out_letters.extend((c1, c2))

    out_up = bytearray(s_up)
    j = 0
    for i in idx_map:
        out_up[i] = out_letters[j]
        j += 1

    return _restore_case(case, bytes(out_up), keepcase)
