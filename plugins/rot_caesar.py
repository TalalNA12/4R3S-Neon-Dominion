from core.registry import register
ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"

def _rot(data: bytes, k: int) -> bytes:
    out = bytearray()
    for ch in data.upper():
        if 65 <= ch <= 90:
            out.append(ALPH[(ch - 65 - (k % 26)) % 26])
        else:
            out.append(ch)
    return bytes(out)

@register("caesar", kind="cipher", hints=["ROT family"])
def caesar(data: bytes, key="auto"):
    if key != "auto":
        return _rot(data, int(key))
    best = (None, -1)
    hits = [b" THE ", b" AND ", b" TO ", b" OF ", b"ING", b"ED ", b"ION"]
    for k in range(26):
        pt = _rot(data, k)
        score = sum(pt.count(h) for h in hits) + pt.count(b" ")
        if score > best[1]:
            best = (pt, score)
    return best[0]

@register("rot13", kind="cipher", hints=["ROT13"])
def rot13(data: bytes, **_):
    return _rot(data, 13)
