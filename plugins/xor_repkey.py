from core.registry import register

def _xor(data: bytes, key: bytes) -> bytes:
    L = len(key)
    return bytes(b ^ key[i % L] for i, b in enumerate(data))

@register("xor", kind="bitwise", hints=["odd bytes"])
def xor_repkey(data: bytes, key="auto", maxlen="16", printable_bias="true"):
    if key != "auto":
        return _xor(data, key.encode())
    maxlen = int(maxlen)
    best = (None, -1)
    english = [b" THE ", b" AND ", b" TO ", b" OF ", b" YOU ", b"HTTP"]
    for L in range(1, maxlen + 1):
        for k0 in range(32, 127):  # quick baseline
            k = bytes([k0]) * L
            pt = _xor(data, k)
            score = sum(pt.count(w) for w in english) + pt.count(b" ")
            if printable_bias.lower() == "true":
                score += sum(32 <= c <= 126 for c in pt)
            if score > best[1]:
                best = (pt, score)
    return best[0]
