from core.registry import register

# Bacon's cipher (A/B mapping). I/J are merged.
ABC = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"  # 25 letters

# Build A/B codewords for each letter (5-bit)
ENC_MAP = {
    ABC[i]: f"{i:05b}".encode().replace(b"0", b"A").replace(b"1", b"B")
    for i in range(len(ABC))  # <-- fixed: 25, not 26
}
DEC_MAP = {v: k for k, v in ENC_MAP.items()}

def _to_bacon_word(ch: int) -> bytes | None:
    if 65 <= ch <= 90:
        c = 73 if ch == 74 else ch  # J -> I
        try:
            idx = ABC.index(bytes([c]))
        except ValueError:
            return None
        return ENC_MAP[ABC[idx]]
    return None

@register("baconian", kind="substitution", hints=["A/B text", "I/J merged", "style=ab|01"])
def baconian(data: bytes, mode="enc", style="ab", keep_nonalpha="true", **_):
    s = bytes(data)
    style = (style or "ab").lower()
    keep_nonalpha = str(keep_nonalpha).lower() == "true"

    if mode.startswith("enc"):
        out = bytearray()
        for ch in s.upper():
            word = _to_bacon_word(ch)
            if word is not None:
                out.extend(word)
            elif keep_nonalpha:
                out.append(ch)
        if style == "01":
            out = out.replace(b"A", b"0").replace(b"B", b"1")
        return bytes(out)

    # mode = dec
    src = s.replace(b" ", b"")
    if style == "01":
        src = src.replace(b"0", b"A").replace(b"1", b"B")
    groups, buf = [], bytearray()
    for ch in src.upper():
        if ch in b"AB":
            buf.append(ch)
            if len(buf) == 5:
                groups.append(bytes(buf))
                buf.clear()
    out = bytearray()
    for g in groups:
        k = DEC_MAP.get(g)
        if k is not None:
            out.append(k)
    return bytes(out)
