from core.registry import register
ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
REV  = ALPH[::-1]

@register("atbash", kind="cipher", hints=["mirror"])
def atbash(data: bytes, **_):
    out = bytearray()
    for ch in data.upper():
        if 65 <= ch <= 90:
            out.append(REV[ch - 65])
        else:
            out.append(ch)
    return bytes(out)
