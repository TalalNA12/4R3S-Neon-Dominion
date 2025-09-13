from binascii import unhexlify, hexlify
from core.registry import register

@register("hex", kind="encoding", hints=["0x", "hex charset"])
def hex_codec(data: bytes, mode="auto", **_):
    s = data.strip()
    if mode == "enc":
        return hexlify(s)
    if mode == "dec":
        return unhexlify(s)
    try:  # auto
        return unhexlify(s)
    except Exception:
        return hexlify(data)
