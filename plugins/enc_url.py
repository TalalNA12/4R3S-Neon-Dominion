from urllib.parse import quote, unquote
from core.registry import register

@register("url", kind="encoding", hints=["%xx"])
def url_codec(data: bytes, mode="auto", safe=""):
    s = data.decode(errors="ignore")
    if mode == "enc":
        return quote(s, safe=safe).encode()
    if mode == "dec":
        return unquote(s).encode()
    dec = unquote(s)
    return (dec if dec != s else quote(s, safe=safe)).encode()
