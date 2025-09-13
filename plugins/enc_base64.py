import base64
from core.registry import register

@register("b64", kind="encoding", hints=["==", "A-Za-z0-9+/", "padding"])
def b64(data: bytes, mode="auto", strict="true", **_):
    try:
        if mode == "enc":
            return base64.b64encode(data)
        if mode in ("dec", "auto"):
            return base64.b64decode(data, validate=strict.lower() == "true")
    except Exception:
        pass
    return base64.b64encode(data)
