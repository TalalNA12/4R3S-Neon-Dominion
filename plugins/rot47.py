# plugins/rot47.py
from core.registry import register

_PRINT_START = 33   # '!'
_PRINT_END   = 126  # '~'
_RANGE       = _PRINT_END - _PRINT_START + 1  # 94

def _rot47_byte(b: int) -> int:
    # ROT47 works on printable ASCII (33..126)
    if _PRINT_START <= b <= _PRINT_END:
        return _PRINT_START + ((b - _PRINT_START + 47) % _RANGE)
    return b

@register("rot47", kind="shift", hints=["ASCII 33..126", "enc/dec same"])
def rot47(data: bytes, **_):
    """
    ROT47 over printable ASCII (33..126). Same function for enc/dec.
    Non-printables pass through unchanged.
    """
    s = bytes(data)
    return bytes(_rot47_byte(b) for b in s)
