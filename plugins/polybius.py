from core.registry import register

ABC = b"ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J merged
# Rows/cols are 1..5. Map letter -> (r,c) and back.
POS = {}
GRID = [[None]*5 for _ in range(5)]
for i, ch in enumerate(ABC):
    r, c = divmod(i, 5)
    GRID[r][c] = ch
    POS[ch] = (r+1, c+1)

def _clean_upper(s: bytes):
    u = bytearray()
    for ch in s.upper():
        if 65 <= ch <= 90:
            u.append(73 if ch == 74 else ch)  # J->I
    return bytes(u)

@register("polybius", kind="coordinate", hints=["5x5 grid", "I/J merge", "digits output"])
def polybius(data: bytes, mode="enc", sep="", **_):
    s = bytes(data)
    if mode.startswith("enc"):
        u = _clean_upper(s)
        codes = [f"{r}{c}".encode() for ch in u for (r,c) in [POS[ch]]]
        return (sep.encode()).join(codes)
    # dec: expect only digits 1..5 (ignore others)
    digits = [d for d in s if 48 <= d <= 57 and d != 48]
    out = bytearray()
    for i in range(0, len(digits)-1, 2):
        r = digits[i] - 48
        c = digits[i+1] - 48
        if 1 <= r <= 5 and 1 <= c <= 5:
            out.append(GRID[r-1][c-1])
    return bytes(out)
