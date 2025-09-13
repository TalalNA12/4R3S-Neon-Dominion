# plugins/bifid.py
from core.registry import register

# Build 5x5 Polybius square with I/J merged
def _build_square(key: bytes):
    key = (key or b"").upper()
    seen, alpha = set(), []
    for ch in key:
        if 65 <= ch <= 90:
            ch = 73 if ch == 74 else ch  # J -> I
            if ch not in seen:
                seen.add(ch)
                alpha.append(ch)
    for ch in b"ABCDEFGHIKLMNOPQRSTUVWXYZ":  # 25 letters, I/J merged
        if ch not in seen:
            alpha.append(ch)
    grid = [alpha[i*5:(i+1)*5] for i in range(5)]
    pos = {grid[r][c]: (r+1, c+1) for r in range(5) for c in range(5)}
    return grid, pos

def _clean_upper_ij(s: bytes):
    out = bytearray()
    for ch in s.upper():
        if 65 <= ch <= 90:
            out.append(73 if ch == 74 else ch)  # J->I
    return bytes(out)

def _coords(text: bytes, pos):
    return [pos[ch] for ch in text]

def _from_coords(rows, cols, grid):
    out = bytearray()
    for r, c in zip(rows, cols):
        out.append(grid[r-1][c-1])
    return bytes(out)

@register("bifid", kind="fractionation", hints=["polybius-based", "period=N", "I/J merged"])
def bifid(data: bytes, mode="enc", period="5", key=None, **_):
    s = bytes(data)
    P = max(1, int(period or 5))
    key_b = key.encode() if isinstance(key, str) and key else (key or b"")
    grid, pos = _build_square(key_b)

    if mode.startswith("enc"):
        pt = _clean_upper_ij(s)
        coords = _coords(pt, pos)
        out = bytearray()
        # For each block: fuse rows then cols, then take pairs (0,1), (2,3), ...
        for i in range(0, len(coords), P):
            block = coords[i:i+P]
            rows = [r for (r, _) in block]
            cols = [c for (_, c) in block]
            fused = rows + cols  # length 2*n
            n = len(block)
            # ciphertext coords are (fused[2k], fused[2k+1])
            rows_c = fused[0::2][:n]
            cols_c = fused[1::2][:n]
            out.extend(_from_coords(rows_c, cols_c, grid))
        return bytes(out)

    # decrypt: invert the above
    ct = _clean_upper_ij(s)
    coords_c = _coords(ct, pos)
    out = bytearray()
    for i in range(0, len(coords_c), P):
        block = coords_c[i:i+P]
        n = len(block)
        # Interleave ciphertext coords to reconstruct fused stream
        inter = []
        for r, c in block:
            inter.append(r); inter.append(c)  # length 2*n, order r0,c0,r1,c1,...
        # Split fused back to original rows/cols streams
        rows_p = inter[:n]
        cols_p = inter[n:]
        out.extend(_from_coords(rows_p, cols_p, grid))
    return bytes(out)
