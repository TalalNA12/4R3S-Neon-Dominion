# plugins/hill.py
from core.registry import register

M = 26

def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def _inv_mod(a, m=M):
    a %= m
    if a == 0 or _gcd(a, m) != 1:
        return None
    t, new_t = 0, 1
    r, new_r = m, a
    while new_r:
        q = r // new_r
        t, new_t = new_t, t - q * new_t
        r, new_r = new_r, r - q * new_r
    return t % m

def _parse_key_2x2_from_string(key):
    if isinstance(key, bytes):
        key = key.decode()
    s = key.strip().upper().replace("J", "I")
    # numeric form like "3,3;2,5" or "3 3; 2 5"
    if any(ch in s for ch in ",; "):
        rows = [r for r in s.replace(",", " ").split(";") if r.strip()]
        nums = []
        for r in rows:
            nums.extend(int(x) for x in r.split() if x.strip())
        if len(nums) != 4:
            raise ValueError("hill: numeric key must have exactly 4 numbers for 2x2")
        return tuple(n % 26 for n in nums)
    # letter form: exactly 4 letters A–Z (I/J merged)
    letters = [c for c in s if "A" <= c <= "Z"]
    if len(letters) != 4:
        raise ValueError("hill: letter key must be exactly 4 A–Z characters (e.g., 'HILL')")
    vals = [ord(c) - 65 for c in letters]
    return tuple(v % 26 for v in vals)

def _prep_letters(data: bytes):
    raw = data
    up = bytearray()
    case = []
    for b in raw:
        if 97 <= b <= 122:
            up.append(b - 32)
            case.append(1)  # lower
        else:
            up.append(b)
            case.append(0)
    return bytes(up), case, raw

def _restore_case(case, raw, out_up, keepcase: bool):
    if not keepcase:
        return out_up
    res = bytearray(len(out_up))
    for i, (cflag, u) in enumerate(zip(case, out_up)):
        if cflag == 1 and 65 <= u <= 90:
            res[i] = u + 32
        else:
            res[i] = u
    return bytes(res)

def _letters_only(b: bytes):
    return bytes(x for x in b if 65 <= x <= 90)

def _chunk2_padX(letters: bytes):
    out = []
    i = 0
    n = len(letters)
    while i < n:
        a = letters[i]
        b = letters[i + 1] if i + 1 < n else 88  # 'X'
        out.append((a, b))
        i += 2
    return out

def _mul2(a, b, c, d, x, y):
    return ((a * x + b * y) % 26, (c * x + d * y) % 26)

def _inv_matrix_2x2(a, b, c, d):
    det = (a * d - b * c) % 26
    inv_det = _inv_mod(det, 26)
    if inv_det is None:
        return None
    return (
        ( d * inv_det) % 26,
        (-b * inv_det) % 26,
        (-c * inv_det) % 26,
        ( a * inv_det) % 26,
    )

@register("hill", kind="polyalphabetic", hints=["2x2 key", "use a,b,c,d or key"])
def hill(data: bytes, mode="enc", key=None, a=None, b=None, c=None, d=None, keepcase="false", **_):
    """
    Hill cipher (2×2 over A–Z, I=J). Non-letters pass through.
      - mode: enc | dec
      - key: 4 letters (e.g. 'HILL') or numeric 'a,b; c,d'
      - OR specify a,b,c,d as separate numeric params to avoid comma parsing:
          hill[mode=enc,a=3,b=3,c=2,d=5]
      - keepcase=true preserves original case
    """
    keepcase = str(keepcase).lower() == "true"
    s_raw = bytes(data)
    s_up, case, raw = _prep_letters(s_raw)

    # Prefer numeric pieces if provided (avoids recipe comma parsing issues)
    if a is not None and b is not None and c is not None and d is not None:
        a, b, c, d = int(a) % 26, int(b) % 26, int(c) % 26, int(d) % 26
    else:
        if key in (None, "", b""):
            raise ValueError("hill: provide key=... or a,b,c,d=...")
        a, b, c, d = _parse_key_2x2_from_string(key)

    if mode.startswith("dec"):
        inv = _inv_matrix_2x2(a, b, c, d)
        if inv is None:
            raise ValueError("hill: key not invertible mod 26 (det not coprime with 26)")
        a, b, c, d = inv

    letters = _letters_only(s_up).replace(b"J", b"I")
    pairs = _chunk2_padX(letters)
    enc_letters = bytearray()
    for A, B in pairs:
        x = A - 65
        y = B - 65
        u, v = _mul2(a, b, c, d, x, y)
        enc_letters.append(65 + u)
        enc_letters.append(65 + v)

    out = bytearray()
    li = 0
    for b0 in s_up:
        if 65 <= b0 <= 90 or 97 <= b0 <= 122:
            out.append(enc_letters[li])
            li += 1
        else:
            out.append(b0)

    return _restore_case(case, raw, bytes(out), keepcase)
