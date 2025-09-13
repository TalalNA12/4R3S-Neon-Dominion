# plugins/affine.py
from core.registry import register
from core.scoring import language_score

ALPH = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
M = 26

# --- Extra scoring for short texts ---
COMMON_BIGRAMS = [b"TH", b"HE", b"AN", b"ER", b"IN", b"ED", b"AT", b"ON", b"ND",
                  b"HA", b"EN", b"ST", b"ES", b"OF", b"OR", b"TE", b"TI", b"AR", b"TO"]
COMMON_TRIGRAMS = [b"THE", b"AND", b"ING", b"ION", b"ENT", b"HER", b"FOR", b"THA",
                   b"NTH", b"ATI", b"ALL", b"ERE"]
# Tiny helpful wordlist (kept small so it’s generic but useful)
COMMON_WORDS = {
    b"THE", b"AND", b"TO", b"OF", b"IN", b"IS", b"IT", b"AS", b"AT", b"ON", b"OR", b"AN",
    b"BE", b"BY", b"IF", b"ME", b"MY", b"NO", b"SO", b"WE", b"HE", b"DO", b"GO",
    # a few frequent CTF/plaintext words (harmless general bump)
    b"HELLO", b"WORLD", b"SECRET", b"FLAG", b"ATTACK", b"DAWN"
}

def _bigram_hits(t: bytes) -> int:
    u = t.upper()
    return sum(u.count(bg) for bg in COMMON_BIGRAMS)

def _trigram_hits(t: bytes) -> int:
    u = t.upper()
    return sum(u.count(tg) for tg in COMMON_TRIGRAMS)

def _word_bonus(t: bytes) -> int:
    # split on non-letters; count dictionary words
    u = t.upper()
    word, count = [], 0
    def flush():
        nonlocal count, word
        if word:
            w = bytes(word)
            if len(w) >= 2 and w in COMMON_WORDS:
                count += 1
            word = []
    for ch in u:
        if 65 <= ch <= 90:
            word.append(ch)
        else:
            flush()
    flush()
    return count

def _letters_spaces_ratio(t: bytes) -> float:
    if not t:
        return 0.0
    ls = sum((ch == 32) or (65 <= ch <= 90) for ch in t)  # space or A–Z
    return ls / len(t)

# --- Math helpers ---
def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def _inv_mod(a, m=M):
    # modular inverse via extended Euclid
    t, new_t = 0, 1
    r, new_r = m, a % m
    while new_r != 0:
        q = r // new_r
        t, new_t = new_t, t - q * new_t
        r, new_r = new_r, r - q * new_r
    if r != 1:
        return None
    if t < 0:
        t += m
    return t

def _affine_enc_byte(ch, a, b):
    if 65 <= ch <= 90:
        x = ch - 65
        y = (a * x + b) % M
        return 65 + y
    return ch

def _affine_dec_byte(ch, a, b):
    if 65 <= ch <= 90:
        x = ch - 65
        inv_a = _inv_mod(a)
        if inv_a is None:
            raise ValueError("Invalid 'a': not coprime with 26")
        y = (inv_a * (x - b)) % M
        return 65 + y
    return ch

def _apply(s: bytes, fn):
    return bytes(fn(c) for c in s)

def _normalize_keepcase(src: bytes, out_upper: bytes, keepcase: bool):
    if not keepcase:
        return out_upper
    res = bytearray(len(out_upper))
    for i, (orig, upc) in enumerate(zip(src, out_upper)):
        if 97 <= orig <= 122 and 65 <= upc <= 90:
            res[i] = upc + 32  # to lowercase
        else:
            res[i] = upc
    return bytes(res)

@register("affine", kind="cipher", hints=["A–Z only", "a,b params", "gcd(a,26)=1"])
def affine(data: bytes, mode="auto", a="auto", b="auto", keepcase="false", **_):
    """
    Classic Affine over A–Z.
      - mode: enc | dec | auto
      - a: multiplier (coprime with 26), or "auto"
      - b: shift 0..25, or "auto"
      - keepcase: true/false — preserve original case in output
    """
    s_raw = bytes(data)
    s = s_raw.upper()
    keepcase = (str(keepcase).lower() == "true")

    def enc_with_keys(aa, bb):
        return _apply(s, lambda c: _affine_enc_byte(c, aa, bb))

    def dec_with_keys(aa, bb):
        return _apply(s, lambda c: _affine_dec_byte(c, aa, bb))

    # Explicit enc/dec
    if mode and mode.startswith("enc"):
        if a == "auto" or b == "auto":
            raise ValueError("affine enc requires numeric a and b")
        aa, bb = int(a), int(b) % 26
        if _gcd(aa, 26) != 1:
            raise ValueError("affine enc: 'a' must be coprime with 26")
        out = enc_with_keys(aa, bb)
        return _normalize_keepcase(s_raw, out, keepcase)

    if mode and mode.startswith("dec"):
        if a == "auto" or b == "auto":
            raise ValueError("affine dec requires numeric a and b")
        aa, bb = int(a), int(b) % 26
        if _gcd(aa, 26) != 1:
            raise ValueError("affine dec: 'a' must be coprime with 26")
        out = dec_with_keys(aa, bb)
        return _normalize_keepcase(s_raw, out, keepcase)

    # Auto: brute force (a coprime with 26; b in 0..25) with stronger scoring
    best = (s, float("-inf"), (None, None))
    for aa in range(1, 26):
        if _gcd(aa, 26) != 1:
            continue
        for bb in range(26):
            try:
                pt = dec_with_keys(aa, bb)
            except Exception:
                continue
            base = language_score(pt)
            bonus = (
                _bigram_hits(pt) * 2.0 +
                _trigram_hits(pt) * 4.0 +
                _word_bonus(pt) * 6.0 +
                _letters_spaces_ratio(pt) * 8.0
            )
            score = base + bonus
            if score > best[1]:
                best = (pt, score, (aa, bb))
    out = best[0]
    return _normalize_keepcase(s_raw, out, keepcase)
