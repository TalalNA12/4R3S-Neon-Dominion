# plugins/autokey.py
from core.registry import register

ALPH_A, ALPH_Z = 65, 90

def _to_upper_letters(b: bytes):
    return [(ch - ALPH_A) for ch in b if ALPH_A <= ch <= ALPH_Z]

def _clean_key(key: bytes) -> bytes:
    return bytes(ch for ch in key.upper() if ALPH_A <= ch <= ALPH_Z)

def _enc_autokey(data: bytes, key: bytes) -> bytes:
    """
    Vigenère Autokey encryption:
      - keystream starts with KEY (A–Z), then continues with plaintext letters as they appear.
      - C = P + K (mod 26)
    """
    key = _clean_key(key)
    if not key:
        raise ValueError("autokey: key must contain A–Z letters")
    out = bytearray()
    ks = [k - ALPH_A for k in key]   # initial keystream (numbers)
    ki = 0
    for ch in data:
        if ALPH_A <= ch <= ALPH_Z:  # uppercase
            p = ch - ALPH_A
            k = ks[ki] if ki < len(ks) else p_stream[ki - len(ks)]
            c = (p + k) % 26
            out.append(ALPH_A + c)
            # extend plaintext stream with P for later
            p_stream.append(p)
            ki += 1
        elif 97 <= ch <= 122:       # lowercase
            p = ch - 97
            k = ks[ki] if ki < len(ks) else p_stream[ki - len(ks)]
            c = (p + k) % 26
            out.append(97 + c)
            p_stream.append(p)
            ki += 1
        else:
            out.append(ch)
    return bytes(out)

def _dec_autokey(data: bytes, key: bytes) -> bytes:
    """
    Vigenère Autokey decryption:
      - keystream starts with KEY, then continues with *recovered plaintext*.
      - P = C - K (mod 26)
    """
    key = _clean_key(key)
    if not key:
        raise ValueError("autokey: key must contain A–Z letters")
    out = bytearray()
    ks = [k - ALPH_A for k in key]   # initial keystream
    ki = 0
    p_stream = []                    # recovered plaintext letters (0..25)
    for ch in data:
        if ALPH_A <= ch <= ALPH_Z:   # uppercase
            c = ch - ALPH_A
            k = ks[ki] if ki < len(ks) else p_stream[ki - len(ks)]
            p = (c - k) % 26
            out.append(ALPH_A + p)
            p_stream.append(p)
            ki += 1
        elif 97 <= ch <= 122:        # lowercase
            c = ch - 97
            k = ks[ki] if ki < len(ks) else p_stream[ki - len(ks)]
            p = (c - k) % 26
            out.append(97 + p)
            p_stream.append(p)
            ki += 1
        else:
            out.append(ch)
    return bytes(out)

@register("autokey", kind="polyalphabetic", hints=["Vigenère autokey", "key extends with plaintext"])
def autokey(data: bytes, mode="enc", key="", keepcase="true", **_):
    """
    Vigenère Autokey.
      - mode: enc | dec
      - key:  initial keyword (A–Z; case-insensitive)
    """
    s = bytes(data)
    key_b = key.encode() if isinstance(key, str) else key
    if not key_b:
        raise ValueError("autokey: key required")
    if mode.startswith("enc"):
        # local p_stream holder per call
        global p_stream
        p_stream = []
        return _enc_autokey(s, key_b)
    if mode.startswith("dec"):
        return _dec_autokey(s, key_b)
    raise ValueError("autokey: mode must be enc or dec")
