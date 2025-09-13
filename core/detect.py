# core/detect.py
import re
import base64
from core.scoring import printable_ratio, ioc

B64_RE = re.compile(rb"^[A-Za-z0-9+/]+={0,2}$")
HEX_RE = re.compile(rb"^[0-9A-Fa-f]+$")
URL_RE = re.compile(rb"%[0-9A-Fa-f]{2}")
AZ_RE  = re.compile(rb"^[A-Za-z\s]+$")

def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))

def _add_or_bump(out, name, conf, suggest):
    """Merge duplicates by plugin name: keep the highest confidence."""
    for item in out:
        if item["name"] == name:
            if conf > item["confidence"]:
                item["confidence"] = conf
                item["suggest"] = suggest
            return
    out.append({"name": name, "confidence": conf, "suggest": suggest})

def detect(data: bytes):
    s = data.strip()
    n = max(1, len(s))
    out = []

    # --- Signature-style detectors ---

    # Base64 (try-decode + quality check to avoid false positives)
    if len(s) >= 8 and len(s) % 4 == 0 and B64_RE.match(s):
        alpha_num = sum(
            (65 <= c <= 90) or (97 <= c <= 122) or (48 <= c <= 57) or c in (43, 47)
            for c in s
        ) / n
        conf = 0.6 + 0.2 * alpha_num

        # Penalize ALL-CAPS with no symbols (often Vigenère/plain A–Z)
        is_all_upper = all((65 <= c <= 90) or c == 61 for c in s)  # '=' allowed
        lacks_symbols = (b'+' not in s and b'/' not in s and b'=' not in s)
        if is_all_upper and lacks_symbols:
            conf -= 0.25

        # Try decoding; boost if printable, penalize if not
        try:
            dec = base64.b64decode(s, validate=False)
            pr_dec = printable_ratio(dec)
            if pr_dec >= 0.50 and len(dec) > 0:
                conf += 0.20
            else:
                conf -= 0.30
        except Exception:
            conf -= 0.30

        # Extra cap for short all-AZ strings (classic Vigenère-looking)
        if is_all_upper and lacks_symbols and len(s) < 24:
            conf = min(conf, 0.70)

        conf = _clamp(conf)
        if conf >= 0.50:
            _add_or_bump(out, "b64", conf, "b64[mode=dec,strict=false]")

    # Hex
    if len(s) >= 4 and len(s) % 2 == 0 and HEX_RE.match(s):
        _add_or_bump(out, "hex", 0.75, "hex[mode=dec]")

    # URL
    if URL_RE.search(s):
        _add_or_bump(out, "url", 0.80, "url[mode=dec]")

    # Mostly letters/spaces → base Caesar hint
    if AZ_RE.match(s.replace(b"\r", b" ").replace(b"\n", b" ")):
        _add_or_bump(out, "caesar", 0.60, "caesar[key=auto]")

    # XOR-ish (low printable ratio; not hex/b64)
    pr = printable_ratio(s)
    if pr < 0.65 and not HEX_RE.match(s) and not B64_RE.match(s):
        _add_or_bump(out, "xor", 0.55, "xor[key=auto,maxlen=12]")

    # --- Statistical hinting (Index of Coincidence) ---
    # English/monoalpha ~0.065; polyalpha (Vigenère) ~0.038
    I = ioc(s)

    if 0.055 <= I <= 0.075:  # closer to monoalphabetic
        _add_or_bump(out, "caesar", 0.65, "caesar[key=auto]")

    if 0.030 <= I <= 0.050:  # closer to polyalphabetic
        # Stronger nudge when it's A–Z only and reasonably long
        az_only = AZ_RE.match(s.replace(b"\r", b" ").replace(b"\n", b" "))
        vig_conf = 0.72 + (0.06 if az_only else 0.00) + (0.02 if len(s) >= 12 else 0.00)
        _add_or_bump(out, "vigenere", _clamp(vig_conf), "vigenere[key=auto]")

    # Rank by confidence
    out.sort(key=lambda d: d["confidence"], reverse=True)
    return out
