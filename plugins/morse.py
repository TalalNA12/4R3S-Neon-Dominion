# plugins/morse.py
from core.registry import register

# ITU/International Morse (letters, digits, common punctuation)
_MORSE_ENC = {
    "A":".-","B":"-...","C":"-.-.","D":"-..","E":".","F":"..-.","G":"--.","H":"....","I":"..","J":".---",
    "K":"-.-","L":".-..","M":"--","N":"-.","O":"---","P":".--.","Q":"--.-","R":".-.","S":"...","T":"-",
    "U":"..-","V":"...-","W":".--","X":"-..-","Y":"-.--","Z":"--..",
    "0":"-----","1":".----","2":"..---","3":"...--","4":"....-","5":".....",
    "6":"-....","7":"--...","8":"---..","9":"----.",
    ".":".-.-.-",",":"--..--","?":"..--..","'":".----.","!":"-.-.--","/":"-..-.",
    "(":"-.--.",")":"-.--.-","&":".-...",":":"---...",";":"-.-.-.","=":"-...-","+":".-.-.","-":"-....-",
    "_":"..--.-","\"":".-..-.","$":"...-..-","@":".--.-."
}
_MORSE_DEC = {v: k for k, v in _MORSE_ENC.items()}

@register("morse", kind="code", hints=["morse code", "enc/dec", "sep, wordsep"])
def morse(data: bytes, mode="enc", sep=" ", wordsep=" / ", preserve_unknown="true", **_):
    """
    Morse code.
      - mode: enc | dec
      - sep: symbol separator (default ' ')
      - wordsep: word separator (default ' / ')
      - preserve_unknown: 'true'/'false' — when encoding, keep chars we don't know
    """
    # normalize params to str for joining/splitting, encode once at the end
    if isinstance(sep, (bytes, bytearray)):
        sep_str = sep.decode(errors="ignore")
    else:
        sep_str = str(sep)

    if isinstance(wordsep, (bytes, bytearray)):
        wordsep_str = wordsep.decode(errors="ignore")
    else:
        wordsep_str = str(wordsep)

    preserve = str(preserve_unknown).lower() == "true"
    text = data.decode(errors="ignore")

    if mode.startswith("enc"):
        out_words = []
        for w in text.split():
            codes = []
            for ch in w:
                up = ch.upper()
                if up in _MORSE_ENC:
                    codes.append(_MORSE_ENC[up])
                elif preserve:
                    # pass-through non-mapped characters (rare)
                    codes.append(ch)
            out_words.append(sep_str.join(codes))
        return wordsep_str.join(out_words).encode()

    if mode.startswith("dec"):
        # split by wordsep then by sep, unknown tokens are dropped
        words = text.split(wordsep_str)
        out_tokens = []
        for w in words:
            letters = []
            for token in w.split(sep_str):
                token = token.strip()
                if not token:
                    continue
                letters.append(_MORSE_DEC.get(token, ""))  # unknowns -> drop
            out_tokens.append(" ".join("".join(letters).split()))  # collapse accidental empties
        return " ".join(out_tokens).encode()

    raise ValueError("morse: mode must be enc or dec")
