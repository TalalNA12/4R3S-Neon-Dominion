from collections import Counter

EN_FREQ = {'E':12.70,'T':9.06,'A':8.17,'O':7.51,'I':6.97,'N':6.75,'S':6.33,'H':6.09,
           'R':5.99,'D':4.25,'L':4.03,'C':2.78,'U':2.76,'M':2.41,'W':2.36,'F':2.23,
           'G':2.02,'Y':1.97,'P':1.93,'B':1.49,'V':0.98,'K':0.77,'J':0.15,'X':0.15,'Q':0.10,'Z':0.07}
COMMON = {b" THE ", b" AND ", b" TO ", b" OF ", b" YOU ", b" FOR ", b"HTTP", b"GET ", b"POST "}

def chi_square_letter(b: bytes) -> float:
    t = bytes(ch for ch in b.upper() if 65 <= ch <= 90)
    n = len(t)
    if n == 0: return float("inf")
    c = Counter(t)
    s = 0.0
    for ch,pct in EN_FREQ.items():
        obs = c.get(ord(ch),0); exp = n*(pct/100.0)
        if exp>0: s += ((obs-exp)**2)/exp
    return s  # lower is better

def printable_ratio(b: bytes) -> float:
    return 0.0 if not b else sum(32<=x<=126 for x in b)/len(b)

def word_hits(b: bytes) -> int:
    s = b" "+b.replace(b"\r",b" ").replace(b"\n",b" ")+b" "
    return sum(s.upper().count(w) for w in COMMON)

def language_score(b: bytes) -> float:
    return (max(0.0, 200.0 - chi_square_letter(b))) + (word_hits(b)*10.0) + (printable_ratio(b)*20.0)

def ioc(b: bytes) -> float:
    # index of coincidence on A–Z only
    t = [ch for ch in b.upper() if 65 <= ch <= 90]
    n = len(t)
    if n < 2: return 0.0
    from collections import Counter
    c = Counter(t)
    num = sum(v*(v-1) for v in c.values())
    den = n*(n-1)
    return num/den if den else 0.0
