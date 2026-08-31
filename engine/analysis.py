"""Statistical cryptanalysis primitives: frequency analysis, index of
coincidence, chi-squared fit against English, Shannon entropy, n-gram
tables, Kasiski examination and the Friedman test.
"""

import math
from collections import Counter

from .corpus import ALPHABET, ENGLISH_FREQ, clean_letters

ENGLISH_IC = 0.0667   # expected index of coincidence for English
RANDOM_IC = 1 / 26    # ~0.0385, expected IC for uniformly random letters


# ---------------------------------------------------------------------------
# Frequencies and basic statistics
# ---------------------------------------------------------------------------
def letter_frequencies(text: str) -> dict:
    letters = clean_letters(text)
    n = len(letters) or 1
    counts = Counter(letters)
    return {
        "n": len(letters),
        "counts": {c: counts.get(c, 0) for c in ALPHABET},
        "percent": {c: round(100 * counts.get(c, 0) / n, 3) for c in ALPHABET},
        "english_percent": {c: ENGLISH_FREQ[c] for c in ALPHABET},
        "rank": "".join(sorted(ALPHABET, key=lambda c: -counts.get(c, 0))),
    }


def index_of_coincidence(text: str) -> float:
    letters = clean_letters(text)
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def chi_squared_vs_english(text: str) -> float:
    """Pearson chi-squared of the letter histogram against English expectation.

    Values near the degrees of freedom (~25) mean the distribution matches
    English; values in the hundreds/thousands mean it does not.
    """
    letters = clean_letters(text)
    n = len(letters)
    if n == 0:
        return 0.0
    counts = Counter(letters)
    chi = 0.0
    for c in ALPHABET:
        expected = n * ENGLISH_FREQ[c] / 100
        observed = counts.get(c, 0)
        chi += (observed - expected) ** 2 / expected
    return chi


def shannon_entropy(text: str) -> float:
    """Entropy in bits per letter (English prose ~4.1, uniform random ~4.7)."""
    letters = clean_letters(text)
    n = len(letters)
    if n == 0:
        return 0.0
    counts = Counter(letters)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def top_ngrams(text: str, size: int, limit: int = 12) -> list[dict]:
    letters = clean_letters(text)
    counts = Counter(letters[i: i + size] for i in range(len(letters) - size + 1))
    total = max(1, len(letters) - size + 1)
    return [
        {"gram": g, "count": c, "percent": round(100 * c / total, 3)}
        for g, c in counts.most_common(limit)
    ]


# ---------------------------------------------------------------------------
# Kasiski examination
# ---------------------------------------------------------------------------
def kasiski(text: str, seq_len: int = 3, max_factor: int = 20) -> dict:
    """Find repeated `seq_len`-grams, measure the distances between their
    occurrences, and count how often each small factor divides those
    distances. For a Vigenère cipher, the true key length (and its
    multiples) dominates the factor table.
    """
    letters = clean_letters(text)
    positions: dict[str, list[int]] = {}
    for i in range(len(letters) - seq_len + 1):
        positions.setdefault(letters[i: i + seq_len], []).append(i)

    repeats, distances = [], []
    for gram, pos in positions.items():
        if len(pos) > 1:
            dists = [b - a for a, b in zip(pos, pos[1:])]
            distances.extend(dists)
            repeats.append({"gram": gram, "positions": pos, "distances": dists})
    repeats.sort(key=lambda r: -len(r["positions"]))

    factor_counts = Counter()
    for d in distances:
        for f in range(2, max_factor + 1):
            if d % f == 0:
                factor_counts[f] += 1

    return {
        "repeated_sequences": repeats[:10],
        "total_repeats": len(repeats),
        "factor_counts": [
            {"factor": f, "count": c} for f, c in factor_counts.most_common(10)
        ],
    }


# ---------------------------------------------------------------------------
# Friedman test and period estimation via column IC
# ---------------------------------------------------------------------------
def friedman_keylen(text: str) -> float:
    """Friedman's estimate of the Vigenère key length from the overall IC."""
    letters = clean_letters(text)
    n = len(letters)
    ic = index_of_coincidence(letters)
    denom = (n - 1) * ic - RANDOM_IC * n + ENGLISH_IC
    if denom <= 0:
        return float(n)
    return round((ENGLISH_IC - RANDOM_IC) * n / denom, 2)


def ic_by_keylength(text: str, max_len: int = 20) -> list[dict]:
    """Average IC of the columns obtained by splitting the text with each
    candidate key length. The true period (and its multiples) push the
    average IC up toward the English value ~0.0667."""
    letters = clean_letters(text)
    rows = []
    for k in range(1, max_len + 1):
        cols = [letters[i::k] for i in range(k)]
        ics = [index_of_coincidence(c) for c in cols if len(c) > 1]
        rows.append({"keylen": k, "avg_ic": round(sum(ics) / len(ics), 4) if ics else 0.0})
    return rows


def analyze(text: str) -> dict:
    """Full statistical profile of one text."""
    letters = clean_letters(text)
    return {
        "length": len(letters),
        "frequencies": letter_frequencies(letters),
        "ic": round(index_of_coincidence(letters), 4),
        "chi_squared": round(chi_squared_vs_english(letters), 1),
        "entropy": round(shannon_entropy(letters), 3),
        "bigrams": top_ngrams(letters, 2),
        "trigrams": top_ngrams(letters, 3),
        "kasiski": kasiski(letters),
        "friedman_keylen": friedman_keylen(letters),
        "ic_by_keylength": ic_by_keylength(letters),
    }
