"""Language scoring and automated attacks on the classical ciphers.

Scoring: trigram log-probabilities built from the bundled training corpus,
reinforced with the published table of most frequent English trigrams, plus
a common-word coverage measure. Attacks: ROT13/Atbash inversion, Rail Fence
brute force, Vigenère period estimation + per-column chi-squared shift
recovery, and monoalphabetic substitution hill climbing.
"""

import math
import random
from collections import Counter

from .corpus import (ALPHABET, COMMON_WORDS, ENGLISH_FREQ, ENGLISH_ORDER,
                     TOP_TRIGRAMS, TRAINING_TEXT, clean_letters)
from . import ciphers
from .analysis import index_of_coincidence

# ---------------------------------------------------------------------------
# Trigram language model
# ---------------------------------------------------------------------------
_train = clean_letters(TRAINING_TEXT)
_tri_counts: Counter = Counter(_train[i: i + 3] for i in range(len(_train) - 2))
# Reinforce with the published top-trigram frequencies (scaled to corpus size).
_scale = (len(_train) - 2) / 1000
for _g, _permille in TOP_TRIGRAMS.items():
    _tri_counts[_g] += _permille * _scale
_tri_total = sum(_tri_counts.values())
_FLOOR = math.log10(0.01 / _tri_total)
_tri_logp = {g: math.log10(c / _tri_total) for g, c in _tri_counts.items()}


def trigram_score(text: str) -> float:
    """Average trigram log10-probability per trigram (higher = more English)."""
    letters = clean_letters(text)
    if len(letters) < 3:
        return _FLOOR
    total = sum(_tri_logp.get(letters[i: i + 3], _FLOOR)
                for i in range(len(letters) - 2))
    return total / (len(letters) - 2)


def common_word_coverage(text: str) -> float:
    """Fraction of the letter stream covered by common English words."""
    letters = clean_letters(text)
    if not letters:
        return 0.0
    covered = sum(letters.count(w) * len(w) for w in COMMON_WORDS if len(w) >= 3)
    return min(1.0, covered / len(letters))


# Reference points measured on the training corpus itself vs. shuffled text.
ENGLISH_REF = trigram_score(_train)
_shuffled = list(_train[:2000])
random.Random(42).shuffle(_shuffled)
GIBBERISH_REF = trigram_score("".join(_shuffled))
ENGLISH_THRESHOLD = (ENGLISH_REF + GIBBERISH_REF) / 2


def looks_english(text: str) -> bool:
    return trigram_score(text) > ENGLISH_THRESHOLD


# ---------------------------------------------------------------------------
# Attacks
# ---------------------------------------------------------------------------
def crack_rot13(ciphertext: str) -> dict:
    candidate = ciphers.rot13(ciphertext)
    score = trigram_score(candidate)
    return {"cipher": "rot13", "key": "shift 13", "plaintext": candidate,
            "score": round(score, 3), "success": score > ENGLISH_THRESHOLD}


def crack_atbash(ciphertext: str) -> dict:
    candidate = ciphers.atbash(ciphertext)
    score = trigram_score(candidate)
    return {"cipher": "atbash", "key": "reversed alphabet", "plaintext": candidate,
            "score": round(score, 3), "success": score > ENGLISH_THRESHOLD}


def crack_railfence(ciphertext: str, max_rails: int = 12) -> dict:
    letters = clean_letters(ciphertext)
    best = None
    trials = []
    for rails in range(2, max_rails + 1):
        candidate = ciphers.rail_fence_decrypt(letters, rails)
        score = trigram_score(candidate)
        trials.append({"rails": rails, "score": round(score, 3)})
        if best is None or score > best["score"]:
            best = {"rails": rails, "score": score, "plaintext": candidate}
    return {"cipher": "railfence", "key": f"{best['rails']} rails",
            "plaintext": best["plaintext"], "score": round(best["score"], 3),
            "success": best["score"] > ENGLISH_THRESHOLD, "trials": trials}


def estimate_vigenere_keylen(ciphertext: str, max_len: int = 20) -> int:
    """Smallest key length whose column-average IC looks like English."""
    letters = clean_letters(ciphertext)
    best_k, best_ic = 1, 0.0
    for k in range(1, max_len + 1):
        cols = [letters[i::k] for i in range(k)]
        ics = [index_of_coincidence(c) for c in cols if len(c) > 1]
        avg = sum(ics) / len(ics) if ics else 0.0
        if avg > 0.060:
            return k
        if avg > best_ic:
            best_k, best_ic = k, avg
    return best_k


def _best_caesar_shift(column: str) -> int:
    """Shift (0-25) that minimises chi-squared of the decrypted column."""
    n = len(column)
    best_shift, best_chi = 0, float("inf")
    for shift in range(26):
        counts = Counter(chr((ord(c) - 65 - shift) % 26 + 65) for c in column)
        chi = sum((counts.get(l, 0) - n * ENGLISH_FREQ[l] / 100) ** 2
                  / (n * ENGLISH_FREQ[l] / 100) for l in ALPHABET)
        if chi < best_chi:
            best_shift, best_chi = shift, chi
    return best_shift


def crack_vigenere(ciphertext: str, max_len: int = 20) -> dict:
    letters = clean_letters(ciphertext)
    keylen = estimate_vigenere_keylen(letters, max_len)
    key = "".join(chr(_best_caesar_shift(letters[i::keylen]) + 65)
                  for i in range(keylen))
    plaintext = ciphers.vigenere_decrypt(letters, key)
    score = trigram_score(plaintext)
    return {"cipher": "vigenere", "key": key, "keylen": keylen,
            "plaintext": plaintext, "score": round(score, 3),
            "success": score > ENGLISH_THRESHOLD}


def crack_monoalphabetic(ciphertext: str, restarts: int = 8,
                         iterations: int = 5000, seed: int | None = 7) -> dict:
    """Hill climbing over decryption keys, scored by the trigram model.

    Starts from a frequency-matched key, then repeatedly swaps two letters
    of the key and keeps the swap whenever the decryption scores better.
    """
    rng = random.Random(seed)
    letters = clean_letters(ciphertext)
    counts = Counter(letters)
    ct_order = "".join(sorted(ALPHABET, key=lambda c: -counts.get(c, 0)))
    # dec_key[i] = plaintext letter assigned to ciphertext letter ALPHABET[i]
    freq_key = [""] * 26
    for ct_letter, pt_letter in zip(ct_order, ENGLISH_ORDER):
        freq_key[ord(ct_letter) - 65] = pt_letter

    def decrypt_with(key_list: list[str]) -> str:
        return letters.translate(str.maketrans(ALPHABET, "".join(key_list)))

    best_key, best_score = None, -float("inf")
    for restart in range(restarts):
        key = freq_key[:]
        if restart > 0:
            for _ in range(restart * 4):          # progressively perturbed starts
                i, j = rng.randrange(26), rng.randrange(26)
                key[i], key[j] = key[j], key[i]
        score = trigram_score(decrypt_with(key))
        stale = 0
        for _ in range(iterations):
            i, j = rng.randrange(26), rng.randrange(26)
            key[i], key[j] = key[j], key[i]
            new_score = trigram_score(decrypt_with(key))
            if new_score > score:
                score, stale = new_score, 0
            else:
                key[i], key[j] = key[j], key[i]   # revert
                stale += 1
                if stale > 800:
                    break
        if score > best_score:
            best_key, best_score = key[:], score

    plaintext = decrypt_with(best_key)
    # Encryption key implied by the recovered decryption key.
    enc_key = [""] * 26
    for i, pt_letter in enumerate(best_key):
        enc_key[ord(pt_letter) - 65] = ALPHABET[i]
    return {"cipher": "monoalphabetic", "key": "".join(enc_key),
            "plaintext": plaintext, "score": round(best_score, 3),
            "success": best_score > ENGLISH_THRESHOLD}


def recovery_accuracy(recovered: str, original: str) -> float:
    """Fraction of letters of the original plaintext recovered correctly."""
    a, b = clean_letters(recovered), clean_letters(original)
    if not a or not b:
        return 0.0
    n = min(len(a), len(b))
    return round(sum(1 for x, y in zip(a[:n], b[:n]) if x == y) / n, 4)
