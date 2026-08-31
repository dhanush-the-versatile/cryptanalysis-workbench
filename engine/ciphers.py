"""Classical cipher implementations: Vigenère, Monoalphabetic substitution,
ROT13, Atbash and Rail Fence.

Substitution ciphers preserve case and non-letter characters; Rail Fence (a
transposition cipher) operates on the stripped A-Z stream, as is conventional
in classical cryptanalysis exercises.
"""

import random
import string

from .corpus import clean_letters

ALPHABET = string.ascii_uppercase


# ---------------------------------------------------------------------------
# Vigenère
# ---------------------------------------------------------------------------
def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, decrypt=False)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, decrypt=True)


def _vigenere(text: str, key: str, decrypt: bool) -> str:
    key = clean_letters(key)
    if not key:
        raise ValueError("Vigenère key must contain at least one letter")
    out, j = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[j % len(key)]) - ord("A")
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# Monoalphabetic substitution
# ---------------------------------------------------------------------------
def generate_mono_key(seed: int | None = None) -> str:
    """Random 26-letter permutation; position i holds the substitute for ALPHABET[i]."""
    rng = random.Random(seed)
    letters = list(ALPHABET)
    rng.shuffle(letters)
    return "".join(letters)


def mono_encrypt(text: str, key: str) -> str:
    key = key.upper()
    if sorted(key) != list(ALPHABET):
        raise ValueError("Monoalphabetic key must be a permutation of the 26 letters")
    table = str.maketrans(ALPHABET + ALPHABET.lower(), key + key.lower())
    return text.translate(table)


def mono_decrypt(text: str, key: str) -> str:
    key = key.upper()
    table = str.maketrans(key + key.lower(), ALPHABET + ALPHABET.lower())
    return text.translate(table)


# ---------------------------------------------------------------------------
# ROT13 and Atbash
# ---------------------------------------------------------------------------
def rot13(text: str) -> str:
    shifted = ALPHABET[13:] + ALPHABET[:13]
    table = str.maketrans(ALPHABET + ALPHABET.lower(), shifted + shifted.lower())
    return text.translate(table)


def atbash(text: str) -> str:
    rev = ALPHABET[::-1]
    table = str.maketrans(ALPHABET + ALPHABET.lower(), rev + rev.lower())
    return text.translate(table)


# ---------------------------------------------------------------------------
# Rail Fence (zigzag transposition)
# ---------------------------------------------------------------------------
def _rail_pattern(n: int, rails: int) -> list[int]:
    pattern, row, step = [], 0, 1
    for _ in range(n):
        pattern.append(row)
        if row == 0:
            step = 1
        elif row == rails - 1:
            step = -1
        row += step
    return pattern


def rail_fence_encrypt(text: str, rails: int) -> str:
    letters = clean_letters(text)
    if rails < 2:
        raise ValueError("Rail Fence needs at least 2 rails")
    rows: list[list[str]] = [[] for _ in range(rails)]
    for ch, row in zip(letters, _rail_pattern(len(letters), rails)):
        rows[row].append(ch)
    return "".join("".join(r) for r in rows)


def rail_fence_decrypt(ciphertext: str, rails: int) -> str:
    letters = clean_letters(ciphertext)
    pattern = _rail_pattern(len(letters), rails)
    counts = [pattern.count(r) for r in range(rails)]
    rows, idx = [], 0
    for c in counts:
        rows.append(list(letters[idx: idx + c]))
        idx += c
    out, pointers = [], [0] * rails
    for row in pattern:
        out.append(rows[row][pointers[row]])
        pointers[row] += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Registry used by the web API / CLI
# ---------------------------------------------------------------------------
CIPHERS = {
    "vigenere": {
        "label": "Vigenère cipher",
        "family": "polyalphabetic substitution",
        "param": "keyword",
    },
    "monoalphabetic": {
        "label": "Monoalphabetic substitution",
        "family": "monoalphabetic substitution",
        "param": "26-letter permutation",
    },
    "rot13": {
        "label": "ROT13",
        "family": "fixed-shift substitution",
        "param": None,
    },
    "atbash": {
        "label": "Atbash",
        "family": "fixed monoalphabetic substitution",
        "param": None,
    },
    "railfence": {
        "label": "Rail Fence cipher",
        "family": "transposition",
        "param": "number of rails",
    },
}


def encrypt(name: str, text: str, key: str | None = None) -> tuple[str, str]:
    """Encrypt `text` with cipher `name`. Returns (ciphertext, key_used)."""
    name = name.lower()
    if name == "vigenere":
        key = key or "SECURITY"
        return vigenere_encrypt(text, key), clean_letters(key)
    if name == "monoalphabetic":
        key = key or generate_mono_key()
        return mono_encrypt(text, key), key.upper()
    if name == "rot13":
        return rot13(text), "13 (fixed shift)"
    if name == "atbash":
        return atbash(text), "reversed alphabet (fixed)"
    if name == "railfence":
        rails = int(key) if key else 3
        return rail_fence_encrypt(text, rails), str(rails)
    raise ValueError(f"Unknown cipher: {name}")
