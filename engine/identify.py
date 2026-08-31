"""Statistical cipher identifier (NCID-style).

Classifies a ciphertext into a cipher family using measurable features:

  * Index of Coincidence (IC): ~0.067 for English-like letter distributions
    (monoalphabetic substitution, transposition), ~0.038-0.050 for
    polyalphabetic ciphers such as Vigenère.
  * Chi-squared against English letter frequencies: low (~degrees of freedom)
    when the histogram matches English exactly (transposition), very high
    when letters have been substituted.
  * Trial decryptions with fixed-key ciphers (ROT13, Atbash) and small key
    spaces (Rail Fence), scored with a trigram language model.

The identifier returns a ranked list of hypotheses with the evidence that
supports each one, mirroring the behaviour of tools like the Neural Cipher
Identifier (NCID) but with transparent, explainable features.
"""

from .corpus import clean_letters
from . import ciphers
from .analysis import chi_squared_vs_english, index_of_coincidence
from .attacks import ENGLISH_THRESHOLD, trigram_score


def identify(ciphertext: str) -> dict:
    letters = clean_letters(ciphertext)
    ic = index_of_coincidence(letters)
    chi = chi_squared_vs_english(letters)
    hypotheses: list[dict] = []

    def add(name, confidence, evidence):
        hypotheses.append({"cipher": name, "confidence": round(confidence, 2),
                           "evidence": evidence})

    # --- direct trial decryptions -----------------------------------------
    self_score = trigram_score(letters)
    rot13_score = trigram_score(ciphers.rot13(letters))
    atbash_score = trigram_score(ciphers.atbash(letters))

    if self_score > ENGLISH_THRESHOLD:
        add("plaintext (not encrypted)", 0.95,
            f"text already reads as English (trigram score {self_score:.2f})")
    if rot13_score > ENGLISH_THRESHOLD:
        add("rot13", 0.97,
            f"applying ROT13 yields English (trigram score {rot13_score:.2f})")
    if atbash_score > ENGLISH_THRESHOLD:
        add("atbash", 0.97,
            f"reversing the alphabet yields English (trigram score {atbash_score:.2f})")

    best_rails, best_rail_score = None, -float("inf")
    for rails in range(2, 13):
        s = trigram_score(ciphers.rail_fence_decrypt(letters, rails))
        if s > best_rail_score:
            best_rails, best_rail_score = rails, s
    if best_rail_score > ENGLISH_THRESHOLD:
        add("railfence", 0.95,
            f"reading the zigzag with {best_rails} rails yields English "
            f"(trigram score {best_rail_score:.2f})")

    # --- distribution-shape evidence --------------------------------------
    if ic >= 0.058:
        if chi < 200:
            add("transposition family (e.g. Rail Fence)", 0.75,
                f"IC {ic:.4f} is English-like AND the letter histogram matches "
                f"English (chi-squared {chi:.0f}) — letters were moved, not replaced")
        else:
            add("monoalphabetic substitution family (incl. ROT13/Atbash)", 0.80,
                f"IC {ic:.4f} is English-like but the histogram does NOT match "
                f"English (chi-squared {chi:.0f}) — letters were replaced 1-to-1")
    elif ic <= 0.052:
        add("polyalphabetic substitution (e.g. Vigenère)", 0.85,
            f"IC {ic:.4f} is flattened toward random (0.0385) — several "
            f"alphabets are in use (chi-squared {chi:.0f})")
    else:
        add("uncertain: short polyalphabetic key or mixed system", 0.40,
            f"IC {ic:.4f} sits between the English (0.0667) and random "
            f"(0.0385) reference values")

    hypotheses.sort(key=lambda h: -h["confidence"])
    return {"ic": round(ic, 4), "chi_squared": round(chi, 1),
            "hypotheses": hypotheses, "verdict": hypotheses[0]["cipher"]}
