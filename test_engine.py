"""Self-test suite for the cryptanalysis engine.

Run:  python test_engine.py
Verifies cipher round-trips, statistical measures, the cipher identifier and
every automated attack. Exits non-zero if anything fails.
"""

import sys

from engine import ciphers
from engine.analysis import (chi_squared_vs_english, index_of_coincidence,
                             kasiski, shannon_entropy)
from engine.attacks import (ENGLISH_THRESHOLD, GIBBERISH_REF, crack_atbash,
                            crack_monoalphabetic, crack_railfence, crack_rot13,
                            crack_vigenere, looks_english, recovery_accuracy,
                            trigram_score)
from engine.corpus import clean_letters, random_plaintext
from engine.identify import identify

PASS, FAIL = 0, 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


PT = random_plaintext(seed=1)
PL = clean_letters(PT)

print("\n=== 1. Plaintext generation ===")
check("random plaintext exceeds 200 words", len(PT.split()) > 200,
      f"{len(PT.split())} words")
check("plaintext classified as English by the language model", looks_english(PT),
      f"trigram score {trigram_score(PT):.2f} vs threshold {ENGLISH_THRESHOLD:.2f}")
check("English scores far above shuffled text",
      trigram_score(PT) - GIBBERISH_REF > 0.8,
      f"margin {trigram_score(PT) - GIBBERISH_REF:.2f}")

print("\n=== 2. Cipher round-trips ===")
ct = ciphers.vigenere_encrypt(PT, "RAVEN")
check("Vigenère encrypt/decrypt round-trip", ciphers.vigenere_decrypt(ct, "RAVEN") == PT)
check("Vigenère actually changes the text", ct != PT)

mk = ciphers.generate_mono_key(seed=3)
ct = ciphers.mono_encrypt(PT, mk)
check("Monoalphabetic round-trip", ciphers.mono_decrypt(ct, mk) == PT)
check("Monoalphabetic key is a permutation", sorted(mk) == sorted(ciphers.ALPHABET))

check("ROT13 is its own inverse", ciphers.rot13(ciphers.rot13(PT)) == PT)
check("Atbash is its own inverse", ciphers.atbash(ciphers.atbash(PT)) == PT)

for rails in (2, 3, 4, 5, 7):
    rf = ciphers.rail_fence_encrypt(PT, rails)
    check(f"Rail Fence round-trip ({rails} rails)",
          ciphers.rail_fence_decrypt(rf, rails) == PL)

print("\n=== 3. Statistical measures ===")
check("plaintext IC is English-like", 0.058 <= index_of_coincidence(PL) <= 0.080,
      f"IC = {index_of_coincidence(PL):.4f}")
vig = ciphers.vigenere_encrypt(PL, "RAVEN")
check("Vigenère flattens the IC", index_of_coincidence(vig) < 0.055,
      f"IC = {index_of_coincidence(vig):.4f}")
rf = ciphers.rail_fence_encrypt(PT, 4)
check("transposition preserves the letter histogram",
      abs(chi_squared_vs_english(rf) - chi_squared_vs_english(PL)) < 0.01,
      f"chi2 {chi_squared_vs_english(rf):.1f} vs plaintext {chi_squared_vs_english(PL):.1f}")
mono = ciphers.mono_encrypt(PL, mk)
check("substitution preserves IC but breaks the histogram",
      index_of_coincidence(mono) > 0.058 and chi_squared_vs_english(mono) > 1000,
      f"IC {index_of_coincidence(mono):.4f}, chi2 {chi_squared_vs_english(mono):.0f}")
check("entropy is in the sane range", 3.8 < shannon_entropy(PL) < 4.4,
      f"{shannon_entropy(PL):.3f} bits/letter")

print("\n=== 4. Kasiski examination ===")
k = kasiski(ciphers.vigenere_encrypt(PL, "RAVEN"))
top = [f["factor"] for f in k["factor_counts"][:3]]
check("Kasiski surfaces the true key length (5)", 5 in top, f"top factors {top}")

print("\n=== 5. Cipher identification ===")
cases = [
    ("vigenere", ciphers.vigenere_encrypt(PL, "RAVEN"), "polyalpha"),
    ("railfence", ciphers.rail_fence_encrypt(PT, 4), "railfence"),
    ("monoalphabetic", ciphers.mono_encrypt(PL, mk), "monoalphabetic"),
    ("rot13", ciphers.rot13(PL), "rot13"),
    ("atbash", ciphers.atbash(PL), "atbash"),
]
for name, text, expect in cases:
    v = identify(text)["verdict"]
    check(f"{name} identified", expect in v.lower().replace("è", "e"),
          f"verdict: {v}")

print("\n=== 6. Automated attacks ===")
attacks = [
    ("Vigenère", crack_vigenere(ciphers.vigenere_encrypt(PL, "RAVEN")), 0.99),
    ("Rail Fence", crack_railfence(ciphers.rail_fence_encrypt(PT, 4)), 0.99),
    ("Monoalphabetic", crack_monoalphabetic(ciphers.mono_encrypt(PL, mk)), 0.90),
    ("ROT13", crack_rot13(ciphers.rot13(PL)), 0.99),
    ("Atbash", crack_atbash(ciphers.atbash(PL)), 0.99),
]
for name, res, floor in attacks:
    acc = recovery_accuracy(res["plaintext"], PL)
    check(f"{name} broken", res["success"] and acc >= floor,
          f"key '{res['key']}', accuracy {acc * 100:.1f}%")

check("Vigenère key recovered exactly",
      crack_vigenere(ciphers.vigenere_encrypt(PL, "RAVEN"))["key"] == "RAVEN")

print(f"\n{'=' * 46}\n  {PASS} passed, {FAIL} failed\n{'=' * 46}\n")
sys.exit(1 if FAIL else 0)
