"""End-to-end pipeline: encrypt a plaintext with the selected ciphers, run the
full cryptanalysis on every ciphertext, attack each one, and collect all
results into a single structure the report generator and the web UI consume.
"""

import datetime

from . import attacks, ciphers
from .analysis import analyze
from .corpus import clean_letters, random_plaintext
from .identify import identify

ATTACKERS = {
    "rot13": attacks.crack_rot13,
    "atbash": attacks.crack_atbash,
    "railfence": attacks.crack_railfence,
    "vigenere": attacks.crack_vigenere,
    "monoalphabetic": attacks.crack_monoalphabetic,
}

# Which attack the identifier's top verdict maps to.
VERDICT_TO_ATTACK = {
    "rot13": "rot13",
    "atbash": "atbash",
    "railfence": "railfence",
    "transposition family (e.g. Rail Fence)": "railfence",
    "polyalphabetic substitution (e.g. Vigenère)": "vigenere",
    "monoalphabetic substitution family (incl. ROT13/Atbash)": "monoalphabetic",
    "uncertain: short polyalphabetic key or mixed system": "vigenere",
}


def group_letters(text: str, size: int = 5) -> str:
    """Strip formatting and regroup into blocks of `size` letters — the
    conventional way to present ciphertext so that word boundaries do not
    leak information to the analyst."""
    letters = clean_letters(text)
    return " ".join(letters[i: i + size] for i in range(0, len(letters), size))


def run_pipeline(plaintext: str | None = None,
                 cipher_specs: list[dict] | None = None,
                 group_output: bool = True) -> dict:
    """cipher_specs: [{"name": "vigenere", "key": "RAVEN"}, ...]

    group_output: present ciphertexts as 5-letter groups (no word boundaries).
    """
    if plaintext is None:
        plaintext = random_plaintext()
    if cipher_specs is None:
        cipher_specs = [{"name": "vigenere", "key": "RAVEN"},
                        {"name": "railfence", "key": "4"}]
    if len(plaintext.split()) < 5:
        raise ValueError("Plaintext is too short")

    word_count = len(plaintext.split())
    results = {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "plaintext": plaintext,
        "word_count": word_count,
        "letter_count": len(clean_letters(plaintext)),
        "plaintext_analysis": analyze(plaintext),
        "ciphertexts": [],
    }

    for spec in cipher_specs:
        name = spec["name"].lower()
        ciphertext, key_used = ciphers.encrypt(name, plaintext, spec.get("key"))
        if group_output:
            ciphertext = group_letters(ciphertext)
        entry = {
            "cipher": name,
            "label": ciphers.CIPHERS[name]["label"],
            "family": ciphers.CIPHERS[name]["family"],
            "key_used": key_used,
            "ciphertext": ciphertext,
            "analysis": analyze(ciphertext),
            "identification": identify(ciphertext),
        }
        # Attack based on what the identifier concluded (not the ground truth).
        verdict = entry["identification"]["verdict"]
        attack_name = VERDICT_TO_ATTACK.get(verdict, name)
        attack = ATTACKERS[attack_name](ciphertext)
        attack["accuracy"] = attacks.recovery_accuracy(attack["plaintext"], plaintext)
        # Trim recovered plaintext for transport; keep a preview + accuracy.
        attack["plaintext_preview"] = attack["plaintext"][:400]
        attack["plaintext"] = attack["plaintext"]
        entry["attack"] = attack
        entry["identified_correctly"] = (
            attack_name == name
            or (name in ("rot13", "atbash") and "monoalphabetic" in verdict)
        )
        results["ciphertexts"].append(entry)

    return results
