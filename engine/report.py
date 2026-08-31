"""Markdown report generator for the cryptanalysis pipeline results."""

from .corpus import ALPHABET


def _freq_table(freq: dict, limit: int = 26) -> str:
    rows = ["| Letter | Count | Ciphertext % | English % |",
            "|--------|-------|--------------|-----------|"]
    order = sorted(ALPHABET, key=lambda c: -freq["counts"][c])[:limit]
    for c in order:
        rows.append(f"| {c} | {freq['counts'][c]} | {freq['percent'][c]:.2f} "
                    f"| {freq['english_percent'][c]:.2f} |")
    return "\n".join(rows)


def _wrap(text: str, width: int = 76) -> str:
    return "\n".join(text[i: i + width] for i in range(0, len(text), width))


def _discussion(entry: dict) -> str:
    """Auto-generated discussion paragraph for one ciphertext."""
    a = entry["analysis"]
    ident = entry["identification"]
    attack = entry["attack"]
    label = entry["label"]
    parts = []

    parts.append(
        f"The {label} ciphertext has an index of coincidence of **{a['ic']}** "
        f"(English ≈ 0.0667, uniform random ≈ 0.0385) and a chi-squared "
        f"statistic of **{a['chi_squared']}** against the standard English "
        f"letter distribution, with a Shannon entropy of **{a['entropy']} "
        f"bits/letter** (English prose ≈ 4.1, random letters ≈ 4.7)."
    )

    fam = entry["family"]
    if "transposition" in fam:
        parts.append(
            "Because a transposition cipher only rearranges letters, the "
            "letter histogram is *identical* to that of the plaintext: the "
            "chi-squared value stays low and the IC stays at the English "
            "level. This combination — English-like statistics but unreadable "
            "text — is the classic fingerprint of a transposition cipher, and "
            "the identifier exploited exactly that."
        )
    elif "polyalphabetic" in fam:
        parts.append(
            "The Vigenère cipher enciphers successive letters with different "
            "shift alphabets, which *flattens* the frequency distribution and "
            "pushes the IC down toward the random value. Kasiski examination "
            "of repeated trigrams and the average column IC both point to the "
            "key period, after which each column is just a Caesar shift that "
            "chi-squared analysis solves independently."
        )
    else:
        parts.append(
            "A monoalphabetic substitution replaces each letter 1-to-1, so "
            "the *shape* of the frequency histogram is preserved (IC stays "
            "English-like) but the histogram no longer matches English "
            "letter-for-letter, which makes the chi-squared statistic very "
            "large. Frequency analysis therefore identifies the family "
            "immediately, and the fixed or searchable key space finishes the job."
        )

    acc = attack["accuracy"]
    if acc >= 0.999:
        outcome = "a complete break — the plaintext was recovered exactly"
    elif acc >= 0.95:
        outcome = ("an essentially complete break — only a few of the rarest "
                   "letters remain mis-assigned, which a human analyst fixes "
                   "at a glance from context")
    elif acc >= 0.7:
        outcome = ("a partial break — the message is readable and the "
                   "remaining substitutions can be finished by hand")
    else:
        outcome = "an incomplete break"

    parts.append(
        f"The statistical identifier's top hypothesis was "
        f"**{ident['verdict']}** "
        f"({'correct' if entry['identified_correctly'] else 'incorrect'} — the "
        f"actual cipher was {label}). The automated attack recovered the key "
        f"`{attack['key']}` and reconstructed **{acc * 100:.1f}%** "
        f"of the original plaintext letters ({outcome})."
    )
    return "\n\n".join(parts)


def build_report(results: dict, author: str = "") -> str:
    md = []
    md.append("# Cryptanalysis Report — Classical Ciphers")
    md.append(f"*Generated: {results['generated_at']}"
              + (f" · Author: {author}*" if author else "*"))
    md.append(
        "\nThis report follows the assignment steps: (1) a random plaintext of "
        "more than 200 words was selected, (2) it was encrypted with two or "
        "more classical algorithms (excluding the Caesar cipher), (3) each "
        "ciphertext was subjected to cryptanalysis — frequency analysis, index "
        "of coincidence, chi-squared testing, entropy measurement, Kasiski "
        "examination, the Friedman test, a statistical cipher identifier and "
        "automated key-recovery attacks — and (4) the findings are discussed "
        "below. All statistics were produced by the accompanying Python "
        "engine; results can be cross-checked with CrypTool "
        "(https://www.cryptool.org) or dCode."
    )

    # ---- Step 1 ----------------------------------------------------------
    md.append("\n## Step 1 — Selected Plaintext")
    md.append(f"**Word count:** {results['word_count']} (requirement: > 200) · "
              f"**Letters (A–Z):** {results['letter_count']}")
    pa = results["plaintext_analysis"]
    md.append(f"\nPlaintext reference statistics: IC = {pa['ic']}, "
              f"chi-squared vs English = {pa['chi_squared']}, "
              f"entropy = {pa['entropy']} bits/letter.")
    md.append("\n```text\n" + results["plaintext"] + "\n```")

    # ---- Step 2 ----------------------------------------------------------
    md.append("\n## Step 2 — Encryption")
    md.append("| # | Cipher | Family | Key used |")
    md.append("|---|--------|--------|----------|")
    for i, e in enumerate(results["ciphertexts"], 1):
        md.append(f"| {i} | {e['label']} | {e['family']} | `{e['key_used']}` |")
    for i, e in enumerate(results["ciphertexts"], 1):
        md.append(f"\n### Ciphertext {i}: {e['label']}")
        md.append("```text\n" + _wrap(e["ciphertext"].replace('\n', ' ')) + "\n```")

    # ---- Step 3 ----------------------------------------------------------
    md.append("\n## Step 3 — Cryptanalysis")
    for i, e in enumerate(results["ciphertexts"], 1):
        a = e["analysis"]
        ident = e["identification"]
        attack = e["attack"]
        md.append(f"\n### 3.{i} {e['label']}")

        md.append("\n**Summary statistics**\n")
        md.append("| Measure | Value | English reference |")
        md.append("|---------|-------|-------------------|")
        md.append(f"| Index of coincidence | {a['ic']} | ≈ 0.0667 |")
        md.append(f"| Chi-squared vs English | {a['chi_squared']} | ≈ 25 (df) |")
        md.append(f"| Shannon entropy (bits/letter) | {a['entropy']} | ≈ 4.1 |")
        md.append(f"| Friedman key-length estimate | {a['friedman_keylen']} | 1 for mono/transposition |")

        md.append("\n**Letter frequency analysis** (sorted by ciphertext count)\n")
        md.append(_freq_table(a["frequencies"]))

        top_tri = ", ".join(f"{t['gram']} ({t['count']})" for t in a["trigrams"][:8])
        md.append(f"\n**Most frequent trigrams:** {top_tri}")

        kas = a["kasiski"]
        if kas["factor_counts"]:
            factors = ", ".join(f"{f['factor']} (×{f['count']})"
                                for f in kas["factor_counts"][:6])
            md.append(f"\n**Kasiski examination:** {kas['total_repeats']} repeated "
                      f"trigrams found; most common distance factors: {factors}.")

        md.append("\n**Cipher identification (statistical, NCID-style)**\n")
        md.append("| Rank | Hypothesis | Confidence | Evidence |")
        md.append("|------|-----------|------------|----------|")
        for r, h in enumerate(ident["hypotheses"], 1):
            md.append(f"| {r} | {h['cipher']} | {h['confidence']} | {h['evidence']} |")

        md.append("\n**Automated attack**\n")
        md.append(f"- Attack chosen from the identifier's verdict: "
                  f"`{attack['cipher']}`")
        md.append(f"- Recovered key: `{attack['key']}`")
        md.append(f"- Recovery accuracy vs original plaintext: "
                  f"**{attack['accuracy'] * 100:.1f}%**")
        md.append(f"- Recovered plaintext (first 400 letters):")
        md.append("```text\n" + _wrap(attack["plaintext_preview"]) + "\n```")

    # ---- Step 4 ----------------------------------------------------------
    md.append("\n## Step 4 — Discussion of Findings")
    for i, e in enumerate(results["ciphertexts"], 1):
        md.append(f"\n### 4.{i} {e['label']}")
        md.append(_discussion(e))

    md.append("\n### Overall conclusions")
    md.append(
        "The experiment demonstrates the three classic statistical "
        "fingerprints of classical ciphers. **Substitution preserves position "
        "but changes identity**: monoalphabetic ciphers (including ROT13 and "
        "Atbash) keep the English-like index of coincidence while producing a "
        "letter histogram that no longer matches English, so frequency "
        "analysis defeats them directly. **Transposition preserves identity "
        "but changes position**: Rail Fence leaves the letter histogram "
        "untouched (low chi-squared, English IC), which itself betrays the "
        "cipher family and reduces the attack to a tiny key search. "
        "**Polyalphabetic substitution flattens the statistics**: Vigenère "
        "suppresses single-letter frequencies, but Kasiski examination and "
        "per-column index-of-coincidence analysis expose the key period, "
        "after which each column falls to simple chi-squared shift analysis. "
        "None of these classical systems withstands even elementary "
        "computer-assisted cryptanalysis, which is precisely why modern "
        "cryptography abandoned linguistic structure in favour of "
        "computationally hard mathematical problems."
    )

    md.append("\n---\n*Report generated automatically by the Python "
              "cryptanalysis engine (Flask web UI + engine package). Tools "
              "referenced: CrypTool portal (cryptool.org), NCID-style "
              "statistical identification, frequency analysis, Kasiski/"
              "Friedman tests, hill-climbing substitution solver.*")
    return "\n".join(md)
