# Cryptanalysis Workbench

A web application and Python engine that encrypts a text with classical ciphers,
then **breaks those ciphers automatically** using statistical cryptanalysis —
frequency analysis, index of coincidence, chi-squared testing, Kasiski
examination, the Friedman test, an NCID-style cipher identifier, and automated
key-recovery attacks — and writes a full cryptanalysis report.

![Plaintext selection and cipher configuration](docs/images/01-setup.jpg)

---

## What this project does

The application runs a complete cryptanalysis workflow end to end:

1. **Select a plaintext** of more than 200 words — generate a random one from a
   built-in sentence pool, or paste your own. A live counter enforces the length.
2. **Encrypt it with two or more algorithms** — Vigenère, Monoalphabetic
   substitution, ROT13, Atbash and Rail Fence. *(The Caesar cipher is
   deliberately excluded.)*
3. **Perform cryptanalysis on every ciphertext** — letter and n-gram frequency
   analysis, index of coincidence, chi-squared fit against English, Shannon
   entropy, Kasiski examination, the Friedman test, per-key-length column IC,
   statistical cipher identification, and an automated attack that recovers the
   key and the plaintext.
4. **Generate a report** — a Markdown document with all statistics, tables and
   an auto-written discussion of the findings, ready to read or submit.

Each cipher gets its own results tab with a frequency chart overlaying the
ciphertext against standard English, an IC-by-key-length chart, Kasiski factors,
a ranked identification table with the evidence behind each hypothesis, and the
recovered plaintext.

![Vigenère cryptanalysis with frequency chart, IC chart and Kasiski factors](docs/images/02-vigenere-analysis.jpg)

---

## Why this codebase

Most classical-cipher tools online do one of two things: they encrypt, or they
decrypt *when you already tell them the cipher and the key*. This project was
built to demonstrate the part that actually matters in cryptanalysis — **working
out what the cipher is, and finding the key, from the ciphertext alone.**

Three design decisions follow from that goal:

**1. The attack is driven by the identifier, not by the answer.**
The pipeline already knows which cipher produced each ciphertext, but it does not
use that knowledge to attack. It runs the statistical identifier first, then
launches whichever attack the identifier's verdict implies. A misidentification
therefore shows up honestly as a failed attack rather than being quietly hidden.
This is why the "3/3 correctly identified" figure means something.

**2. Every verdict carries its evidence.**
The identifier is not a black box. Each hypothesis it returns comes with the
measurement that supports it ("IC 0.0733 is English-like AND the letter histogram
matches English (chi-squared 55) — letters were moved, not replaced"). The point
is to make the reasoning inspectable and teachable, not just to output an answer.

**3. Results are reported honestly.**
The hill-climbing substitution solver typically recovers 98–99% of the plaintext,
leaving a few rare letters (J, Q, X, Z) mis-assigned. The report says exactly
that instead of rounding it up to a clean break.

### The finding the project exists to show

Three cipher families separate cleanly on just two numbers:

| Cipher | Index of coincidence | Chi² vs English | What it means |
|---|---|---|---|
| **Rail Fence** (transposition) | 0.0721 | 71 | letters *moved*, histogram untouched |
| **Monoalphabetic** (substitution) | 0.0721 | 6866 | letters *replaced* 1-to-1, shape kept |
| **Vigenère** (polyalphabetic) | 0.0446 | 5101 | many alphabets, distribution flattened |

Rail Fence and Monoalphabetic have an **identical IC**, yet their chi-squared
values differ by a factor of about 100. That single contrast distinguishes
transposition from substitution before you attempt any key recovery at all. It is
visible immediately in the frequency chart below — the ciphertext bars track
English almost exactly, because a transposition cipher never changes *which*
letters are present, only where they sit.

![Rail Fence cryptanalysis showing the transposition signature](docs/images/03-railfence-analysis.jpg)

For Vigenère, Kasiski examination and the column-IC chart both point to the key
period (peaks at 5, 10, 15, 20 for a 5-letter key), and the engine takes the
*smallest* qualifying length as the true period — which recovers the key exactly.

**Conclusion:** none of these classical systems survives even elementary
computer-assisted analysis. That is precisely why modern cryptography abandoned
linguistic structure in favour of computationally hard mathematical problems.

---

## Running it locally

Works on **Windows, macOS and Linux**. The only dependency is Flask; everything
else uses the Python standard library.

### Prerequisites

- **Python 3.10 or newer** — check with `python --version` (some systems use
  `python3`). Download from [python.org](https://www.python.org/downloads/) if
  needed. On Windows, tick **"Add Python to PATH"** during installation.
- **Git** — only needed to clone the repository.

### 1. Get the code

```bash
git clone https://github.com/dhanush-the-versatile/cryptanalysis-workbench.git
cd cryptanalysis-workbench
```

### 2. Create a virtual environment (recommended)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```
> If PowerShell blocks the activation script, run
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` and try again.

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the web application

```bash
python app.py
```

Open **<http://127.0.0.1:5000>** in your browser, then:

1. Click **Generate random plaintext** (or paste your own text over 200 words).
2. Tick at least two ciphers and set their keys.
3. Click **Encrypt & run cryptanalysis**.
4. Scroll to Step 4 and click **Generate report**, then **Download .md**.

Press `Ctrl+C` in the terminal to stop the server.

### Alternative: run without a browser

The engine works fully from the command line:

```bash
# Default: Vigenère + Rail Fence
python run_pipeline.py

# Choose your own ciphers and keys (cipher:key)
python run_pipeline.py --ciphers vigenere:RAVEN railfence:4 monoalphabetic \
                       --author "Your Name"

# Available ciphers: vigenere:KEYWORD  railfence:NUMBER
#                    monoalphabetic[:26-LETTER-KEY]  rot13  atbash
```

The report is written to `reports/`.

### Verify the installation

```bash
python test_engine.py
```

Runs 31 self-tests covering cipher round-trips, statistical measures, cipher
identification and every automated attack. All should pass:

```
==============================================
  31 passed, 0 failed
==============================================
```

### Troubleshooting

| Problem | Fix |
|---|---|
| `python` not recognised | Use `python3`, or reinstall Python with "Add to PATH" |
| `ModuleNotFoundError: flask` | Activate the virtual environment, then `pip install -r requirements.txt` |
| Port 5000 already in use | Edit the last line of `app.py` and change `port=5000` |
| `Ctrl+C` doesn't stop the server | Close the terminal window, or use Task Manager / `pkill -f app.py` |

---

## Project structure

```
cryptanalysis-workbench/
├── app.py                  Flask web server + JSON API
├── run_pipeline.py         command-line runner
├── test_engine.py          self-test suite (31 checks)
├── requirements.txt        dependencies (Flask only)
├── engine/
│   ├── corpus.py           English statistics, training corpus, sentence pool
│   ├── ciphers.py          Vigenère, Monoalphabetic, ROT13, Atbash, Rail Fence
│   ├── analysis.py         frequency, IC, chi², entropy, n-grams, Kasiski, Friedman
│   ├── attacks.py          trigram language model + automated attacks
│   ├── identify.py         NCID-style statistical cipher identifier
│   ├── pipeline.py         end-to-end orchestration
│   └── report.py           Markdown report generator
├── templates/index.html    web UI
├── static/style.css        styling
├── static/app.js           UI logic and charts
├── reports/sample-report.md  example generated report
└── docs/images/            screenshots
```

---

## How the analysis works

### Statistical measures

| Measure | What it reveals |
|---|---|
| **Index of coincidence** | ≈0.067 → single alphabet (substitution or transposition); ≈0.038–0.045 → polyalphabetic (Vigenère) |
| **Chi-squared vs English** | low (<200) → letter histogram unchanged ⇒ **transposition**; very high → letters substituted |
| **Shannon entropy** | ≈4.1 bits/letter for English-shaped text; ≈4.6+ when flattened by Vigenère |
| **Kasiski examination** | distances between repeated trigrams; their common factors reveal the Vigenère key length |
| **Friedman test** | independent estimate of the key period from the IC |
| **Average IC per key length** | peaks at the true period and its multiples |

### Attacks

| Cipher | Attack |
|---|---|
| **ROT13 / Atbash** | direct inversion, confirmed by the trigram language model |
| **Rail Fence** | brute force over rail counts (2–12); best trigram score wins |
| **Vigenère** | period from column IC, then per-column chi-squared shift recovery |
| **Monoalphabetic** | hill climbing over key permutations scored by trigram log-probabilities, with a frequency-matched start and multiple restarts |

Candidate decryptions are scored with a trigram language model built from a
bundled English corpus and reinforced with published English trigram
frequencies. The "is this English?" threshold sits midway between the model's
score for real English and its score for shuffled text.

---

## JSON API

The Flask server exposes the engine over HTTP, so it can be driven from other
programs:

| Endpoint | Purpose |
|---|---|
| `POST /api/sample-text` | generate a random plaintext over 200 words |
| `POST /api/run` | encrypt + analyse + attack — body: `{plaintext, ciphers:[{name,key}], group_output}` |
| `POST /api/report` | build the Markdown report — body: `{results, author}` |
| `POST /api/analyze` | analyse and identify an arbitrary pasted ciphertext |

Example:

```bash
curl -X POST http://127.0.0.1:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"text":"KHOOR ZRUOG WKLV LV D WHVW PHVVDJH IRU DQDOBVLV"}'
```

---

## Cross-checking the results

Every statistic this engine reports is standard and can be verified
independently. Paste any ciphertext from `reports/sample-report.md` into:

- **[CrypTool Portal](https://www.cryptool.org/)** — CrypTool 2, CrypTool 1, JCrypTool
- **[CrypTool Transcriber & Solver (CTTS)](https://www.cryptool.org/en/ctts/)**
- **Neural Cipher Identifier (NCID)** — CrypTool's cipher-type classifier
- **[asecuritysite.com](https://asecuritysite.com/)** and **dCode** — quick frequency and cipher tools

The index of coincidence, letter frequencies and recovered keys should agree.

---

## Notes

By default, ciphertexts are displayed in **5-letter groups** rather than
preserving the original word boundaries. This is the conventional presentation in
classical cryptanalysis, and it matters: word lengths and spacing are a
significant crib that would make the attacks easier than they should be. The
toggle in Step 2 turns it off if you want to see the effect.

The Rail Fence cipher operates on the stripped A–Z letter stream (standard for
transposition ciphers), while the substitution ciphers preserve case, spacing and
punctuation when grouping is disabled.

---

## License

MIT — free to use, modify and learn from.
