"""Command-line runner: executes the whole assignment pipeline without the
web UI and writes the Markdown report to reports/.

Usage:
    python run_pipeline.py
    python run_pipeline.py --ciphers vigenere:RAVEN railfence:4 monoalphabetic
    python run_pipeline.py --author "Your Name"
"""

import argparse
import datetime
import pathlib

from engine.pipeline import run_pipeline
from engine.report import build_report


def parse_spec(spec: str) -> dict:
    name, _, key = spec.partition(":")
    return {"name": name, "key": key or None}


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the cryptanalysis pipeline")
    ap.add_argument("--ciphers", nargs="+",
                    default=["vigenere:RAVEN", "railfence:4"],
                    help="cipher specs like vigenere:KEY railfence:4 "
                         "monoalphabetic rot13 atbash")
    ap.add_argument("--author", default="", help="author name for the report")
    args = ap.parse_args()

    specs = [parse_spec(s) for s in args.ciphers]
    print(f"Running pipeline with ciphers: {[s['name'] for s in specs]}")
    results = run_pipeline(cipher_specs=specs)
    print(f"Plaintext: {results['word_count']} words / "
          f"{results['letter_count']} letters")
    for e in results["ciphertexts"]:
        atk = e["attack"]
        print(f"  {e['label']:32s} identified as: {e['identification']['verdict']}")
        print(f"  {'':32s} attack key: {atk['key']}  "
              f"accuracy: {atk['accuracy'] * 100:.1f}%")

    report = build_report(results, author=args.author)
    out = pathlib.Path(__file__).parent / "reports"
    out.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = out / f"cryptanalysis-report-{stamp}.md"
    path.write_text(report, encoding="utf-8")
    print(f"\nReport written to {path}")


if __name__ == "__main__":
    main()
