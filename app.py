"""Flask web application for the classical-cipher cryptanalysis assignment.

Run:  python app.py   →  http://127.0.0.1:5000
"""

import datetime
import pathlib

from flask import Flask, jsonify, render_template, request

from engine import ciphers
from engine.analysis import analyze
from engine.corpus import clean_letters, random_plaintext
from engine.identify import identify
from engine.pipeline import run_pipeline
from engine.report import build_report

app = Flask(__name__)
REPORT_DIR = pathlib.Path(__file__).parent / "reports"


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/sample-text")
def api_sample_text():
    text = random_plaintext()
    return jsonify({"plaintext": text, "word_count": len(text.split())})


@app.post("/api/run")
def api_run():
    """Full pipeline: encrypt with the selected ciphers + analyse + attack."""
    data = request.get_json(force=True)
    plaintext = (data.get("plaintext") or "").strip()
    specs = data.get("ciphers") or []
    if len(plaintext.split()) <= 200:
        return jsonify({"error": "Plaintext must be longer than 200 words "
                                 f"(currently {len(plaintext.split())})."}), 400
    if len(specs) < 2:
        return jsonify({"error": "Select at least two ciphers."}), 400
    if any(s.get("name") == "caesar" for s in specs):
        return jsonify({"error": "Caesar cipher is excluded by the assignment."}), 400
    try:
        results = run_pipeline(plaintext, specs,
                               group_output=bool(data.get("group_output", True)))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(results)


@app.post("/api/report")
def api_report():
    """Build the Markdown report from pipeline results and save a copy."""
    data = request.get_json(force=True)
    results = data.get("results")
    author = (data.get("author") or "").strip()
    if not results:
        return jsonify({"error": "No results supplied."}), 400
    md = build_report(results, author=author)
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = REPORT_DIR / f"cryptanalysis-report-{stamp}.md"
    path.write_text(md, encoding="utf-8")
    return jsonify({"markdown": md, "saved_to": str(path)})


@app.post("/api/analyze")
def api_analyze():
    """Analyse an arbitrary pasted ciphertext (bonus utility)."""
    data = request.get_json(force=True)
    text = (data.get("text") or "").strip()
    if len(clean_letters(text)) < 40:
        return jsonify({"error": "Need at least 40 letters to analyse."}), 400
    return jsonify({"analysis": analyze(text), "identification": identify(text)})


if __name__ == "__main__":
    app.run(debug=False, port=5000)
