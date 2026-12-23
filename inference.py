"""SecureCode AI — Inference script for the large vulnerability-detection model.

Self-contained: loads the trained TF-IDF + SVD + scaler + MLP bundle and
provides classification of Java code snippets into CWE-79 / CWE-89 / CWE-78 / CLEAN.

Usage (library) ::
    from inference import LargeVulnClassifier
    clf = LargeVulnClassifier("models/large_vuln_clf.joblib")
    pred = clf.predict(java_code)
    print(pred.label, pred.confidence)

Usage (CLI) ::
    python inference.py path/to/File.java
    python inference.py --code 'stmt.executeQuery("SELECT ..." + user)'
"""
from __future__ import annotations

import sys
import argparse
from dataclasses import dataclass
from pathlib import Path
import joblib
import numpy as np


@dataclass
class Prediction:
    label: str
    confidence: float
    probas: dict


class LargeVulnClassifier:
    """Large vulnerability classifier (TF-IDF + SVD + MLP).

    Trained on 353,982 Java samples (442,474 total dataset), macro-F1 = 0.9655.
    Self-contained: no external package needed at inference time.
    """

    def __init__(self, model_path: str = "models/large_vuln_clf.joblib"):
        self.bundle = joblib.load(model_path)
        self.tfidf = self.bundle["tfidf"]
        self.svd = self.bundle["svd"]
        self.scaler = self.bundle["scaler"]
        self.clf = self.bundle["clf"]
        self.labels = self.bundle["labels"]
        self.arch = self.bundle.get("arch", "?")

    def predict(self, code: str) -> Prediction:
        """Classify a Java code snippet."""
        x = self.tfidf.transform([code])
        xs = self.svd.transform(x)
        xss = self.scaler.transform(xs)
        proba = self.clf.predict_proba(xss)[0]
        idx = int(np.argmax(proba))
        classes = self.clf.classes_
        return Prediction(
            label=str(classes[idx]),
            confidence=float(proba[idx]),
            probas={str(classes[i]): float(proba[i]) for i in range(len(classes))},
        )

    def predict_many(self, codes: list[str]) -> list[Prediction]:
        """Batch classification."""
        if not codes:
            return []
        x = self.tfidf.transform(codes)
        xs = self.svd.transform(x)
        xss = self.scaler.transform(xs)
        probas = self.clf.predict_proba(xss)
        classes = self.clf.classes_
        out = []
        for row in probas:
            idx = int(np.argmax(row))
            out.append(Prediction(
                label=str(classes[idx]),
                confidence=float(row[idx]),
                probas={str(classes[i]): float(row[i]) for i in range(len(classes))},
            ))
        return out



CWE_DESC = {
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-89": "Injection SQL",
    "CWE-78": "Injection de commandes OS",
    "CLEAN": "Aucune vulnérabilité détectée",
}


def main():
    ap = argparse.ArgumentParser(description="SecureCode AI — inference du modèle large")
    ap.add_argument("path", nargs="?", help="chemin d'un fichier .java")
    ap.add_argument("--code", help="extrait de code Java à analyser (inline)")
    ap.add_argument("--model", default="models/large_vuln_clf.joblib", help="chemin du modèle")
    args = ap.parse_args()

    clf = LargeVulnClassifier(args.model)

    if args.code:
        code = args.code
        label = "<inline>"
    elif args.path:
        code = Path(args.path).read_text(encoding="utf-8", errors="ignore")
        label = args.path
    else:
        code = ('String user = request.getParameter("user");\n'
                'Statement stmt = conn.createStatement();\n'
                'stmt.executeQuery("SELECT * FROM users WHERE name=\'" + user + "\'");')
        label = "<demo>"
        print(f"(aucune entrée fournie — démo)\n")

    pred = clf.predict(code)
    print(f"Fichier : {label}")
    print(f"Prédiction : {pred.label} — {CWE_DESC.get(pred.label, pred.label)}")
    print(f"Confiance  : {pred.confidence:.1%}")
    print(f"Probabilités : " + " | ".join(f"{k}={v:.1%}" for k, v in sorted(pred.probas.items())))
    print(f"\n[modèle] {clf.arch}")


if __name__ == "__main__":
    main()
