"""Classificateur ML de vulnérabilités Java (TF-IDF + LogisticRegression).

Approche :
  - features : TF-IDF combinant (a) tokens identifiants Java et (b) n-grammes de
    caractères (3-5) — ces derniers capturent les motifs syntaxiques (ex. `+"`,
    `exec(`, `getParameter(`) qui signalent un sink vulnérable ;
  - classificateur : régression logistique multinomiale, class_weight='balanced'
    pour neutraliser le déséquilibre (CLEAN > CWE), avec probabilités calibrées
    servant de score de confiance ;
  - étiquettes : {CWE-79, CWE-89, CWE-78, CLEAN} (multi-classe).

Évaluation par CWE : precision, recall, F1-score, support, matrice de confusion.
Le modèle est persistable (joblib) pour réutilisation dans le pipeline et l'API.
"""
from __future__ import annotations

import re
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.metrics import (
    classification_report, confusion_matrix, precision_recall_fscore_support,
)

from .models import ALL_LABELS, TARGET_CWE, CLEAN_LABEL


@dataclass
class Sample:
    code: str
    label: str
    file: str = ""



_JAVA_TOKEN_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*|\.[A-Za-z_$][A-Za-z0-9_$]*")


def tokenize_java(code: str) -> list[str]:
    """Tokenise un source Java : identifiants et noms qualifiés.

    Les mots-clés Java courants sont conservés (ils participent au contexte) ;
    les opérateurs et littéraux sont capturés indirectement par les n-grammes
    de caractères de la FeatureUnion.
    """
    return _JAVA_TOKEN_RE.findall(code)



@dataclass
class MLReport:
    """Rapport d'évaluation du classificateur ML."""
    classification_report_str: str
    per_class: dict
    confusion_matrix: list[list[int]]
    labels: list[str]
    accuracy: float
    macro_f1: float


@dataclass
class Prediction:
    """Prédiction du classificateur pour un snippet."""
    label: str
    confidence: float
    probas: dict[str, float]


class VulnClassifier:
    """Classificateur multi-classe de vulnérabilités Java.

    Pipeline scikit-learn ::
        FeatureUnion(
            word_tfidf   = TfidfVectorizer(tokenizer=tokenize_java, ngram_range=(1,2))
            char_tfidf   = TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5))
        )
        -> LogisticRegression(class_weight='balanced', max_iter=1000)
    """

    def __init__(self, labels: Sequence[str] = ALL_LABELS, random_state: int = 42):
        self.labels = list(labels)
        self.random_state = random_state
        self.pipeline: Pipeline | None = None
        self._fitted = False

    def _build_pipeline(self) -> Pipeline:
        word_vec = TfidfVectorizer(
            tokenizer=tokenize_java,
            token_pattern=None,
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.95,
            sublinear_tf=True,
        )
        char_vec = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=2,
            max_df=0.95,
            sublinear_tf=True,
        )
        features = FeatureUnion([("word", word_vec), ("char", char_vec)])
        clf = LogisticRegression(
            class_weight="balanced",
            max_iter=1000,
            random_state=self.random_state,
            C=5.0,
        )
        return Pipeline([("features", features), ("clf", clf)])

    def fit(self, train_samples: Iterable[Sample], verbose: bool = True) -> "VulnClassifier":
        X = [s.code for s in train_samples]
        y = [s.label for s in train_samples]
        self.pipeline = self._build_pipeline()
        self.pipeline.fit(X, y)
        self._fitted = True
        if verbose:
            n = len(X)
            from collections import Counter
            print(f"[ml] entraînement sur {n} échantillons : {dict(Counter(y))}")
        return self

    def predict(self, code: str) -> Prediction:
        if not self._fitted:
            raise RuntimeError("Classificateur non entraîné. Appeler fit() d'abord.")
        proba = self.pipeline.predict_proba([code])[0]
        classes = self.pipeline.classes_
        idx = int(np.argmax(proba))
        label = classes[idx]
        probas = {classes[i]: float(proba[i]) for i in range(len(classes))}
        return Prediction(label=label, confidence=float(proba[idx]), probas=probas)

    def predict_many(self, codes: Sequence[str]) -> list[Prediction]:
        if not codes:
            return []
        if not self._fitted:
            raise RuntimeError("Classificateur non entraîné.")
        probas = self.pipeline.predict_proba(list(codes))
        classes = self.pipeline.classes_
        out = []
        for row in probas:
            idx = int(np.argmax(row))
            out.append(Prediction(
                label=classes[idx],
                confidence=float(row[idx]),
                probas={classes[i]: float(row[i]) for i in range(len(classes))},
            ))
        return out

    def evaluate(self, test_samples: Iterable[Sample]) -> MLReport:
        if not self._fitted:
            raise RuntimeError("Classificateur non entraîné.")
        X = [s.code for s in test_samples]
        y_true = [s.label for s in test_samples]
        y_pred = self.pipeline.predict(X)
        labels_present = sorted(set(y_true) | set(y_pred), key=lambda l: self.labels.index(l) if l in self.labels else 99)
        report_str = classification_report(y_true, y_pred, labels=labels_present, zero_division=0)
        p, r, f1, s = precision_recall_fscore_support(y_true, y_pred, labels=labels_present, zero_division=0)
        per_class = {}
        for i, lab in enumerate(labels_present):
            per_class[lab] = {
                "precision": float(p[i]), "recall": float(r[i]),
                "f1": float(f1[i]), "support": int(s[i]),
            }
        cm = confusion_matrix(y_true, y_pred, labels=labels_present).tolist()
        accuracy = float(np.mean(np.array(y_true) == np.array(y_pred)))
        macro_f1 = float(np.mean(f1))
        return MLReport(
            classification_report_str=report_str,
            per_class=per_class,
            confusion_matrix=cm,
            labels=labels_present,
            accuracy=accuracy,
            macro_f1=macro_f1,
        )

    def save(self, path: str | Path) -> None:
        import joblib
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"pipeline": self.pipeline, "labels": self.labels,
                     "random_state": self.random_state}, path)

    @classmethod
    def load(cls, path: str | Path) -> "VulnClassifier":
        import joblib
        data = joblib.load(path)
        obj = cls(labels=data["labels"], random_state=data.get("random_state", 42))
        obj.pipeline = data["pipeline"]
        obj._fitted = True
        return obj



def evaluate_sast_on_samples(
    samples: Iterable[Sample], analyzer, taint_params: bool = True
) -> MLReport:
    """Évalue la baseline SAST sur les mêmes échantillons que le ML.

    Pour chaque snippet, le SAST produit un verdict (le CWE du premier finding,
    ou CLEAN si aucun). On compare à l'étiquette réelle.
    `taint_params=True` est adapté à l'analyse de snippets isolés (cf. SASTAnalyzer).
    """
    y_true: list[str] = []
    y_pred: list[str] = []
    for s in samples:
        findings = analyzer.analyze(s.code, filename=s.file or "<sample>", taint_params=taint_params)
        if findings:
            pred = findings[0].cwe
        else:
            pred = CLEAN_LABEL
        y_true.append(s.label)
        y_pred.append(pred)
    labels = sorted(set(y_true) | set(y_pred), key=lambda l: ALL_LABELS.index(l) if l in ALL_LABELS else 99)
    report_str = classification_report(y_true, y_pred, labels=labels, zero_division=0)
    p, r, f1, sup = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    per_class = {lab: {"precision": float(p[i]), "recall": float(r[i]),
                       "f1": float(f1[i]), "support": int(sup[i])} for i, lab in enumerate(labels)}
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    accuracy = float(np.mean(np.array(y_true) == np.array(y_pred)))
    macro_f1 = float(np.mean(f1))
    return MLReport(
        classification_report_str=report_str, per_class=per_class,
        confusion_matrix=cm, labels=labels, accuracy=accuracy, macro_f1=macro_f1,
    )
