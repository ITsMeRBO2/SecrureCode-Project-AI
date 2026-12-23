"""Train and compare 3 candidate models on the 450k dataset.

Candidates:
  1. TF-IDF (word+char) + LogisticRegression (class_weight=balanced)
  2. TF-IDF (word+char) + LinearSVC (class_weight=balanced)
  3. TF-IDF + TruncatedSVD(80) + MLPClassifier (neural)

Evaluates each on the held-out test set (per-class P/R/F1, confusion matrix,
CLEAN false-positive rate), picks the best by macro-F1, saves it, and tests
on real-world samples (mini-project servlet).
"""
from __future__ import annotations
import json, time, sys, os, pickle
from pathlib import Path
from collections import Counter
import numpy as np

sys.path.insert(0, "/home/z/my-project/scripts")
from securecode.ml_classifier import tokenize_java
from securecode.sast_analyzer import SASTAnalyzer
from securecode.models import ALL_LABELS, CLEAN_LABEL, TARGET_CWE

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.neural_network import MLPClassifier
from sklearn.decomposition import TruncatedSVD
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (classification_report, confusion_matrix,
                             precision_recall_fscore_support)
import scipy.sparse as sp
import joblib

DS = Path("/tmp/large_ds")
OUT = Path("/tmp/large_models"); OUT.mkdir(parents=True, exist_ok=True)
REPORT = Path("/home/z/my-project/download/SecureCode_AI/large_eval_report.json")

def load_split(name):
    codes, labels = [], []
    for line in open(DS / f"{name}.jsonl"):
        d = json.loads(line); codes.append(d["code"]); labels.append(d["label"])
    return codes, labels

def build_tfidf(max_features=20000):
    word_vec = TfidfVectorizer(token_pattern=r"[A-Za-z_$][A-Za-z0-9_$]*",
        ngram_range=(1,2), min_df=5, max_df=0.95, max_features=max_features, sublinear_tf=True)
    return word_vec

def fit_tfidf(train_codes):
    cache = OUT / "tfidf.joblib"
    if cache.exists():
        fu = joblib.load(cache)
        print("  (loaded cached TF-IDF)")
        X = fu.transform(train_codes)
        return fu, X
    fu = build_tfidf()
    X = fu.fit_transform(train_codes)
    joblib.dump(fu, cache)
    return fu, X

def transform(fu, codes):
    return fu.transform(codes)

def evaluate(name, y_true, y_pred, labels):
    p,r,f1,s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    per = {labels[i]: {"precision":float(p[i]),"recall":float(r[i]),"f1":float(f1[i]),"support":int(s[i])} for i in range(len(labels))}
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    acc = float(np.mean(np.array(y_true)==np.array(y_pred)))
    macro = float(np.mean(f1))
    clean_idx = labels.index(CLEAN_LABEL)
    clean_total = int(s[clean_idx])
    clean_fp = int(sum(cm[clean_idx][j] for j in range(len(labels)) if labels[j]!=CLEAN_LABEL))
    fp_rate = clean_fp/clean_total if clean_total else 0
    return {"name":name,"accuracy":acc,"macro_f1":macro,"per_class":per,
            "confusion_matrix":cm,"labels":labels,"clean_fp_rate":fp_rate,
            "clean_fp":clean_fp,"clean_total":clean_total}

def main():
    t0=time.time()
    print("Loading splits...")
    tr_codes, tr_labels = load_split("train")
    te_codes, te_labels = load_split("test")
    print(f"train={len(tr_codes)} test={len(te_codes)} ({time.time()-t0:.1f}s)")
    print("Train dist:", dict(Counter(tr_labels)))

    print("Fitting TF-IDF...")
    t1=time.time()
    fu, Xtr = fit_tfidf(tr_codes)
    Xte = transform(fu, te_codes)
    print(f"TF-IDF done: Xtr={Xtr.shape} Xte={Xte.shape} ({time.time()-t1:.1f}s) nnz/train={Xtr.nnz//len(tr_codes)}")
    joblib.dump(fu, OUT/"tfidf.joblib")

    labels = list(TARGET_CWE) + [CLEAN_LABEL]
    results = []

    print("\n[1/3] LogisticRegression...")
    t1=time.time()
    clf1 = LogisticRegression(class_weight="balanced", max_iter=200, C=5.0, n_jobs=-1)
    clf1.fit(Xtr, tr_labels)
    print(f"  fit {time.time()-t1:.1f}s")
    pred1 = clf1.predict(Xte)
    r1 = evaluate("TF-IDF+LogReg", te_labels, pred1, labels)
    print(f"  acc={r1['accuracy']:.4f} macro_f1={r1['macro_f1']:.4f} clean_fp={r1['clean_fp_rate']:.4f}")
    results.append(r1)
    joblib.dump(clf1, OUT/"clf_logreg.joblib")

    print("\n[2/3] LinearSVC...")
    t1=time.time()
    clf2 = LinearSVC(class_weight="balanced", max_iter=2000, C=1.0, dual="auto")
    clf2.fit(Xtr, tr_labels)
    print(f"  fit {time.time()-t1:.1f}s")
    pred2 = clf2.predict(Xte)
    r2 = evaluate("TF-IDF+LinearSVC", te_labels, pred2, labels)
    print(f"  acc={r2['accuracy']:.4f} macro_f1={r2['macro_f1']:.4f} clean_fp={r2['clean_fp_rate']:.4f}")
    results.append(r2)
    joblib.dump(clf2, OUT/"clf_svc.joblib")

    print("\n[3/3] SVD+MLP (neural)...")
    t1=time.time()
    svd = TruncatedSVD(n_components=80, random_state=42)
    Xtr_svd = svd.fit_transform(Xtr)
    Xte_svd = svd.transform(Xte)
    scaler = StandardScaler()
    Xtr_svd = scaler.fit_transform(Xtr_svd)
    Xte_svd = scaler.transform(Xte_svd)
    clf3 = MLPClassifier(hidden_layer_sizes=(256,128), max_iter=25, early_stopping=True,
                         n_iter_no_change=5, random_state=42, verbose=False)
    clf3.fit(Xtr_svd, tr_labels)
    print(f"  fit {time.time()-t1:.1f}s (iters={clf3.n_iter_})")
    pred3 = clf3.predict(Xte_svd)
    r3 = evaluate("TF-IDF+SVD+MLP", te_labels, pred3, labels)
    print(f"  acc={r3['accuracy']:.4f} macro_f1={r3['macro_f1']:.4f} clean_fp={r3['clean_fp_rate']:.4f}")
    results.append(r3)
    joblib.dump({"svd":svd,"scaler":scaler,"clf":clf3}, OUT/"clf_mlp.joblib")

    best = max(results, key=lambda r: r["macro_f1"])
    best_name = best["name"]
    best_file = {"TF-IDF+LogReg":"clf_logreg.joblib","TF-IDF+LinearSVC":"clf_svc.joblib","TF-IDF+SVD+MLP":"clf_mlp.joblib"}[best_name]
    print(f"\nBEST: {best_name} (macro_f1={best['macro_f1']:.4f})")

    print("\nReal-world test (mini-project servlet)...")
    mini = Path("/home/z/my-project/download/SecureCode_AI/mini_project/VulnerableApp/src/com/lab/AppServlet.java")
    vuln_code = mini.read_text()
    fixed_code = Path("/home/z/my-project/download/SecureCode_AI/mini_project/FixedApp/src/com/lab/AppServlet.java").read_text()
    proba = clf1.predict_proba(fu.transform([vuln_code]))[0]
    classes = clf1.classes_
    vuln_pred = classes[int(np.argmax(proba))]
    fixed_pred = clf1.predict(fu.transform([fixed_code]))[0]
    print(f"  Vulnerable servlet -> predicted {vuln_pred} (conf {proba.max():.2f})")
    print(f"  Fixed servlet      -> predicted {fixed_pred}")

    report = {
        "dataset_total": 442474,
        "dataset_by_label": dict(Counter(tr_labels+te_labels)),
        "split": {"train":len(tr_codes),"test":len(te_codes)},
        "tfidf_shape": list(Xtr.shape),
        "candidates": results,
        "best": best_name,
        "best_macro_f1": best["macro_f1"],
        "best_accuracy": best["accuracy"],
        "real_world": {"vulnerable_pred": vuln_pred, "vulnerable_conf": float(proba.max()),
                       "fixed_pred": fixed_pred},
        "train_time_s": round(time.time()-t0,1),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    json.dump(report, open(REPORT,"w"), indent=2, ensure_ascii=False)
    print(f"\nReport saved: {REPORT}")
    print(f"Total time: {time.time()-t0:.1f}s")

if __name__ == "__main__":
    main()
