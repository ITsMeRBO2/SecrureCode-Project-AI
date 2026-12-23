"""Trace stage-par-stage du pipeline sur un fichier Java (diagnostic bug).

Usage: python stage_trace.py <file.java>
Loggue : SAST (findings détaillés), état de teinte des méthodes clés, ML, verdict final.
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "download", "SecureCodeAI_app"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from securecode.sast_analyzer import SASTAnalyzer, JavaSource
from securecode.pipeline import SecureCodePipeline, PipelineConfig

EXPECTED = [("CWE-89", 313, "searchByName"), ("CWE-78", 509, "dnsLookup"), ("CWE-79", 736, "renderSearch")]


def main(path: str) -> None:
    code = open(path, encoding="utf-8").read()
    print(f"=== Fichier: {path} ({len(code.splitlines())} lignes) ===\n")

    src = JavaSource(code, path)
    print(f"[STAGE 1] parsing : {len(src.methods)} méthodes détectées")

    print("\n[STAGE 2] SAST (taint v2 + règles coordonnées)")
    analyzer = SASTAnalyzer()
    sast_findings = analyzer.analyze(code, path)
    for f in sast_findings:
        print(f"    {f.cwe} ligne {f.line:4d} {f.function} [{f.source}]")
    print(f"  -> total SAST: {len(sast_findings)} findings")

    print("\n[STAGE 3] état de teinte (méthodes clés)")
    for mname in ("searchByName", "renderSearch", "renderDns", "dnsLookup",
                  "renderEmployees", "renderSystem", "renderTicket", "ping", "tailLog"):
        rng = src.method_range(mname)
        if not rng:
            print(f"  {mname}: METHODE NON DETECTÉE")
            continue
        st = src._state_for(*rng)
        print(f"  {mname:16s} tainted={sorted(st.tainted)} writers={sorted(st.writers)} "
              f"builders={sorted(st.builder_assigns)}")

    print("\n[STAGE 4] ML")
    clf = None
    try:
        from inference import LargeVulnClassifier
        model_path = os.path.join(os.path.dirname(__file__), "..", "download",
                                  "SecureCodeAI_app", "models", "large_vuln_clf.joblib")
        clf = LargeVulnClassifier(os.path.abspath(model_path))
        pred = clf.predict(code)
        print(f"  prédiction fichier: {pred.label} conf={pred.confidence:.3f}")
    except Exception as e:
        print(f"  ML indisponible: {e}")

    print("\n[STAGE 5] pipeline complet (genai -> mock fallback)")
    from securecode.genai_explainer import GenAIExplainer, MockLLMClient
    pipe = SecureCodePipeline(
        ml_clf=clf, sast=SASTAnalyzer(),
        genai=GenAIExplainer(client=MockLLMClient()),
        config=PipelineConfig(enable_genai=True),
    )
    report = pipe.analyze_code(code, os.path.basename(path))
    print(f"  verdict: {report.verdict}")
    print(f"  findings finaux: {len(report.findings)}")
    for f in report.findings:
        print(f"    {f.cwe} ligne {f.line:4d} {f.function:20s} conf={f.confidence:.2f} src={f.source}")

    got = {(f.cwe, f.line, f.function) for f in report.findings}
    want = set(EXPECTED)
    print("\n[GROUND TRUTH] attendu exactement:")
    for cwe, ln, fn in EXPECTED:
        print(f"    {cwe} ligne {ln} ({fn})")
    ok = got == want
    print(f"\n  -> {'PASS: exactement les 3 findings attendus' if ok else 'FAIL: mismatch'}")
    if not ok:
        print(f"     manqués : {sorted(want - got)}")
        print(f"     en trop : {sorted(got - want)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "EnterprisePortal_test.java")
