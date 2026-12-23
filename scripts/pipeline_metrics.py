"""Métriques du PIPELINE COMPLET (SAST ∪ ML) sur la vérité terrain line-level.

Compare found vs expected (CWE, ligne exacte) pour :
  1. SAST seul
  2. pipeline complet (SAST ∪ ML, GenAI mock)
et vérifie les verdicts (vulnerable/clean) fichier par fichier.
"""
import sys, os, json, time
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "download", "SecureCodeAI_app"))

from securecode.sast_analyzer import SASTAnalyzer
from securecode.pipeline import SecureCodePipeline, PipelineConfig
from securecode.genai_explainer import GenAIExplainer, MockLLMClient
from line_level_test import run_suite, metrics, report, CWES


def main():
    from inference import LargeVulnClassifier
    model_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..",
                                              "download", "SecureCodeAI_app",
                                              "models", "large_vuln_clf.joblib"))
    clf = LargeVulnClassifier(model_path)
    pipe = SecureCodePipeline(ml_clf=clf, sast=SASTAnalyzer(),
                              genai=GenAIExplainer(client=MockLLMClient()),
                              config=PipelineConfig(enable_genai=False))
    az = SASTAnalyzer()

    all_tests, n_files = run_suite(az, "pipe")
    sast_stats = metrics(all_tests)
    sast_rep = report(sast_stats, "SAST seul (ligne exacte)", n_files)

    t0 = time.time()
    pipe_tests = []
    verdict_ok = 0
    verdict_bad = []
    from line_level_test import build_file
    import random
    RNG = random.Random(2026)
    sizes = {"short": 50, "medium": 500, "long": 1500}
    combos = [[c] for c in CWES] + [["CWE-89", "CWE-79"], ["CWE-89", "CWE-78"],
                                    ["CWE-79", "CWE-78"], ["CWE-89", "CWE-79", "CWE-78"]]
    STYLES = {"CWE-89": ["direct", "multistep", "stringbuilder", "helper"],
              "CWE-79": ["direct", "printwriter_var", "helper"],
              "CWE-78": ["direct", "multistep", "helper"]}
    files = []
    for sz, target in sizes.items():
        for combo in combos:
            for n_lines in [2, 4, 6, 10]:
                for rep in range(5):
                    specs = []
                    for i in range(n_lines):
                        cwe = combo[i % len(combo)]
                        specs.append((cwe, RNG.choice(STYLES[cwe])))
                    pad = max(0, target - 30 - n_lines * 8)
                    code, expected = build_file(specs, clean_specs=RNG.randint(0, 3), pad=pad)
                    files.append((f"{sz}_{'+'.join(combo)}_n{n_lines}_r{rep}", code, expected))
    for sz in sizes:
        for rep in range(40):
            code, _ = build_file([], clean_specs=6, pad=max(0, sizes[sz] - 60))
            files.append((f"clean_{sz}_{rep}", code, []))
    assert len(files) == n_files, f"{len(files)} != {n_files}"

    for name, code, expected in files:
        rep = pipe.analyze_code(code, name + ".java")
        found = [(f.cwe, f.line) for f in rep.findings]
        pipe_tests.append((name, expected, found))
        want_verdict = "vulnerable" if expected else "clean"
        if rep.verdict == want_verdict:
            verdict_ok += 1
        else:
            verdict_bad.append((name, rep.verdict, want_verdict, rep.findings[:2]))
    pipe_stats = metrics(pipe_tests)
    pipe_rep = report(pipe_stats, "PIPELINE COMPLET SAST∪ML (ligne exacte)", n_files,
                      f" ; verdicts corrects {verdict_ok}/{n_files} en {time.time()-t0:.0f}s")
    clean_fp = sum(1 for name, exp, found in pipe_tests if not exp and found)
    print(f"\nFichiers clean avec FP (pipeline) : {clean_fp}")
    if verdict_bad:
        print(f"Verdicts incorrects : {len(verdict_bad)}")
        for name, v, w, fnd in verdict_bad[:6]:
            print(f"  {name}: got={v} want={w} findings={[(f.cwe, f.line) for f in fnd]}")
    json.dump({"sast": sast_rep, "pipeline": pipe_rep,
               "verdict_ok": verdict_ok, "verdict_bad": len(verdict_bad),
               "n_files": n_files, "clean_fp": clean_fp},
              open("/tmp/pipeline_report.json", "w"), indent=2)


if __name__ == "__main__":
    main()
