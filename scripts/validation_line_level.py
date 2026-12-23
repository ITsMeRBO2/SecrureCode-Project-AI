"""Line-level validation suite (BUG #1 + RAG round) — ground truth exact par ligne.

Couvre les exigences de validation :
  - Chaque CWE seul (plusieurs lignes vulnérables par fichier, styles variés)
  - CWE combinés 2 et 3 par fichier
  - Tailles : court (~60-200 lignes), moyen (~500), long (~1500), ZIP multi-fichiers
  - Fichiers SAINS avec patterns sûrs (PreparedStatement, échappement XSS,
    allow-list + ProcessBuilder en tableau d'arguments) → zéro faux positif

Vérifié PAR TEST :
  1. toutes les lignes vulnérables détectées AVEC numéro de ligne (exact),
     zéro FN, zéro FP (ligne excédentaire), méthode correcte ;
  2. le code généré re-scanne clean (SAST 0 + verdict != vulnerable) et compile
     (javac + servlet-api.jar) ;
  3. seules les lignes vulnérables ont changé (contrôle de périmètre du diff) ;
  4. sources RAG citées pour le correctif (grounded).

Métriques AVANT/APRÈS par CWE (P/R/F1) :
  - SAST avant : sémantique per-ligne de l'ancien moteur (shim : chaque ligne
    = un énoncé — reproduit fidèlement l'ancien mode de scan, qui ne voyait
    PAS les énoncés multi-lignes) ;
  - pipeline avant : ancien SAST ∪ ML niveau fichier (finding sans ligne →
    compté FP non localisé, il ne récupère aucun FN de ligne) ;
  - SAST après / pipeline après : moteur actuel (énoncés multi-lignes + ML
    par méthode + résolution de ligne par sink-scan).

Usage :
    python3 scripts/validation_line_level.py [--fast] [--json out.json]
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "download" / "SecureCodeAI_app"))

APP = ROOT / "download" / "SecureCodeAI_app"

import os
from pathlib import Path as _P


def _find_java_home():
    env = os.environ.get("JAVA_HOME")
    if env and _P(env, "bin", "javac").exists():
        return env
    for c in [ROOT / "scripts" / "tools", _P("/tmp")]:
        for p in c.glob("jdk-21*/bin/javac"):
            return str(p.parent.parent)
    return None


_jh = _find_java_home()
if _jh:
    os.environ["JAVA_HOME"] = _jh

import securecode.sast_analyzer as sa
from securecode.sast_analyzer import SASTAnalyzer, JavaSource, _mask_strings, Stmt
from securecode.genai_explainer import GenAIExplainer, MockLLMClient
from securecode.rag_store import RAGStore
from securecode.pipeline import SecureCodePipeline, PipelineConfig
from securecode.remediation import RemediationEngine
from securecode.models import Finding, TARGET_CWE, CLEAN_LABEL
from inference import LargeVulnClassifier



class _OldJavaSource(JavaSource):
    """Reproduit l'ancien scan per-ligne : les énoncés multi-lignes
    (`String q = "…'\\n + u;`) étaient invisibles."""

    def _build_statements(self) -> list[Stmt]:
        out: list[Stmt] = []
        for idx, line in enumerate(self.lines, start=1):
            if not line.strip():
                continue
            out.append(Stmt(start=idx, end=idx, text=_mask_strings(line),
                            _offs=[0], _lnos=[idx]))
        return out


class OldSASTAnalyzer(SASTAnalyzer):
    """Ancien SAST : analyse avec JavaSource per-ligne (shim AVANT).

    Analyse via SASTAnalyzer.analyze pendant que le module JavaSource est
    patché sur _OldJavaSource (sémantique per-ligne de l'ancien moteur).
    """

    def analyze(self, code, filename="<unknown>", taint_params=None):
        tp = self.taint_params if taint_params is None else taint_params
        _patch_js(_OldJavaSource)
        try:
            return SASTAnalyzer.analyze(self, code, filename, taint_params=tp)
        finally:
            _patch_js(JavaSource)


def _patch_js(cls):
    """Patch global temporaire : SASTAnalyzer.analyze utilise JavaSource → shim."""
    sa.JavaSource = cls



SIG = "HttpServletRequest req, HttpServletResponse response"


class Gen:
    """Assemble un fichier Java ligne par ligne en enregistrant le ground truth."""

    def __init__(self, cls):
        self.lines: list[str] = []
        self.gt: list[tuple[str, int, str]] = []

    def add(self, text: str):
        for ln in text.split("\n"):
            self.lines.append(ln)

    def _at(self):
        return len(self.lines) + 1

    def vuln(self, cwe: str, style: str, mname: str):
        base = self._at()
        self.add(f"    public void {mname}({SIG}) throws Exception {{")
        self.add(f'        String u = req.getParameter("u");')
        if cwe == "CWE-89":
            if style == "direct":
                self.add("        Statement s = conn.createStatement();")
                gt = self._at()
                self.add("        ResultSet rs = s.executeQuery(\"SELECT * FROM t WHERE n = '\" + u + \"'\");")
            elif style == "builder_multi":
                self.add("        String q = \"SELECT * FROM t WHERE n = '\"")
                gt = self._at()
                self.add("                + u + \"'\";")
                self.add("        Statement s = conn.createStatement();")
                self.add("        ResultSet rs = s.executeQuery(q);")
                self.add("        rs.close();")
            elif style == "sb":
                self.add("        StringBuilder sb = new StringBuilder(\"SELECT * FROM t WHERE n = '\");")
                gt = self._at()
                self.add("        sb.append(u);")
                self.add("        sb.append(\"'\");")
                self.add("        Statement s = conn.createStatement();")
                self.add("        ResultSet rs = s.executeQuery(sb.toString());")
                self.add("        rs.close();")
            else:
                raise ValueError(style)
        elif cwe == "CWE-79":
            if style == "chain":
                gt = self._at()
                self.add("        response.getWriter().println(\"<h1>\" + u + \"</h1>\");")
            elif style == "writer_var":
                self.add("        PrintWriter out = response.getWriter();")
                gt = self._at()
                self.add("        out.println(\"<b>\" + u + \"</b>\");")
            elif style == "bare":
                self.add("        PrintWriter out = response.getWriter();")
                gt = self._at()
                self.add("        out.println(u);")
            else:
                raise ValueError(style)
        elif cwe == "CWE-78":
            if style == "exec":
                gt = self._at()
                self.add("        Runtime.getRuntime().exec(\"ping \" + u);")
            elif style == "builder":
                gt = self._at()
                self.add("        String cmd = \"nslookup \" + u;")
                self.add("        Process p = Runtime.getRuntime().exec(cmd);")
                self.add("        p.destroy();")
            elif style == "pb_arg":
                gt = self._at()
                self.add("        new ProcessBuilder(\"host\", u).start();")
            else:
                raise ValueError(style)
        else:
            raise ValueError(cwe)
        self.add("    }")
        self.gt.append((cwe, gt, mname))

    def safe_sql(self, mname):
        self.add(f"    public void {mname}({SIG}) throws Exception {{")
        self.add('        String u = req.getParameter("u");')
        self.add('        PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE n = ?");')
        self.add("        ps.setString(1, u);")
        self.add("        ResultSet rs = ps.executeQuery();")
        self.add("        rs.close();")
        self.add("        ps.close();")
        self.add("    }")

    def safe_xss(self, mname):
        self.add(f"    public void {mname}({SIG}) throws Exception {{")
        self.add('        String u = req.getParameter("u");')
        self.add('        response.getWriter().println("<h1>" + escapeHtml(u) + "</h1>");')
        self.add("    }")

    def safe_cmd(self, mname):
        self.add(f"    public void {mname}({SIG}) throws Exception {{")
        self.add('        String u = req.getParameter("u");')
        self.add('        if (u.matches("[a-z0-9.-]+")) {')
        self.add('            new ProcessBuilder("host", u).start();')
        self.add("        }")
        self.add("    }")

    def safe_const_sql(self, mname):
        self.add(f"    public void {mname}({SIG}) throws Exception {{")
        self.add("        Statement s = conn.createStatement();")
        self.add('        s.executeQuery("SELECT 1");')
        self.add("    }")

    def filler(self, i):
        if i % 10 == 3:
            self.add(f"    private int filler{i}() {{ return {i}; }}")
        else:
            self.add(f"    // ligne de remplissage {i} — code sûr, sans sink")

    def result(self) -> tuple[str, list[tuple[str, int, str]]]:
        return "\n".join(self.lines) + "\n", list(self.gt)


def make_file(cls, methods, target=None) -> tuple[str, list]:
    """methods: list of callables gen.<method>(name); pad avec du code sûr."""
    header = [
        "import java.io.*;",
        "import javax.servlet.http.*;",
        "import java.sql.*;",
        "",
        f"public class {cls} extends HttpServlet {{",
        "    private Connection conn;",
        "    ",
        "    public static String escapeHtml(String input) {",
        "        if (input == null) return \"\";",
        "        return input.replace(\"<\", \"&lt;\").replace(\">\", \"&gt;\")",
        "                .replace(\"&\", \"&amp;\").replace(\"\\\"\", \"&quot;\");",
        "    }",
        "    ",
    ]
    gen = Gen(cls)
    gen.add("\n".join(header))
    n = 0
    for meth in methods:
        meth(gen)
        n += 1
    if target:
        while len(gen.lines) < target:
            gen.filler(n)
            n += 1
    gen.add("}")
    return gen.result()



def build_suite(fast: bool):
    """[(test_name, code, gt, is_clean, target_lines)]"""
    suite = []
    styles89 = ["direct", "builder_multi", "sb", "direct", "builder_multi", "sb"]
    styles79 = ["chain", "writer_var", "bare", "chain", "writer_var", "bare"]
    styles78 = ["exec", "builder", "pb_arg", "exec", "builder", "pb_arg"]

    def _mk_vuln(cwe, styles, count):
        def m(g: Gen):
            for i in range(count):
                g.vuln(cwe, styles[i % len(styles)], f"{cwe.lower().replace('-', '_')}_m{i}")
        return m

    for cwe, st in [("CWE-89", styles89), ("CWE-79", styles79), ("CWE-78", styles78)]:
        code, gt = make_file(f"Short{cwe.replace('-', '')}", [_mk_vuln(cwe, st, 4)], target=80)
        suite.append((f"S-{cwe}-x4", code, gt, False, len(code.splitlines())))
    code, gt = make_file("Short2Cwe", [
        lambda g: (g.vuln("CWE-89", "direct", "s0"), g.vuln("CWE-79", "chain", "x0"),
                   g.vuln("CWE-89", "builder_multi", "s1"), g.vuln("CWE-79", "writer_var", "x1")),
    ], target=90)
    suite.append(("S-2CWE-89+79", code, gt, False, len(code.splitlines())))
    code, gt = make_file("Short3Cwe", [
        lambda g: (g.vuln("CWE-89", "sb", "s0"), g.vuln("CWE-79", "bare", "x0"),
                   g.vuln("CWE-78", "builder", "c0"), g.vuln("CWE-89", "builder_multi", "s1"),
                   g.vuln("CWE-78", "pb_arg", "c1")),
    ], target=120)
    suite.append(("S-3CWE-all", code, gt, False, len(code.splitlines())))

    if not fast:
        for cwe, st in [("CWE-89", styles89), ("CWE-79", styles79), ("CWE-78", styles78)]:
            code, gt = make_file(f"Med{cwe.replace('-', '')}", [_mk_vuln(cwe, st, 8)], target=480)
            suite.append((f"M-{cwe}-x8", code, gt, False, len(code.splitlines())))
        g = Gen("Med3Cwe")
        g.add("\n".join(["import java.io.*;", "import javax.servlet.http.*;",
                         "import java.sql.*;", "", "public class Med3Cwe extends HttpServlet {",
                         "    private Connection conn;", "    "]))
        k = 0
        for cwe, st in [("CWE-89", styles89), ("CWE-79", styles79), ("CWE-78", styles78)]:
            for i in range(3):
                g.vuln(cwe, st[i % len(st)], f"flow{k}")
                k += 1
        while len(g.lines) < 500:
            g.filler(k)
            k += 1
        g.add("}")
        code, gt = g.result()
        suite.append(("M-3CWE-x9", code, gt, False, len(code.splitlines())))

        code, gt = make_file("Long89", [_mk_vuln("CWE-89", styles89, 16)], target=1450)
        suite.append(("L-CWE-89-x16", code, gt, False, len(code.splitlines())))
        g = Gen("Long3Cwe")
        g.add("\n".join(["import java.io.*;", "import javax.servlet.http.*;",
                         "import java.sql.*;", "", "public class Long3Cwe extends HttpServlet {",
                         "    private Connection conn;", "    ",
                         "    public static String escapeHtml(String input) {",
                         "        if (input == null) return \"\";",
                         "        return input;",
                         "    }", "    "]))
        k = 0
        for cwe, st in [("CWE-89", styles89), ("CWE-79", styles79), ("CWE-78", styles78)]:
            for i in range(5):
                g.vuln(cwe, st[i % len(st)], f"flow{k}")
                k += 1
        while len(g.lines) < 1450:
            g.filler(k)
            k += 1
        g.add("}")
        code, gt = g.result()
        suite.append(("L-3CWE-x15", code, gt, False, len(code.splitlines())))

    code, gt = make_file("CleanShort", [
        lambda g: (g.safe_sql("s0"), g.safe_xss("s1"), g.safe_cmd("s2"),
                   g.safe_const_sql("s3")),
    ], target=120)
    suite.append(("C-clean-short", code, gt, True, len(code.splitlines())))
    if not fast:
        code, gt = make_file("CleanMed", [
            lambda g: [g.safe_sql(f"s{i}") for i in range(4)]
            + [g.safe_xss(f"x{i}") for i in range(4)]
            + [g.safe_cmd(f"c{i}") for i in range(4)],
        ], target=500)
        suite.append(("C-clean-med", code, gt, True, len(code.splitlines())))
    return suite



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true", help="groupe court + clean uniquement")
    ap.add_argument("--json", default="/tmp/line_level_results.json")
    args = ap.parse_args()

    servlet_jar = APP / "mini_project/lib/servlet-api.jar"
    rag = RAGStore(ROOT / "scripts" / "rag") if (ROOT / "scripts" / "rag").is_dir() else None
    clf = LargeVulnClassifier(str(APP / "models" / "large_vuln_clf.joblib"))

    sast = SASTAnalyzer()
    old_sast = OldSASTAnalyzer()
    explainer = GenAIExplainer(client=MockLLMClient(), rag=rag)
    pipe = SecureCodePipeline(clf, sast=sast, genai=explainer,
                              config=PipelineConfig(enable_genai=True))
    eng = RemediationEngine(sast, genai=explainer, pipeline=pipe, ml=clf, rag=rag,
                            servlet_jar=str(servlet_jar))

    suite = build_suite(args.fast)
    print("=" * 100)
    print("VALIDATION LINE-LEVEL — ground truth exact (CWE, ligne) | "
          f"javac={'OK' if eng.javac else 'ABSENT'} | rag={bool(rag)}")
    print("=" * 100)

    rows = []
    metrics_before_sast = {c: {"tp": 0, "fp": 0, "fn": 0} for c in TARGET_CWE}
    metrics_after_sast = {c: {"tp": 0, "fp": 0, "fn": 0} for c in TARGET_CWE}
    metrics_before_pipe = {c: {"tp": 0, "fp": 0, "fn": 0} for c in TARGET_CWE}
    metrics_after_pipe = {c: {"tp": 0, "fp": 0, "fn": 0} for c in TARGET_CWE}

    for name, code, gt, is_clean, nlines in suite:
        t0 = time.time()
        rep = pipe.analyze_code(code, name + ".java")
        detected = {(f.cwe, f.line) for f in rep.findings if f.line and f.line > 0}
        unlocated = list(rep.unresolved)
        gtset = {(c, l) for c, l, _m in gt}
        fn = gtset - detected
        fp = detected - gtset
        methods_ok = all(any(f.cwe == c and f.line == l and f.function == m
                             for f in rep.findings) for c, l, m in gt)
        old_f = old_sast.analyze(code, name + ".java")
        old_detected = {(f.cwe, f.line) for f in old_f if f.line and f.line > 0}
        pred = clf.predict(code)
        old_pipe_extra_fp = 0
        if (not is_clean and pred.label in TARGET_CWE and pred.confidence >= 0.40
                and pred.label not in {f.cwe for f in old_f}):
            old_pipe_extra_fp = 1
        rem = eng.remediate(code, name + ".java")
        sast_after = sast.analyze(rem.corrected_code, name + ".java")
        verdict_after = pipe.analyze_code(rem.corrected_code, name + ".java").verdict
        rag_cited = bool(rem.rag_sources_cited or
                         any(f.sources_cited for f in rep.findings))
        dt = time.time() - t0
        if is_clean:
            fp_extra = len(detected)
            ok = (fp_extra == 0 and rem.status == "clean" and rem.compiles
                  and rep.verdict == "clean")
            rows.append({"test": name, "lines": nlines, "clean": True, "pass": ok,
                         "fps": fp_extra, "verdict": rep.verdict,
                         "ml_unresolved_dropped": len(unlocated),
                         "rem_status": rem.status,
                         "compiles": rem.compiles, "dt": round(dt, 1)})
            print(f"[{'PASS' if ok else 'FAIL'}] {name:16s} {nlines:>5}L clean: "
                  f"FPfindings={fp_extra} verdict={rep.verdict} "
                  f"ml_unresolved={len(unlocated)} rem={rem.status} ({dt:.1f}s)")
        else:
            rescans_clean = (len(sast_after) == 0 and verdict_after != "vulnerable")
            ok = (not fn and not fp and not unlocated and methods_ok
                  and rescans_clean and rem.compiles and rem.scope_ok
                  and rem.status in ("clean", "partial") and rag_cited)
            rows.append({"test": name, "lines": nlines, "clean": False, "pass": ok,
                         "gt": len(gtset), "detected": len(detected),
                         "fn": sorted(str(x) for x in fn),
                         "fp": sorted(str(x) for x in fp),
                         "methods_ok": methods_ok,
                         "rem_status": rem.status, "compiles": rem.compiles,
                         "scope_ok": rem.scope_ok,
                         "rescans_clean": rescans_clean,
                         "verdict_after": verdict_after, "rag_cited": rag_cited,
                         "iters": rem.iterations, "dt": round(dt, 1)})
            flag = "PASS" if ok else "FAIL"
            print(f"[{flag}] {name:16s} {nlines:>5}L vuln: GT={len(gtset)} det={len(detected)} "
                  f"FN={len(fn)} FP={len(fp)} unloc={len(unlocated)} | "
                  f"rem={rem.status} it={rem.iterations} comp={rem.compiles} "
                  f"scope={rem.scope_ok} rescan={rescans_clean} rag={rag_cited} ({dt:.1f}s)")
            if fn:
                print(f"        FN: {sorted(fn)}")
            if fp:
                print(f"        FP: {sorted(fp)}")
            for cwe in TARGET_CWE:
                gt_c = {l for c, l in gtset if c == cwe}
                for det, met in [(old_detected, metrics_before_sast),
                                 (detected, metrics_after_sast)]:
                    det_c = {l for c, l in det if c == cwe}
                    met[cwe]["tp"] += len(gt_c & det_c)
                    met[cwe]["fn"] += len(gt_c - det_c)
                    met[cwe]["fp"] += len(det_c - gt_c)
                metrics_before_pipe[cwe]["tp"] += len(gt_c & {
                    l for c2, l in old_detected if c2 == cwe})
                metrics_before_pipe[cwe]["fn"] += len(gt_c - {
                    l for c2, l in old_detected if c2 == cwe})
                metrics_before_pipe[cwe]["fp"] += len({
                    l for c2, l in old_detected if c2 == cwe} - gt_c)
                metrics_after_pipe[cwe]["tp"] += len(gt_c & {
                    l for c2, l in detected if c2 == cwe})
                metrics_after_pipe[cwe]["fn"] += len(gt_c - {
                    l for c2, l in detected if c2 == cwe})
                metrics_after_pipe[cwe]["fp"] += len({
                    l for c2, l in detected if c2 == cwe} - gt_c)
            if old_pipe_extra_fp:
                metrics_before_pipe[pred.label]["fp"] += 1

    print("\n--- ZIP multi-fichiers ---")
    login = (ROOT / "scripts" / "fixtures" / "VulnerableLogin.java").read_text()
    short89, gt89 = make_file("Zip89", [
        lambda g: (g.vuln("CWE-89", "direct", "z0"), g.vuln("CWE-89", "builder_multi", "z1"))],
        target=70)
    short79, gt79 = make_file("Zip79", [lambda g: g.vuln("CWE-79", "chain", "z0")], target=60)
    clean_code, _ = make_file("ZipClean", [
        lambda g: (g.safe_sql("s0"), g.safe_xss("s1"))], target=60)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("proj/VulnLogin.java", login)
        zf.writestr("proj/MultiCwe.java", short89)
        zf.writestr("proj/Xss.java", short79)
        zf.writestr("proj/Clean.java", clean_code)
    zpath = "/tmp/val_line_level.zip"
    open(zpath, "wb").write(zbuf.getvalue())
    t0 = time.time()
    zipres = eng.remediate_zip(zpath)
    dt = time.time() - t0
    zip_ok = True
    print(f"    ({dt:.1f}s)")
    for s in zipres["summary"]:
        line_ok = s["status"] == "clean" and s["compiles"] and s["scope_ok"]
        print(f"    {s['file']:22s} {s['status']:7s} fb={s['findings_before']} "
              f"fa={s['findings_after']} comp={s['compiles']} scope={s['scope_ok']} "
              f"rag={s['rag_cited']}")
        zip_ok = zip_ok and line_ok
    login_rep = pipe.analyze_code(login, "VulnLogin.java")
    login_lines = [(f.cwe, f.line) for f in login_rep.findings]
    login_ok = ("CWE-89", 23) in login_lines and len(login_lines) == 1
    print(f"    VulnLogin (bug utilisateur) : findings={login_lines} "
          f"{'OK (CWE-89@23)' if login_ok else 'MISMATCH'}")
    zip_ok = zip_ok and login_ok
    rows.append({"test": "ZIP-multi", "pass": zip_ok})
    print(f"[{'PASS' if zip_ok else 'FAIL'}] ZIP-multi ({len(zipres['summary'])} fichiers)")

    def prf(m):
        p = m["tp"] / (m["tp"] + m["fp"]) if (m["tp"] + m["fp"]) else 0.0
        r = m["tp"] / (m["tp"] + m["fn"]) if (m["tp"] + m["fn"]) else 0.0
        f = 2 * p * r / (p + r) if (p + r) else 0.0
        return p, r, f

    print("\n--- P/R/F1 par CWE (niveau LIGNE, exact) ---")
    print(f"{'':10s} {'SAST avant':>14s} {'SAST après':>14s} {'Pipe avant':>14s} {'Pipe après':>14s}")
    metrics = {"sast_before": {}, "sast_after": {}, "pipe_before": {}, "pipe_after": {}}
    for cwe in TARGET_CWE:
        vals = [prf(metrics_before_sast[cwe]), prf(metrics_after_sast[cwe]),
                prf(metrics_before_pipe[cwe]), prf(metrics_after_pipe[cwe])]
        for key, v in zip(["sast_before", "sast_after", "pipe_before", "pipe_after"], vals):
            metrics[key][cwe] = {"P": round(v[0], 3), "R": round(v[1], 3), "F1": round(v[2], 3)}
        print(f"{cwe:10s} " + " ".join(f"F1={v[2]:.3f} (R={v[1]:.3f} P={v[0]:.3f})" for v in vals))

    n_pass = sum(1 for r in rows if r["pass"])
    print("\n" + "=" * 100)
    print(f"RESULTAT : {n_pass}/{len(rows)} tests PASS")
    print("=" * 100)
    out = {"rows": rows, "metrics": metrics,
           "counts": {"sast_before": metrics_before_sast, "sast_after": metrics_after_sast,
                      "pipe_before": metrics_before_pipe, "pipe_after": metrics_after_pipe}}
    Path(args.json).write_text(json.dumps(out, ensure_ascii=False, indent=1))
    print(f"détails → {args.json}")
    return 0 if n_pass == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
