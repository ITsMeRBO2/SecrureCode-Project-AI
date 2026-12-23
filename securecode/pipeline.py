"""Pipeline intégré SecureCode AI : SAST + ML + GenAI — v2 (résolution de ligne).

Orchestre les trois approches pour produire, par fichier Java analysé :
  - un verdict (vulnerable / clean / inconclusive) ;
  - des findings regroupés, chacun localisé (ligne + fonction) :
    * baseline SAST (localisation directe) ;
    * classificateur ML (prédiction de CWE au niveau fichier) ;
    * brique GenAI (explication + correctif + tests, et détection optionnelle).
  - RÉSOLUTION DE LOCALISATION (fix bug #1 « ligne non rapportée ») : tout
    finding sans ligne (ml-only / genai-only) est résolu en 3 couches :
      A. findings SAST stricts du même CWE → adoption de la localisation ;
      B. findings SAST relaxed (taint_params=True) du même CWE ;
      C. scan brut des sinks du source avec concaténation (dernier recours).
    Un finding impossible à localiser reste visible (<unlocalized>) au lieu
    d'afficher « <file-level> » sans ligne — transparence totale.

Le pipeline accepte un fichier source Java ou une archive .zip d'un projet.
"""
from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .models import Finding, FileReport, Severity, ALL_LABELS, CLEAN_LABEL, TARGET_CWE, cwe_label
from .sast_analyzer import (
    SASTAnalyzer, JavaSource, _covered_spans, _in_spans, _SANITIZER_RE,
    extract_project_summaries,
)
from .python_analyzer import (
    PythonAnalyzer, PythonSource, detect_language, python_raw_sink_scan,
    _content_lang_scores,
)
from .ml_classifier import VulnClassifier
from .genai_explainer import GenAIExplainer, GenAIResult


@dataclass
class PipelineConfig:
    """Configuration du pipeline."""
    ml_confidence_threshold: float = 0.40
    enable_genai: bool = True
    enable_genai_detection: bool = False
    taint_params: bool = False



_RAW_SINK_RE: dict[str, re.Pattern] = {
    "CWE-89": re.compile(
        r"\.\s*(?:createQuery|createNativeQuery|createSQLQuery|"
        r"executeQuery|executeUpdate|executeBatch|executeLargeBatch|"
        r"executeLargeUpdate|addBatch|execute)\s*\("),
    "CWE-79": re.compile(r"\b\w+\s*\.\s*(?:println|print|write|append|printf)\s*\("),
    "CWE-78": re.compile(
        r"\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("
        r"|new\s+ProcessBuilder\s*\(|\.\s*command\s*\()"),
}

_RAW_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

_SINK_FAMILY_RE: dict[str, re.Pattern] = {
    "CWE-89": re.compile(
        r"\b(?:executeQuery|executeUpdate|executeBatch|executeLargeBatch"
        r"|executeLargeUpdate|addBatch|prepareStatement|prepareCall"
        r"|createQuery|createNativeQuery|createSQLQuery)\b|\.execute\s*\("
        r"|jdbcTemplate\s*\.\s*(?:query|update|batchUpdate|execute)", re.IGNORECASE),
    "CWE-79": re.compile(
        r"getWriter\s*\(|getOutputStream\s*\(|\.\s*(?:println|print|write|append|printf)\s*\("
        r"|<%=", re.IGNORECASE),
    "CWE-78": re.compile(
        r"Runtime\s*\.\s*getRuntime|ProcessBuilder|\.\s*exec\s*\(|\.\s*command\s*\(",
        re.IGNORECASE),
}


def _raw_sink_scan(cwe: str, java: JavaSource, limit: int = 50,
                   rng: tuple[int, int] | None = None) -> list[tuple[int, str]]:
    """Sinks du CWE dont l'argument expose une donnée dynamique/teintée."""
    out: list[tuple[int, str]] = []
    pat = _RAW_SINK_RE.get(cwe)
    if pat is None:
        return out
    for st in java.statements:
        if rng is not None and not (rng[0] <= st.start <= rng[1]):
            continue
        for m in pat.finditer(st.text):
            i = st.text.find("(", m.end() - 1)
            if i < 0:
                continue
            depth = 0
            j = i
            end: int | None = None
            while j < len(st.text):
                if st.text[j] == "(":
                    depth += 1
                elif st.text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        end = j
                        break
                j += 1
            if end is None:
                continue
            arg = st.text[i + 1:end].strip()
            if not arg:
                continue
            san_spans = _covered_spans(arg, _SANITIZER_RE)
            has_unsanitized = False
            for m2 in _RAW_IDENT_RE.finditer(arg):
                tok = m2.group(0)
                if tok in ("new", "String", "null", "true", "false"):
                    continue
                if not _in_spans(m2.start(), san_spans):
                    has_unsanitized = True
                    break
            if not has_unsanitized:
                continue
            if cwe == "CWE-79" and "System." in st.text[max(0, m.start() - 12):m.start()]:
                continue
            ln = st.line_at(m.start())
            if not java.line_has_taint(ln):
                continue
            out.append((ln, arg))
            if len(out) >= limit:
                return out
    return out


class SecureCodePipeline:
    """Pipeline d'analyse combinant SAST, ML et GenAI (Java ET Python).

    Usage ::
        pipe = SecureCodePipeline(ml_clf=clf, sast=az, genai=explainer)
        report = pipe.analyze_code(java_source, filename="Foo.java")
        for f in report.findings:
            print(f.cwe, f.line, f.explanation[:60])

    Principes (fix faux négatif) :
      - détection de langage : Java et Python sont analysés nativement ;
      - UNION des détecteurs : un finding de n'importe quelle couche est
        conservé puis VALIDÉ (localisé) — jamais écrasé par une autre couche ;
      - une erreur d'analyse produit « inconclusive », JAMAIS « clean » ;
      - un fichier d'un langage non reconnu → « inconclusive ».
    """

    def __init__(
        self,
        ml_clf: VulnClassifier,
        sast: Optional[SASTAnalyzer] = None,
        genai: Optional[GenAIExplainer] = None,
        config: Optional[PipelineConfig] = None,
        python_sast: Optional[PythonAnalyzer] = None,
    ):
        self.ml = ml_clf
        self.sast = sast or SASTAnalyzer()
        self.python_sast = python_sast or PythonAnalyzer()
        self.genai = genai
        self.config = config or PipelineConfig()

    def analyze_code(self, code: str, filename: str = "<unknown>",
                     external_summaries: Optional[dict] = None) -> FileReport:
        """Analyse un source (Java ou Python) et retourne un FileReport consolidé.

        Garde-fous : erreur d'analyse ou langage inconnu → verdict
        « inconclusive » (JAMAIS « clean » par défaut).
        """
        lang = detect_language(filename, code)
        if lang == "unknown":
            return FileReport(
                file=filename, verdict="inconclusive", language="unknown",
                findings=[],
                unresolved=[Finding(
                    cwe="UNKNOWN", file=filename, line=0, function="<module>",
                    snippet="", severity=Severity.LOW, confidence=0.0,
                    explanation=(
                        "Langage non reconnu — analyse refusée. Une erreur ou une "
                        "absence d'analyse ne produit JAMAIS un verdict « clean »."
                    ),
                    source="pipeline", advisory=True,
                )],
            )
        try:
            if lang == "python":
                return self._analyze_python(code, filename)
            return self._analyze_java(code, filename, external_summaries=external_summaries)
        except Exception as e:
            return FileReport(
                file=filename, verdict="inconclusive", language=lang,
                findings=[],
                unresolved=[Finding(
                    cwe="ANALYSIS_ERROR", file=filename, line=0,
                    function="<module>", snippet="", severity=Severity.LOW,
                    confidence=0.0,
                    explanation=(
                        f"Erreur d'analyse ({type(e).__name__}) — verdict "
                        f"« inconclusive » par défaut : {e}"
                    ),
                    source="pipeline",
                )],
            )

    def _analyze_python(self, code: str, filename: str) -> FileReport:
        """Analyse d'un source Python : SAST Python + ML advisory + GenAI optionnel.

        Le classificateur ML a été entraîné sur des snippets JAVA : sur du
        Python il est HORS DISTRIBUTION → advisory. Il peut CONFIRMER un
        finding SAST (+confiance) et AJOUTER un finding UNIQUEMENT s'il est
        localisé par le scan de sinks Python ; il ne décide JAMAIS du verdict
        « clean » ni « vulnerable » seul.
        """
        pysrc = PythonSource(code, filename)
        j_score, p_score = _content_lang_scores(code)
        if j_score >= 2 and p_score == 0:
            return FileReport(
                file=filename, verdict="inconclusive", language="java",
                findings=[],
                unresolved=[Finding(
                    cwe="ANALYSIS_ERROR", file=filename, line=0,
                    function="<module>", snippet="", severity=Severity.LOW,
                    confidence=0.0,
                    explanation=(
                        "Contenu Java détecté dans un fichier étiqueté Python — "
                        "analyse Python REFUSÉE (verdict « inconclusive », jamais "
                        "« clean »). Ré-analyser avec l'analyseur Java."
                    ),
                    source="pipeline", advisory=True,
                )],
            )
        findings = self.python_sast.analyze(code, filename)
        ml_pred = None
        if self.ml is not None:
            try:
                ml_pred = self.ml.predict(code)
            except Exception:
                ml_pred = None
        if ml_pred is not None:
            for f in findings:
                if f.source.startswith("sast"):
                    if ml_pred.label == f.cwe:
                        f.confidence = min(0.99, f.confidence + 0.03)
                        f.explanation = (
                            f"[Confirmé par ML ({ml_pred.confidence:.0%})] {f.explanation}")
                    elif ml_pred.label != CLEAN_LABEL and ml_pred.label in TARGET_CWE:
                        f.explanation = (
                            f"[SAST={f.cwe}, ML={ml_pred.label} "
                            f"({ml_pred.confidence:.0%}) — divergence à examiner] "
                            f"{f.explanation}")
        unresolved: list[Finding] = []
        if not findings and ml_pred is not None \
                and ml_pred.label in TARGET_CWE \
                and ml_pred.confidence >= self.config.ml_confidence_threshold:
            cands = python_raw_sink_scan(ml_pred.label, pysrc)
            for ln, arg in cands[:5]:
                func = pysrc.method_at(ln)
                findings.append(Finding(
                    cwe=ml_pred.label, file=filename, line=ln, function=func,
                    snippet=pysrc.snippet_around(ln, 1),
                    severity=Severity.MEDIUM, confidence=ml_pred.confidence,
                    explanation=(
                        f"Le classificateur ML (entraîné Java — advisory hors "
                        f"distribution Python) prédit {ml_pred.label} "
                        f"({cwe_label(ml_pred.label)}) à {ml_pred.confidence:.0%} ; "
                        f"localisé par scan des sinks Python : {arg[:60]}"
                    ),
                    source="ml", location_resolved="sink-scan",
                ))
            if not cands:
                unresolved.append(Finding(
                    cwe=ml_pred.label, file=filename, line=0,
                    function="<module>", snippet="",
                    severity=Severity.LOW, confidence=ml_pred.confidence,
                    explanation=(
                        f"Suspicion ML (modèle Java, hors distribution Python) "
                        f"{ml_pred.label} à {ml_pred.confidence:.0%} — aucun sink "
                        f"localisable ; conservée à titre indicatif (advisory)."
                    ),
                    source="ml", location_resolved="unresolved", advisory=True,
                ))
        if self.config.enable_genai_detection and self.genai and not findings:
            try:
                cwe = self.genai.detect_cwe(code)
            except Exception:
                cwe = None
            if cwe and cwe in TARGET_CWE:
                cands = python_raw_sink_scan(cwe, pysrc)
                if cands:
                    for ln, arg in cands[:5]:
                        findings.append(Finding(
                            cwe=cwe, file=filename, line=ln,
                            function=pysrc.method_at(ln),
                            snippet=pysrc.snippet_around(ln, 1),
                            severity=Severity.MEDIUM, confidence=0.55,
                            explanation=(
                                f"Le LLM local détecte {cwe} ({cwe_label(cwe)}) non "
                                f"détecté par SAST/ML. Localisé par scan des sinks "
                                f"Python : {arg[:60]}"
                            ),
                            source="genai", location_resolved="sink-scan",
                        ))
                else:
                    unresolved.append(Finding(
                        cwe=cwe, file=filename, line=0, function="<module>",
                        snippet="", severity=Severity.MEDIUM, confidence=0.55,
                        explanation=(
                            f"Le LLM local détecte {cwe} ({cwe_label(cwe)}) mais "
                            f"aucun sink n'a pu être localisé — à vérifier."
                        ),
                        source="genai", location_resolved="unresolved",
                    ))
        if self.config.enable_genai and self.genai and findings:
            for f in findings:
                try:
                    self.genai.enrich(f)
                except Exception as e:
                    f.explanation = f.explanation or f"(GenAI indisponible : {e})"
        located = [f for f in findings if f.line and f.line > 0]
        blocking = [u for u in unresolved if not u.advisory]
        if located:
            verdict = "vulnerable"
        elif blocking:
            verdict = "inconclusive"
        else:
            structural = [st for st in pysrc.statements
                          if not st.text.strip().startswith(("import ", "from "))]
            parsed = bool(pysrc.methods) or bool(structural)
            verdict = "clean" if parsed else "inconclusive"
        final = self._combine_duplicates(findings)
        return FileReport(file=filename, verdict=verdict, language="python",
                          findings=final, unresolved=unresolved)

    def _analyze_java(self, code: str, filename: str,
                      external_summaries: Optional[dict] = None) -> FileReport:
        java_parsed = JavaSource(
            code, filename, taint_params=self.config.taint_params,
            param_boundary_taint=self.sast.param_boundary_taint,
            external_summaries=external_summaries,
        )
        sast_findings = list(java_parsed._ensure_analyzed())
        method_preds = self._predict_methods(code, filename, java=java_parsed)
        ml_pred = self.ml.predict(code) if (self.ml is not None and not method_preds) else None
        findings = self._merge_sast_ml(sast_findings, ml_pred, method_preds, code, filename)
        if self.config.enable_genai_detection and self.genai and not findings:
            findings = self._genai_detect(code, filename)
        findings, unresolved = self._resolve_locations(findings, code, filename, java=java_parsed)
        if self.config.enable_genai and self.genai and findings:
            for f in findings:
                try:
                    self.genai.enrich(f)
                except Exception as e:
                    f.explanation = f.explanation or f"(GenAI indisponible : {e})"
        located = [f for f in findings if f.line and f.line > 0]
        blocking = [u for u in unresolved if not u.advisory]
        if located:
            verdict = "vulnerable"
        elif findings or blocking or not java_parsed.parse_ok:
            verdict = "inconclusive"
        elif method_preds:
            if ml_pred is None and self.ml is not None:
                ml_pred = self.ml.predict(code)
            file_clean = (ml_pred is not None and ml_pred.label == CLEAN_LABEL
                          and ml_pred.confidence >= 0.80)
            strong_nc = []
            for item in method_preds:
                pr = item.get("pred")
                if pr is None or pr.label not in TARGET_CWE:
                    continue
                if pr.confidence < self.config.ml_confidence_threshold:
                    continue
                rng = (item["start"], item["end"])
                if _raw_sink_scan(pr.label, java_parsed, rng=rng):
                    strong_nc.append(item)
            if strong_nc and not file_clean:
                verdict = "inconclusive"
            else:
                verdict = "clean"
        else:
            if ml_pred is None and self.ml is not None:
                ml_pred = self.ml.predict(code)
            clean_conf = ml_pred.probas.get(CLEAN_LABEL, 0.0) if ml_pred else 0.0
            verdict = "inconclusive" if clean_conf < 0.60 else "clean"
        final = self._combine_duplicates(findings)
        return FileReport(file=filename, verdict=verdict, language="java",
                          findings=final, unresolved=unresolved)

    def _predict_methods(self, code: str, filename: str,
                         java: Optional[JavaSource] = None) -> list[dict]:
        """Classe chaque MÉTHODE du source (aligne la distribution d'entraînement)."""
        if self.ml is None:
            return []
        if java is None:
            try:
                java = JavaSource(code, filename)
            except Exception:
                return []
        if not java.methods or len(java.methods) > 2000:
            return []
        cands: list[tuple[str, int, int, str]] = []
        for name, start, end in java.methods:
            text = "\n".join(java.raw_lines[start - 1:end])
            if len(text.strip()) < 25 or "{" not in text:
                continue
            cands.append((name, start, end, text))
        if not cands:
            return []
        preds: list = []
        if hasattr(self.ml, "predict_many"):
            try:
                preds = self.ml.predict_many([c[3] for c in cands])
            except Exception:
                preds = [None] * len(cands)
        else:
            for _name, _s, _e, text in cands:
                try:
                    preds.append(self.ml.predict(text))
                except Exception:
                    preds.append(None)
        out: list[dict] = []
        for (name, start, end, text), pred in zip(cands, preds):
            if pred is None:
                continue
            out.append({"method": name, "start": start, "end": end,
                        "text": text, "pred": pred})
        return out

    def _merge_sast_ml(
        self, sast_findings: list[Finding], ml_pred, method_preds: list[dict],
        code: str, filename: str
    ) -> list[Finding]:
        """Fusionne les findings SAST avec les prédictions ML.

        - ML (niveau MÉTHODE) prédit un CWE non couvert par le SAST dans CETTE
          méthode → finding ML avec indice de méthode (résolution sink-scan
          restreinte à la méthode).
        - ML (niveau FICHIER, fallback) : utilisé seulement si AUCUNE méthode
          n'a été parse-able. Un CWE non couvert → finding fichier entier.
        - ML confirme un finding SAST du même CWE → +3 points de confiance.
        """
        out = list(sast_findings)
        thr = self.config.ml_confidence_threshold
        for f in out:
            if f.source != "sast":
                continue
            conf = (ml_pred.confidence if ml_pred is not None
                    and ml_pred.label == f.cwe else 0.0)
            m_conf = max((mp["pred"].confidence for mp in method_preds
                          if mp["method"] == f.function and mp["pred"].label == f.cwe),
                         default=0.0)
            c = max(conf, m_conf)
            if c > 0:
                f.confidence = min(0.99, f.confidence + 0.03)
                f.explanation = f"[Confirmé par ML ({c:.0%})] {f.explanation}"
            elif ml_pred is not None and ml_pred.label != CLEAN_LABEL \
                    and ml_pred.label in TARGET_CWE:
                f.explanation = (
                    f"[SAST={f.cwe}, ML={ml_pred.label} ({ml_pred.confidence:.0%}) — "
                    f"divergence à examiner] {f.explanation}")
        covered_pairs = {(f.cwe, f.function) for f in out}
        for mp in method_preds:
            p = mp["pred"]
            if p.label not in TARGET_CWE or p.confidence < thr:
                continue
            if (p.label, mp["method"]) in covered_pairs:
                continue
            if not _SINK_FAMILY_RE[p.label].search(mp.get("text", "")):
                continue
            covered_pairs.add((p.label, mp["method"]))
            mf = Finding(
                cwe=p.label, file=filename, line=0,
                function=mp["method"], snippet="",
                severity=Severity.MEDIUM, confidence=p.confidence,
                explanation=(
                    f"Le classificateur ML (niveau méthode {mp['method']}) prédit "
                    f"{p.label} ({cwe_label(p.label)}) avec {p.confidence:.0%}. "
                    f"Localisation en cours de résolution par scan des sinks."),
                source="ml", location_resolved="pending",
            )
            mf._method_range = (mp["start"], mp["end"])
            out.append(mf)
        if (ml_pred is not None and ml_pred.label in TARGET_CWE
                and ml_pred.confidence >= thr
                and ml_pred.label not in {f.cwe for f in out}
                and not method_preds):
            out.append(Finding(
                cwe=ml_pred.label, file=filename, line=0,
                function="<file-level>", snippet="",
                severity=Severity.MEDIUM, confidence=ml_pred.confidence,
                explanation=(
                    f"Le classificateur ML prédit {ml_pred.label} ({cwe_label(ml_pred.label)}) "
                    f"avec une confiance de {ml_pred.confidence:.0%}. Localisation en cours "
                    f"de résolution par scan des sinks."),
                source="ml", location_resolved="pending",
            ))
        return out

    def _genai_detect(self, code: str, filename: str) -> list[Finding]:
        """Détection LLM quand SAST+ML ne trouvent rien. Retourne 0..1 finding.

        Le LLM répond VERDICT: CLEAN | CWE-79 | CWE-89 | CWE-78. Un finding
        sans ligne est créé puis LOCALISÉ par _resolve_locations (sink-scan).
        """
        try:
            cwe = self.genai.detect_cwe(code)
        except Exception:
            return []
        if not cwe or cwe not in TARGET_CWE:
            return []
        return [Finding(
            cwe=cwe, file=filename, line=0, function="<file-level>", snippet="",
            severity=Severity.MEDIUM, confidence=0.55,
            explanation=(
                f"Le LLM local ({getattr(self.genai.client, 'name', 'llm')}) détecte "
                f"{cwe} ({cwe_label(cwe)}) non détecté par SAST/ML. Localisation en "
                f"cours de résolution par scan des sinks."
            ),
            source="genai", location_resolved="pending",
        )]

    def _resolve_locations(
        self, findings: list[Finding], code: str, filename: str,
        java: Optional[JavaSource] = None,
    ) -> tuple[list[Finding], list[Finding]]:
        """Localise les findings sans ligne (ml-only / genai-only)."""
        if not any(not f.line or f.line <= 0 for f in findings):
            return findings, []
        if java is None:
            java = JavaSource(code, filename)
        strict = [f for f in findings if f.source.startswith("sast") and f.line > 0]
        try:
            relaxed = self.sast.analyze(code, filename, taint_params=True)
        except Exception:
            relaxed = []
        out: list[Finding] = []
        unresolved: list[Finding] = []
        taken_lines: set[tuple[str, int]] = {(f.cwe, f.line) for f in findings if f.line > 0}
        for f in findings:
            if f.line and f.line > 0:
                out.append(f)
                continue
            hint_rng = getattr(f, "_method_range", None)
            if hint_rng is None and f.function and f.function not in ("<file-level>", "<unlocalized>"):
                hint_rng = java.method_range(f.function)
            cands = [(x.line, x.function, x.snippet, x.sink) for x in strict
                     if x.cwe == f.cwe and (hint_rng is None or
                                            hint_rng[0] <= x.line <= hint_rng[1])]
            how = "sast"
            if not cands:
                cands = [(x.line, x.function, x.snippet, x.sink) for x in relaxed
                         if x.cwe == f.cwe and (hint_rng is None or
                                                hint_rng[0] <= x.line <= hint_rng[1])]
                how = "sast-relaxed"
            if not cands:
                cands = [(ln, java.method_at(ln), java.snippet_around(ln, 1), "")
                         for ln, _arg in _raw_sink_scan(f.cwe, java,
                                                         rng=hint_rng)]
                how = "sink-scan"
            if not cands:
                f.function = "<unlocalized>"
                f.location_resolved = "unresolved"
                f.snippet = "(détection au niveau fichier — aucun sink du CWE n'a pu être localisé)"
                f.advisory = f.source == "ml"
                unresolved.append(f)
                continue
            for ln, func, snippet, sink_id in cands[:20]:
                if (f.cwe, ln) in taken_lines:
                    continue
                taken_lines.add((f.cwe, ln))
                out.append(Finding(
                    cwe=f.cwe, file=f.file, line=ln, function=func,
                    snippet=snippet or java.snippet_around(ln, 1),
                    severity=f.severity,
                    confidence=min(f.confidence, 0.85),
                    explanation=(
                        f"{f.explanation}\nLocalisation résolue ({how}) : sink {f.cwe} "
                        f"ligne {ln} (méthode {func})."
                    ),
                    source=f.source, location_resolved=how, sink=sink_id,
                ))
        return out, unresolved

    @staticmethod
    def _combine_duplicates(findings: list[Finding]) -> list[Finding]:
        """Fusionne les findings (cwe, ligne, fonction, sink) identiques.

        Deux sinks DISTINCTS sur la même ligne (sink non vide différent) ne sont
        JAMAIS fusionnés. Un finding sans sink (ex. ML/GenAI) fusionne avec un
        finding existant sur le même (cwe, ligne, fonction).
        """
        dedup: list[Finding] = []
        for f in findings:
            match_idx: Optional[int] = None
            for idx, ex in enumerate(dedup):
                if ex.cwe == f.cwe and ex.line == f.line and ex.function == f.function:
                    if not ex.sink or not f.sink or ex.sink == f.sink:
                        match_idx = idx
                        break
            if match_idx is None:
                dedup.append(f)
                continue
            ex = dedup[match_idx]
            if not ex.sink and f.sink:
                ex.sink = f.sink
            parts: list[str] = []
            for s in (ex.source, f.source):
                base = s.split("+genai:")[0]
                for p in base.split("+"):
                    if p and p not in parts:
                        parts.append(p)
            genai_sfx = ""
            for s in (ex.source, f.source):
                if "+genai:" in s:
                    genai_sfx = s[s.find("+genai:"):]
                    break
            ex.source = "+".join(parts) + genai_sfx
            ex.confidence = max(ex.confidence, f.confidence)
            if len(f.explanation) > len(ex.explanation):
                ex.explanation = f.explanation
            if f.fix and not ex.fix:
                ex.fix = f.fix
            if f.tests and not ex.tests:
                ex.tests = f.tests
            if not ex.location_resolved and f.location_resolved:
                ex.location_resolved = f.location_resolved
        return sorted(dedup, key=lambda f: (f.line, f.cwe, f.sink))

    def analyze_file(self, path: str | Path) -> FileReport:
        path = Path(path)
        code = path.read_text(encoding="utf-8", errors="ignore")
        return self.analyze_code(code, filename=str(path))

    def analyze_zip(self, zip_path: str | Path) -> list[FileReport]:
        """Analyse tous les fichiers .java ET .py d'une archive .zip (avec résumés inter-fichiers)."""
        entries: list[tuple[str, str]] = []
        with zipfile.ZipFile(zip_path) as zf:
            for name in zf.namelist():
                if name.endswith((".java", ".py", ".pyw")):
                    code = zf.read(name).decode("utf-8", errors="ignore")
                    entries.append((name, code))
        java_map = {n: c for n, c in entries if n.endswith(".java")}
        ext_sums = extract_project_summaries(java_map) if len(java_map) > 1 else None
        reports: list[FileReport] = []
        for name, code in entries:
            reports.append(self.analyze_code(code, filename=name, external_summaries=ext_sums))
        return reports

    def analyze_directory(self, dir_path: str | Path) -> list[FileReport]:
        """Analyse tous les fichiers .java et .py d'un répertoire (récursif)."""
        paths = sorted(set(Path(dir_path).rglob("*.java"))
                       | set(Path(dir_path).rglob("*.py")))
        entries = [(str(jf), jf.read_text(encoding="utf-8", errors="ignore")) for jf in paths]
        java_map = {n: c for n, c in entries if n.endswith(".java")}
        ext_sums = extract_project_summaries(java_map) if len(java_map) > 1 else None
        return [self.analyze_code(code, filename=name, external_summaries=ext_sums) for name, code in entries]

    def findings_table(self, report: FileReport) -> list[dict]:
        """Retourne les findings d'un report sous forme de liste de dicts (tableau)."""
        rows = []
        for f in report.findings:
            rows.append({
                "CWE": f.cwe,
                "Fichier": f.file,
                "Ligne": f.line if f.line else "—",
                "Fonction": f.function,
                "Sévérité": f.severity.value,
                "Confiance": f"{f.confidence:.0%}",
                "Source": f.source,
                "Explication": (f.explanation or "")[:80] + ("…" if len(f.explanation or "") > 80 else ""),
            })
        return rows
