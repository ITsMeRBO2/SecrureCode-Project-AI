"""SecureCode AI — Workstation SAST / ML / GenAI (Java & Python).

Interface true-black haute densité (3 onglets : Analyse & Remédiation,
Démo mini-projet, Métriques). Contrainte : modèles locaux uniquement (16 Go RAM).

Lancement : streamlit run app.py
"""
from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from securecode.genai_explainer import GenAIExplainer, OllamaClient, make_llm_client, _select_installed_model
from securecode.models import cwe_label
from securecode.pipeline import PipelineConfig, SecureCodePipeline
from securecode.remediation import RemediationEngine
from securecode.sast_analyzer import SASTAnalyzer
from securecode.ui_theme import (
    animated_kpi_html,
    chart_confusion_matrix,
    chart_findings_by_cwe,
    chart_layer_comparison,
    chart_prf_by_cwe,
    chart_severity_distribution,
    cwe_badge,
    empty_state,
    get_global_css,
    page_header,
    render_side_by_side_diff,
    section_header,
    severity_badge,
    status_row,
    verdict_bar,
)

MODELS_DIR = ROOT / "models"
MINI_DIR = ROOT / "mini_project"
METRICS_FILE = MODELS_DIR / "metrics.json"
BATCH_REPORT_FILE = MODELS_DIR / "batch_eval_report.json"

DEFAULT_JAVA_SNIPPET = """import java.io.*;
import java.sql.*;
import javax.servlet.*;
import javax.servlet.http.*;

public class UserServlet extends HttpServlet {
    private Connection conn;

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String user = req.getParameter("user");
        try {
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
        resp.getWriter().println("<h1>" + user + "</h1>");
        Runtime.getRuntime().exec("echo " + user);
    }
}
"""



@st.cache_resource
def load_pipeline():
    large = MODELS_DIR / "large_vuln_clf.joblib"
    if large.exists():
        from inference import LargeVulnClassifier
        clf = LargeVulnClassifier(str(large))
        desc = "MLP (442k)"
    else:
        small = MODELS_DIR / "vuln_clf.joblib"
        if not small.exists():
            return None, None, "Modèle absent", None
        from securecode.ml_classifier import VulnClassifier
        clf = VulnClassifier.load(str(small))
        desc = "LogReg (2.3k)"

    rag = None
    rag_stats = None
    rag_dir = ROOT / "rag"
    if rag_dir.is_dir():
        from securecode.rag_store import RAGStore
        rag = RAGStore(rag_dir)
        if rag.is_ready:
            rag_stats = rag.stats()
            try:
                rag.upgrade_ollama_embeddings()
            except Exception:
                pass

    genai = GenAIExplainer(client=make_llm_client(prefer_ollama=True), rag=rag)
    pipe = SecureCodePipeline(
        ml_clf=clf,
        sast=SASTAnalyzer(),
        genai=genai,
        config=PipelineConfig(enable_genai=True),
    )
    eng = RemediationEngine(
        sast=SASTAnalyzer(),
        genai=genai,
        pipeline=pipe,
        ml=clf,
        rag=rag,
        servlet_jar=str(MINI_DIR / "lib" / "servlet-api.jar"),
    )
    return pipe, eng, desc, rag_stats


def _file_mtime_iso(path: Path) -> str:
    if not path.exists():
        return "—"
    dt = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def load_ml_metrics() -> dict | None:
    if not METRICS_FILE.exists():
        return None
    return json.loads(METRICS_FILE.read_text(encoding="utf-8"))


def load_batch_report() -> dict | None:
    if BATCH_REPORT_FILE.exists():
        return json.loads(BATCH_REPORT_FILE.read_text(encoding="utf-8"))
    fallback = ROOT / ".pytest_cache" / "batch_eval_report.json"
    if fallback.exists():
        return json.loads(fallback.read_text(encoding="utf-8"))
    return None


@st.cache_data(ttl=15)
def ollama_status() -> tuple[bool, str]:
    try:
        chosen = _select_installed_model()
        if chosen:
            c = OllamaClient(model=chosen)
            if c.is_available(timeout=2):
                return True, chosen
        return False, "Mock fallback"
    except Exception:
        return False, "Hors ligne"



def _show_file_result(fname: str, code: str, report, rem, do_remediate: bool) -> None:
    located = [f for f in report.findings if f.line and f.line > 0]
    summary = f"{len(located)} finding(s) localisé(s) · {report.language}"
    if getattr(report, "unresolved", []):
        summary += f" · {len(report.unresolved)} non localisé(s)"
    st.markdown(verdict_bar(report.verdict, summary), unsafe_allow_html=True)

    if getattr(report, "unresolved", []):
        n = len(report.unresolved)
        cwes = ", ".join(sorted({f.cwe for f in report.unresolved}))
        st.caption(
            f"{n} suspicion(s) ML/LLM ({cwes}) sans sink localisable — conservée(s) pour transparence."
        )

    if report.findings:
        for f in report.findings:
            line_txt = str(f.line) if f.line else "—"
            sev = f.severity.value
            st.markdown(
                '<div class="sc-finding-hdr sc-fade-in">'
                f'{cwe_badge(f.cwe)}'
                f'{severity_badge(sev)}'
                f'<span class="sc-mono">L{line_txt}</span>'
                f'<span class="sc-mono sc-muted">{html.escape(f.function)}</span>'
                f'<span class="sc-mono sc-muted">{f.confidence:.0%}</span>'
                f'<span class="sc-mono sc-muted">{html.escape(f.source)}</span>'
                '</div>',
                unsafe_allow_html=True,
            )
            with st.expander(f"Détail — {f.cwe} · {cwe_label(f.cwe)} · ligne {line_txt}"):
                st.code(f.snippet, language=getattr(report, "language", "java") or "java")
                if f.explanation:
                    st.markdown(section_header("Explication"), unsafe_allow_html=True)
                    st.write(f.explanation)
                if f.fix:
                    st.markdown(section_header("Correctif suggéré"), unsafe_allow_html=True)
                    st.code(f.fix, language=getattr(report, "language", "java") or "java")
                if f.sources_cited:
                    st.markdown(section_header(f"Sources RAG ({len(f.sources_cited)})"), unsafe_allow_html=True)
                    for s in f.sources_cited:
                        link = f" ([source]({s['url']}))" if s.get("url") else ""
                        st.markdown(f"- `[{s['id']}]` {s['title']} — *{s['source']}*{link}")

    if do_remediate and rem is not None:
        st.markdown(section_header("Remédiation & Diff côte à côte"), unsafe_allow_html=True)
        rem_kpis = [
            {"label": "Statut", "value": rem.status.upper(),
             "tone": "ok" if rem.status == "clean" else ("warn" if rem.status == "partial" else "danger")},
            {"label": "Findings", "value": f"{len(rem.original_findings)} → {len(rem.final_findings)}"},
            {"label": "Itérations", "value": str(rem.iterations)},
            {"label": "Compilation", "value": "PASS" if rem.compiles else "FAIL",
             "tone": "ok" if rem.compiles else "danger"},
            {"label": "Périmètre", "value": "OK" if rem.scope_ok else "HORS",
             "tone": "ok" if rem.scope_ok else "warn"},
        ]
        components.html(animated_kpi_html(rem_kpis), height=88)

        if rem.compile_error:
            st.error(f"Erreur javac : {rem.compile_error[:300]}")
        if rem.notes:
            with st.expander(f"Journal de correction ({len(rem.notes)})"):
                for n in rem.notes:
                    st.markdown(f"- {n}")

        st.markdown(render_side_by_side_diff(code, rem.corrected_code), unsafe_allow_html=True)

        ext = ".py" if fname.endswith(".py") else ".java"
        dl_col, _ = st.columns([1, 3])
        with dl_col:
            st.download_button(
                "Télécharger le fichier corrigé",
                rem.corrected_code.encode("utf-8"),
                file_name=fname.rsplit(".", 1)[0] + "_fixed" + ext,
                mime="text/x-python" if ext == ".py" else "text/x-java-source",
            )


def _run_analysis(mode, code_input, uploaded, pipe, eng, do_remediate: bool) -> None:
    if mode == "Coller du code":
        if not code_input or not code_input.strip():
            st.warning("Collez du code Java ou Python avant de lancer l'analyse.")
            return
        from securecode.python_analyzer import detect_language
        lang = detect_language("Snippet.txt", code_input)
        if lang == "unknown":
            name = "Snippet.txt"
        else:
            name = f"Snippet.{'py' if lang == 'python' else 'java'}"
        codes = {name: code_input}
    elif mode == "Fichier .java/.py":
        if uploaded is None:
            st.warning("Sélectionnez un fichier .java ou .py.")
            return
        codes = {uploaded.name: uploaded.read().decode("utf-8", "ignore")}
    else:
        if uploaded is None:
            st.warning("Sélectionnez une archive .zip.")
            return
        codes = {}
        with zipfile.ZipFile(uploaded) as zf:
            for n in zf.namelist():
                if n.endswith((".java", ".py")):
                    codes[n] = zf.read(n).decode("utf-8", "ignore")
        if not codes:
            st.warning("Aucun fichier .java ou .py trouvé dans l'archive.")
            return

    total = len(codes)
    status_slot = st.empty()
    prog = st.progress(0.0)
    results = []

    java_map = {k: v for k, v in codes.items() if k.endswith(".java")}
    ext_sums = None
    if len(java_map) > 1:
        from securecode.sast_analyzer import extract_project_summaries
        ext_sums = extract_project_summaries(java_map)

    for i, (fname, code) in enumerate(codes.items()):
        status_slot.markdown(
            f'<div class="sc-running"><span class="sc-dot sc-dot-live"></span>'
            f'Analyse en cours ({i + 1}/{total}) : {html.escape(fname)}</div>',
            unsafe_allow_html=True,
        )
        report = pipe.analyze_code(code, fname, external_summaries=ext_sums)
        if do_remediate:
            status_slot.markdown(
                f'<div class="sc-running"><span class="sc-dot sc-dot-live"></span>'
                f'Remédiation en cours ({i + 1}/{total}) : {html.escape(fname)}</div>',
                unsafe_allow_html=True,
            )
            rem = eng.remediate(
                code,
                fname,
                initial_findings=report.findings,
                initial_unresolved=report.unresolved,
                initial_verdict=report.verdict,
            )
        else:
            rem = None
        results.append((fname, code, report, rem))
        prog.progress((i + 1) / total)

    status_slot.empty()
    prog.empty()

    st.session_state["last_scan"] = {
        "results": results,
        "do_remediate": do_remediate,
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }


def _render_scan_results() -> None:
    payload = st.session_state.get("last_scan")
    if not payload:
        st.markdown(
            empty_state(
                "Aucune analyse exécutée",
                "Collez du code Java/Python ou importez un fichier/.zip puis lancez l'analyse pour afficher les findings, graphiques et diffs côte à côte.",
            ),
            unsafe_allow_html=True,
        )
        return

    results = payload["results"]
    do_remediate = payload["do_remediate"]
    all_findings = [f for _, _, r, _ in results for f in r.findings]
    n_files = len(results)
    n_vuln = sum(1 for _, _, r, _ in results if r.verdict == "vulnerable")
    n_findings = len(all_findings)
    n_fixed = sum(1 for _, _, _, rem in results if rem and rem.status == "clean") if do_remediate else None

    kpis = [
        {"label": "Fichiers", "value": str(n_files), "num": n_files},
        {"label": "Vulnérables", "value": str(n_vuln), "num": n_vuln,
         "tone": "danger" if n_vuln else "ok"},
        {"label": "Findings", "value": str(n_findings), "num": n_findings,
         "tone": "danger" if n_findings else "ok"},
        {"label": "Corrigés", "value": str(n_fixed) if n_fixed is not None else "—",
         "num": n_fixed if n_fixed is not None else None,
         "tone": "ok" if n_fixed else ""},
        {"label": "Horodatage", "value": payload["timestamp"]},
    ]
    components.html(animated_kpi_html(kpis), height=88)

    if all_findings:
        cwe_counts = Counter(f.cwe for f in all_findings)
        sev_counts = Counter(f.severity.value for f in all_findings)
        c1, c2 = st.columns(2)
        with c1:
            st.altair_chart(chart_findings_by_cwe(dict(cwe_counts)), width="stretch")
        with c2:
            st.altair_chart(chart_severity_distribution(dict(sev_counts)), width="stretch")

        st.markdown(section_header("Table des findings"), unsafe_allow_html=True)
        rows = [
            {
                "Fichier": f.file,
                "CWE": f.cwe,
                "Ligne": f.line if f.line else 0,
                "Méthode": f.function,
                "Sévérité": f.severity.value,
                "Confiance": round(f.confidence * 100, 1),
                "Source": f.source,
            }
            for f in all_findings
        ]
        st.dataframe(
            pd.DataFrame(rows),
            width="stretch",
            hide_index=True,
            column_config={
                "Ligne": st.column_config.NumberColumn(format="%d"),
                "Confiance": st.column_config.NumberColumn(format="%.0f%%"),
            },
        )

    st.markdown(section_header("Résultats par fichier"), unsafe_allow_html=True)
    for fname, code, report, rem in results:
        tag = f"[{report.verdict.upper()}]"
        title = f"{tag}  {fname} — {len(report.findings)} finding(s)"
        with st.expander(title, expanded=(len(results) == 1)):
            _show_file_result(fname, code, report, rem, do_remediate)


def _run_live_batch_eval() -> tuple[bool, str]:
    script = ROOT / "scripts" / "batch_line_eval.py"
    if not script.exists():
        return False, "scripts/batch_line_eval.py introuvable"
    try:
        r = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
        if r.returncode == 0:
            return True, "Évaluation batch terminée et enregistrée."
        return False, (r.stderr or r.stdout)[-400:]
    except Exception as e:
        return False, str(e)



st.set_page_config(
    page_title="SecureCode AI",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(get_global_css(), unsafe_allow_html=True)


with st.sidebar:
    st.markdown(
        '<div class="sc-brand">'
        '<div class="sc-brand-mark">SC</div>'
        '<div>'
        '<div class="sc-brand-name">SecureCode AI</div>'
        '<div class="sc-brand-sub">Java SAST · ML · GenAI</div>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    loaded = load_pipeline()
    if loaded[0] is None:
        st.error(loaded[2])
        st.stop()
    pipe, eng, model_desc, rag_stats = loaded

    ol_ok, ol_model = ollama_status()
    javac_path = shutil.which("javac")

    st.markdown('<div class="sc-sb-label">État du système</div>', unsafe_allow_html=True)
    st.markdown(
        status_row("Modèle ML", model_desc, "ok")
        + status_row(
            "RAG Store",
            f"{rag_stats['chunks']} chunks" if rag_stats else "Absent",
            "ok" if rag_stats else "warn",
        )
        + status_row("Ollama LLM", ol_model, "ok" if ol_ok else "warn")
        + status_row("JDK / javac", "Prêt" if javac_path else "Absent", "ok" if javac_path else "warn"),
        unsafe_allow_html=True,
    )

    st.markdown('<div class="sc-sb-label">CWE ciblées</div>', unsafe_allow_html=True)
    st.markdown(
        '<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px;">'
        f'{cwe_badge("CWE-89")}{cwe_badge("CWE-79")}{cwe_badge("CWE-78")}'
        '</div>'
        '<div style="font-size:11.5px;color:#8b8b96;line-height:1.45;">'
        'SQL Injection · Reflected XSS · OS Command Injection</div>',
        unsafe_allow_html=True,
    )

    st.markdown('<div class="sc-sb-label">Architecture</div>', unsafe_allow_html=True)
    st.markdown(
        '<div style="font-family:JetBrains Mono,monospace;font-size:11px;color:#a1a1aa;line-height:1.6;">'
        'AST Taint (intra/inter)<br>'
        '∪ ML méthode (seuil 0.40)<br>'
        '∪ Sink-scan + RAG/LLM<br>'
        'Verdict: vulnerable / inconclusive / clean'
        '</div>',
        unsafe_allow_html=True,
    )



tab_scan, tab_metrics = st.tabs([
    "Analyse & Remédiation",
    "Métriques",
])

with tab_scan:
    st.markdown(
        page_header(
            "WORKSTATION / SAST",
            "Analyse & remédiation de vulnérabilités",
            "Détection multi-couches (AST taint tracking, ML par méthode, GenAI/RAG) et diff côte à côte.",
            "Local · 16 GB RAM budget",
        ),
        unsafe_allow_html=True,
    )

    col_ctrl, col_input = st.columns([1, 2.2], gap="large")
    with col_ctrl:
        mode = st.radio(
            "Source d'entrée",
            ["Coller du code", "Fichier .java/.py", "Archive .zip"],
        )
        do_remediate = st.checkbox("Générer le correctif & diff côte à côte", value=True)
        do_llm_detect = st.checkbox("Détection LLM en secours", value=False)
        run_clicked = st.button("Lancer l'analyse", type="primary", width="stretch")

    with col_input:
        code_input = None
        uploaded = None
        if mode == "Coller du code":
            code_input = st.text_area(
                "Code source",
                value=DEFAULT_JAVA_SNIPPET,
                height=240,
                label_visibility="collapsed",
            )
        elif mode == "Fichier .java/.py":
            uploaded = st.file_uploader("Fichier .java ou .py", type=["java", "py"])
        else:
            uploaded = st.file_uploader("Archive .zip", type=["zip"])

    if run_clicked:
        pipe.config.enable_genai_detection = bool(do_llm_detect)
        _run_analysis(mode, code_input, uploaded, pipe, eng, do_remediate)

    st.divider()
    _render_scan_results()

with tab_metrics:
    ml_data = load_ml_metrics()
    batch_data = load_batch_report()

    run_id = batch_data.get("run_id", "—") if batch_data else "—"
    eval_at = batch_data.get("evaluated_at", _file_mtime_iso(BATCH_REPORT_FILE)) if batch_data else "—"
    if isinstance(eval_at, str) and "T" in eval_at:
        eval_at = eval_at[:19].replace("T", " ") + " UTC"

    hdr_col, btn_col = st.columns([4, 1])
    with hdr_col:
        st.markdown(
            page_header(
                "EVALUATION / BENCHMARK",
                "Métriques de détection",
                "Valeurs chargées depuis les derniers rapports d'évaluation (aucune valeur codée en dur).",
                f"run_id: {run_id} · {eval_at}",
            ),
            unsafe_allow_html=True,
        )
    with btn_col:
        st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
        if st.button("Relancer l'évaluation", width="stretch"):
            with st.spinner("Exécution de batch_line_eval.py (2 400 fichiers)..."):
                ok, msg = _run_live_batch_eval()
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(f"Échec évaluation : {msg}")

    if not ml_data and not batch_data:
        st.markdown(
            empty_state(
                "Aucun rapport d'évaluation trouvé",
                "Lancez l'évaluation batch pour générer models/batch_eval_report.json.",
            ),
            unsafe_allow_html=True,
        )
    else:
        sast_b = (batch_data or {}).get("sast", {})
        pipe_b = (batch_data or {}).get("pipeline", {})
        llm_b = (batch_data or {}).get("llm", {})
        ml_m = (ml_data or {}).get("ml", {})

        kpis = []
        if sast_b:
            kpis.append({
                "label": f"SAST Macro-F1 ({sast_b.get('n_files', 0)})",
                "value": f"{sast_b.get('macro_f1', 0.0):.4f}",
                "num": float(sast_b.get("macro_f1", 0.0)),
                "decimals": 4,
                "tone": "ok",
                "sub": f"crashes={sast_b.get('crashes', 0)}",
            })
        if pipe_b:
            kpis.append({
                "label": f"Pipeline Macro-F1 ({pipe_b.get('n_files', 0)})",
                "value": f"{pipe_b.get('macro_f1', 0.0):.4f}",
                "num": float(pipe_b.get("macro_f1", 0.0)),
                "decimals": 4,
                "tone": "ok",
                "sub": f"{pipe_b.get('elapsed_s', 0)}s",
            })
        if ml_m:
            kpis.append({
                "label": "ML Macro-F1 (held-out)",
                "value": f"{ml_m.get('macro_f1', 0.0):.4f}",
                "num": float(ml_m.get("macro_f1", 0.0)),
                "decimals": 4,
                "tone": "accent",
                "sub": f"acc={ml_m.get('accuracy', 0.0):.4f}",
            })
            kpis.append({
                "label": "ML Clean FP Rate",
                "value": f"{(ml_data or {}).get('clean_fp_rate', 0.0) * 100:.2f}%",
                "num": float((ml_data or {}).get("clean_fp_rate", 0.0) * 100),
                "decimals": 2,
                "suffix": "%",
                "tone": "warn",
                "sub": f"{ml_data.get('dataset_total', 0):,} samples",
            })
        if llm_b:
            kpis.append({
                "label": f"LLM Macro-F1 ({llm_b.get('n_files', 0)})",
                "value": f"{llm_b.get('macro_f1', 0.0):.4f}",
                "num": float(llm_b.get("macro_f1", 0.0)),
                "decimals": 4,
                "tone": "accent",
                "sub": f"{llm_b.get('elapsed_s', 0)}s",
            })
        components.html(animated_kpi_html(kpis), height=96)

        comp_rows = []
        for label, src in (
            ("SAST (2400)", sast_b),
            ("Pipeline (240)", pipe_b),
            ("LLM (3)", llm_b),
        ):
            if not src:
                continue
            for cwe in ("CWE-89", "CWE-79", "CWE-78"):
                comp_rows.append({"Couche": label, "CWE": cwe, "F1": float(src.get("cwe", {}).get(cwe, {}).get("F1", 0.0))})
            comp_rows.append({"Couche": label, "CWE": "Macro-F1", "F1": float(src.get("macro_f1", 0.0))})
        if ml_m:
            pc = ml_m.get("per_class", {})
            for cwe in ("CWE-89", "CWE-79", "CWE-78"):
                comp_rows.append({"Couche": "ML (44k)", "CWE": cwe, "F1": float(pc.get(cwe, {}).get("f1", 0.0))})
            comp_rows.append({"Couche": "ML (44k)", "CWE": "Macro-F1", "F1": float(ml_m.get("macro_f1", 0.0))})

        c1, c2 = st.columns(2)
        with c1:
            if comp_rows:
                st.altair_chart(chart_layer_comparison(comp_rows), width="stretch")
        with c2:
            if ml_m and ml_m.get("confusion_matrix"):
                st.altair_chart(
                    chart_confusion_matrix(ml_m["confusion_matrix"], ml_m["labels"]),
                    width="stretch",
                )

        c3, c4 = st.columns(2)
        with c3:
            if ml_m and ml_m.get("per_class"):
                st.altair_chart(
                    chart_prf_by_cwe(ml_m["per_class"], title="ML — Precision / Recall / F1 par classe"),
                    width="stretch",
                )
        with c4:
            if sast_b and sast_b.get("cwe"):
                st.altair_chart(
                    chart_prf_by_cwe(sast_b["cwe"], title="SAST AST — Precision / Recall / F1 (2 400 fichiers)"),
                    width="stretch",
                )

        t1, t2 = st.columns(2)
        with t1:
            if sast_b and sast_b.get("scenario"):
                st.markdown(section_header("SAST AST — Résultats par scénario"), unsafe_allow_html=True)
                s_rows = [
                    {
                        "Scénario": scen,
                        "Fichiers": v["files"],
                        "Exacts": v["file_ok"],
                        "TP": v["tp"],
                        "FP": v["fp"],
                        "FN": v["fn"],
                        "F1": round(v["F1"], 4),
                    }
                    for scen, v in sorted(sast_b["scenario"].items())
                ]
                st.dataframe(pd.DataFrame(s_rows), width="stretch", hide_index=True)
        with t2:
            if ml_m and ml_m.get("per_class"):
                st.markdown(section_header("ML held-out — Métriques par classe"), unsafe_allow_html=True)
                m_rows = [
                    {
                        "Classe": cls,
                        "Precision": round(v["precision"], 4),
                        "Recall": round(v["recall"], 4),
                        "F1": round(v["f1"], 4),
                        "Support": v["support"],
                    }
                    for cls, v in ml_m["per_class"].items()
                ]
                st.dataframe(pd.DataFrame(m_rows), width="stretch", hide_index=True)

        st.caption(
            f"Sources : models/metrics.json ({_file_mtime_iso(METRICS_FILE)}) · "
            f"models/batch_eval_report.json ({run_id}, {eval_at})"
        )
