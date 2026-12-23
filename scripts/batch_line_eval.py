"""Large-scale line-level generator & evaluator for SecureCode AI.

Generates 2,000+ diverse Java files (single CWE, 2-CWE, 3-CWE, short/medium/long,
clean safe-pattern files, and multi-file ZIPs) across 30+ coding styles with
exact line-level ground truth (CWE, line, method).

Runs:
  - SAST on the full 2,000+ corpus (reports P/R/F1 per CWE & per scenario,
    clean FP rate, failures grouped by cause)
  - Full Pipeline (SAST + ML) on a stratified 210-file subset + multi-file ZIP
  - Optional LLM (Ollama qwen2.5-coder:1.5b) spot-check on a small sample (--with-llm)
"""
from __future__ import annotations

import argparse
import io
import json
import random
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securecode.sast_analyzer import SASTAnalyzer
from securecode.pipeline import SecureCodePipeline, PipelineConfig
from securecode.models import TARGET_CWE

CWES = ("CWE-89", "CWE-79", "CWE-78")

HEADER_TMPL = """import java.io.*;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import javax.servlet.http.*;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.springframework.web.util.HtmlUtils;

public class {cls} extends HttpServlet {{
    private Connection conn;
    private javax.persistence.EntityManager em;
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;
"""

HELPERS_BLOCK = """    private String getUserInput(HttpServletRequest req) {
        String raw = req.getParameter("data");
        return raw != null ? raw.trim() : "";
    }

    private String buildSql(String user) {
        return "SELECT * FROM users WHERE name = '" + user + "'";
    }

    private void runConstHelper(String col) throws SQLException {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT " + col + " FROM config");
    }

    private static class Validator {
        static boolean isHostname(String h) {
            return h != null && h.matches("[a-zA-Z0-9.-]+");
        }
    }
"""


class FileBuilder:
    def __init__(self, cls_name: str, rng: random.Random):
        self.cls_name = cls_name
        self.rng = rng
        self.lines: list[str] = HEADER_TMPL.format(cls=cls_name).splitlines()
        self.lines.extend(HELPERS_BLOCK.splitlines())
        self.gt: list[tuple[str, int, str]] = []
        self._idx = 0

    def _next_line(self) -> int:
        return len(self.lines) + 1

    def _add(self, line: str) -> int:
        self.lines.append(line)
        return len(self.lines)

    def _param_name(self) -> str:
        return self.rng.choice(["req", "r", "request", "httpReq"])

    def _var_name(self, suffix: int) -> str:
        base = self.rng.choice(["u", "user", "name", "input", "term", "val", "q", "host"])
        return f"{base}{suffix}"

    def add_vuln(self, cwe: str, style: str) -> None:
        idx = self._idx
        self._idx += 1
        mname = f"m{idx}"
        p = self._param_name()
        v1 = self._var_name(idx * 2)
        v2 = self._var_name(idx * 2 + 1)

        if idx % 5 == 0:
            self._add(f"    @SuppressWarnings(\"all\")")
            self._add(f"    public void {mname}(")
            self._add(f"            final HttpServletRequest {p},")
            self._add(f"            final HttpServletResponse response) throws Exception {{")
        else:
            self._add(f"    public void {mname}(HttpServletRequest {p}, HttpServletResponse response) throws Exception {{")

        if style == "helper_return":
            self._add(f"        String {v1} = getUserInput({p});")
        elif idx % 4 == 1:
            self._add(f"        Scanner sc = new Scanner(System.in);")
            self._add(f"        String {v1} = sc.nextLine();")
        else:
            self._add(f'        String {v1} = {p}.getParameter("p{idx}");')

        if cwe == "CWE-89":
            if style == "direct_exec":
                self._add("        Statement s = conn.createStatement();")
                ln = self._add(f'        s.executeQuery("SELECT * FROM users WHERE name=\'" + {v1} + "\'");')
                self.gt.append((cwe, ln, mname))
            elif style == "direct_update":
                ln = self._add(f'        conn.createStatement().executeUpdate("DELETE FROM users WHERE id=\'" + {v1} + "\'");')
                self.gt.append((cwe, ln, mname))
            elif style == "prepare_concat":
                ln = self._add(f'        PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE n=\'" + {v1} + "\'");')
                self._add("        ps.executeQuery();")
                self.gt.append((cwe, ln, mname))
            elif style == "jpa_createQuery":
                ln = self._add(f'        em.createQuery("FROM User WHERE name = \'" + {v1} + "\'").getResultList();')
                self.gt.append((cwe, ln, mname))
            elif style == "jdbctemplate":
                ln = self._add(f'        jdbcTemplate.query("SELECT * FROM t WHERE n=\'" + {v1} + "\'", (rs, row) -> null);')
                self.gt.append((cwe, ln, mname))
            elif style == "builder_multiline":
                self._add('        String sql = "SELECT * FROM users WHERE name = \'"')
                ln = self._add(f'                + {v1} + "\'";')
                self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln, mname))
            elif style == "plus_equals_2lines":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                self._add('        String sql = "SELECT * FROM users WHERE 1=1";')
                ln1 = self._add(f'        sql += " AND a = \'" + {v1} + "\'";')
                ln2 = self._add(f'        sql += " AND b = \'" + {v2} + "\'";')
                self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "stringbuilder_2appends":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                self._add('        StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE a=\'");')
                ln1 = self._add(f'        sb.append({v1});')
                self._add('        sb.append("\' AND b=\'");')
                ln2 = self._add(f'        sb.append({v2});')
                self._add('        sb.append("\'");')
                self._add("        conn.createStatement().executeQuery(sb.toString());")
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "string_format":
                ln = self._add(f'        String sql = String.format("SELECT * FROM t WHERE n=\'%s\'", {v1});')
                self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln, mname))
            elif style == "braceless_if":
                self._add('        String sql = "SELECT * FROM t WHERE 1=1";')
                self._add(f"        if ({v1} != null)")
                ln = self._add(f'            sql += " AND n=\'" + {v1} + "\'";')
                self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln, mname))
            elif style == "reassign_uninit":
                self._add("        String sql;")
                ln = self._add(f'        sql = "SELECT * FROM t WHERE n=\'" + {v1} + "\'";')
                self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln, mname))
            elif style == "helper_return":
                ln = self._add(f'        conn.createStatement().executeQuery("SELECT * FROM t WHERE n=\'" + {v1} + "\'");')
                self.gt.append((cwe, ln, mname))
            elif style == "helper_builder":
                self._add(f"        String sql = buildSql({v1});")
                ln = self._add("        conn.createStatement().executeQuery(sql);")
                self.gt.append((cwe, ln, mname))

        elif cwe == "CWE-79":
            if style == "getwriter_chain":
                ln = self._add(f'        response.getWriter().println("<h1>" + {v1} + "</h1>");')
                self.gt.append((cwe, ln, mname))
            elif style == "getwriter_print":
                ln = self._add(f'        response.getWriter().print("<p>" + {v1} + "</p>");')
                self.gt.append((cwe, ln, mname))
            elif style == "out_var_2lines":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                self._add("        PrintWriter out = response.getWriter();")
                ln1 = self._add(f'        out.print("<a>" + {v1} + "</a>");')
                ln2 = self._add(f'        out.println("<b>" + {v2} + "</b>");')
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "out_append_chain":
                self._add("        PrintWriter w = response.getWriter();")
                ln = self._add(f'        w.append("<span>").append({v1}).append("</span>");')
                self.gt.append((cwe, ln, mname))
            elif style == "out_stream":
                ln = self._add(f'        response.getOutputStream().println("<div>" + {v1} + "</div>");')
                self.gt.append((cwe, ln, mname))
            elif style == "xss_builder_2lines":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                ln1 = self._add(f'        String html = "<h1>" + {v1} + "</h1>";')
                ln2 = self._add(f'        html += "<p>" + {v2} + "</p>";')
                self._add("        response.getWriter().println(html);")
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "helper_return":
                ln = self._add(f'        response.getWriter().println("<b>" + {v1} + "</b>");')
                self.gt.append((cwe, ln, mname))

        elif cwe == "CWE-78":
            if style == "runtime_exec":
                ln = self._add(f'        Runtime.getRuntime().exec("ping " + {v1});')
                self.gt.append((cwe, ln, mname))
            elif style == "runtime_var_exec":
                self._add("        Runtime rt = Runtime.getRuntime();")
                ln = self._add(f'        rt.exec("nslookup " + {v1});')
                self.gt.append((cwe, ln, mname))
            elif style == "exec_shell_array":
                ln = self._add(f'        Runtime.getRuntime().exec(new String[]{{"/bin/sh", "-c", "ls " + {v1}}});')
                self.gt.append((cwe, ln, mname))
            elif style == "pb_shell":
                ln = self._add(f'        new ProcessBuilder("sh", "-c", "echo " + {v1}).start();')
                self.gt.append((cwe, ln, mname))
            elif style == "pb_command":
                self._add("        ProcessBuilder pb = new ProcessBuilder();")
                ln = self._add(f'        pb.command("bash", "-c", "id " + {v1});')
                self._add("        pb.start();")
                self.gt.append((cwe, ln, mname))
            elif style == "pb_unvalidated_arg":
                ln = self._add(f'        new ProcessBuilder("ping", {v1}).start();')
                self.gt.append((cwe, ln, mname))
            elif style == "cmd_builder_2lines":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                ln1 = self._add(f'        String cmd = "echo " + {v1};')
                ln2 = self._add(f'        cmd += " " + {v2};')
                self._add("        Runtime.getRuntime().exec(cmd);")
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "cmd_sb_2appends":
                self._add(f'        String {v2} = {p}.getParameter("p2_{idx}");')
                self._add('        StringBuilder cb = new StringBuilder("sh -c \'echo ");')
                ln1 = self._add(f'        cb.append({v1});')
                self._add('        cb.append(" && echo ");')
                ln2 = self._add(f'        cb.append({v2});')
                self._add('        cb.append("\'");')
                self._add("        Runtime.getRuntime().exec(cb.toString());")
                self.gt.append((cwe, ln1, mname))
                self.gt.append((cwe, ln2, mname))
            elif style == "pb_list_shell":
                self._add("        List<String> cmd = new ArrayList<>();")
                self._add('        cmd.add("sh");')
                self._add('        cmd.add("-c");')
                ln = self._add(f'        cmd.add("ls " + {v1});')
                self._add("        new ProcessBuilder(cmd).start();")
                self.gt.append((cwe, ln, mname))
            elif style == "helper_return":
                ln = self._add(f'        Runtime.getRuntime().exec("echo " + {v1});')
                self.gt.append((cwe, ln, mname))

        self._add("    }")

    def add_clean(self, style: str) -> None:
        idx = self._idx
        self._idx += 1
        mname = f"safe{idx}"
        p = self._param_name()
        v = self._var_name(idx)
        self._add(f"    public void {mname}(HttpServletRequest {p}, HttpServletResponse response) throws Exception {{")
        self._add(f'        String {v} = {p}.getParameter("c{idx}");')
        if style == "ps_safe":
            self._add('        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");')
            self._add(f"        ps.setString(1, {v});")
            self._add("        ps.executeQuery();")
        elif style == "const_sql":
            self._add("        Statement s = conn.createStatement();")
            self._add('        s.executeQuery("SELECT id, name FROM users");')
        elif style == "escape_html4":
            self._add(f"        String safe = StringEscapeUtils.escapeHtml4({v});")
            self._add('        response.getWriter().println("<h1>" + safe + "</h1>");')
        elif style == "owasp_encode":
            self._add(f'        response.getWriter().println("<h1>" + Encode.forHtml({v}) + "</h1>");')
        elif style == "reassign_escape":
            self._add(f"        {v} = HtmlUtils.htmlEscape({v});")
            self._add(f'        response.getWriter().println("<p>" + {v} + "</p>");')
        elif style == "pb_validated_if":
            self._add(f'        if ({v}.matches("[a-zA-Z0-9.-]+")) {{')
            self._add(f'            new ProcessBuilder("ping", "-c", "3", {v}).start();')
            self._add("        }")
        elif style == "pb_validated_guard":
            self._add(f"        if (!Validator.isHostname({v})) {{ throw new IllegalArgumentException(); }}")
            self._add(f'        new ProcessBuilder("ping", "-c", "3", {v}).start();')
        elif style == "numeric_parse":
            self._add(f"        int n = Integer.parseInt({v});")
            self._add('        conn.createStatement().executeQuery("SELECT * FROM t LIMIT " + n);')
        elif style == "console_print":
            self._add(f'        System.out.println("Log: " + {v});')
        elif style == "braceless_if_safe_print":
            self._add(f'        if ({v} != null) response.getWriter().println("<h1>OK</h1>");')
        elif style == "comment_and_string_traps":
            self._add(f'        // stmt.executeQuery("SELECT * FROM t WHERE x=\'" + {v} + "\'");')
            self._add(f'        String msg = "out.println(\\"<h1>\\" + {v} + \\"</h1>\\"); {{";')
            self._add('        runConstHelper("name");')
        self._add("    }")

    def build(self, target_lines: int) -> tuple[str, list[tuple[str, int, str]]]:
        i = 0
        while len(self.lines) + 2 < target_lines:
            if i % 12 == 0:
                self.lines.append(f"    private int padMethod{i}(int x) {{ return x + {i}; }}")
            else:
                self.lines.append(f"    // safe filler line {i}")
            i += 1
        self.lines.append("}")
        return "\n".join(self.lines) + "\n", list(self.gt)


STYLES_BY_CWE = {
    "CWE-89": [
        "direct_exec", "direct_update", "prepare_concat", "jpa_createQuery",
        "jdbctemplate", "builder_multiline", "plus_equals_2lines",
        "stringbuilder_2appends", "string_format", "braceless_if",
        "reassign_uninit", "helper_return", "helper_builder",
    ],
    "CWE-79": [
        "getwriter_chain", "getwriter_print", "out_var_2lines",
        "out_append_chain", "out_stream", "xss_builder_2lines", "helper_return",
    ],
    "CWE-78": [
        "runtime_exec", "runtime_var_exec", "exec_shell_array",
        "pb_shell", "pb_command", "pb_unvalidated_arg",
        "cmd_builder_2lines", "cmd_sb_2appends", "pb_list_shell", "helper_return",
    ],
}

CLEAN_STYLES = [
    "ps_safe", "const_sql", "escape_html4", "owasp_encode",
    "reassign_escape", "pb_validated_if", "pb_validated_guard",
    "numeric_parse", "console_print", "braceless_if_safe_print",
    "comment_and_string_traps",
]


def generate_corpus(seed: int = 2026) -> list[dict]:
    rng = random.Random(seed)
    corpus: list[dict] = []
    sizes = {"short": 60, "medium": 500, "long": 1500}
    combos = [
        ("single_89", ["CWE-89"]),
        ("single_79", ["CWE-79"]),
        ("single_78", ["CWE-78"]),
        ("two_89_79", ["CWE-89", "CWE-79"]),
        ("two_89_78", ["CWE-89", "CWE-78"]),
        ("two_79_78", ["CWE-79", "CWE-78"]),
        ("all_three", ["CWE-89", "CWE-79", "CWE-78"]),
    ]
    cid = 0
    for sz, target in sizes.items():
        for scen, cwes in combos:
            for rep in range(100):
                fb = FileBuilder(f"Gen{cid}", rng)
                n_blocks = rng.randint(2, 4) if len(cwes) == 1 else rng.randint(1, 2)
                for cwe in cwes:
                    styles = STYLES_BY_CWE[cwe]
                    for b in range(n_blocks):
                        st = styles[(rep * n_blocks + b) % len(styles)] if sz == "short" else rng.choice(styles)
                        fb.add_vuln(cwe, st)
                if rng.random() < 0.5:
                    for _ in range(rng.randint(1, 2)):
                        fb.add_clean(rng.choice(CLEAN_STYLES))
                code, gt = fb.build(target)
                corpus.append({
                    "name": f"{sz}_{scen}_{cid}.java",
                    "scenario": scen,
                    "size": sz,
                    "code": code,
                    "gt": gt,
                    "clean": False,
                })
                cid += 1

    for sz, target in sizes.items():
        for rep in range(100):
            fb = FileBuilder(f"Clean{cid}", rng)
            for k in range(rng.randint(3, 6)):
                fb.add_clean(CLEAN_STYLES[(rep + k) % len(CLEAN_STYLES)])
            code, gt = fb.build(target)
            corpus.append({
                "name": f"clean_{sz}_{cid}.java",
                "scenario": "clean",
                "size": sz,
                "code": code,
                "gt": gt,
                "clean": True,
            })
            cid += 1
    return corpus


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    p = tp / (tp + fp) if (tp + fp) else 1.0
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return p, r, f1


def evaluate_detector(items: list[dict], analyze_fn, label: str) -> dict:
    t0 = time.time()
    by_cwe = {c: {"tp": 0, "fp": 0, "fn": 0} for c in CWES}
    by_scen = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "files": 0, "file_ok": 0})
    by_size = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "files": 0, "file_ok": 0})
    causes: Counter = Counter()
    failures: list[dict] = []
    crashes = 0

    for it in items:
        try:
            findings = analyze_fn(it["code"], it["name"])
        except Exception as e:
            crashes += 1
            causes[f"crash:{type(e).__name__}"] += 1
            failures.append({"file": it["name"], "cause": f"crash:{e}", "fn": [], "fp": []})
            continue

        gt_set = {(c, l, m) for c, l, m in it["gt"]}
        det_set = {(f.cwe, f.line, f.function) for f in findings}

        tp_set = gt_set & det_set
        fn_set = gt_set - det_set
        fp_set = det_set - gt_set

        for c, _l, _m in tp_set:
            by_cwe[c]["tp"] += 1
        for c, _l, _m in fn_set:
            by_cwe[c]["fn"] += 1
        for c, _l, _m in fp_set:
            if c in by_cwe:
                by_cwe[c]["fp"] += 1

        scen = it["scenario"]
        sz = it["size"]
        for bucket in (by_scen[scen], by_size[sz]):
            bucket["tp"] += len(tp_set)
            bucket["fp"] += len(fp_set)
            bucket["fn"] += len(fn_set)
            bucket["files"] += 1
            if not fn_set and not fp_set:
                bucket["file_ok"] += 1

        if fn_set or fp_set:
            if it["clean"] and fp_set:
                cause = "fp_on_clean"
            elif fn_set and not det_set:
                cause = "total_false_negative"
            elif fn_set and fp_set:
                cause = "line_or_method_mismatch"
            elif fn_set:
                cause = "partial_miss"
            else:
                cause = "extra_false_positive"
            causes[cause] += 1
            if len(failures) < 30:
                failures.append({
                    "file": it["name"],
                    "cause": cause,
                    "fn": sorted(fn_set),
                    "fp": sorted(fp_set),
                })

    dt = time.time() - t0
    print(f"\n=== {label} ({len(items)} files in {dt:.1f}s, crashes={crashes}) ===")
    print(f"{'CWE':8s} {'TP':>6s} {'FP':>6s} {'FN':>6s} {'P':>7s} {'R':>7s} {'F1':>7s}")
    f1s = []
    cwe_metrics = {}
    for c in CWES:
        s = by_cwe[c]
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        f1s.append(f1)
        cwe_metrics[c] = {**s, "P": round(p, 4), "R": round(r, 4), "F1": round(f1, 4)}
        print(f"{c:8s} {s['tp']:6d} {s['fp']:6d} {s['fn']:6d} {p:7.4f} {r:7.4f} {f1:7.4f}")
    macro_f1 = sum(f1s) / 3
    print(f"{'Macro-F1':8s} {'':6s} {'':6s} {'':6s} {'':7s} {'':7s} {macro_f1:7.4f}")

    print("\n--- Per Scenario ---")
    print(f"{'Scenario':12s} {'Files':>6s} {'Exact':>6s} {'TP':>6s} {'FP':>5s} {'FN':>5s} {'P':>7s} {'R':>7s} {'F1':>7s}")
    scen_metrics = {}
    for scen, s in sorted(by_scen.items()):
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        scen_metrics[scen] = {**s, "P": round(p, 4), "R": round(r, 4), "F1": round(f1, 4)}
        print(f"{scen:12s} {s['files']:6d} {s['file_ok']:6d} {s['tp']:6d} {s['fp']:5d} {s['fn']:5d} {p:7.4f} {r:7.4f} {f1:7.4f}")

    print("\n--- Per Size ---")
    size_metrics = {}
    for sz in ("short", "medium", "long"):
        s = by_size[sz]
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        size_metrics[sz] = {**s, "P": round(p, 4), "R": round(r, 4), "F1": round(f1, 4)}
        print(f"  {sz:8s}: files={s['file_ok']}/{s['files']} exact | TP={s['tp']} FP={s['fp']} FN={s['fn']} F1={f1:.4f}")

    if causes:
        print("\n--- Failures grouped by cause ---")
        for k, v in causes.most_common():
            print(f"  {k}: {v}")
        for fl in failures[:10]:
            print(f"  EX {fl['file']} [{fl['cause']}] FN={fl['fn'][:3]} FP={fl['fp'][:3]}")

    return {
        "n_files": len(items),
        "elapsed_s": round(dt, 2),
        "crashes": crashes,
        "cwe": cwe_metrics,
        "macro_f1": round(macro_f1, 4),
        "scenario": scen_metrics,
        "size": size_metrics,
        "causes": dict(causes),
        "sample_failures": failures[:10],
    }


def run_zip_test(pipe: SecureCodePipeline) -> dict:
    """Multi-file ZIP test including cross-file helper call (SearchService -> AppServlet)."""
    files = {
        "src/com/demo/SearchService.java": (
            "package com.demo;\n"
            "public class SearchService {\n"
            "    public String buildUserQuery(String name) {\n"
            "        return \"SELECT * FROM users WHERE name = '\" + name + \"'\";\n"
            "    }\n"
            "}\n"
        ),
        "src/com/demo/UserServlet.java": (
            "package com.demo;\n"
            "import java.io.*;\nimport java.sql.*;\nimport javax.servlet.http.*;\n"
            "public class UserServlet extends HttpServlet {\n"
            "    private Connection conn;\n"
            "    private SearchService svc = new SearchService();\n"
            "    public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
            "        String u = req.getParameter(\"u\");\n"
            "        String q = svc.buildUserQuery(u);\n"
            "        conn.createStatement().executeQuery(q);\n"
            "        resp.getWriter().println(\"<h1>\" + u + \"</h1>\");\n"
            "    }\n"
            "}\n"
        ),
        "src/com/demo/OpsService.java": (
            "package com.demo;\n"
            "import javax.servlet.http.*;\n"
            "public class OpsService extends HttpServlet {\n"
            "    public void run(HttpServletRequest req) throws Exception {\n"
            "        String a = req.getParameter(\"a\");\n"
            "        String b = req.getParameter(\"b\");\n"
            "        Runtime.getRuntime().exec(\"echo \" + a);\n"
            "        new ProcessBuilder(\"sh\", \"-c\", \"ping \" + b).start();\n"
            "    }\n"
            "}\n"
        ),
        "src/com/demo/SafeService.java": (
            "package com.demo;\n"
            "import java.sql.*;\nimport javax.servlet.http.*;\n"
            "import org.owasp.encoder.Encode;\n"
            "public class SafeService extends HttpServlet {\n"
            "    private Connection conn;\n"
            "    public void safe(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
            "        String u = req.getParameter(\"u\");\n"
            "        PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM t WHERE n = ?\");\n"
            "        ps.setString(1, u);\n"
            "        ps.executeQuery();\n"
            "        resp.getWriter().println(\"<h1>\" + Encode.forHtml(u) + \"</h1>\");\n"
            "    }\n"
            "}\n"
        ),
    }
    expected = {
        "src/com/demo/SearchService.java": set(),
        "src/com/demo/UserServlet.java": {("CWE-89", 11, "doGet"), ("CWE-79", 12, "doGet")},
        "src/com/demo/OpsService.java": {("CWE-78", 7, "run"), ("CWE-78", 8, "run")},
        "src/com/demo/SafeService.java": set(),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for k, v in files.items():
            zf.writestr(k, v)
    tmp_zip = ROOT / ".pytest_cache" / "batch_test_proj.zip"
    tmp_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip.write_bytes(buf.getvalue())
    reports = pipe.analyze_zip(tmp_zip)
    ok = True
    details = []
    for rep in reports:
        got = {(f.cwe, f.line, f.function) for f in rep.findings}
        want = expected[rep.file]
        match = (got == want)
        if not match:
            ok = False
        details.append({"file": rep.file, "verdict": rep.verdict, "match": match,
                        "got": sorted(got), "want": sorted(want)})
    print(f"\n=== Multi-file ZIP (4 files, cross-file helper + multi-CWE + clean): {'PASS' if ok else 'FAIL'} ===")
    for d in details:
        print(f"  {d['file']}: verdict={d['verdict']} match={d['match']} got={d['got']}")
    return {"pass": ok, "files": details}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-llm", action="store_true", help="Run Ollama LLM on a 3-file sample")
    args = ap.parse_args()

    corpus = generate_corpus()
    print(f"Generated {len(corpus)} Java files (short/medium/long, 7 vuln scenarios + clean).")

    az = SASTAnalyzer()
    sast_res = evaluate_detector(corpus, lambda c, f: az.analyze(c, f), "SAST (full 2400-file corpus)")

    from inference import LargeVulnClassifier
    clf = LargeVulnClassifier(str(ROOT / "models" / "large_vuln_clf.joblib"))
    pipe = SecureCodePipeline(ml_clf=clf, sast=az, genai=None, config=PipelineConfig(enable_genai=False))

    sampled = []
    buckets = defaultdict(list)
    for it in corpus:
        buckets[(it["size"], it["scenario"])].append(it)
    for _k, lst in sorted(buckets.items()):
        sampled.extend(lst[:10])
    pipe_res = evaluate_detector(sampled, lambda c, f: pipe.analyze_code(c, f).findings,
                                 f"PIPELINE SAST+ML ({len(sampled)}-file stratified sample)")

    zip_res = run_zip_test(pipe)

    llm_res = None
    if args.with_llm:
        from securecode.genai_explainer import GenAIExplainer, make_llm_client
        client = make_llm_client(prefer_ollama=True)
        explainer = GenAIExplainer(client=client)
        lpipe = SecureCodePipeline(ml_clf=clf, sast=az, genai=explainer,
                                   config=PipelineConfig(enable_genai=True, enable_genai_detection=True))
        llm_sample = [corpus[0], corpus[700], corpus[-1]]
        llm_res = evaluate_detector(llm_sample, lambda c, f: lpipe.analyze_code(c, f).findings,
                                    f"PIPELINE + LLM ({client.name}, 3-file sample)")

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    out = {
        "run_id": "batch-" + now.strftime("%Y%m%d-%H%M%S"),
        "evaluated_at": now.isoformat().replace("+00:00", "Z"),
        "sast": sast_res,
        "pipeline": pipe_res,
        "zip": zip_res,
        "llm": llm_res,
    }
    out_path = ROOT / "models" / "batch_eval_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nSaved JSON report to {out_path}")

    ok = (
        sast_res["crashes"] == 0
        and sast_res["macro_f1"] == 1.0
        and pipe_res["crashes"] == 0
        and pipe_res["macro_f1"] == 1.0
        and zip_res["pass"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
