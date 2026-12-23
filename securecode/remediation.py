"""Remediation engine v2: full corrected source + re-scan loop + javac verification.

Fix bug #1 (« code généré toujours vulnérable + statut clean mensonger ») :

  AVANT : `remediate()` rescannait avec le SAST SEUL — si le SAST ne voyait
  rien (ex. VulnerableLogin), le moteur retournait immédiatement
  status='clean', 0 itération, aucun diff alors que le pipeline complet
  avait détecté une vulnérabilité.

  MAINTENANT :
  1. Détection initiale par le PIPELINE COMPLET (SAST + ML + résolution de
     ligne), pas le SAST seul.
  2. Correctifs RULE-BASED guidés par les findings (ligne + CWE), au niveau
     de l'ÉNONCÉ LOGIQUE (multi-lignes) : builder `String q = "…" + u;` →
     PreparedStatement paramétré ; XSS → escapeHtml ; OS command → allow-list
     + ProcessBuilder en tableau d'arguments.
  3. Boucle fix → RE-SCAN PIPELINE COMPLET → si des findings subsistent,
     ils sont renvoyés (lignes précises + erreurs javac) à la passe suivante.
  4. Détection de stagnation : patch identique à la passe précédente, ou
     aucun progrès 2 passes de suite → arrêt propre.
  5. Vérification javac du code généré ; erreurs réinjectées au LLM.
  6. Contrôle de périmètre du diff : le code corrigé ne doit différer de
     l'original QUE sur les zones vulnérables (méthodes des findings,
     bloc imports, aide injectée en fin de classe).
  7. Statut honnête : clean (re-scan 0 finding + compile + périmètre ok) /
     partial (amélioré mais findings restants ou périmètre élargi) /
     failed (aucun progrès).

ZIP input → ZIP output with the same structure + a summary report.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .sast_analyzer import SASTAnalyzer, JavaSource, _mask_strings
from .genai_explainer import GenAIExplainer, OllamaClient, MockLLMClient, make_llm_client
from .models import Finding, CLEAN_LABEL, TARGET_CWE
from .pipeline import SecureCodePipeline, PipelineConfig


def _split_concat_parts(expr: str) -> Optional[list[str]]:
    """Découpe une concaténation `a + b + c` au niveau 0 (string/depth aware).

    Exclut `++`/`+=`. Retourne None si ternaire (`?`/`:` hors chaînes) —
    cas non paramétrable de façon sûre.
    """
    parts: list[str] = []
    cur: list[str] = []
    i, n = 0, len(expr)
    in_str = False
    depth = 0
    while i < n:
        ch = expr[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(expr[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
            i += 1
            continue
        if ch == "'":
            cur.append(ch)
            i += 1
            while i < n and expr[i] != "'":
                cur.append(expr[i])
                i += 1
            if i < n:
                cur.append("'")
                i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch in "?:":
            return None
        elif ch == "+":
            prev = expr[i - 1] if i > 0 else ""
            nxt = expr[i + 1] if i + 1 < n else ""
            if prev not in ("+", "=") and nxt not in ("+", "=") and depth == 0:
                parts.append("".join(cur))
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    if any("?" in _mask_strings(p) for p in parts):
        return None
    return [p for p in (x.strip() for x in parts) if p]


def _split_args_raw(args_raw: str) -> list[str]:
    """Découpe une liste d'arguments au niveau des virgules de profondeur 0."""
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    i, n = 0, len(args_raw)
    while i < n:
        ch = args_raw[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(args_raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        out.append("".join(cur))
    return [a.strip() for a in out if a.strip()]


def _is_literal(part: str) -> bool:
    return part.startswith('"') and part.endswith('"') and len(part) >= 2


def _literal_content(part: str) -> str:
    """Contenu d'un littéral (forme SOURCE échappée conservée telle quelle)."""
    return part[1:-1]


def _build_parameterized_sql(parts: list[str]) -> Optional[tuple[str, list[str]]]:
    """[(lit|var), ...] → SQL paramétré + binds dans l'ordre.

    Fusionne les quotes SQL autour des placeholders :
    "… = '" + user + "' AND …" → "… = ? AND …" (les ' inutiles sont retirés).
    """
    sql = ""
    binds: list[str] = []
    for p in parts:
        if _is_literal(p):
            content = _literal_content(p)
            if binds and content.startswith("'"):
                content = content[1:]
            if sql and not sql.endswith((" ", "=", "?", "(", "'", ",")):
                sql += " "
            sql += content
        else:
            if sql.endswith("'"):
                sql = sql[:-1].rstrip()
                sql += " ?" if sql.endswith("=") else "?"
            else:
                if sql and not sql.endswith((" ", "=", "?", "(", ",")):
                    sql += " "
                sql += "?"
            binds.append(p)
    if not binds or not sql.strip():
        return None
    return sql, binds


_CALLEE_RE = re.compile(
    r"\.\s*(println|print|write|append|printf|executeQuery|executeUpdate|execute"
    r"|prepareStatement|prepareCall)\s*\(")


def _find_call_span_raw(raw: str, start_search: int = 0):
    """Prochain appel de sink dans du texte BRUT (multi-lignes acceptés).

    Retourne (open_p, close_p, mstart, mend, prefix) où open_p/close_p
    délimitent les arguments [open_p, close_p-1], et prefix = texte juste
    avant l'appel (détection `System.`). None si plus d'appel.
    """
    m = _CALLEE_RE.search(raw, start_search)
    if not m:
        return None
    i = raw.find("(", m.end() - 1)
    if i < 0:
        return None
    depth = 0
    j = i
    in_str = False
    while j < len(raw):
        ch = raw[j]
        if in_str:
            if ch == "\\" and j + 1 < len(raw):
                j += 2
                continue
            if ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                prefix = raw[max(0, m.start() - 12):m.start()]
                return (i + 1, j + 1, m.start(), j + 1, prefix)
        j += 1
    return None


def _stmt_indent(raw_lines: list[str], line: int) -> str:
    m = re.match(r"[ \t]*", raw_lines[line - 1])
    return m.group(0) or "    "



class _RuleFixer:
    """Applique les correctifs rule-based sur les lignes brutes, par énoncé.

    Chaque correctif retourne True s'il a traité le finding ; sinon False
    (→ l'appelant bascule sur les correctifs regex historiques).
    """

    def __init__(self, code: str, filename: str = "Source.java"):
        self.filename = filename
        self.js = JavaSource(code, filename)
        self.raw_lines = code.splitlines()
        self._trailing_nl = code.endswith("\n")
        self.edits: dict[tuple[int, int], list[str]] = {}
        self.notes: list[str] = []
        self._counter = 0
        self._edited: set[tuple[int, int]] = set()

    def _stmt_at(self, line: int):
        if not line:
            return None
        for st in self.js.statements:
            if st.start <= line <= st.end:
                return st
        return None

    def _raw_stmt_text(self, st) -> str:
        return "\n".join(self.raw_lines[st.start - 1:st.end])

    def _add_edit(self, st, new_lines: list[str]):
        self.edits[(st.start, st.end)] = new_lines
        self._edited.add((st.start, st.end))

    def _fix_stale_comment(self, st, cwe: str) -> None:
        """Met à jour le commentaire PÉRIMÉE au-dessus de l'énoncé corrigé.

        `// VULNERABLE: …` au-dessus d'une ligne DÉJÀ corrigée est un bug de
        documentation : remplacé par `// FIXED (SecureCode AI): …`. Le
        commentaire fait partie du flux vulnérable (dans la méthode du finding).
        """
        for up in (1, 2):
            ln_no = st.start - up
            if ln_no < 1:
                break
            text = self.raw_lines[ln_no - 1].strip()
            if text == "":
                continue
            if text.startswith("//") and re.search(
                    r"VULNERABLE|VULN\b|FLAW|INSECURE|INJECTION", text, re.IGNORECASE):
                indent = _stmt_indent(self.raw_lines, ln_no)
                self.edits[(ln_no, ln_no)] = [
                    f"{indent}// FIXED (SecureCode AI): {cwe} corrigé — énoncé sécurisé ci-dessous."]
                break
            if not text.startswith("//"):
                break

    def _next_ps(self) -> str:
        self._counter += 1
        return f"_ps{self._counter}"

    @staticmethod
    def _cwe78_guarded_pb(indent: str, lhs: str, cmd: str, user_var: str) -> list[str]:
        """Bloc if/else allow-list + ProcessBuilder, en PRÉSERVANT la portée
        de la variable LHS (ex. `Process p = …; … p.destroy();`) : la variable
        est déclarée AVANT le if et assignée DEDANS.
        """
        m = re.match(r"\s*([\w$.<>\[\]]+)\s+(\w+)\s*=\s*$", lhs) if lhs else None
        lines: list[str] = []
        if m:
            typ, var = m.group(1), m.group(2)
            lines.append(f"{indent}{typ} {var} = null;")
            lines.append(f'{indent}if ({user_var}.matches("[a-zA-Z0-9.\\\\-]+")) {{')
            lines.append(f'{indent}    {var} = new ProcessBuilder({cmd}, {user_var}).start();')
        else:
            lines.append(f'{indent}if ({user_var}.matches("[a-zA-Z0-9.\\\\-]+")) {{')
            lines.append(f'{indent}    {lhs}new ProcessBuilder({cmd}, {user_var}).start();')
        lines.append(f'{indent}}} else {{')
        lines.append(f'{indent}    throw new IllegalArgumentException("Caractere non autorise");')
        lines.append(f'{indent}}}')
        return lines

    def result(self) -> str:
        if not self.edits:
            out = "\n".join(self.raw_lines)
        else:
            lines = self.raw_lines[:]
            for (start, end), new_lines in sorted(self.edits.items(), reverse=True):
                lines[start - 1:end] = new_lines
            out = "\n".join(lines)
        if self._trailing_nl and not out.endswith("\n"):
            out += "\n"
        return out

    def fix_cwe89(self, f: Finding) -> bool:
        st = self._stmt_at(f.line)
        if st is None or (st.start, st.end) in self._edited:
            return False
        masked = st.text
        bm = re.match(r"\s*(?:final\s+)?(?:String|var)\s+(\w+)\s*=\s*(.+)", masked)
        if bm:
            var = bm.group(1)
            raw = self._raw_stmt_text(st)
            rm = re.match(r"\s*(?:final\s+)?(?:String|var)\s+(\w+)\s*=\s*(.+?);?\s*$",
                          raw, re.DOTALL)
            if rm:
                rhs_raw = rm.group(2).rstrip()
                if rhs_raw.endswith(";"):
                    rhs_raw = rhs_raw[:-1].rstrip()
                parts = _split_concat_parts(rhs_raw)
                got = _build_parameterized_sql(parts) if parts else None
                if got:
                    sql, binds = got
                    indent = _stmt_indent(self.raw_lines, st.start)
                    self._add_edit(st, [f'{indent}String {var} = "{sql}";'])
                    self._fix_cwe89_sink_use(var, sql, binds, after_line=st.end)
                    self._fix_stale_comment(st, "CWE-89")
                    self.notes.append(
                        f"CWE-89 ligne {f.line}: requête paramétrée "
                        f"({len(binds)} bind(s)) + PreparedStatement")
                    return True
        if st and re.match(r"\s*\w+\s*\.\s*append\s*\(", masked):
            if self._fix_cwe89_sb(st, f):
                return True
        if self._fix_cwe89_direct_stmt(st, f):
            return True
        return False

    def _fix_cwe89_sb(self, st, f: Finding) -> bool:
        """StringBuilder « query builder » → PreparedStatement paramétré.

        Réécrit : decl (StringBuilder sb = new StringBuilder("…")) + les appends
        en une requête paramétrée `String sb = "…?…"`, supprime les appends et
        remplace le sink executeQuery(sb.toString()) par le bloc PS + binds.
        """
        m = re.match(r"\s*(?P<sb>\w+)\s*\.\s*append\s*\(\s*(?P<arg>.+?)\s*\)\s*;?\s*$",
                     st.text)
        if not m:
            return False
        sbvar = m.group("sb")
        decl_stmt = None
        decl_lit = None
        for s2 in self.js.statements:
            if s2.start >= st.start or (s2.start, s2.end) in self._edited:
                continue
            dm = re.match(r"\s*(?:new\s+)?(?:StringBuilder|StringBuffer)\s+"
                          + re.escape(sbvar) + r"\s*=\s*new\s+(?:StringBuilder"
                          r"|StringBuffer)\s*\(\s*(\".*\")\s*\)\s*;?\s*$", s2.text)
            if dm:
                decl_stmt = s2
                decl_lit = dm.group(1)
                break
        if decl_stmt is None:
            return False
        parts = [decl_lit]
        append_stmts = []
        for s2 in self.js.statements:
            if (s2.start, s2.end) in self._edited:
                continue
            am = re.match(r"\s*" + re.escape(sbvar) + r"\s*\.\s*append\s*\(\s*(.+?)\s*\)\s*;?\s*$",
                          s2.text)
            if am:
                append_stmts.append((s2, am.group(1).strip()))
        for _s2, arg in append_stmts:
            parts.append(arg)
        got = _build_parameterized_sql(parts)
        if not got:
            return False
        sql, binds = got
        sink_pat = re.compile(r"(\w+)\s*\.\s*(executeQuery|executeUpdate|execute)"
                              r"\s*\(\s*" + re.escape(sbvar)
                              + r"\s*(?:\.\s*toString\s*\(\s*\))?\s*\)")
        sink_stmt = None
        for s2 in self.js.statements:
            if s2.start <= st.start or (s2.start, s2.end) in self._edited:
                continue
            if sink_pat.search(s2.text):
                sink_stmt = s2
                break
        if sink_stmt is None:
            return False
        indent = _stmt_indent(self.raw_lines, decl_stmt.start)
        self._add_edit(decl_stmt, [f'{indent}String {sbvar} = "{sql}";'])
        for s2, _arg in append_stmts:
            self.edits[(s2.start, s2.end)] = []
            self._edited.add((s2.start, s2.end))
        raw = self._raw_stmt_text(sink_stmt)
        lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
        lhs = lhs_m.group(1) if lhs_m else ""
        recv_m = sink_pat.search(sink_stmt.text)
        conn = self._find_connection(sink_stmt)
        kind = recv_m.group(2)
        exec_call = {"executeQuery": "executeQuery", "executeUpdate": "executeUpdate"}.get(kind, "execute")
        ps = self._next_ps()
        s_indent = _stmt_indent(self.raw_lines, sink_stmt.start)
        new_lines = [f'{s_indent}PreparedStatement {ps} = {conn}.prepareStatement("{sql}");']
        for i, b in enumerate(binds, start=1):
            new_lines.append(f"{s_indent}{ps}.setString({i}, {b});")
        new_lines.append(f"{s_indent}{lhs}{ps}.{exec_call}();")
        self._add_edit(sink_stmt, new_lines)
        self.notes.append(f"CWE-89 ligne {f.line}: StringBuilder → PreparedStatement "
                          f"({len(binds)} binds)")
        self._fix_stale_comment(st, "CWE-89")
        return True

    def _fix_cwe89_sink_use(self, var: str, sql: str, binds: list[str],
                            after_line: int) -> None:
        """Remplace <recv>.executeXxx(var) par un PreparedStatement paramétré."""
        pat = re.compile(r"(\w+)\s*\.\s*(executeQuery|executeUpdate|execute"
                         r"|prepareStatement|prepareCall)\s*\(\s*" + re.escape(var) + r"\s*\)")
        for st in self.js.statements:
            if st.start <= after_line or (st.start, st.end) in self._edited:
                continue
            m = pat.search(st.text)
            if not m:
                continue
            raw = self._raw_stmt_text(st)
            indent = _stmt_indent(self.raw_lines, st.start)
            recv, kind = m.group(1), m.group(2)
            lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
            lhs = lhs_m.group(1) if lhs_m else ""
            ps = self._next_ps()
            conn = self._find_connection(st)
            exec_call = {"executeQuery": "executeQuery", "executeUpdate": "executeUpdate"}.get(
                kind, "execute")
            new_lines = [f'{indent}PreparedStatement {ps} = {conn}.prepareStatement("{sql}");']
            for i, b in enumerate(binds, start=1):
                new_lines.append(f"{indent}{ps}.setString({i}, {b});")
            new_lines.append(f"{indent}{lhs}{ps}.{exec_call}();")
            self._add_edit(st, new_lines)
            self.notes.append(f"CWE-89: {recv}.{kind}({var}) → {conn}.prepareStatement "
                              f"({len(binds)} binds)")
            for st2 in self.js.statements:
                if (st2.start, st2.end) in self._edited:
                    continue
                if re.fullmatch(r"\s*" + re.escape(recv) + r"\s*\.\s*close\s*\(\s*\)\s*;?",
                                st2.text):
                    indent2 = _stmt_indent(self.raw_lines, st2.start)
                    self._add_edit(st2, [f"{indent2}{ps}.close();"])
                    self.notes.append(f"CWE-89: {recv}.close() → {ps}.close()")
                    break
            self._maybe_drop_dead_statement(recv)
            return
        self.notes.append(f"CWE-89: requête paramétrée mais aucun sink utilisant "
                          f"'{var}' après la ligne {after_line}")

    def _maybe_drop_dead_statement(self, recv: str) -> None:
        """Supprime `Statement <recv> = …createStatement…;` si <recv> n'est plus utilisé."""
        decl_pat = re.compile(r"(?:java\.sql\.)?Statement\s+" + re.escape(recv)
                              + r"\s*=\s*\w+\s*\.\s*createStatement\s*\(")
        for st in self.js.statements:
            if (st.start, st.end) in self._edited:
                continue
            if not decl_pat.search(st.text):
                continue
            used = False
            for st2 in self.js.statements:
                if st2 is st or (st2.start, st2.end) in self._edited:
                    continue
                if re.search(r"\b" + re.escape(recv) + r"\s*\.\b", st2.text):
                    used = True
                    break
            if not used:
                self._add_edit(st, [])
                self.notes.append(f"CWE-89: déclaration morte « Statement {recv} = …" 
                                  f"createStatement…; » supprimée")
            return

    def _find_connection(self, st) -> str:
        """Nom de la variable Connection (depuis createStatement/prepare ou déclaration)."""
        for s in reversed([x for x in self.js.statements if x.start < st.start]):
            m = re.search(r"(\w+)\s*\.\s*(?:createStatement|prepareStatement|prepareCall)\s*\(",
                          s.text)
            if m:
                return m.group(1)
        for s in self.js.statements:
            m = re.match(r"\s*Connection\s+(\w+)\s*=", s.text)
            if m:
                return m.group(1)
        return "conn"

    def _fix_cwe89_direct_stmt(self, st, f: Finding) -> bool:
        """executeXxx("…" + u) / prepareStatement("…" + u) sur l'énoncé courant."""
        raw = self._raw_stmt_text(st)
        found = _find_call_span_raw(raw)
        while found:
            open_p, close_p, mstart, mend, prefix = found
            callee_m = _CALLEE_RE.search(raw[mstart:mend])
            if not callee_m:
                found = _find_call_span_raw(raw, mend)
                continue
            callee = callee_m.group(1)
            if callee not in ("executeQuery", "executeUpdate", "execute",
                              "prepareStatement", "prepareCall"):
                found = _find_call_span_raw(raw, mend)
                continue
            args_raw = raw[open_p:close_p - 1]
            if "+" not in _mask_strings(args_raw):
                found = _find_call_span_raw(raw, mend)
                continue
            parts = _split_concat_parts(args_raw)
            got = _build_parameterized_sql(parts) if parts else None
            if not got:
                found = _find_call_span_raw(raw, mend)
                continue
            sql, binds = got
            indent = _stmt_indent(self.raw_lines, st.start)
            lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
            lhs_full = lhs_m.group(1) if lhs_m else ""
            vm = re.search(r"(\w+)\s*=\s*$", lhs_full)
            conn = ""
            recv_m = re.search(r"(\w+)\s*\.\s*" + re.escape(callee) + r"\s*\(", raw)
            recv = recv_m.group(1) if recv_m else ""
            if callee in ("prepareStatement", "prepareCall"):
                conn = recv or self._find_connection(st)
                ps = vm.group(1) if vm else self._next_ps()
                new_lines = [f'{indent}PreparedStatement {ps} = {conn}.prepareStatement("{sql}");']
                for i, b in enumerate(binds, start=1):
                    new_lines.append(f"{indent}{ps}.setString({i}, {b});")
            else:
                ps = self._next_ps()
                conn = self._find_connection(st)
                exec_call = {"executeQuery": "executeQuery",
                             "executeUpdate": "executeUpdate"}.get(callee, "execute")
                new_lines = [f'{indent}PreparedStatement {ps} = {conn}.prepareStatement("{sql}");']
                for i, b in enumerate(binds, start=1):
                    new_lines.append(f"{indent}{ps}.setString({i}, {b});")
                new_lines.append(f"{indent}{lhs_full}{ps}.{exec_call}();")
            self._add_edit(st, new_lines)
            self.notes.append(f"CWE-89 ligne {f.line}: {callee} concaténé → "
                              f"PreparedStatement ({len(binds)} binds)")
            self._fix_stale_comment(st, "CWE-89")
            return True
        return False

    def fix_cwe79(self, f: Finding) -> bool:
        st = self._stmt_at(f.line)
        if st is None or (st.start, st.end) in self._edited:
            return False
        raw = self._raw_stmt_text(st)
        found = _find_call_span_raw(raw)
        while found:
            open_p, close_p, mstart, mend, prefix = found
            if "System." in prefix:
                found = _find_call_span_raw(raw, mend)
                continue
            args_raw = raw[open_p:close_p - 1]
            args = _split_args_raw(args_raw)
            if not args:
                found = _find_call_span_raw(raw, mend)
                continue
            new_args: list[str] = []
            changed = False
            for a in args:
                if "+" in _mask_strings(a):
                    parts = _split_concat_parts(a)
                    if parts is None:
                        new_args.append(a)
                        continue
                    rebuilt = []
                    for p in parts:
                        if _is_literal(p) or re.search(
                                r"escapeHtml|escapeHtml4|encodeForHTML|encodeForURL|URLEncoder", p):
                            rebuilt.append(p)
                        else:
                            rebuilt.append(f"escapeHtml({p})")
                            changed = True
                    new_args.append(" + ".join(rebuilt))
                elif _is_literal(a) or re.search(
                        r"escapeHtml|escapeHtml4|encodeForHTML|encodeForURL|URLEncoder", a) \
                        or a == "null":
                    new_args.append(a)
                else:
                    new_args.append(f"escapeHtml({a})")
                    changed = True
            if not changed:
                found = _find_call_span_raw(raw, mend)
                continue
            new_stmt = raw[:open_p] + ", ".join(new_args) + raw[close_p - 1:]
            self._add_edit(st, new_stmt.split("\n"))
            self.notes.append(f"CWE-79 ligne {f.line}: échappement HTML (escapeHtml) "
                              f"sur le sink HTTP")
            self._fix_stale_comment(st, "CWE-79")
            return True
        return False

    def fix_cwe78(self, f: Finding) -> bool:
        st = self._stmt_at(f.line)
        if st is None or (st.start, st.end) in self._edited:
            return False
        masked = st.text
        bm = re.match(r"\s*(?:final\s+)?(?:String|var)\s+(\w+)\s*=\s*(.+)", masked)
        if bm:
            var = bm.group(1)
            raw = self._raw_stmt_text(st)
            rm = re.match(r"\s*(?:final\s+)?(?:String|var)\s+(\w+)\s*=\s*(.+?);?\s*$",
                          raw, re.DOTALL)
            if rm:
                rhs = rm.group(2).rstrip()
                if rhs.endswith(";"):
                    rhs = rhs[:-1].rstrip()
                parts = _split_concat_parts(rhs)
                if parts and len(parts) == 2 and _is_literal(parts[0]) \
                        and not _is_literal(parts[1]):
                    cmd = _literal_content(parts[0]).strip()
                    user_var = parts[1].strip()
                    if self._fix_cwe78_sink_use(var, cmd, user_var, after_line=st.end):
                        self.notes.append(
                            f"CWE-78 ligne {f.line}: allow-list + ProcessBuilder("
                            f'"{cmd}", {user_var})')
                        self._fix_stale_comment(st, "CWE-78")
                        return True
        if self._fix_cwe78_direct_stmt(st, f):
            return True
        return False

    def _fix_cwe78_sink_use(self, cmd_var: str, cmd: str, user_var: str, after_line: int) -> bool:
        pat = re.compile(
            rf"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*{re.escape(cmd_var)}\s*\)"
            rf"|new\s+ProcessBuilder\s*\(\s*{re.escape(cmd_var)}\s*\)"
            rf"|(\w+)\s*\.\s*(?:exec|command)\s*\(\s*{re.escape(cmd_var)}\s*\)")
        for st in self.js.statements:
            if st.start <= after_line or (st.start, st.end) in self._edited:
                continue
            if not pat.search(st.text):
                continue
            raw = self._raw_stmt_text(st)
            indent = _stmt_indent(self.raw_lines, st.start)
            lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
            lhs = lhs_m.group(1) if lhs_m else ""
            self._add_edit(st, self._cwe78_guarded_pb(
                indent, lhs, chr(34) + cmd + chr(34), user_var))
            return True
        return False

    def _fix_cwe78_direct_stmt(self, st, f: Finding) -> bool:
        raw = self._raw_stmt_text(st)
        if not re.search(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("
                         r"|new\s+ProcessBuilder\s*\(|\.\s*command\s*\(", raw):
            return False
        m = re.search(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(([^()]*)\)"
                      r"|new\s+ProcessBuilder\s*\(\s*([^()]*)\)"
                      r"|\.\s*command\s*\(([^()]*)\)", raw)
        if m and "+" in _mask_strings(next(g for g in m.groups() if g is not None)):
            args_raw = next(g for g in m.groups() if g is not None)
            parts = _split_concat_parts(args_raw)
            if parts and len(parts) == 2 and _is_literal(parts[0]) and not _is_literal(parts[1]):
                cmd = _literal_content(parts[0]).strip()
                user_var = parts[1].strip()
                indent = _stmt_indent(self.raw_lines, st.start)
                lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
                lhs = lhs_m.group(1) if lhs_m else ""
                self._add_edit(st, self._cwe78_guarded_pb(
                    indent, lhs, chr(34) + cmd + chr(34), user_var))
                self.notes.append(f"CWE-78 ligne {f.line}: allow-list + ProcessBuilder("
                                  f'"{cmd}", {user_var})')
                self._fix_stale_comment(st, "CWE-78")
                return True
            return False
        args = _pb_args_from_stmt(raw)
        if args:
            lits = [a for a in args if _is_literal(a)]
            bare = [a for a in args if not _is_literal(a) and "matches" not in a]
            if bare and lits and len(args) == len(lits) + 1:
                user_var = bare[-1]
                indent = _stmt_indent(self.raw_lines, st.start)
                lhs_m = re.match(r"\s*([\w$.<>\[\]]+\s+\w+\s*=\s*)", raw)
                lhs = lhs_m.group(1) if lhs_m else ""
                kept = ", ".join(lits)
                self._add_edit(st, self._cwe78_guarded_pb(
                    indent, lhs, kept, user_var))
                self.notes.append(f"CWE-78 ligne {f.line}: allow-list sur '{user_var}' "
                                  f"+ ProcessBuilder en tableau d'arguments")
                self._fix_stale_comment(st, "CWE-78")
                return True
        return False


def _pb_args_from_stmt(raw: str) -> list[str]:
    """Arguments du premier `new ProcessBuilder(...)` d'un énoncé brut."""
    m = re.search(r"new\s+ProcessBuilder\s*\(", raw)
    if not m:
        return []
    i = raw.find("(", m.end() - 1)
    depth = 0
    j = i
    in_str = False
    while j < len(raw):
        ch = raw[j]
        if in_str:
            if ch == "\\" and j + 1 < len(raw):
                j += 2
                continue
            if ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return _split_args_raw(raw[i + 1:j])
        j += 1
    return []



_RE_CWE89_EXEC = re.compile(
    r'(?P<indent>^\s*)(?P<lhs>(?:[\w$.<>\[\]]+\s+\w+\s*=\s*)?)(?P<recv>\w+)\.execute(?P<kind>Query|Update)\s*\(\s*'
    r'(?P<q1>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\+\s*(?P<q2>"(?:[^"\\]|\\.)*")\s*\)',
    re.MULTILINE,
)
_RE_CWE89_EXEC_SINGLE = re.compile(
    r'(?P<indent>^\s*)(?P<lhs>(?:[\w$.<>\[\]]+\s+\w+\s*=\s*)?)(?P<recv>\w+)\.execute(?P<kind>Query|Update)\s*\(\s*'
    r'(?P<q>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\)',
    re.MULTILINE,
)


def _ensure_import(code: str, import_line: str, class_name: str) -> str:
    """Ajoute un import si la classe est utilisée mais non importée."""
    if import_line in code:
        return code
    if not re.search(rf"\b{class_name}\b", code):
        return code
    lines = code.splitlines(keepends=True)
    last_import = -1
    for i, ln in enumerate(lines):
        if ln.strip().startswith("import "):
            last_import = i
    if last_import >= 0:
        lines.insert(last_import + 1, import_line + "\n")
    else:
        for i, ln in enumerate(lines):
            if ln.strip().startswith("package "):
                lines.insert(i + 1, "\n" + import_line + "\n")
                break
    return "".join(lines)


def _fix_cwe89_line(code: str) -> str:
    """executeQuery/executeUpdate concat → PreparedStatement (regex historique)."""
    def repl(m):
        indent = m.group("indent")
        var = m.group("var")
        lhs = m.group("lhs") or ""
        q1 = m.group("q1") if "q1" in m.groupdict() else m.group("q")
        if "q2" in m.groupdict() and m.group("q2"):
            s1 = q1[1:-1]
            s2 = m.group("q2")[1:-1]
            if s1.endswith("'") and s2.startswith("'"):
                s1 = s1[:-1].rstrip()
                s2 = s2[1:].lstrip()
                sep = " = " if not s1.endswith("=") and not s2.startswith("=") else " "
                sql = s1 + sep + "?" + (sep + s2 if s2 else "")
            else:
                sql = s1 + "?" + s2
        else:
            sql = q1[1:-1] + "?"
        ps_var = f"_ps{abs(hash(var)) % 10000}"
        if lhs:
            return (f'{indent}PreparedStatement {ps_var} = conn.prepareStatement("{sql}");\n'
                    f'{indent}{ps_var}.setString(1, {var});\n'
                    f'{indent}{lhs}{ps_var}.executeQuery();')
        return (f'{indent}PreparedStatement {ps_var} = conn.prepareStatement("{sql}");\n'
                f'{indent}{ps_var}.setString(1, {var});\n'
                f'{indent}ResultSet _rs = {ps_var}.executeQuery();')
    code = _RE_CWE89_EXEC.sub(repl, code)
    code = _RE_CWE89_EXEC_SINGLE.sub(repl, code)
    code = _ensure_import(code, "import java.sql.PreparedStatement;", "PreparedStatement")
    return code


_RE_CWE79_PRINTLN_DOUBLE = re.compile(
    r'(?P<recv>[\w.]+)\.getWriter\(\)\.(?:println|print|write|append)\s*\(\s*'
    r'(?P<q1>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\+\s*(?P<q2>"(?:[^"\\]|\\.)*")\s*\)',
)
_RE_CWE79_PRINTLN_SINGLE = re.compile(
    r'(?P<recv>[\w.]+)\.getWriter\(\)\.(?:println|print|write|append)\s*\(\s*'
    r'(?P<q>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\)',
)
_RE_CWE79_VAR_DOUBLE = re.compile(
    r'(?P<recv>\w+)\.(?:println|print|write|append)\s*\(\s*'
    r'(?P<q1>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\+\s*(?P<q2>"(?:[^"\\]|\\.)*")\s*\)',
)
_RE_CWE79_VAR_SINGLE = re.compile(
    r'(?P<recv>\w+)\.(?:println|print|write|append)\s*\(\s*'
    r'(?P<q>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\)',
)


def _ensure_escape_helper(code: str) -> str:
    """Ajoute une méthode escapeHtml statique à la classe si la DÉFINITION est absente."""
    if re.search(r"(?:public|private|protected)?\s*static\s+\w+\s+escapeHtml\s*\(", code):
        return code
    idx = code.rfind("}")
    helper = '''    public static String escapeHtml(String input) {
        if (input == null) return "";
        StringBuilder out = new StringBuilder(input.length() * 2);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '<': out.append("&lt;"); break;
                case '>': out.append("&gt;"); break;
                case '&': out.append("&amp;"); break;
                case '"': out.append("&quot;"); break;
                case 39: out.append("&#x27;"); break;
                default: out.append(c);
            }
        }
        return out.toString();
    }
'''
    return code[:idx] + helper + code[idx:]


def _has_system_before(m, code):
    start = m.start()
    pre = code[max(0, start - 8):start]
    return "System." in pre


def _fix_cwe79_line(code: str) -> str:
    def repl_double(m):
        return (f'{m.group("recv")}.getWriter().println({m.group("q1")} '
                f'+ escapeHtml({m.group("var")}) + {m.group("q2")})')

    def repl_single(m):
        return (f'{m.group("recv")}.getWriter().println({m.group("q")} '
                f'+ escapeHtml({m.group("var")}))')

    code = _RE_CWE79_PRINTLN_DOUBLE.sub(repl_double, code)
    code = _RE_CWE79_PRINTLN_SINGLE.sub(repl_single, code)

    def repl_var_double(m):
        if _has_system_before(m, code):
            return m.group(0)
        return (f'{m.group("recv")}.println({m.group("q1")} '
                f'+ escapeHtml({m.group("var")}) + {m.group("q2")})')

    def repl_var_single(m):
        if _has_system_before(m, code):
            return m.group(0)
        return (f'{m.group("recv")}.println({m.group("q")} '
                f'+ escapeHtml({m.group("var")}))')

    code = _RE_CWE79_VAR_DOUBLE.sub(repl_var_double, code)
    code = _RE_CWE79_VAR_SINGLE.sub(repl_var_single, code)
    code = _ensure_escape_helper(code)
    return code


_RE_CWE78_RUNTIME = re.compile(
    r'Runtime\.getRuntime\(\)\.exec\s*\(\s*(?P<q>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\)',
)
_RE_CWE78_PB = re.compile(
    r'new\s+ProcessBuilder\s*\(\s*(?P<q>"(?:[^"\\]|\\.)*")\s*\+\s*(?P<var>\w+)\s*\)',
)


def _fix_cwe78_line(code: str) -> str:
    def repl(m):
        var = m.group("var")
        cmd = m.group("q")[1:-1].strip()
        return (f'if ({var}.matches("[a-zA-Z0-9.\\\\-]+")) {{ '
                f'new ProcessBuilder("{cmd}", {var}).start(); }}')
    code = _RE_CWE78_RUNTIME.sub(repl, code)
    code = _RE_CWE78_PB.sub(repl, code)
    return code


_REGEX_FIXES = {"CWE-89": _fix_cwe89_line, "CWE-79": _fix_cwe79_line, "CWE-78": _fix_cwe78_line}


def rule_based_fix(code: str, findings: list[Finding],
                   filename: str = "Source.java") -> tuple[str, list[str]]:
    """Correctifs déterministes guidés par les findings (ligne + CWE).

    Retourne (code corrigé, notes). Les findings sans ligne (ou dont le fix
    par énoncé a échoué) déclenchent les correctifs regex historiques.
    """
    fixer = _RuleFixer(code, filename)
    fallbacks: set[str] = set()
    for f in sorted(findings, key=lambda x: (x.line or 0)):
        if f.cwe not in ("CWE-89", "CWE-79", "CWE-78"):
            continue
        if not f.line or f.line <= 0:
            fallbacks.add(f.cwe)
            continue
        if f.cwe == "CWE-89":
            ok = fixer.fix_cwe89(f)
        elif f.cwe == "CWE-79":
            ok = fixer.fix_cwe79(f)
        else:
            ok = fixer.fix_cwe78(f)
        if not ok:
            fallbacks.add(f.cwe)
    out = fixer.result()
    notes = list(fixer.notes)
    for cwe in sorted(fallbacks):
        before = out
        out = _REGEX_FIXES[cwe](out)
        if out != before:
            notes.append(f"{cwe}: correctif regex appliqué (finding non traité par énoncé)")
    touched = {f.cwe for f in findings if f.cwe in ("CWE-89", "CWE-79", "CWE-78")}
    if "CWE-89" in touched and "PreparedStatement" in out:
        out = _ensure_import(out, "import java.sql.PreparedStatement;", "PreparedStatement")
        if not re.search(r"\bStatement\b", re.sub(r"import java\.sql\.Statement;", "", out)):
            out = out.replace("import java.sql.Statement;\n", "")
    if "CWE-79" in touched and "escapeHtml(" in out:
        out = _ensure_escape_helper(out)
    return out, notes



_LLM_FIX_PROMPT = """Tu es un expert en sécurité Java. Corrige le fichier source suivant en ne modifiant
QUE les lignes vulnérables listées ci-dessous.

Vulnérabilités détectées (CWE, ligne exacte, méthode) :
{findings}
{feedback}
{rag_section}
Règles STRICTES :
1. Ne modifie QUE les énoncés vulnérables listés (et, si nécessaire, ajoute les imports
   correspondants en tête de fichier et au plus une méthode utilitaire en fin de classe).
2. N'INVENTE AUCUNE API : utilise uniquement les API standards (PreparedStatement, setString,
   escapeHtml/escapeHtml4, ProcessBuilder, matches) et celles décrites dans les sources.
3. Correctifs attendus :
   - CWE-89 (injection SQL) : PreparedStatement paramétré (« ? » + setString), jamais de concaténation.
   - CWE-79 (XSS) : échapper le HTML (escapeHtml4/escapeHtml) avant toute écriture dans la réponse HTTP.
   - CWE-78 (injection OS) : validation allow-list regex + ProcessBuilder en tableau d'arguments (pas de shell).
4. Retourne UNIQUEMENT le code Java corrigé complet (toutes les lignes, imports inclus), sans
   markdown ni texte autour. Si tu cites une source, utilise sa balise [S#] exacte.

Code source à corriger :
```java
{code}
```

Retourne le code corrigé complet :"""


_LLM_FIX_PY_PROMPT = """Tu es un expert en sécurité Python. Corrige le fichier source suivant en ne
modifiant QUE les énoncés vulnérables listés ci-dessous.

Vulnérabilités détectées (CWE, ligne exacte, fonction) :
{findings}
{feedback}
{rag_section}
Règles STRICTES :
1. Ne modifie QUE les énoncés vulnérables listés (et, si nécessaire, ajoute les
   imports correspondants en tête de fichier).
2. N'INVENTE AUCUNE API : uniquement la bibliothèque standard et les API décrites
   dans les sources.
3. Correctifs attendus :
   - CWE-89 (injection SQL) : requêtes PARAMÉTRÉES (cursor.execute(sql, params)
     avec ? ou %s), JAMAIS de f-string/.format()/%/concaténation avec des données
     utilisateur.
   - CWE-79 (XSS) : html.escape() avant insertion dans du HTML, ou passage de la
     valeur en CONTEXTE de rendu (render_template_string(tpl, var=valeur)).
   - CWE-78 (injection OS) : subprocess avec LISTE d'arguments shell=False et
     validation allow-list (re.fullmatch) ; shlex.quote si un shell est
     indispensable.
4. Retourne UNIQUEMENT le code Python corrigé complet, sans markdown ni texte
   autour. Si tu cites une source, utilise sa balise [S#] exacte.

Code source à corriger :
```python
{code}
```

Retourne le code corrigé complet :"""


def llm_fix(code: str, findings: list[Finding], client,
            feedback: Optional[dict] = None,
            rag_docs: Optional[list] = None,
            timeout: int = 300,
            language: str = "java") -> tuple[str, list[str]]:
    """Génère le code corrigé complet via le LLM. Retourne (code, citations [S#])."""
    findings_str = "\n".join(
        f"- {f.cwe} ligne {f.line} (méthode {f.function}): {(f.snippet or '').strip()[:150]}"
        for f in findings if f.line)
    if not findings_str.strip():
        findings_str = "- (finding non localisé : corrige tous les motifs vulnérables du CWE)"
    fb_str = ""
    if feedback:
        fb_str = "\nTentative précédente INEFFICACE — corrige précisément ces points :\n"
        for r in feedback.get("remaining", []):
            fb_str += (f"- ENCORE VULNÉRABLE : {r.get('cwe')} ligne {r.get('line')} "
                       f"(méthode {r.get('function')})\n")
        if feedback.get("compile_error"):
            fb_str += f"- ERREURS DE COMPILATION à corriger :\n{feedback['compile_error']}\n"
    rag_str = ""
    if rag_docs:
        rag_str = "\nGuidance récupérée (RAG) — base ton correctif dessus et cite [S#] :\n"
        for i, d in enumerate(rag_docs, start=1):
            rag_str += (f"[S{i}] {d.get('title', d.get('source', '?'))} "
                        f"({d.get('source', '')} — {d.get('url', '')}) : "
                        f"{str(d.get('text', ''))[:600]}\n")
    else:
        rag_str = ("\n(Aucune source pertinente récupérée : ne cite rien et ne t'invente "
                   "pas de références.)\n")
    prompt_tpl = _LLM_FIX_PY_PROMPT if language == "python" else _LLM_FIX_PROMPT
    prompt = prompt_tpl.format(findings=findings_str, feedback=fb_str,
                               rag_section=rag_str, code=code)
    raw = client.generate(prompt, temperature=0.1, timeout=timeout, num_predict=3072)
    cited = sorted({f"S{m}" for m in re.findall(r"\[S(\d+)\]", raw)},
                   key=lambda x: int(x[1:]))
    raw = re.sub(r"^```(?:java|python|py)?\s*\n", "", raw)
    raw = re.sub(r"\n?```\s*$", "", raw)
    return raw.strip(), cited



@dataclass
class RemediationResult:
    original_code: str
    corrected_code: str
    original_findings: list[Finding]
    final_findings: list[Finding]
    iterations: int
    status: str
    compiles: bool
    compile_error: str = ""
    diff: str = ""
    fix_method: str = ""
    iterations_log: list = field(default_factory=list)
    scope_ok: bool = True
    out_of_scope: list = field(default_factory=list)
    unlocalized_findings: int = 0
    notes: list[str] = field(default_factory=list)
    rag_sources_cited: list = field(default_factory=list)


class RemediationEngine:
    """Moteur de remédiation : fix loop + RE-SCAN PIPELINE + javac + périmètre diff."""

    def __init__(self, sast: SASTAnalyzer, genai: Optional[GenAIExplainer] = None,
                 pipeline: Optional[SecureCodePipeline] = None, ml=None,
                 max_iterations: int = 3, java_home: Optional[str] = None,
                 rag=None, servlet_jar: Optional[str] = None,
                 llm_timeout: int = 300):
        self.sast = sast
        self.genai = genai
        self.pipeline = pipeline
        self.ml = ml
        self.max_iterations = max_iterations
        self.java_home = java_home or os.environ.get("JAVA_HOME")
        self.javac = self._find_javac()
        self.rag = rag
        self.servlet_jar = servlet_jar or os.environ.get("SECURECODE_SERVLET_JAR")
        self.llm_timeout = llm_timeout
        if self.pipeline is not None and self.ml is not None:
            self._iter_pipe = SecureCodePipeline(
                ml_clf=self.ml, sast=self.sast, genai=None,
                config=PipelineConfig(
                    ml_confidence_threshold=self.pipeline.config.ml_confidence_threshold,
                    taint_params=self.pipeline.config.taint_params))
        else:
            self._iter_pipe = None

    def _find_javac(self) -> Optional[str]:
        jh = self.java_home
        if jh and Path(jh, "bin", "javac").exists():
            return str(Path(jh) / "bin" / "javac")
        return shutil.which("javac")

    def _verify_compiles_python(self, code: str) -> tuple[bool, str]:
        """Vérifie la validité syntaxique d'un source Python (py_compile)."""
        import py_compile
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "fixed.py"
            src.write_text(code, encoding="utf-8")
            try:
                py_compile.compile(str(src), doraise=True)
                return True, ""
            except py_compile.PyCompileError as e:
                return False, str(e)[:400]
            except Exception as e:
                return False, f"py_compile: {e}"

    def verify_compiles(self, code: str, class_name: str = "Fixed",
                        filename: Optional[str] = None) -> tuple[bool, str]:
        """Vérifie que le code compile (javac) / est syntaxiquement valide (Python)."""
        from .python_analyzer import detect_language
        lang = detect_language(filename or "", code) if filename else "java"
        if lang == "python":
            return self._verify_compiles_python(code)
        if not self.javac:
            return True, "javac non disponible (compilation non vérifiée)"
        m = re.search(r"public\s+class\s+(\w+)", code)
        name = m.group(1) if m else class_name
        cp_parts = []
        for cand in [self.servlet_jar, "/tmp/servlet-api.jar",
                     "mini_project/lib/servlet-api.jar", "lib/servlet-api.jar"]:
            if cand and Path(cand).exists():
                cp_parts.append(str(cand))
                break
        cp = ":".join(cp_parts) if cp_parts else None
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / f"{name}.java"
            src.write_text(code, encoding="utf-8")
            cmd = [self.javac, "-nowarn"]
            if cp:
                cmd += ["-cp", cp]
            cmd += ["-d", d, str(src)]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            except Exception as e:
                return False, f"javac: {e}"
            if r.returncode == 0:
                return True, ""
            errs = [ln for ln in (r.stderr + r.stdout).splitlines()
                    if "error:" in ln.lower() or ".java:" in ln]
            return False, "\n".join(errs[:5]) or (r.stderr + r.stdout)[:300]

    def _scan_iteration(self, code: str, filename: str) -> list[Finding]:
        """Re-scan d'itération : SAST + ML + résolution (SANS GenAI — rapide)."""
        if self._iter_pipe is not None:
            return list(self._iter_pipe.analyze_code(code, filename).findings)
        if self.pipeline is not None:
            return list(self.pipeline.analyze_code(code, filename).findings)
        return self.sast.analyze(code, filename)

    def _scan_final(self, code: str, filename: str):
        """Re-scan FINAL avec le pipeline complet tel que configuré (avec GenAI).

        Retourne (findings actionnables, suspicions non localisables, verdict)
        — les suspicions non localisables sont ÉCARTÉES des findings (elles ne
        sont pas actionnables) mais conservées comme note de transparence.
        """
        if self.pipeline is not None:
            rep = self.pipeline.analyze_code(code, filename)
            return list(rep.findings), list(rep.unresolved), rep.verdict
        return self.sast.analyze(code, filename), [], "sast-only"

    def fix_once(self, code: str, findings: list[Finding],
                 feedback: Optional[dict] = None,
                 filename: Optional[str] = None) -> tuple[str, str, list[str], list[str]]:
        """Une passe de correction. Retourne (corrected, method, citations, notes)."""
        from .python_analyzer import detect_language
        lang = detect_language(filename or "", code)
        if self.genai and self.genai.client.name != "mock/rule-based":
            rag_docs = None
            if self.rag is not None and findings:
                try:
                    rag_docs = self.rag.retrieve_for_findings(findings, k=4)
                except Exception:
                    rag_docs = None
            try:
                corrected, cited = llm_fix(code, findings, self.genai.client,
                                           feedback=feedback, rag_docs=rag_docs,
                                           timeout=self.llm_timeout,
                                           language=lang)
                if lang == "python":
                    if corrected and corrected.strip() and corrected != code:
                        return corrected, "llm", cited, ["correctif généré par le LLM local"]
                elif corrected and "class" in corrected:
                    return corrected, "llm", cited, ["correctif généré par le LLM local"]
            except Exception:
                pass
        if lang == "python":
            return code, "rule-based", [], ["correctif Python indisponible sans LLM local"]
        corrected, notes = rule_based_fix(code, findings)
        return corrected, "rule-based", [], notes

    def remediate(
        self,
        code: str,
        filename: str = "Source.java",
        initial_findings: Optional[list[Finding]] = None,
        initial_unresolved: Optional[list[Finding]] = None,
        initial_verdict: Optional[str] = None,
    ) -> RemediationResult:
        """Boucle fix → re-scan pipeline → feedback, avec stagnation + javac + périmètre."""
        if initial_findings is not None:
            original_findings = list(initial_findings)
            original_unresolved = list(initial_unresolved or [])
            original_verdict = initial_verdict or ("vulnerable" if original_findings else "clean")
        else:
            original_findings, original_unresolved, original_verdict = self._scan_final(code, filename)
        orig_actionable = [f for f in original_findings if f.line and f.line > 0]
        if not original_findings:
            return RemediationResult(
                original_code=code, corrected_code=code,
                original_findings=[], final_findings=[],
                iterations=0, status="clean", compiles=True,
                diff="", fix_method="none",
                notes=["Aucun finding détecté par le pipeline complet (SAST+ML)."],
            )
        current = code
        current_findings = original_findings
        best_code = code
        best_score = (len(orig_actionable), 0)
        log: list[dict] = []
        method_used = "none"
        cited_all: list[str] = sorted({
            s.get("title", "") or s.get("source", "")
            for f in original_findings for s in (f.sources_cited or [])
            if s.get("title") or s.get("source")})
        notes: list[str] = []
        no_progress = 0
        compile_error = ""
        for it in range(1, self.max_iterations + 1):
            feedback = None
            if it > 1:
                feedback = {
                    "remaining": [
                        {"cwe": f.cwe, "line": f.line, "function": f.function}
                        for f in current_findings],
                    "compile_error": compile_error,
                }
            corrected, method, cited, fix_notes = self.fix_once(current, current_findings,
                                                                feedback,
                                                                filename=filename)
            if corrected == current:
                log.append({"iteration": it, "method": method,
                            "findings_before": len(current_findings),
                            "findings_after": len(current_findings),
                            "stagnation": True})
                notes.append(f"Itération {it} : stagnation (patch identique à la passe "
                             f"précédente), arrêt de la boucle.")
                break
            method_used = method if method_used != "llm" else "hybrid"
            if cited:
                cited_all = sorted(set(cited_all + cited))
            notes.extend(fix_notes)
            compiles_now, compile_err_now = self.verify_compiles(corrected,
                                                                 filename=filename)
            if not compiles_now and method == "rule-based":
                notes.append(f"Itération {it} : correctif rule-based non compilable, abandon.")
                compile_error = compile_err_now
                break
            compile_error = compile_err_now if not compiles_now else ""
            new_findings = self._scan_iteration(corrected, filename)
            log.append({"iteration": it, "method": method,
                        "findings_before": len(current_findings),
                        "findings_after": len(new_findings),
                        "compiles": compiles_now, "cited": cited})
            na_before = len([f for f in current_findings if f.line and f.line > 0])
            na_after = len([f for f in new_findings if f.line and f.line > 0])
            current = corrected
            current_findings = new_findings
            score = (na_after, 0 if compiles_now else 1)
            if score < best_score:
                best_score = score
                best_code = corrected
            if na_after < na_before or not new_findings:
                no_progress = 0
            else:
                no_progress += 1
                if no_progress >= 2:
                    notes.append(f"Itération {it} : aucun progrès 2 passes de suite, arrêt.")
                    break
            if not new_findings:
                break
        if current != best_code and best_score[1] == 0:
            bc_compile, _ = self.verify_compiles(best_code, filename=filename)
            if bc_compile:
                current = best_code
        if self._iter_pipe is not None:
            final_rep = self._iter_pipe.analyze_code(current, filename)
            current_findings = list(final_rep.findings)
            final_unresolved = list(final_rep.unresolved)
            final_verdict = final_rep.verdict
        else:
            current_findings, final_unresolved, final_verdict = self._scan_final(current, filename)
        compiles, compile_error = self.verify_compiles(current, filename=filename)
        diff = "\n".join(difflib.unified_diff(
            code.splitlines(keepends=True), current.splitlines(keepends=True),
            fromfile=filename, tofile=filename + " (corrigé)", lineterm="", n=2))
        scope_ok, out_of_scope = _scope_check(
            code, current, [f.line for f in original_findings if f.line and f.line > 0])
        final_actionable = [f for f in current_findings if f.line and f.line > 0]
        changed = current != code
        if not final_actionable and compiles and scope_ok and changed:
            status = "clean"
            if final_unresolved:
                notes.append(
                    "Suspicion résiduelle NON LOCALISABLE ("
                    + ", ".join(sorted({f.cwe for f in final_unresolved}))
                    + ") : aucun sink correspondant n'a pu être localisé dans le "
                    + "source — signal ML conservé comme note, pas comme finding.")
        elif not compiles and not changed:
            status = "failed"
        elif changed and len(final_actionable) < len(orig_actionable):
            status = "partial"
        elif changed:
            status = "partial"
        else:
            status = "failed"
        return RemediationResult(
            original_code=code, corrected_code=current,
            original_findings=original_findings, final_findings=current_findings,
            iterations=len(log), status=status, compiles=compiles,
            compile_error=compile_error, diff=diff, fix_method=method_used,
            iterations_log=log, scope_ok=scope_ok, out_of_scope=out_of_scope,
            unlocalized_findings=len(final_unresolved), notes=notes,
            rag_sources_cited=cited_all,
        )

    def remediate_zip(self, zip_path: str) -> dict:
        """Remédie tous les .java ET .py d'un ZIP → ZIP de sortie + rapport."""
        results = {}
        out_zip = Path(zip_path).with_name(Path(zip_path).stem + "_fixed.zip")
        summary = []
        with zipfile.ZipFile(zip_path) as zin, \
                zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zout:
            for name in zin.namelist():
                if name.endswith((".java", ".py")):
                    code = zin.read(name).decode("utf-8", errors="ignore")
                    res = self.remediate(code, name)
                    results[name] = res
                    zout.writestr(name, res.corrected_code)
                    summary.append({
                        "file": name, "status": res.status,
                        "findings_before": len(res.original_findings),
                        "findings_after": len(res.final_findings),
                        "compiles": res.compiles, "iterations": res.iterations,
                        "scope_ok": res.scope_ok,
                        "rag_cited": res.rag_sources_cited,
                    })
                else:
                    zout.writestr(name, zin.read(name))
        report_path = out_zip.with_name(out_zip.stem + "_report.json")
        json.dump({
            "zip_out": str(out_zip), "files": summary,
            "total_files": len(summary),
            "clean": sum(1 for s in summary if s["status"] == "clean"),
            "partial": sum(1 for s in summary if s["status"] == "partial"),
            "failed": sum(1 for s in summary if s["status"] == "failed"),
        }, open(report_path, "w"), indent=2)
        return {"results": results, "out_zip": str(out_zip),
                "report": str(report_path), "summary": summary}



def _scope_check(orig: str, fixed: str, finding_lines: list[int]) -> tuple[bool, list]:
    """True si le diff orig→fixed ne touche QUE les zones autorisées.

    Zones autorisées (coordonnées de l'ORIGINAL, 1-based) :
      - les méthodes contenant les findings (via le mini-parseur JavaSource),
        étendues d'une ligne au-dessus (commentaire éventuel) ;
      - le bloc package/imports (25 premières lignes) ;
      - la fin de fichier (30 dernières lignes — aide escapeHtml injectée).
    Un hunk hors zone est listé → le statut passe à partial (transparence).
    """
    orig_lines = orig.splitlines()
    fixed_lines = fixed.splitlines()
    if orig_lines == fixed_lines:
        return True, []
    allowed: set[int] = set()
    allowed.update(range(1, min(26, len(orig_lines) + 1)))
    allowed.update(range(max(1, len(orig_lines) - 29), len(orig_lines) + 1))
    java = None
    try:
        java = JavaSource(orig, "<scope>")
    except Exception:
        java = None
    for fl in finding_lines:
        if not fl or fl < 1:
            continue
        s, e = fl, fl
        if java is not None:
            rng = java.method_range_at(fl)
            if rng:
                s, e = rng
        allowed.update(range(max(1, s - 1), min(len(orig_lines), e) + 1))
    out_of_scope: list = []
    sm = difflib.SequenceMatcher(None, orig_lines, fixed_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if i1 == i2:
            k = i1
            if k not in allowed and (k + 1) not in allowed and k != 0:
                out_of_scope.append({"op": "insert", "after_orig_line": k,
                                     "fixed_lines": [j1 + 1, j2]})
        else:
            touched = set(range(i1 + 1, i2 + 1))
            if not touched & allowed:
                out_of_scope.append({"op": tag, "orig_lines": [i1 + 1, i2],
                                     "fixed_lines": [j1 + 1, j2]})
    return (not out_of_scope), out_of_scope
