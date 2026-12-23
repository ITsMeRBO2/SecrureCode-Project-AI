"""Analyseur SAST Python (motifs + taint tracking léger) — même contrat que SASTAnalyzer.

Support du langage Python pour le pipeline SecureCode AI (fix faux négatif sur
les fichiers .py) :

  - CWE-89 : ``cursor.execute(query)`` où ``query`` est construit par
    f-string, ``.format()``, ``%`` ou concaténation ``+`` avec une entrée
    utilisateur. Les requêtes PARAMÉTRÉES (``execute(sql, (a, b))`` avec
    ``?``/``%s``) sont SÛRES — zéro faux positif.
  - CWE-78 : ``os.system``/``os.popen``/``subprocess.*`` (``shell=True`` ou
    élément teinté d'une liste d'arguments non validé).
  - CWE-79 : ``render_template_string`` avec interpolation/concaténation
    teintée, écriture HTML dans un flux réponse (``wfile.write``/``response``).

Conventions reprises du moteur Java :
  - la ligne signalée est celle où la DONNÉE UTILISATEUR entre dans la
    chaîne (convention 6), y compris pour les énoncés multi-lignes ;
  - masquage du contenu des littéraux (sauf interpolations ``{...}`` des
    f-strings, qui SONT du code) — un identifiant cité dans un texte ne
    compte jamais comme une utilisation teintée ;
  - sanitizeurs : ``html.escape``/``shlex.quote``/``int()``… tuent la teinte ;
  - validateurs allow-list : ``re.fullmatch``/``re.match`` valident une
    variable pour les lignes suivantes (« valider puis utiliser ») ;
  - front de confiance : les paramètres non annotés (ou ``str``) d'une
    fonction sont porteurs de teinte potentielle (appelée avec
    ``input()``/``sys.argv``/``request.*`` ailleurs dans le fichier) ;
  - taint inter-procédural léger : une fonction qui RETOURNE une entrée
    (source directe ou param teinté) teinte les variables assignées depuis
    son appel.
"""
from __future__ import annotations

import re
import bisect
from dataclasses import dataclass, field

from .models import Finding, Severity



_JAVA_CONTENT_MARKERS = (
    re.compile(r"\bimport\s+java[x]?\.\s*\w"),
    re.compile(r"\bpackage\s+[\w.]+\s*;"),
    re.compile(r"\bpublic\s+(?:final\s+)?class\b"),
    re.compile(r"\bpublic\s+static\s+void\s+main\b"),
    re.compile(r"\bSystem\s*\.\s*out\s*\.\s*print"),
    re.compile(r"@\w+\s*\n\s*(?:public|private|protected)"),
    re.compile(r"\b(?:HttpServletRequest|HttpServletResponse|ResultSet|PreparedStatement)\b"),
    re.compile(r"\)\s*\{\s*$"),
)
_PY_CONTENT_MARKERS = (
    re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\([^)]*\)\s*:", re.MULTILINE),
    re.compile(r"^\s*class\s+\w+[^:]*:\s*$", re.MULTILINE),
    re.compile(r"^\s*if\s+__name__\s*==", re.MULTILINE),
    re.compile(r"^\s*from\s+[\w.]+\s+import\s+", re.MULTILINE),
    re.compile(r"@[A-Za-z_]\w*\s*\n\s*(?:async\s+)?def\b"),
    re.compile(r"f[\"'][^\"']*\{[^\"']*\}"),
)


def _content_lang_scores(code: str) -> tuple[int, int]:
    """Scores (java, python) sur les 6 000 premiers caractères du contenu.

    Les marqueurs sont choisis pour être peu ambigus ; le contenu des
    littéraux n'influence pas la décision (les regex portent sur la
    structure : mots-clés, signatures, accolades/colons).
    """
    head = code[:6000]
    j = sum(1 for rx in _JAVA_CONTENT_MARKERS if rx.search(head))
    p = sum(1 for rx in _PY_CONTENT_MARKERS if rx.search(head))
    return j, p


def detect_language(filename: str, code: str) -> str:
    """Langage d'un source : 'java', 'python' ou 'unknown' (jamais deviné à vide).

    PRINCIPE (fix faux négatif critique) : le CONTENU priment sur l'extension.
    Une extension .py ne fait PAS confiance à un contenu manifestement Java
    (et inversement) — un fichier mal nommé / mal étiqueté n'est plus envoyé
    au mauvais analyseur, ce qui produisait un verdict « clean » silencieux.
    """
    ext = (filename.rsplit(".", 1)[-1].lower() if "." in filename else "")
    j_score, p_score = _content_lang_scores(code)
    content_clear = None
    if j_score >= 2 and p_score == 0:
        content_clear = "java"
    elif p_score >= 2 and j_score == 0:
        content_clear = "python"
    if ext in ("java",):
        return "python" if content_clear == "python" else "java"
    if ext in ("py", "pyw"):
        return "java" if content_clear == "java" else "python"
    if j_score == 0 and p_score == 0:
        return "unknown"
    if j_score >= p_score:
        return "java"
    return "python"



_TRIPLE_RE = re.compile(r'([rRbBuU]*[fF]?)(\"\"\"|\'\'\')')


def _mask_python_lines(raw_lines: list[str]) -> list[str]:
    """Masque commentaires et CONTENU des chaînes (positions conservées).

    - ``#`` hors chaîne → commentaire, masqué jusqu'en fin de ligne ;
    - littéraux ``"..."``/``'...'`` → contenu masqué ;
    - TRIPLE-quoted (docstrings) → contenu masqué, peut s'étendre sur
      plusieurs lignes ;
    - f-strings : les interpolations ``{...}`` sont du CODE → conservées
      (avec échappements ``{{``/``}}``) ; le reste est masqué.
    """
    out: list[str] = []
    tq: str | None = None
    tq_f = False
    for line in raw_lines:
        res: list[str] = []
        i, n = 0, len(line)
        in_str: str | None = None
        f_str = False
        brace_depth = 0
        while i < n:
            if tq:
                if tq_f and line[i] == "{":
                    if line[i:i+2] == "{{":
                        res.append("  ")
                        i += 2
                        continue
                    j = i + 1
                    depth = 1
                    kept = ["{"]
                    while j < n and depth:
                        ch = line[j]
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                kept.append("}")
                                j += 1
                                break
                        kept.append(ch)
                        j += 1
                    res.extend(kept)
                    i = j
                    continue
                if line[i:i+3] == tq:
                    res.append(line[i:i+3])
                    i += 3
                    tq = None
                    tq_f = False
                    continue
                res.append(" " if line[i] != "\t" else "\t")
                i += 1
                continue
            ch = line[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    res.append("  ")
                    i += 2
                    continue
                if ch == in_str:
                    res.append(ch)
                    in_str = None
                    i += 1
                    continue
                if f_str and ch == "{":
                    if line[i:i+2] == "{{":
                        res.append("  ")
                        i += 2
                        continue
                    j = i + 1
                    depth = 1
                    kept = ["{"]
                    while j < n and depth:
                        c2 = line[j]
                        if c2 == "{":
                            depth += 1
                        elif c2 == "}":
                            depth -= 1
                            if depth == 0:
                                kept.append("}")
                                j += 1
                                break
                        kept.append(c2)
                        j += 1
                    res.extend(kept)
                    i = j
                    continue
                res.append(" " if ch != "\t" else "\t")
                i += 1
                continue
            if ch == "#":
                res.append(" " * (n - i))
                break
            if ch in "\"'":
                m = _TRIPLE_RE.match(line, i)
                if m and m.group(2) == line[i:i+3]:
                    tq = line[i:i+3]
                    tq_f = "f" in m.group(1).lower()
                    res.append(line[i:i+3])
                    i += 3
                    continue
                in_str = ch
                f_str = i > 0 and line[i-1] in "fF" and (
                    i - 2 < 0 or not (line[i-2].isalnum() or line[i-2] == "_"))
                res.append(ch)
                i += 1
                continue
            res.append(ch)
            i += 1
        out.append("".join(res))
    return out



_DEF_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+(?P<name>\w+)\s*\(")

_PY_SOURCE_RE = re.compile(
    r"\b(?:input\s*\(|sys\.argv\b|request\.args\b|request\.form\b|"
    r"request\.cookies\b|request\.headers\b|request\.values\b|"
    r"request\.files\b|request\.data\b|request\.json\b|request\.GET\b|"
    r"request\.POST\b|flask\.request\b)"
)

_PY_SANITIZER_RE = re.compile(
    r"\b(?:"
    r"(?:html|cgi|markupsafe|bleach)\s*\.\s*(?:escape|clean)\s*\("
    r"|(?:[\w.]+\s*\.\s*)?escape\s*\("
    r"|shlex\s*\.\s*quote\s*\(|pipes\s*\.\s*quote\s*\("
    r"|(?:int|float|bool)\s*\("
    r"|re\s*\.\s*(?:escape|quote)\s*\("
    r"|urllib\s*\.\s*parse\s*\.\s*quote(?:_plus|_safe)?\s*\("
    r")"
)

_PY_VALIDATOR_RE = re.compile(
    r"\b(?:re\s*\.\s*(?:fullmatch|match)\s*\(|"
    r"(?:is|validate|check|verify)[A-Z_]\w*\s*\()"
)

_FSTRING_INTERP_RE = re.compile(r"\{[^{}]*\}")
_FORMAT_CALL_RE = re.compile(r"\.\s*format\s*\(")
_PERCENT_OP_RE = re.compile(r"\"\s*%\s*|\'\s*%\s*|\b%\s*\(")
_JOIN_CALL_RE = re.compile(r"\.\s*join\s*\(")

_IDENT_RE = re.compile(r"[A-Za-z_]\w*")

_SQL_SINK_RE = re.compile(
    r"\.\s*(?:execute|executemany|executescript)\s*\(")
_CMD_SYSTEM_RE = re.compile(
    r"\bos\s*\.\s*(?:system|popen)\s*\(" 
    r"|\bcommands\s*\.\s*getoutput\s*\(")
_CMD_SUBPROC_RE = re.compile(
    r"\bsubprocess\s*\.\s*(run|call|check_call|check_output|Popen|getoutput|"
    r"getstatusoutput)\s*\(")
_SUBPROC_SHELL_FN = {"getoutput", "getstatusoutput"}
_SHELL_TRUE_RE = re.compile(r"shell\s*=\s*True")
_XSS_WRITE_RE = re.compile(
    r"\b(?:wfile|response|resp|res|writer|out_stream|output_stream)\s*\.\s*write\s*\("
    r"|\bself\s*\.\s*wfile\s*\.\s*write\s*\(")
_XSS_TPL_RE = re.compile(r"\brender_template_string\s*\(")

_PY_PARAM_EXCLUDE = {"self", "cls"}
_PY_NUMERIC_ANN_RE = re.compile(r"^\s*(?:int|float|bool|complex|bytes)\b")


def _call_span(text: str, open_idx: int) -> int | None:
    depth = 0
    j = open_idx
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return None


def _covered_spans(text: str, pattern: re.Pattern) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in pattern.finditer(text):
        i = text.rfind("(", m.start(), m.end() + 1)
        if i < 0:
            continue
        end = _call_span(text, i)
        if end is not None:
            spans.append((m.start(), end))
    return spans


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(s <= pos < e for s, e in spans)


def _sink_args(text: str, pattern: re.Pattern) -> list[tuple[int, str]]:
    """Arguments du sink : [(offset_du_sink, argument_complet)]."""
    out: list[tuple[int, str]] = []
    for m in pattern.finditer(text):
        i = text.find("(", m.end() - 1)
        if i < 0:
            continue
        end = _call_span(text, i)
        if end is None:
            continue
        out.append((m.start(), text[i + 1:end - 1]))
    return out


def _split_top_args(arg: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in arg:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur:
        args.append("".join(cur))
    return [a.strip() for a in args if a.strip()]


def _has_placeholder(sql: str) -> bool:
    return bool(re.search(r"(?:\?|%s|:\w+|\$\w+)", sql))



@dataclass
class PyStmt:
    """Énoncé logique Python (lignes jointes) sur texte masqué."""
    start: int
    end: int
    text: str
    _offs: list[int] = field(default_factory=list)
    _lnos: list[int] = field(default_factory=list)

    def line_at(self, pos: int) -> int:
        if not self._lnos:
            return self.start
        i = bisect.bisect_right(self._offs, pos) - 1
        return self._lnos[max(0, i)]


@dataclass
class PyTaintState:
    tainted: frozenset[str] = frozenset()
    validated_at: dict[int, frozenset[str]] = field(default_factory=dict)
    builders: dict[str, list[tuple[int, "PyStmt", str, int]]] = field(default_factory=dict)

    def validated_upto(self, line: int) -> frozenset[str]:
        out: set[str] = set()
        for ln, vars_ in self.validated_at.items():
            if ln <= line:
                out |= vars_
        return frozenset(out)


class PythonSource:
    """Vue prétraitée d'un fichier Python (fonctions, énoncés, teinte)."""

    def __init__(self, code: str, filename: str = "<unknown>",
                 taint_params: bool = False,
                 param_boundary_taint: bool = True):
        self.filename = filename
        self.taint_params = taint_params
        self.param_boundary_taint = param_boundary_taint
        self.raw_lines = code.splitlines()
        self.lines = _mask_python_lines(self.raw_lines)
        self.methods = self._find_functions()
        self.statements = self._build_statements()
        self._stmt_starts = [st.start for st in self.statements]
        self._state_cache: dict[tuple[int, int], PyTaintState] = {}
        self._taint_helpers: dict[str, str] | None = None

    def _find_functions(self) -> list[tuple[str, int, int]]:
        """[(name, start, end)] — bornes par INDENTATION (déf incluse)."""
        out: list[tuple[str, int, int]] = []
        for idx, line in enumerate(self.lines):
            m = _DEF_RE.match(line)
            if not m:
                continue
            indent = len(m.group(1))
            start = idx + 1
            end = start
            for j in range(idx + 1, len(self.lines)):
                l2 = self.lines[j]
                if not l2.strip():
                    continue
                ind2 = len(l2) - len(l2.lstrip())
                if ind2 <= indent:
                    break
                end = j + 1
            out.append((m.group("name"), start, end))
        return out

    def method_range(self, name: str) -> tuple[int, int] | None:
        for n, s, e in self.methods:
            if n == name:
                return (s, e)
        return None

    def method_at(self, line: int) -> str:
        for n, s, e in self.methods:
            if s <= line <= e:
                return n
        return "<module>"

    def snippet_around(self, line: int, context: int = 1) -> str:
        lo = max(0, line - 1 - context)
        hi = min(len(self.raw_lines), line + context)
        return "\n".join(self.raw_lines[lo:hi]).strip()

    def _build_statements(self) -> list[PyStmt]:
        stmts: list[PyStmt] = []
        cur: list[str] = []
        offs: list[int] = []
        lnos: list[int] = []
        start = 0
        open_depth = 0

        def flush():
            nonlocal cur, offs, lnos, start, open_depth
            if cur:
                text = " ".join(cur)
                stmts.append(PyStmt(start, lnos[-1] if lnos else start, text,
                                    offs, lnos))
            cur, offs, lnos = [], [], []
            open_depth = 0

        for idx, line in enumerate(self.lines):
            stripped = line.strip()
            ln = idx + 1
            if not stripped:
                continue
            if not cur:
                if stripped.startswith(("@", "class ", "async def ", "def ")):
                    if _balanced(stripped) or stripped.endswith(":"):
                        continue
                start = ln
            opens = _bracket_delta(line)
            cur.append(stripped)
            offs.append(len(" ".join(cur)) - len(stripped))
            lnos.append(ln)
            open_depth += opens
            ends = stripped.endswith(":") and open_depth <= 0
            if open_depth > 0:
                continue
            if stripped.endswith("\\"):
                continue
            if stripped.endswith(":") and not ends:
                continue
            flush()
        flush()
        return stmts

    def statements_in(self, start: int, end: int) -> list[PyStmt]:
        return [st for st in self.statements if start <= st.start <= end]

    def _taint_return_helpers(self) -> dict[str, str]:
        """Fonctions qui RETOURNENT une entrée utilisateur.

        Deux classes :
          - 'source' : return contient une source directe (input(), sys.argv,
            request.*) → l'assignataire est teinté SANS condition d'argument ;
          - 'param'  : return d'un paramètre (ou construit depuis un param)
            → l'assignataire n'est teinté que si un argument d'appel est teinté.
        """
        if self._taint_helpers is not None:
            return self._taint_helpers
        helpers: dict[str, str] = {}
        for name, start, end in self.methods:
            params = self._params_of(start)
            for st in self.statements_in(start, end):
                if not re.match(r"\breturn\b", st.text.strip()):
                    continue
                txt = st.text
                if _PY_SOURCE_RE.search(txt):
                    helpers[name] = "source"
                    break
                for p in params:
                    if re.search(rf"\b{re.escape(p)}\b", txt):
                        helpers[name] = "param"
                        break
                if name in helpers:
                    break
        self._taint_helpers = helpers
        return helpers

    def _params_of(self, start: int) -> list[str]:
        idx = start - 1
        if idx >= len(self.lines):
            return []
        line = self.lines[idx]
        m = _DEF_RE.match(line)
        if not m:
            return []
        i = line.find("(", m.end() - 1)
        if i < 0:
            return []
        end = _call_span(line, i)
        if end is None:
            buf = line[i + 1:]
            j = idx + 1
            while j < len(self.lines) and _call_span(buf, 0) is None:
                buf += " " + self.lines[j].strip()
                j += 1
            raw = buf
        else:
            raw = line[i + 1:end - 1]
        params: list[str] = []
        for a in _split_top_args(raw):
            a = a.replace("*", " ").replace("/", " ")
            name = a.split("=")[0].split(":")[0].strip()
            if not name or not re.fullmatch(r"\w+", name):
                continue
            if name in _PY_PARAM_EXCLUDE:
                continue
            if ":" in a:
                ann = a.split(":", 1)[1].split("=")[0].strip()
                if _PY_NUMERIC_ANN_RE.match(ann):
                    continue
            params.append(name)
        return params

    def _state_for(self, start: int, end: int) -> PyTaintState:
        key = (start, end)
        if key in self._state_cache:
            return self._state_cache[key]
        params = self._params_of(start)
        tainted: set[str] = set()
        if self.taint_params or self.param_boundary_taint:
            tainted |= set(params)
        validated_at: dict[int, frozenset[str]] = {}
        builders: dict[str, list[tuple[int, PyStmt, str, int]]] = {}
        helpers = self._taint_return_helpers()

        for st in self.statements_in(start, end):
            txt = st.text
            val_prev: set[str] = set()
            for ln_v, vars_v in validated_at.items():
                if ln_v <= st.start:
                    val_prev |= vars_v
            val_now: set[str] = set()
            for vm in _PY_VALIDATOR_RE.finditer(txt):
                i = txt.rfind("(", vm.start(), vm.end() + 1)
                end_call = _call_span(txt, i) if i >= 0 else None
                if i < 0 or end_call is None:
                    continue
                for a in _split_top_args(txt[i + 1:end_call - 1]):
                    am = re.fullmatch(r"\w+", a)
                    if am:
                        val_now.add(a)
            if val_now:
                validated_at[st.start] = frozenset(val_now)

            for am in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=\s*(?!=)(?P<rhs>.+)", txt):
                var, rhs_full = am.group(1), am.group("rhs")
                rhs = rhs_full
                pos_rel = am.end("rhs") - am.start("rhs")
                rhs_off = am.start("rhs")
                val = frozenset(val_prev) | frozenset(val_now)
                if _has_uncovered_py_taint(rhs, tainted, val):
                    tainted.add(var)
                    if validated_at and var in validated_at.get(st.start, frozenset()):
                        pass
                    if _is_builder_rhs(rhs):
                        tpos = _first_uncovered_py_taint_pos(rhs, tainted, val)
                        if tpos is not None:
                            ln = st.line_at(rhs_off + tpos)
                        else:
                            ln = st.start
                        builders.setdefault(var, []).append((ln, st, rhs, rhs_off))
                    continue
                if _helper_taint(rhs, tainted, val, helpers):
                    tainted.add(var)
                    continue
                if var in tainted:
                    tainted.discard(var)

            for am in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\+=\s*(?P<rhs>.+)", txt):
                var, rhs = am.group(1), am.group("rhs")
                val = frozenset(val_prev) | frozenset(val_now)
                if _has_uncovered_py_taint(rhs, tainted, val):
                    tainted.add(var)
                    tpos = _first_uncovered_py_taint_pos(rhs, tainted, val)
                    ln = st.line_at(am.start("rhs") + tpos) if tpos is not None else st.start
                    builders.setdefault(var, []).append((ln, st, rhs, am.start("rhs")))

        state = PyTaintState(tainted=frozenset(tainted),
                             validated_at=validated_at, builders=builders)
        self._state_cache[key] = state
        return state


def _balanced(s: str) -> bool:
    return _bracket_delta(s) == 0


def _bracket_delta(s: str) -> int:
    d = 0
    for ch in s:
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
    return d


def _is_builder_rhs(rhs: str) -> bool:
    """RHS construit une chaîne (f-string/format/%/+ ident/join)."""
    if re.search(r"\bf[\"']", rhs[:6]) and _FSTRING_INTERP_RE.search(rhs):
        return True
    if _FSTRING_INTERP_RE.search(rhs) and re.search(r"[fF][\"']", rhs):
        return True
    if _FORMAT_CALL_RE.search(rhs):
        return True
    if re.search(r"[\"']\s*%\s*[\w(]", rhs) or re.search(r"%\s*\(", rhs):
        return True
    if re.search(r"[\"']\s*\+\s*[A-Za-z_]", rhs) or re.search(r"[A-Za-z_)\]]\s*\+\s*[\"']", rhs):
        return True
    if _JOIN_CALL_RE.search(rhs):
        return True
    return False


def _first_uncovered_py_taint_pos(
    text: str, tainted: frozenset[str], validated: frozenset[str] = frozenset(),
) -> int | None:
    san = _covered_spans(text, _PY_SANITIZER_RE)
    val_spans = _covered_spans(text, _PY_VALIDATOR_RE)
    cover = san + val_spans
    best: int | None = None
    for m in _PY_SOURCE_RE.finditer(text):
        if not _in_spans(m.start(), cover):
            best = m.start() if best is None else min(best, m.start())
    for t in tainted:
        if t in validated:
            continue
        for m in re.finditer(rf"\b{re.escape(t)}\b", text):
            if not _in_spans(m.start(), cover):
                best = m.start() if best is None else min(best, m.start())
    return best


def _has_uncovered_py_taint(
    text: str, tainted: frozenset[str], validated: frozenset[str] = frozenset(),
) -> bool:
    return _first_uncovered_py_taint_pos(text, tainted, validated) is not None


def _helper_taint(
    rhs: str, tainted: frozenset[str], validated: frozenset[str],
    helpers: dict[str, str],
) -> bool:
    """x = helper(...) où helper retourne une entrée utilisateur.

    - helper 'source' (return input()/request.*...) : teinte SANS condition ;
    - helper 'param' (return d'un paramètre) : teinte si un argument est teinté.
    """
    for h, kind in helpers.items():
        for m in re.finditer(rf"\b{re.escape(h)}\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", rhs):
            args = m.group(1)
            if kind == "source":
                return True
            if _has_uncovered_py_taint(args, tainted, validated):
                return True
            if _PY_SOURCE_RE.search(args):
                return True
    return False



_PY_RAW_SINK_RE: dict[str, re.Pattern] = {
    "CWE-89": _SQL_SINK_RE,
    "CWE-78": re.compile(r"\bos\s*\.\s*(?:system|popen)\s*\(|\bsubprocess\s*\.\s*\w+\s*\("),
    "CWE-79": re.compile(r"\brender_template_string\s*\(|\bwfile\s*\.\s*write\s*\(|"
                         r"\bresponse\s*\.\s*write\s*\("),
}


def python_raw_sink_scan(
    cwe: str, pysrc: PythonSource, limit: int = 5,
    rng: tuple[int, int] | None = None,
) -> list[tuple[int, str]]:
    """Sinks du CWE dont l'argument expose une VRAIE donnée non littérale.

    Conservateur : l'argument doit soit contenir une construction de chaîne
    (f-string/format/%/+ ) avec un identifiant non sanitizé, soit être une
    variable dont l'affectation visible dans la MÊME fonction est un builder.
    Les appels à argument constant + placeholders paramétrés sont ignorés.
    """
    out: list[tuple[int, str]] = []
    pat = _PY_RAW_SINK_RE.get(cwe)
    if pat is None:
        return out
    for name, start, end in pysrc.methods:
        if rng is not None and not (rng[0] <= start <= rng[1]):
            continue
        state = pysrc._state_for(start, end)
        for st in pysrc.statements_in(start, end):
            for pos, arg in _sink_args(st.text, pat):
                if rng is not None and not (rng[0] <= st.start <= rng[1]):
                    continue
                if cwe == "CWE-89":
                    args = _split_top_args(arg)
                    if not args:
                        continue
                    first = args[0]
                    if len(args) > 1 and not _is_builder_rhs(first) \
                            and not _has_uncovered_py_taint(first, state.tainted,
                                                            state.validated_upto(st.start)) \
                            and _has_placeholder(first):
                        continue
                    if not _is_builder_rhs(first):
                        fm = re.fullmatch(r"[A-Za-z_]\w*", first.strip())
                        if fm and fm.group(0) in state.builders:
                            ln, _st, _rhs, _off = state.builders[fm.group(0)][0]
                            out.append((ln, first.strip()))
                            if len(out) >= limit:
                                return out
                        continue
                if not _has_uncovered_py_taint(arg, state.tainted,
                                               state.validated_upto(st.start)) \
                        and not _is_builder_rhs(arg):
                    continue
                san = _covered_spans(arg, _PY_SANITIZER_RE)
                if _is_builder_rhs(arg) and not san:
                    pass
                tpos = _first_uncovered_py_taint_pos(arg, state.tainted,
                                                     state.validated_upto(st.start))
                ln = st.line_at(pos + tpos) if tpos is not None else st.line_at(pos)
                if cwe == "CWE-79" and st.text[max(0, pos - 7):pos].strip() == "print":
                    continue
                out.append((ln, arg.strip()[:80]))
                if len(out) >= limit:
                    return out
    return out



@dataclass
class PyRule:
    id: str
    cwe: str
    kind: str
    severity: Severity = Severity.HIGH
    description: str = ""


RULE_PY_SQL_DIRECT = PyRule(
    "PY-SQL-001", "CWE-89", "sql_direct",
    description=(
        "Requête SQL construite par f-string/.format()/%/concaténation avec une "
        "entrée utilisateur puis exécutée (cursor.execute(...)) : injection SQL. "
        "Utiliser une requête paramétrée : execute(sql, params)."
    ),
)
RULE_PY_SQL_BUILDER = PyRule(
    "PY-SQL-002", "CWE-89", "sql_builder",
    description=(
        "Variable requête construite par concaténation/f-string d'une entrée "
        "utilisateur puis passée à execute() : injection SQL. Utiliser des "
        "requêtes paramétrées (?/%s) avec les valeurs en argument."
    ),
)
RULE_PY_CMD_SYSTEM = PyRule(
    "PY-CMD-001", "CWE-78", "cmd_system",
    description=(
        "os.system/os.popen avec une entrée utilisateur non validée : injection "
        "de commandes OS. Utiliser subprocess.run([...], shell=False) et "
        "shlex.quote si nécessaire."
    ),
)
RULE_PY_CMD_SUBPROC = PyRule(
    "PY-CMD-002", "CWE-78", "cmd_subproc",
    description=(
        "subprocess avec shell=True et une entrée utilisateur : injection de "
        "commandes OS. Utiliser une liste d'arguments sans shell."
    ),
)
RULE_PY_CMD_ARGLIST = PyRule(
    "PY-CMD-003", "CWE-78", "cmd_arglist",
    description=(
        "Argument unique d'une liste d'arguments subprocess alimenté par une "
        "entrée utilisateur non validée : risque d'injection d'argument. "
        "Valider par allow-list (re.fullmatch) avant usage."
    ),
)
RULE_PY_XSS_TPL = PyRule(
    "PY-XSS-001", "CWE-79", "xss_tpl",
    description=(
        "render_template_string avec interpolation/concaténation d'une entrée "
        "utilisateur : XSS. Passer la valeur en contexte de rendu (échappement "
        "automatique) ou utiliser html.escape()."
    ),
)
RULE_PY_XSS_WRITE = PyRule(
    "PY-XSS-002", "CWE-79", "xss_write",
    description=(
        "Écriture HTML dans un flux réponse (wfile.write/response.write) d'une "
        "entrée utilisateur non échappée : XSS. Échapper avec html.escape()."
    ),
)

PY_RULES: tuple[PyRule, ...] = (
    RULE_PY_SQL_DIRECT, RULE_PY_SQL_BUILDER, RULE_PY_CMD_SYSTEM,
    RULE_PY_CMD_SUBPROC, RULE_PY_CMD_ARGLIST, RULE_PY_XSS_TPL, RULE_PY_XSS_WRITE,
)


class PythonAnalyzer:
    """Analyseur SAST pour sources Python (même contrat que SASTAnalyzer)."""

    def __init__(self, rules: tuple[PyRule, ...] = PY_RULES,
                 taint_params: bool = False):
        self.rules = rules
        self.taint_params = taint_params

    def analyze(self, code: str, filename: str = "<unknown>",
                taint_params: bool | None = None) -> list[Finding]:
        tp = self.taint_params if taint_params is None else taint_params
        pysrc = PythonSource(code, filename, taint_params=tp)
        findings: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()

        for name, start, end in pysrc.methods:
            state = pysrc._state_for(start, end)
            tainted = state.tainted
            stmts = pysrc.statements_in(start, end)


            sql_sinks: list[tuple[int, str]] = []
            cmd_sys: list[tuple[int, str]] = []
            cmd_sub: list[tuple[int, str]] = []
            xss_tpl: list[tuple[int, str]] = []
            xss_write: list[tuple[int, str]] = []
            for st in stmts:
                for pos, a in _sink_args(st.text, _SQL_SINK_RE):
                    sql_sinks.append((st.line_at(pos), a))
                for pos, a in _sink_args(st.text, _CMD_SYSTEM_RE):
                    cmd_sys.append((st.line_at(pos), a))
                for pos, a in _sink_args(st.text, _CMD_SUBPROC_RE):
                    cmd_sub.append((st.line_at(pos), a))
                for pos, a in _sink_args(st.text, _XSS_TPL_RE):
                    xss_tpl.append((st.line_at(pos), a))
                for pos, a in _sink_args(st.text, _XSS_WRITE_RE):
                    xss_write.append((st.line_at(pos), a))

            hits: list[tuple[str, int]] = []

            for r in self.rules:
                if r.kind in ("sql_direct", "sql_builder"):
                    builder_lines: list[int] = []
                    for var, assigns in state.builders.items():
                        for ln, _st, _rhs, _off in assigns:
                            for _ln2, arg in sql_sinks:
                                args = _split_top_args(arg)
                                if args and args[0].strip() == var:
                                    builder_lines.append(ln)
                                    break
                    for ln in sorted(set(builder_lines)):
                        hits.append((RULE_PY_SQL_BUILDER.id, ln))
                    for ln, arg in sql_sinks:
                        args = _split_top_args(arg)
                        if not args:
                            continue
                        first = args[0].strip()
                        if first in state.builders:
                            continue
                        if re.fullmatch(r"[A-Za-z_]\w*", first):
                            continue
                        val = state.validated_upto(ln)
                        if len(args) > 1 and not _is_builder_rhs(args[0]) \
                                and not _has_uncovered_py_taint(args[0], tainted, val):
                            continue
                        if _has_uncovered_py_taint(args[0], tainted, val):
                            hits.append((RULE_PY_SQL_DIRECT.id, ln))
                elif r.kind == "cmd_system":
                    for ln, arg in cmd_sys:
                        val = state.validated_upto(ln)
                        if _has_uncovered_py_taint(arg, tainted, val):
                            hits.append((r.id, ln))
                elif r.kind == "cmd_subproc":
                    for ln, arg in cmd_sub:
                        val = state.validated_upto(ln)
                        mfn = re.search(r"subprocess\s*\.\s*(\w+)", arg)
                        shell_like = bool(_SHELL_TRUE_RE.search(arg)) or (
                            mfn and mfn.group(1) in _SUBPROC_SHELL_FN)
                        if shell_like:
                            if _has_uncovered_py_taint(arg, tainted, val):
                                hits.append((r.id, ln))
                        else:
                            if _has_uncovered_py_taint(arg, tainted, val):
                                hits.append((r.id, ln))
                                continue
                            for grp in re.finditer(r"\[([^\[\]]*)\]", arg):
                                for a in _split_top_args(grp.group(1)):
                                    a = a.strip().strip("'\"")
                                    if re.fullmatch(r"[A-Za-z_]\w*", a) \
                                            and a in tainted and a not in val:
                                        hits.append((r.id, ln))
                                        break
                                else:
                                    continue
                                break
                elif r.kind == "cmd_arglist":
                    continue
                elif r.kind == "xss_tpl":
                    for ln, arg in xss_tpl:
                        val = state.validated_upto(ln)
                        args = _split_top_args(arg)
                        if not args:
                            continue
                        tpl_arg = args[0]
                        if re.fullmatch(r"[A-Za-z_]\w*", tpl_arg.strip()) \
                                and tpl_arg.strip() not in state.builders:
                            continue
                        if _has_uncovered_py_taint(tpl_arg, tainted, val):
                            hits.append((r.id, ln))
                elif r.kind == "xss_write":
                    for ln, arg in xss_write:
                        val = state.validated_upto(ln)
                        if _has_uncovered_py_taint(arg, tainted, val):
                            hits.append((r.id, ln))

            for rid, ln in hits:
                rule = next(x for x in self.rules if x.id == rid)
                key = (rule.cwe, ln, name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    cwe=rule.cwe, file=filename, line=ln, function=name,
                    snippet=pysrc.snippet_around(ln, context=1),
                    severity=rule.severity, confidence=0.95,
                    explanation=rule.description, source="sast",
                ))

        findings.sort(key=lambda f: (f.line, f.cwe))
        return findings
