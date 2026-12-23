"""AST-based Java SAST Analyzer (intra- & inter-method taint tracking) — v4.

Détecte trois familles de vulnérabilités ciblées :
  - CWE-89 : Injection SQL (Statement.execute*, PreparedStatement/CallableStatement
             mal utilisé, JPA/Hibernate createQuery/createNativeQuery/createSQLQuery,
             Spring JdbcTemplate, DAO query*)
  - CWE-79 : Cross-Site Scripting / XSS (getWriter/getOutputStream, variables
             PrintWriter/Writer/ServletOutputStream, JSP <%= ... %>)
  - CWE-78 : Injection de commandes OS (Runtime.exec, ProcessBuilder,
             ProcessBuilder.command, List<String> / String[] shell ou non validé)

Architecture v4 :
  - Lexer + Parseur AST Java léger (`java_ast.py`) : aucune dépendance externe,
    tolérant aux snippets incomplets (sans classe ni méthode), immunisé contre
    les accolades/mots-clés dans les littéraux, text blocks ou commentaires.
  - Analyse de teinte sensible au flux et par CWE (CWE-89 / CWE-79 / CWE-78) :
      * réaffectation / sanitization (`u = escapeHtml(u)`) tue la teinte du CWE ;
      * clauses de garde (`if (!Validator.isX(x)) throw/return;`) et branches
        (`if (x.matches(...)) { ... }`) valident x par allow-list ;
      * propagation inter-méthodes (retours de sources multi-lignes, dépendances
        paramètre -> retour, et propagation appelant -> helper privé) ;
      * chaque ligne vulnérable distincte (concaténation, `+=`, `StringBuilder.append`,
        `String.format`, `String.join`, `List.add`, sink direct, plusieurs sinks
        sur une même ligne) produit son propre Finding.
"""
from __future__ import annotations

import bisect
import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .java_ast import (
    ArrayAccessExpr,
    AssignExpr,
    BinaryExpr,
    BlockStmt,
    CallExpr,
    CastExpr,
    CompilationUnit,
    Expr,
    ExprStmt,
    FieldAccessExpr,
    IdentExpr,
    IfStmt,
    JspOutExpr,
    LambdaExpr,
    LiteralExpr,
    LoopStmt,
    MethodDecl,
    NewExpr,
    Param,
    ReturnStmt,
    Stmt as AstStmt,
    SwitchStmt,
    TernaryExpr,
    ThrowStmt,
    TryStmt,
    UnaryExpr,
    VarDeclStmt,
    parse_java,
)
from .models import FileReport, Finding, Severity

ALL_CWES: frozenset[str] = frozenset({"CWE-89", "CWE-79", "CWE-78"})


_SRC_CALLS_ALT = (
    r"getParameter|getParameterValues|getParameterMap|getParameterNames|"
    r"getHeader|getHeaders|getHeaderNames|getQueryString|getRequestURI|"
    r"getRequestURL|getServletPath|getPathInfo|getRemoteUser|"
    r"getCookies|getPart|getParts|getReader|getInputStream|"
    r"nextLine|readLine|readPassword|"
    r"readAllLines|readAllBytes|readString|readUTF|readObject|"
    r"getenv|showInputDialog"
)

_SOURCE_CALL_RE = re.compile(rf"\b\w+\.(?:{_SRC_CALLS_ALT})\s*\(")

_SANITIZER_RE = re.compile(
    r"\b(?:"
    r"(?:[\w$.]+\.\s*)?escape\w*\s*\("
    r"|(?:[\w$.]+\.\s*)?htmlEscape\w*\s*\("
    r"|(?:[\w$.]+\.\s*)?htmlEncode\w*\s*\("
    r"|(?:[\w$.]+\.\s*)?encodeFor\w*\s*\("
    r"|Encode\s*\.\s*for(?:Html|JavaScript|Xml|Css|Uri)\w*\s*\("
    r"|URLEncoder\.encode\w*\s*\("
    r"|Jsoup\.clean\s*\("
    r"|escapeXml\w*\s*\(|sanitize\w*\s*\(|cleanInput\w*\s*\("
    r"|(?:Integer|Long|Short|Byte)\.parse(?:Int|Long|Short|Byte)\s*\("
    r"|(?:Double|Float)\.parse(?:Double|Float)\s*\("
    r"|(?:Integer|Long|Short|Byte|Double|Float|Boolean)\.valueOf\s*\("
    r"|Boolean\.parseBoolean\s*\("
    r")"
)

_NUMERIC_TYPES = frozenset({
    "int", "long", "short", "byte", "char", "double", "float", "boolean",
    "Integer", "Long", "Short", "Byte", "Character", "Double", "Float", "Boolean",
    "BigDecimal", "BigInteger", "AtomicInteger", "AtomicLong",
})

_NON_CARRIER_TYPE_RE = re.compile(
    r"(?:PrintWriter|ServletOutputStream|JspWriter|HttpServletRequest|HttpServletResponse|"
    r"HttpSession|ServletInputStream|Connection|Statement|"
    r"PreparedStatement|CallableStatement|ResultSet|Process|ProcessBuilder|"
    r"BufferedReader|BufferedWriter|InputStream|OutputStream|Reader|Writer|"
    r"Exception|Throwable|RuntimeException|IOException|SQLException|InterruptedException|"
    r"Logger|RowMapper)"
)

_CARRIER_TYPE_RE = re.compile(
    r"(?:String|CharSequence|\bvar\b|\bObject\b|List<|ArrayList<|Collection<|Set<|Map<)"
)

_WRITER_PARAM_TYPE_RE = re.compile(r"\b(?:PrintWriter|ServletOutputStream|JspWriter)\b")

_SOURCE_METHODS = frozenset({
    "getParameter", "getParameterValues", "getParameterMap", "getParameterNames",
    "getHeader", "getHeaders", "getHeaderNames", "getQueryString", "getRequestURI",
    "getRequestURL", "getServletPath", "getPathInfo", "getRemoteUser",
    "getCookies", "getPart", "getParts", "getReader", "getInputStream",
    "nextLine", "readLine", "readPassword",
    "readAllLines", "readAllBytes", "readString", "readUTF", "readObject",
    "getenv", "showInputDialog",
})

_UNIV_SANITIZER_NAMES = frozenset({
    "parseInt", "parseLong", "parseShort", "parseByte", "parseDouble", "parseFloat",
    "parseBoolean", "valueOf", "toInt", "toLong", "toDouble",
})

_NON_VALIDATOR_IS_METHODS = frozenset({
    "isEmpty", "isBlank", "isNull", "isNotNull", "isNotEmpty", "isNotBlank",
    "isPresent", "isClosed", "isOpen", "isDone", "isAlive", "isNaN", "isInfinite",
    "isDirectory", "isFile", "isAbsolute", "isHidden", "isInterface", "isArray",
    "isPrimitive", "isAssignableFrom", "isInstance", "isAnnotationPresent", "isEqual",
    "isEnabled", "isSelected", "isVisible", "isValid",
})

_STRING_PRESERVING_METHODS = frozenset({
    "trim", "strip", "stripLeading", "stripTrailing", "toLowerCase", "toUpperCase",
    "substring", "subSequence", "toString", "intern", "concat", "repeat",
    "replace", "replaceFirst", "replaceAll", "formatted",
})

_SQL_EXEC_METHODS = frozenset({
    "createQuery", "createNativeQuery", "createSQLQuery",
    "executeQuery", "executeUpdate", "executeBatch", "executeLargeBatch",
    "executeLargeUpdate", "addBatch", "execute",
    "query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet",
})
_SQL_PREP_METHODS = frozenset({"prepareStatement", "prepareCall"})
_SQL_TEMPLATE_METHODS = frozenset({"query", "queryForObject", "queryForList", "queryForMap", "update", "batchUpdate", "execute"})

_XSS_WRITE_METHODS = frozenset({"print", "println", "write", "append", "printf", "format"})

_SHELL_BINS = frozenset({
    "sh", "/bin/sh", "bash", "/bin/bash", "zsh", "dash", "ksh",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
})



def _mask_strings(text: str) -> str:
    """Remplace le contenu des littéraux "..." et '...' par des espaces (positions conservées)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
                i += 1
                continue
            out.append(" " if ch != "\t" else "\t")
            i += 1
            continue
        if ch == '"' or ch == "'":
            in_str = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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


def _split_top_args(arg: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in arg:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur:
        args.append("".join(cur))
    return [a.strip() for a in args if a.strip()]


@dataclass
class Stmt:
    """Énoncé logique Java reconstruit (conservé pour remediation.py & pipeline.py)."""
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
class TaintState:
    tainted: frozenset[str] = frozenset()
    validated_at: dict[int, frozenset[str]] = field(default_factory=dict)
    writers: frozenset[str] = frozenset()
    builder_assigns: dict[str, list] = field(default_factory=dict)
    sb_appends: list[tuple[int, str, str]] = field(default_factory=list)




@dataclass
class MethodSummary:
    """Résumé inter-méthodes d'une méthode Java."""
    key: tuple[str, str, int, int]
    decl: MethodDecl
    returns_source_cwes: set[str] = field(default_factory=set)
    return_param_deps: set[int] = field(default_factory=set)
    is_builder_return: bool = False


@dataclass
class ExprTaint:
    cwes: set[str] = field(default_factory=set)
    first_line: int = 0
    is_builder_concat: bool = False
    builder_lines: list[tuple[int, set[str]]] = field(default_factory=list)
    bare_var: Optional[str] = None
    is_string_array_or_list: bool = False
    has_shell_marker: bool = False
    literal_strings: list[str] = field(default_factory=list)


@dataclass
class _Env:
    """État de teinte sensible au flux pour un bloc/méthode."""
    vars: dict[str, set[str]] = field(default_factory=dict)
    builders: dict[str, list[tuple[int, set[str]]]] = field(default_factory=dict)
    validated: dict[str, set[str]] = field(default_factory=dict)
    writers: set[str] = field(default_factory=set)
    runtimes: set[str] = field(default_factory=set)
    pbs: set[str] = field(default_factory=set)
    numeric_vars: set[str] = field(default_factory=set)
    scanners: set[str] = field(default_factory=set)
    cookies: set[str] = field(default_factory=set)
    string_lists: set[str] = field(default_factory=set)
    list_has_shell: dict[str, bool] = field(default_factory=dict)

    def clone(self) -> "_Env":
        return _Env(
            vars={k: set(v) for k, v in self.vars.items()},
            builders={k: [(ln, set(c)) for ln, c in v] for k, v in self.builders.items()},
            validated={k: set(v) for k, v in self.validated.items()},
            writers=set(self.writers),
            runtimes=set(self.runtimes),
            pbs=set(self.pbs),
            numeric_vars=set(self.numeric_vars),
            scanners=set(self.scanners),
            cookies=set(self.cookies),
            string_lists=set(self.string_lists),
            list_has_shell=dict(self.list_has_shell),
        )

    def merge_from(self, other: "_Env", intersect_validated: bool = True) -> None:
        for k, v in other.vars.items():
            if v:
                self.vars.setdefault(k, set()).update(v)
        for k, lst in other.builders.items():
            cur = self.builders.setdefault(k, [])
            for item in lst:
                if item not in cur:
                    cur.append((item[0], set(item[1])))
        if intersect_validated:
            for k in list(self.validated.keys()):
                if k in other.validated:
                    self.validated[k] &= other.validated[k]
                else:
                    del self.validated[k]
        else:
            for k, v in other.validated.items():
                self.validated.setdefault(k, set()).update(v)
        self.writers |= other.writers
        self.runtimes |= other.runtimes
        self.pbs |= other.pbs
        self.numeric_vars |= other.numeric_vars
        self.scanners |= other.scanners
        self.cookies |= other.cookies
        self.string_lists |= other.string_lists
        for k, v in other.list_has_shell.items():
            if v:
                self.list_has_shell[k] = True


def _base_type_name(type_str: str) -> str:
    t = type_str.split("<", 1)[0].replace("[]", "").replace("...", "").strip()
    if "." in t:
        t = t.rsplit(".", 1)[-1]
    return t


def _is_numeric_type(type_str: str) -> bool:
    base = _base_type_name(type_str)
    if "[]" in type_str and base in ("char", "byte"):
        return False
    return base in _NUMERIC_TYPES


def _is_carrier_type(type_str: str) -> bool:
    if _NON_CARRIER_TYPE_RE.search(type_str):
        return False
    if _is_numeric_type(type_str):
        return False
    return bool(_CARRIER_TYPE_RE.search(type_str))


def _receiver_name(expr: Optional[Expr]) -> str:
    if expr is None:
        return ""
    if isinstance(expr, IdentExpr):
        return expr.name
    if isinstance(expr, FieldAccessExpr):
        base = _receiver_name(expr.target)
        return f"{base}.{expr.name}" if base else expr.name
    if isinstance(expr, CallExpr):
        base = _receiver_name(expr.target)
        return f"{base}.{expr.name}()" if base else f"{expr.name}()"
    return ""


def _root_ident(expr: Optional[Expr]) -> Optional[str]:
    while expr is not None:
        if isinstance(expr, IdentExpr):
            return expr.name
        if isinstance(expr, FieldAccessExpr):
            if isinstance(expr.target, IdentExpr) and expr.target.name == "this":
                return expr.name
            expr = expr.target
            continue
        if isinstance(expr, CallExpr):
            expr = expr.target
            continue
        if isinstance(expr, ArrayAccessExpr):
            expr = expr.target
            continue
        if isinstance(expr, CastExpr):
            expr = expr.expr
            continue
        return None
    return None


def _is_safe_string_source_expr(expr: Expr) -> bool:
    """True for expressions that inherently return safe/constant or non-user values."""
    return isinstance(expr, LiteralExpr)


def _stmt_always_exits(stmt: Optional[AstStmt]) -> bool:
    if stmt is None:
        return False
    if isinstance(stmt, (ReturnStmt, ThrowStmt)):
        return True
    if isinstance(stmt, BlockStmt):
        return any(_stmt_always_exits(s) for s in stmt.stmts)
    if isinstance(stmt, IfStmt):
        return _stmt_always_exits(stmt.then_stmt) and _stmt_always_exits(stmt.else_stmt)
    return False


def _validator_info(cond: Expr) -> tuple[set[str], set[str]]:
    """Return (positively_validated_vars, negatively_validated_vars) from a condition."""
    pos: set[str] = set()
    neg: set[str] = set()

    def _is_validator_call(c: CallExpr) -> Optional[list[str]]:
        name = c.name
        recv = _receiver_name(c.target)
        if name == "matches":
            if c.target is not None:
                if isinstance(c.target, CallExpr) and c.target.name == "matcher" and c.target.args:
                    v = _root_ident(c.target.args[0])
                    return [v] if v else []
                if len(c.args) == 1 and isinstance(c.args[0], LiteralExpr) and c.args[0].value in (".*", ".+"):
                    return []
                v = _root_ident(c.target)
                return [v] if v else []
            return []
        if name == "matcher" and c.args:
            v = _root_ident(c.args[0])
            return [v] if v else []
        if name in _NON_VALIDATOR_IS_METHODS and not c.args:
            return None
        if name.startswith(("validate", "check", "verify")) or (
            name.startswith("is") and len(name) > 2 and name[2].isupper() and (c.args or "Validator" in recv)
        ):
            out = []
            for a in c.args:
                v = _root_ident(a)
                if v:
                    out.append(v)
            return out
        return None

    def _walk(e: Expr, polarity: bool) -> None:
        if isinstance(e, UnaryExpr) and e.op == "!":
            _walk(e.operand, not polarity)
            return
        if isinstance(e, BinaryExpr):
            if e.op == "&&" and polarity:
                _walk(e.left, True)
                _walk(e.right, True)
                return
            if e.op == "||" and not polarity:
                _walk(e.left, False)
                _walk(e.right, False)
                return
            if e.op in ("==", "!=") and isinstance(e.right, LiteralExpr) and e.right.kind == "BOOL":
                want = (e.right.value == "true")
                if e.op == "!=":
                    want = not want
                _walk(e.left, polarity if want else not polarity)
                return
        if isinstance(e, CallExpr):
            vs = _is_validator_call(e)
            if vs:
                if polarity:
                    pos.update(vs)
                else:
                    neg.update(vs)

    _walk(cond, True)
    return pos, neg


def _sanitizer_cwes(call: CallExpr) -> Optional[set[str]]:
    """If `call` is a sanitizer, return the set of CWEs it neutralizes (or None)."""
    name = call.name
    recv = _receiver_name(call.target)
    low_name = name.lower()
    low_recv = recv.lower()

    if name in _UNIV_SANITIZER_NAMES and any(
        k in low_recv for k in ("integer", "long", "short", "byte", "double", "float", "boolean", "validator", "numberutils")
    ):
        return set(ALL_CWES)
    if low_name.startswith(("sanitize", "cleaninput")):
        return set(ALL_CWES)
    if name == "clean" and "jsoup" in low_recv:
        return set(ALL_CWES)

    if low_name.startswith(("escapesql", "encodeforsql")):
        return {"CWE-89"}

    if (
        low_name.startswith(("escapehtml", "htmlescape", "htmlencode", "escapexml", "escapeecmascript", "encodeforhtml", "encodeforjavascript", "encodeforxml", "encodeforcss", "encodeforurl"))
        or ("encode" in low_recv and low_name.startswith(("forhtml", "forjavascript", "forxml", "forcss", "foruri")))
        or (name == "encode" and "urlencoder" in low_recv)
        or (low_name.startswith("escape") and any(k in low_recv for k in ("html", "xml", "escape", "xss", "encode")))
    ):
        return {"CWE-79"}

    if low_name.startswith("escape"):
        return {"CWE-79"}

    return None




class _ASTTaintEngine:
    """Analyseur intra- et inter-méthodes basé sur CompilationUnit."""

    def __init__(
        self,
        cu: CompilationUnit,
        filename: str,
        raw_lines: list[str],
        taint_params: bool = False,
        param_boundary_taint: bool = True,
        external_summaries: Optional[dict[str, MethodSummary]] = None,
    ):
        self.cu = cu
        self.filename = filename
        self.raw_lines = raw_lines
        self.taint_params = taint_params
        self.param_boundary_taint = param_boundary_taint
        self.external_summaries = external_summaries or {}

        self.methods: list[MethodDecl] = cu.all_methods
        self.summaries: dict[tuple[str, str, int, int], MethodSummary] = {}
        self.by_name_arity: dict[tuple[str, int], list[MethodSummary]] = {}
        for m in self.methods:
            if m.name == "<init_block>":
                continue
            key = (m.class_name, m.name, len(m.params), m.start_line)
            s = MethodSummary(key=key, decl=m)
            self.summaries[key] = s
            self.by_name_arity.setdefault((m.name, len(m.params)), []).append(s)

        self.field_taint: dict[str, set[str]] = {}
        self.private_callee_tainted_args: dict[tuple[str, str, int, int], dict[int, set[str]]] = {}
        self.private_callee_has_callers: set[tuple[str, str, int, int]] = set()

        self.method_envs: dict[tuple[int, int], _Env] = {}

    def _resolve_callee(self, call: CallExpr, current_class: str) -> Optional[MethodSummary]:
        if call.target is not None:
            rname = _receiver_name(call.target)
            if rname not in ("", "this", "super", current_class):
                ext = self.external_summaries.get(f"{call.name}/{len(call.args)}")
                return ext
        cands = self.by_name_arity.get((call.name, len(call.args)), [])
        for c in cands:
            if c.decl.class_name == current_class:
                return c
        if cands:
            return cands[0]
        return self.external_summaries.get(f"{call.name}/{len(call.args)}")

    def run(self) -> list[Finding]:
        for _ in range(3):
            changed = False
            for m in self.methods:
                env = self._initial_env_for_method(m)
                ret_cwes, ret_deps, has_builder_ret = self._analyze_block(
                    m.body, env, m, emit=False
                )
                if m.name != "<init_block>":
                    key = (m.class_name, m.name, len(m.params), m.start_line)
                    s = self.summaries[key]
                    if ret_cwes != s.returns_source_cwes or ret_deps != s.return_param_deps:
                        s.returns_source_cwes = set(ret_cwes)
                        s.return_param_deps = set(ret_deps)
                        s.is_builder_return = has_builder_ret
                        changed = True
            if not changed:
                break

        findings: list[Finding] = []
        seen: set[tuple[str, int, str, str]] = set()

        for m in self.methods:
            env = self._initial_env_for_method(m)
            local_findings: list[Finding] = []
            self._analyze_block(m.body, env, m, emit=True, out=local_findings)
            self.method_envs[(m.start_line, m.end_line)] = env
            for f in local_findings:
                key = (f.cwe, f.line, f.function, f.sink)
                if key not in seen:
                    seen.add(key)
                    findings.append(f)

        if self.cu.top_stmts:
            top_m = MethodDecl("<top-level>", "<top-level>", "void", [], BlockStmt(1, len(self.raw_lines), self.cu.top_stmts), 1, len(self.raw_lines))
            env = self._initial_env_for_method(top_m)
            local_findings = []
            self._analyze_block(top_m.body, env, top_m, emit=True, out=local_findings)
            self.method_envs[(1, len(self.raw_lines))] = env
            for f in local_findings:
                key = (f.cwe, f.line, f.function, f.sink)
                if key not in seen:
                    seen.add(key)
                    findings.append(f)

        findings.sort(key=lambda f: (f.line, f.cwe, f.sink))
        return findings

    def _initial_env_for_method(self, m: MethodDecl) -> _Env:
        env = _Env()
        for fld in self.cu.all_fields:
            if fld.class_name == m.class_name:
                if _is_numeric_type(fld.type_name):
                    env.numeric_vars.add(fld.name)
                if fld.name in self.field_taint:
                    env.vars[fld.name] = set(self.field_taint[fld.name])

        key = (m.class_name, m.name, len(m.params), m.start_line)
        is_private = "private" in m.modifiers
        has_callers = key in self.private_callee_has_callers

        for idx, p in enumerate(m.params):
            if _WRITER_PARAM_TYPE_RE.search(p.type_name):
                env.writers.add(p.name)
                continue
            if "ProcessBuilder" in p.type_name:
                env.pbs.add(p.name)
                continue
            if "Runtime" in p.type_name:
                env.runtimes.add(p.name)
                continue
            if _is_numeric_type(p.type_name):
                env.numeric_vars.add(p.name)
                continue
            if _NON_CARRIER_TYPE_RE.search(p.type_name):
                continue

            if is_private:
                if has_callers:
                    arg_cwes = self.private_callee_tainted_args.get(key, {}).get(idx, set())
                    if arg_cwes:
                        env.vars[p.name] = set(arg_cwes)
                elif self.taint_params and len(self.methods) <= 1:
                    env.vars[p.name] = set(ALL_CWES)
            elif self.taint_params or (self.param_boundary_taint and _is_carrier_type(p.type_name)):
                env.vars[p.name] = set(ALL_CWES)
        return env


    def _eval_expr(self, expr: Optional[Expr], env: _Env, m: MethodDecl) -> ExprTaint:
        if expr is None:
            return ExprTaint()

        if isinstance(expr, LiteralExpr):
            if expr.kind in ("STRING", "TEXT_BLOCK"):
                return ExprTaint(literal_strings=[expr.value])
            return ExprTaint()

        if isinstance(expr, IdentExpr):
            if expr.name in env.numeric_vars:
                return ExprTaint(bare_var=expr.name)
            raw_cwes = set(env.vars.get(expr.name, set()))
            val_cwes = env.validated.get(expr.name, set())
            cwes = raw_cwes - val_cwes
            blines = [(ln, set(c - val_cwes)) for ln, c in env.builders.get(expr.name, []) if (c - val_cwes)]
            return ExprTaint(
                cwes=cwes,
                first_line=expr.line if cwes else 0,
                builder_lines=blines,
                bare_var=expr.name,
                is_string_array_or_list=(expr.name in env.string_lists),
                has_shell_marker=env.list_has_shell.get(expr.name, False),
            )

        if isinstance(expr, FieldAccessExpr):
            if expr.name in ("length", "size"):
                return ExprTaint()
            if isinstance(expr.target, IdentExpr) and expr.target.name == "this":
                cwes = set(env.vars.get(expr.name, self.field_taint.get(expr.name, set())))
                val_cwes = env.validated.get(expr.name, set())
                cwes -= val_cwes
                return ExprTaint(cwes=cwes, first_line=expr.line if cwes else 0, bare_var=expr.name)
            t = self._eval_expr(expr.target, env, m)
            return ExprTaint(cwes=t.cwes, first_line=t.first_line or (expr.line if t.cwes else 0))

        if isinstance(expr, ArrayAccessExpr):
            t = self._eval_expr(expr.target, env, m)
            return ExprTaint(cwes=t.cwes, first_line=expr.line if t.cwes else 0)

        if isinstance(expr, UnaryExpr):
            if expr.op in ("!", "~"):
                return ExprTaint()
            return self._eval_expr(expr.operand, env, m)

        if isinstance(expr, CastExpr):
            if _is_numeric_type(expr.type_name):
                return ExprTaint()
            return self._eval_expr(expr.expr, env, m)

        if isinstance(expr, BinaryExpr):
            if expr.op == "+":
                lt = self._eval_expr(expr.left, env, m)
                rt = self._eval_expr(expr.right, env, m)
                cwes = lt.cwes | rt.cwes
                lines = [x for x in (lt.first_line, rt.first_line) if x > 0]
                blines = list(lt.builder_lines) + list(rt.builder_lines)
                return ExprTaint(
                    cwes=cwes,
                    first_line=min(lines) if lines else 0,
                    is_builder_concat=True,
                    builder_lines=blines,
                    literal_strings=lt.literal_strings + rt.literal_strings,
                )
            return ExprTaint()

        if isinstance(expr, TernaryExpr):
            tt = self._eval_expr(expr.then_expr, env, m)
            et = self._eval_expr(expr.else_expr, env, m)
            cwes = tt.cwes | et.cwes
            lines = [x for x in (tt.first_line, et.first_line) if x > 0]
            return ExprTaint(
                cwes=cwes,
                first_line=min(lines) if lines else 0,
                is_builder_concat=tt.is_builder_concat or et.is_builder_concat,
                builder_lines=tt.builder_lines + et.builder_lines,
            )

        if isinstance(expr, NewExpr):
            btype = _base_type_name(expr.type_name)
            all_items = expr.args + expr.array_init
            cwes: set[str] = set()
            lines: list[int] = []
            blines: list[tuple[int, set[str]]] = []
            lits: list[str] = []
            is_concat = False
            for a in all_items:
                at = self._eval_expr(a, env, m)
                cwes |= at.cwes
                if at.first_line:
                    lines.append(at.first_line)
                blines.extend(at.builder_lines)
                lits.extend(at.literal_strings)
                if at.is_builder_concat:
                    is_concat = True
            has_shell = any(s.strip().lower() in _SHELL_BINS for s in lits) or ("-c" in lits) or ("/c" in lits)
            return ExprTaint(
                cwes=cwes,
                first_line=min(lines) if lines else 0,
                is_builder_concat=is_concat or (btype in ("StringBuilder", "StringBuffer") and bool(cwes)),
                builder_lines=blines,
                is_string_array_or_list=("[]" in expr.type_name or btype == "Array"),
                has_shell_marker=has_shell,
                literal_strings=lits,
            )

        if isinstance(expr, JspOutExpr):
            has_src = bool(_SOURCE_CALL_RE.search(expr.code))
            cwes = set(ALL_CWES) if has_src else set()
            if not cwes:
                for tok in re.findall(r"[A-Za-z_]\w*", expr.code):
                    cwes |= (env.vars.get(tok, set()) - env.validated.get(tok, set()))
            return ExprTaint(cwes=cwes, first_line=expr.line if cwes else 0)

        if isinstance(expr, CallExpr):
            return self._eval_call(expr, env, m)

        if isinstance(expr, AssignExpr):
            return self._eval_expr(expr.value, env, m)

        return ExprTaint()

    def _eval_call(self, call: CallExpr, env: _Env, m: MethodDecl) -> ExprTaint:
        name = call.name
        recv = _receiver_name(call.target)
        low_recv = recv.lower()

        if name in _SOURCE_METHODS:
            return ExprTaint(cwes=set(ALL_CWES), first_line=call.name_line or call.line)
        if name == "next" and (root := _root_ident(call.target)) and root in env.scanners:
            return ExprTaint(cwes=set(ALL_CWES), first_line=call.name_line or call.line)
        if name == "getValue":
            root = _root_ident(call.target)
            if (root and root in env.cookies) or "cookie" in low_recv:
                return ExprTaint(cwes=set(ALL_CWES), first_line=call.name_line or call.line)
        if name == "getProperty" and ("system" in low_recv or "prop" in low_recv):
            return ExprTaint(cwes=set(ALL_CWES), first_line=call.name_line or call.line)

        san = _sanitizer_cwes(call)
        if san is not None:
            cwes: set[str] = set()
            lines: list[int] = []
            for a in call.args:
                at = self._eval_expr(a, env, m)
                rem = at.cwes - san
                if rem:
                    cwes |= rem
                    if at.first_line:
                        lines.append(at.first_line)
            return ExprTaint(cwes=cwes, first_line=min(lines) if lines else 0)

        if name in ("get", "getOrDefault") and call.target is not None:
            tt = self._eval_expr(call.target, env, m)
            return ExprTaint(cwes=tt.cwes, first_line=tt.first_line)

        if name in ("getInt", "getLong", "getDouble", "getFloat", "getBoolean", "next", "hasNext", "size", "length", "indexOf", "compareTo"):
            return ExprTaint()

        if name == "toString" and call.target is not None:
            tt = self._eval_expr(call.target, env, m)
            return ExprTaint(
                cwes=tt.cwes,
                first_line=tt.first_line,
                is_builder_concat=tt.is_builder_concat,
                builder_lines=tt.builder_lines,
                bare_var=tt.bare_var,
            )

        if (name in ("format", "join") and (recv == "String" or "String" in recv)) or name in ("formatted", "concat"):
            tt = self._eval_expr(call.target, env, m) if name in ("formatted", "concat") else ExprTaint()
            cwes = set(tt.cwes)
            lines = [tt.first_line] if tt.first_line else []
            blines = list(tt.builder_lines)
            for a in call.args:
                at = self._eval_expr(a, env, m)
                cwes |= at.cwes
                if at.first_line:
                    lines.append(at.first_line)
                blines.extend(at.builder_lines)
            return ExprTaint(
                cwes=cwes,
                first_line=min(lines) if lines else 0,
                is_builder_concat=True,
                builder_lines=blines,
            )

        if (name == "asList" and "Arrays" in recv) or (name == "of" and "List" in recv) or (name == "singletonList" and "Collections" in recv):
            cwes = set()
            lines = []
            blines = []
            lits = []
            is_concat = False
            for a in call.args:
                at = self._eval_expr(a, env, m)
                cwes |= at.cwes
                if at.first_line:
                    lines.append(at.first_line)
                blines.extend(at.builder_lines)
                lits.extend(at.literal_strings)
                if at.is_builder_concat:
                    is_concat = True
            has_shell = any(s.strip().lower() in _SHELL_BINS for s in lits) or ("-c" in lits) or ("/c" in lits)
            return ExprTaint(
                cwes=cwes,
                first_line=min(lines) if lines else 0,
                is_builder_concat=is_concat,
                builder_lines=blines,
                is_string_array_or_list=True,
                has_shell_marker=has_shell,
                literal_strings=lits,
            )

        if name in _STRING_PRESERVING_METHODS or (name == "valueOf" and "String" in recv):
            tt = self._eval_expr(call.target, env, m) if call.target is not None else ExprTaint()
            cwes = set(tt.cwes)
            lines = [tt.first_line] if tt.first_line else []
            blines = list(tt.builder_lines)
            for a in call.args:
                at = self._eval_expr(a, env, m)
                cwes |= at.cwes
                if at.first_line:
                    lines.append(at.first_line)
                blines.extend(at.builder_lines)
            return ExprTaint(
                cwes=cwes,
                first_line=min(lines) if lines else 0,
                is_builder_concat=tt.is_builder_concat,
                builder_lines=blines,
                bare_var=tt.bare_var if not call.args else None,
            )

        summary = self._resolve_callee(call, m.class_name)
        if summary is not None:
            cwes = set(summary.returns_source_cwes)
            lines = [call.name_line or call.line] if cwes else []
            for idx, a in enumerate(call.args):
                at = self._eval_expr(a, env, m)
                if idx in summary.return_param_deps and at.cwes:
                    cwes |= at.cwes
                    lines.append(at.first_line or call.line)
            return ExprTaint(cwes=cwes, first_line=min(lines) if lines else 0)

        if name in ("append", "insert") and call.target is not None:
            tt = self._eval_expr(call.target, env, m)
            cwes = set(tt.cwes)
            lines = [tt.first_line] if tt.first_line else []
            blines = list(tt.builder_lines)
            val_arg = call.args[-1] if call.args else None
            if val_arg is not None:
                at = self._eval_expr(val_arg, env, m)
                if at.cwes:
                    cwes |= at.cwes
                    lines.append(at.first_line or call.name_line or call.line)
                    blines.append((at.first_line or call.name_line or call.line, set(at.cwes)))
            return ExprTaint(cwes=cwes, first_line=min(lines) if lines else 0, is_builder_concat=True, builder_lines=blines)

        if call.target is not None:
            tt = self._eval_expr(call.target, env, m)
            if tt.cwes:
                return ExprTaint(cwes=tt.cwes, first_line=tt.first_line or call.line)
        return ExprTaint()


    def _record_private_call(self, call: CallExpr, env: _Env, m: MethodDecl) -> None:
        summary = self._resolve_callee(call, m.class_name)
        if summary is None or summary.decl is m:
            return
        if "private" not in summary.decl.modifiers:
            return
        self.private_callee_has_callers.add(summary.key)
        arg_map = self.private_callee_tainted_args.setdefault(summary.key, {})
        for idx, a in enumerate(call.args):
            at = self._eval_expr(a, env, m)
            if at.cwes:
                arg_map.setdefault(idx, set()).update(at.cwes)

    def _analyze_block(
        self,
        block: Optional[BlockStmt],
        env: _Env,
        m: MethodDecl,
        emit: bool,
        out: Optional[list[Finding]] = None,
    ) -> tuple[set[str], set[int], bool]:
        """Analyze a BlockStmt sequentially. Returns (ret_source_cwes, ret_param_deps, has_builder_ret)."""
        ret_cwes: set[str] = set()
        ret_deps: set[int] = set()
        has_builder_ret = False
        if block is None:
            return ret_cwes, ret_deps, has_builder_ret

        param_names = {p.name: i for i, p in enumerate(m.params)}
        var_param_deps: dict[str, set[int]] = {p.name: {i} for i, p in enumerate(m.params)}

        def _expr_param_deps(e: Optional[Expr]) -> set[int]:
            if e is None:
                return set()
            if isinstance(e, IdentExpr):
                return set(var_param_deps.get(e.name, set()))
            if isinstance(e, FieldAccessExpr):
                return _expr_param_deps(e.target)
            if isinstance(e, ArrayAccessExpr):
                return _expr_param_deps(e.target)
            if isinstance(e, BinaryExpr) and e.op == "+":
                return _expr_param_deps(e.left) | _expr_param_deps(e.right)
            if isinstance(e, TernaryExpr):
                return _expr_param_deps(e.then_expr) | _expr_param_deps(e.else_expr)
            if isinstance(e, NewExpr):
                d: set[int] = set()
                for a in e.args + e.array_init:
                    d |= _expr_param_deps(a)
                return d
            if isinstance(e, CallExpr):
                if _sanitizer_cwes(e) is not None or e.name in ("get", "getOrDefault"):
                    return set()
                d = _expr_param_deps(e.target)
                for a in e.args:
                    d |= _expr_param_deps(a)
                return d
            return set()

        def _walk_stmt(s: AstStmt) -> None:
            nonlocal ret_cwes, ret_deps, has_builder_ret

            if isinstance(s, BlockStmt):
                for sub in s.stmts:
                    _walk_stmt(sub)
                return

            if isinstance(s, VarDeclStmt):
                btype = _base_type_name(s.type_name)
                is_num = _is_numeric_type(s.type_name)
                is_writer_t = bool(_WRITER_PARAM_TYPE_RE.search(s.type_name))
                is_rt_t = (btype == "Runtime")
                is_pb_t = (btype == "ProcessBuilder")
                is_sc_t = (btype == "Scanner")
                is_cookie_t = (btype == "Cookie")
                is_list_t = (btype in ("List", "ArrayList", "LinkedList") or "[]" in s.type_name)

                for item in s.items:
                    vname = item.name
                    if is_num:
                        env.numeric_vars.add(vname)
                    if is_writer_t:
                        env.writers.add(vname)
                    if is_rt_t:
                        env.runtimes.add(vname)
                    if is_pb_t:
                        env.pbs.add(vname)
                    if is_sc_t:
                        env.scanners.add(vname)
                    if is_cookie_t:
                        env.cookies.add(vname)
                    if is_list_t:
                        env.string_lists.add(vname)

                    if item.init is None:
                        continue

                    self._scan_expr_calls(item.init, env, m, emit, out)
                    self._update_special_types(vname, item.init, env)

                    if is_num:
                        env.vars.pop(vname, None)
                        env.builders.pop(vname, None)
                        var_param_deps.pop(vname, None)
                        continue

                    var_param_deps[vname] = _expr_param_deps(item.init)
                    it = self._eval_expr(item.init, env, m)
                    if it.cwes:
                        env.vars[vname] = set(it.cwes)
                        env.validated.pop(vname, None)
                        if it.builder_lines:
                            env.builders[vname] = list(it.builder_lines)
                        elif it.is_builder_concat:
                            env.builders[vname] = [(it.first_line or item.line, set(it.cwes))]
                        if it.has_shell_marker:
                            env.list_has_shell[vname] = True
                    else:
                        env.vars.pop(vname, None)
                        env.builders.pop(vname, None)
                return

            if isinstance(s, ExprStmt):
                e = s.expr
                if isinstance(e, AssignExpr):
                    self._handle_assign(e, env, m, emit, out, var_param_deps, _expr_param_deps)
                else:
                    self._scan_expr_calls(e, env, m, emit, out)
                    pos_v, _ = _validator_info(e)
                    for v in pos_v:
                        env.validated.setdefault(v, set()).update(ALL_CWES)
                return

            if isinstance(s, ReturnStmt):
                if s.expr is not None:
                    self._scan_expr_calls(s.expr, env, m, emit, out)
                    rt = self._eval_expr(s.expr, env, m)
                    deps = _expr_param_deps(s.expr)
                    ret_deps |= deps
                    if rt.cwes:
                        if not deps:
                            ret_cwes |= rt.cwes
                        else:
                            sub_env = env.clone()
                            for pn in param_names:
                                sub_env.vars.pop(pn, None)
                                sub_env.builders.pop(pn, None)
                            sub_rt = self._eval_expr(s.expr, sub_env, m)
                            ret_cwes |= sub_rt.cwes
                    if rt.is_builder_concat or rt.builder_lines:
                        has_builder_ret = True
                return

            if isinstance(s, ThrowStmt):
                if s.expr is not None:
                    self._scan_expr_calls(s.expr, env, m, emit, out)
                return

            if isinstance(s, IfStmt):
                self._scan_expr_calls(s.cond, env, m, emit, out)
                pos_v, neg_v = _validator_info(s.cond)

                then_env = env.clone()
                for v in pos_v:
                    then_env.validated.setdefault(v, set()).update(ALL_CWES)
                self._analyze_stmt_in_env(s.then_stmt, then_env, m, emit, out, _walk_stmt_helper=True)

                else_env = env.clone()
                for v in neg_v:
                    else_env.validated.setdefault(v, set()).update(ALL_CWES)
                if s.else_stmt is not None:
                    self._analyze_stmt_in_env(s.else_stmt, else_env, m, emit, out, _walk_stmt_helper=True)

                then_exits = _stmt_always_exits(s.then_stmt)
                else_exits = _stmt_always_exits(s.else_stmt)

                if then_exits and not else_exits:
                    env.vars = else_env.vars
                    env.builders = else_env.builders
                    env.validated = else_env.validated
                    env.writers |= else_env.writers
                elif else_exits and not then_exits:
                    env.vars = then_env.vars
                    env.builders = then_env.builders
                    env.validated = then_env.validated
                    env.writers |= then_env.writers
                elif not then_exits and not else_exits:
                    env.merge_from(then_env, intersect_validated=False)
                    env.merge_from(else_env, intersect_validated=True)
                return

            if isinstance(s, LoopStmt):
                for init_s in s.init_stmts:
                    _walk_stmt(init_s)
                if s.cond is not None:
                    self._scan_expr_calls(s.cond, env, m, emit, out)
                if s.iterable is not None:
                    self._scan_expr_calls(s.iterable, env, m, emit, out)
                    if s.iter_var is not None:
                        vtype, vname = s.iter_var
                        if not _is_numeric_type(vtype):
                            it = self._eval_expr(s.iterable, env, m)
                            if it.cwes:
                                env.vars[vname] = set(it.cwes)
                loop_env = env.clone()
                self._analyze_stmt_in_env(s.body, loop_env, m, emit, out, _walk_stmt_helper=True)
                env.merge_from(loop_env, intersect_validated=False)
                for u in s.updates:
                    self._scan_expr_calls(u, env, m, emit, out)
                return

            if isinstance(s, TryStmt):
                for res in s.resources:
                    _walk_stmt(res)
                _walk_stmt(s.try_block)
                for _ct, _cn, cblk in s.catches:
                    cenv = env.clone()
                    self._analyze_stmt_in_env(cblk, cenv, m, emit, out, _walk_stmt_helper=True)
                    env.merge_from(cenv, intersect_validated=False)
                if s.finally_block is not None:
                    _walk_stmt(s.finally_block)
                return

            if isinstance(s, SwitchStmt):
                self._scan_expr_calls(s.expr, env, m, emit, out)
                for sub in s.stmts:
                    _walk_stmt(sub)
                return

        self._cur_walk_fn = _walk_stmt
        for st in block.stmts:
            _walk_stmt(st)
        return ret_cwes, ret_deps, has_builder_ret

    def _analyze_stmt_in_env(
        self,
        stmt: AstStmt,
        env: _Env,
        m: MethodDecl,
        emit: bool,
        out: Optional[list[Finding]],
        _walk_stmt_helper: bool = False,
    ) -> None:
        blk = stmt if isinstance(stmt, BlockStmt) else BlockStmt(stmt.line, stmt.end_line, [stmt])
        self._analyze_block(blk, env, m, emit, out)

    def _update_special_types(self, vname: str, rhs: Expr, env: _Env) -> None:
        if isinstance(rhs, CallExpr):
            if rhs.name in ("getWriter", "getOutputStream"):
                env.writers.add(vname)
            elif rhs.name == "getRuntime" and "Runtime" in _receiver_name(rhs.target):
                env.runtimes.add(vname)
            elif rhs.name == "getCookies":
                env.cookies.add(vname)
        elif isinstance(rhs, NewExpr):
            bt = _base_type_name(rhs.type_name)
            if bt == "ProcessBuilder":
                env.pbs.add(vname)
            elif bt == "Scanner":
                env.scanners.add(vname)
            elif bt in ("ArrayList", "LinkedList") or "[]" in rhs.type_name:
                env.string_lists.add(vname)
            elif bt in ("PrintWriter", "FileWriter", "StringWriter", "BufferedWriter"):
                env.writers.discard(vname)

    def _handle_assign(
        self,
        e: AssignExpr,
        env: _Env,
        m: MethodDecl,
        emit: bool,
        out: Optional[list[Finding]],
        var_param_deps: dict[str, set[int]],
        expr_param_deps_fn,
    ) -> None:
        self._scan_expr_calls(e.value, env, m, emit, out)
        target_var = _root_ident(e.target)
        if not target_var:
            return
        self._update_special_types(target_var, e.value, env)
        if target_var in env.numeric_vars:
            return

        is_field = isinstance(e.target, FieldAccessExpr) and _receiver_name(e.target.target) == "this"

        if e.op == "+=":
            rt = self._eval_expr(e.value, env, m)
            if rt.cwes:
                env.vars.setdefault(target_var, set()).update(rt.cwes)
                env.builders.setdefault(target_var, []).append(
                    (rt.first_line or e.value.line or e.line, set(rt.cwes))
                )
                var_param_deps.setdefault(target_var, set()).update(expr_param_deps_fn(e.value))
                if is_field:
                    self.field_taint.setdefault(target_var, set()).update(rt.cwes)
            return

        existing_builders = list(env.builders.get(target_var, []))
        no_self_env = env.clone()
        no_self_env.vars.pop(target_var, None)
        no_self_env.builders.pop(target_var, None)
        new_rt = self._eval_expr(e.value, no_self_env, m)
        full_rt = self._eval_expr(e.value, env, m)

        var_param_deps[target_var] = expr_param_deps_fn(e.value)

        if not full_rt.cwes:
            env.vars.pop(target_var, None)
            env.builders.pop(target_var, None)
            return

        env.vars[target_var] = set(full_rt.cwes)
        env.validated.pop(target_var, None)
        if is_field:
            self.field_taint.setdefault(target_var, set()).update(full_rt.cwes)

        if new_rt.cwes:
            if new_rt.builder_lines:
                env.builders[target_var] = existing_builders + list(new_rt.builder_lines)
            elif new_rt.is_builder_concat:
                env.builders[target_var] = existing_builders + [
                    (new_rt.first_line or e.value.line or e.line, set(new_rt.cwes))
                ]
            else:
                env.builders.pop(target_var, None)
        else:
            if existing_builders:
                env.builders[target_var] = existing_builders

    def _scan_expr_calls(
        self,
        expr: Optional[Expr],
        env: _Env,
        m: MethodDecl,
        emit: bool,
        out: Optional[list[Finding]],
    ) -> None:
        """Walk expression tree to track side-effects (append/insert/list.add) and check sinks."""
        if expr is None:
            return

        if isinstance(expr, JspOutExpr):
            if emit and out is not None:
                et = self._eval_expr(expr, env, m)
                if "CWE-79" in et.cwes:
                    self._add_finding(out, "CWE-79", expr.line, m.name, f"jsp_out@{expr.col}",
                                      "Expression JSP <%= ... %> restituée sans échappement : XSS.")
            return

        if isinstance(expr, BinaryExpr):
            self._scan_expr_calls(expr.left, env, m, emit, out)
            self._scan_expr_calls(expr.right, env, m, emit, out)
            return

        if isinstance(expr, TernaryExpr):
            self._scan_expr_calls(expr.cond, env, m, emit, out)
            self._scan_expr_calls(expr.then_expr, env, m, emit, out)
            self._scan_expr_calls(expr.else_expr, env, m, emit, out)
            return

        if isinstance(expr, UnaryExpr):
            self._scan_expr_calls(expr.operand, env, m, emit, out)
            return

        if isinstance(expr, CastExpr):
            self._scan_expr_calls(expr.expr, env, m, emit, out)
            return

        if isinstance(expr, FieldAccessExpr):
            self._scan_expr_calls(expr.target, env, m, emit, out)
            return

        if isinstance(expr, ArrayAccessExpr):
            self._scan_expr_calls(expr.target, env, m, emit, out)
            self._scan_expr_calls(expr.index, env, m, emit, out)
            return

        if isinstance(expr, LambdaExpr):
            if expr.body_stmts:
                sub = env.clone()
                self._analyze_block(BlockStmt(expr.line, expr.end_line, expr.body_stmts), sub, m, emit, out)
            elif expr.body_expr is not None:
                self._scan_expr_calls(expr.body_expr, env, m, emit, out)
            return

        if isinstance(expr, NewExpr):
            for a in expr.args + expr.array_init:
                self._scan_expr_calls(a, env, m, emit, out)
            if emit and out is not None and _base_type_name(expr.type_name) == "ProcessBuilder":
                self._check_cwe78_pb_args(expr.args, expr.line, f"ProcessBuilder@{expr.col}", env, m, out)
            return

        if isinstance(expr, CallExpr):
            if expr.target is not None:
                self._scan_expr_calls(expr.target, env, m, emit, out)
            for a in expr.args:
                self._scan_expr_calls(a, env, m, emit, out)

            self._record_private_call(expr, env, m)

            if expr.name in ("append", "insert") and expr.target is not None:
                root = _root_ident(expr.target)
                if root and root not in env.writers and expr.args:
                    val_arg = expr.args[-1]
                    at = self._eval_expr(val_arg, env, m)
                    if at.cwes:
                        env.vars.setdefault(root, set()).update(at.cwes)
                        line_hit = at.first_line or expr.name_line or expr.line
                        env.builders.setdefault(root, []).append((line_hit, set(at.cwes)))

            if expr.name == "add" and expr.target is not None:
                root = _root_ident(expr.target)
                if root and (root in env.string_lists or not env.writers) and expr.args:
                    val_arg = expr.args[-1]
                    at = self._eval_expr(val_arg, env, m)
                    for lit in at.literal_strings:
                        if lit.strip().lower() in _SHELL_BINS or lit.strip() in ("-c", "/c"):
                            env.list_has_shell[root] = True
                    if at.cwes:
                        env.vars.setdefault(root, set()).update(at.cwes)
                        line_hit = at.first_line or expr.name_line or expr.line
                        env.builders.setdefault(root, []).append((line_hit, set(at.cwes)))

            if emit and out is not None:
                self._check_call_sinks(expr, env, m, out)

    def _add_finding(
        self,
        out: list[Finding],
        cwe: str,
        line: int,
        func: str,
        sink: str,
        desc: str,
    ) -> None:
        snippet = self._snippet_around(line, 1)
        out.append(Finding(
            cwe=cwe,
            file=self.filename,
            line=line,
            function=func,
            snippet=snippet,
            severity=Severity.HIGH,
            confidence=0.95,
            explanation=desc,
            source="sast",
            sink=sink,
        ))

    def _snippet_around(self, line: int, context: int = 1) -> str:
        lo = max(0, line - 1 - context)
        hi = min(len(self.raw_lines), line + context)
        return "\n".join(f"{i+1:>4} | {self.raw_lines[i]}" for i in range(lo, hi))

    def _check_call_sinks(self, call: CallExpr, env: _Env, m: MethodDecl, out: list[Finding]) -> None:
        name = call.name
        recv = _receiver_name(call.target)
        sink_line = call.name_line or call.line
        sink_id = f"{recv}.{name}@{call.name_col or call.col}" if recv else f"{name}@{call.name_col or call.col}"

        is_sql = (
            name in _SQL_EXEC_METHODS
            or name in _SQL_PREP_METHODS
            or ("jdbctemplate" in recv.lower() and name in _SQL_TEMPLATE_METHODS)
        )
        if is_sql and call.args:
            arg0 = call.args[0]
            at = self._eval_expr(arg0, env, m)
            if "CWE-89" in at.cwes:
                self._emit_builder_or_sink(
                    out, "CWE-89", at, sink_line, m.name, sink_id,
                    "Injection SQL (CWE-89) : requête exécutée avec une entrée utilisateur non paramétrée.",
                )
            return

        if name in _XSS_WRITE_METHODS and call.target is not None:
            if "System." in recv or recv in ("System.out", "System.err", "out_console"):
                return
            is_http_writer = False
            t = call.target
            while isinstance(t, CallExpr):
                if t.name in ("getWriter", "getOutputStream"):
                    is_http_writer = True
                    break
                if t.name in _XSS_WRITE_METHODS:
                    t = t.target
                    continue
                break
            if not is_http_writer:
                root = _root_ident(call.target)
                if root and root in env.writers:
                    is_http_writer = True
            if is_http_writer and call.args:
                for a in call.args:
                    at = self._eval_expr(a, env, m)
                    if "CWE-79" in at.cwes:
                        self._emit_builder_or_sink(
                            out, "CWE-79", at, sink_line, m.name, sink_id,
                            "Cross-Site Scripting (CWE-79) : écriture d'une entrée utilisateur dans la réponse HTTP sans échappement HTML.",
                        )
                        break
            return

        if name == "exec" and call.target is not None:
            root = _root_ident(call.target)
            is_runtime_call = (
                "getRuntime()" in recv
                or "Runtime" in recv
                or (root is not None and root in env.runtimes)
            )
            if is_runtime_call and call.args:
                self._check_cwe78_exec_args(call.args, sink_line, sink_id, env, m, out)
            return

        if name == "command" and call.target is not None:
            root = _root_ident(call.target)
            if (root and root in env.pbs) or "ProcessBuilder" in recv or len(call.args) >= 1:
                if (root and root in env.pbs) or "ProcessBuilder" in recv:
                    self._check_cwe78_pb_args(call.args, sink_line, sink_id, env, m, out)
            return

    def _emit_builder_or_sink(
        self,
        out: list[Finding],
        cwe: str,
        at: ExprTaint,
        sink_line: int,
        func: str,
        sink_id: str,
        desc: str,
    ) -> None:
        """Emit findings on builder lines (if bare builder variable) and/or sink line."""
        if at.bare_var and at.builder_lines:
            for b_ln, b_cwes in at.builder_lines:
                if cwe in b_cwes:
                    self._add_finding(out, cwe, b_ln, func, f"builder:{at.bare_var}@{b_ln}", desc)
            return
        if at.builder_lines:
            for b_ln, b_cwes in at.builder_lines:
                if cwe in b_cwes:
                    self._add_finding(out, cwe, b_ln, func, f"builder@{b_ln}", desc)
            if at.first_line and at.first_line != sink_line:
                b_set = {ln for ln, _ in at.builder_lines}
                if sink_line not in b_set:
                    self._add_finding(out, cwe, sink_line, func, sink_id, desc)
            else:
                self._add_finding(out, cwe, sink_line, func, sink_id, desc)
            return
        self._add_finding(out, cwe, sink_line, func, sink_id, desc)

    def _check_cwe78_exec_args(
        self,
        args: list[Expr],
        sink_line: int,
        sink_id: str,
        env: _Env,
        m: MethodDecl,
        out: list[Finding],
    ) -> None:
        arg0 = args[0]
        at = self._eval_expr(arg0, env, m)
        if "CWE-78" not in at.cwes:
            return
        if isinstance(arg0, NewExpr) and (arg0.array_init or arg0.args):
            items = arg0.array_init or arg0.args
            self._check_cwe78_pb_args(items, sink_line, sink_id, env, m, out)
            return
        self._emit_builder_or_sink(
            out, "CWE-78", at, sink_line, m.name, sink_id,
            "Injection de commandes OS (CWE-78) : Runtime.exec() invoqué avec une entrée non validée.",
        )

    def _check_cwe78_pb_args(
        self,
        args: list[Expr],
        sink_line: int,
        sink_id: str,
        env: _Env,
        m: MethodDecl,
        out: list[Finding],
    ) -> None:
        if not args:
            return
        desc = "Injection de commandes OS (CWE-78) : ProcessBuilder alimenté par une entrée utilisateur non validée."

        if len(args) == 1:
            a0 = args[0]
            at = self._eval_expr(a0, env, m)
            if "CWE-78" not in at.cwes:
                return
            if isinstance(a0, NewExpr) and (a0.array_init or a0.args):
                self._check_cwe78_pb_args(a0.array_init or a0.args, sink_line, sink_id, env, m, out)
                return
            if isinstance(a0, CallExpr) and a0.name in ("asList", "of", "singletonList"):
                self._check_cwe78_pb_args(a0.args, sink_line, sink_id, env, m, out)
                return
            if at.is_string_array_or_list and not at.has_shell_marker:
                if at.builder_lines:
                    for b_ln, b_cwes in at.builder_lines:
                        if "CWE-78" in b_cwes:
                            self._add_finding(out, "CWE-78", b_ln, m.name, f"cmdlist@{b_ln}", desc)
                    return
            self._emit_builder_or_sink(out, "CWE-78", at, sink_line, m.name, sink_id, desc)
            return

        evals = [self._eval_expr(a, env, m) for a in args]
        lits = [s.strip().lower() for et in evals for s in et.literal_strings]
        uses_shell = any(l in _SHELL_BINS for l in lits) or ("-c" in lits) or ("/c" in lits)

        for a, et in zip(args, evals):
            if "CWE-78" not in et.cwes:
                continue
            if uses_shell:
                self._emit_builder_or_sink(out, "CWE-78", et, sink_line, m.name, sink_id, desc)
                return
            else:
                if et.is_builder_concat or et.builder_lines or et.bare_var:
                    self._emit_builder_or_sink(out, "CWE-78", et, sink_line, m.name, sink_id, desc)
                    return




class JavaSource:
    """Vue prétraitée d'un fichier Java (AST + énoncés logiques + teinte)."""

    def __init__(
        self,
        code: str,
        filename: str = "<unknown>",
        taint_params: bool = False,
        param_boundary_taint: bool = True,
        external_summaries: Optional[dict[str, MethodSummary]] = None,
    ):
        self.filename = filename
        self.code = code
        self.taint_params = taint_params
        self.param_boundary_taint = param_boundary_taint
        self.raw_lines = code.splitlines()
        self.lines = self._strip_comments(self.raw_lines)
        self.cu: CompilationUnit = parse_java(code)
        self.parse_ok: bool = (
            self.cu.total_tokens > 0
            and self.cu.unclosed_braces == 0
            and self.cu.parse_errors <= 3
            and (bool(self.cu.classes) or bool(self.cu.top_stmts))
        )
        self.methods: list[tuple[str, int, int]] = [
            (m.name, m.start_line, m.end_line)
            for m in self.cu.all_methods
            if m.name != "<init_block>"
        ]
        self.statements: list[Stmt] = self._build_statements()
        self._stmt_starts = [st.start for st in self.statements]
        self._engine = _ASTTaintEngine(
            self.cu, filename, self.raw_lines,
            taint_params=taint_params,
            param_boundary_taint=param_boundary_taint,
            external_summaries=external_summaries,
        )
        self._ast_findings: Optional[list[Finding]] = None

    @staticmethod
    def _strip_comments(lines: list[str]) -> list[str]:
        """Retire // et /* */ en préservant les numéros de ligne (chaînes gardées)."""
        out: list[str] = []
        in_block = False
        in_string: str | None = None
        for line in lines:
            cleaned: list[str] = []
            i = 0
            n = len(line)
            while i < n:
                ch = line[i]
                if in_block:
                    if line[i:i + 2] == "*/":
                        in_block = False
                        cleaned.append("  ")
                        i += 2
                    else:
                        cleaned.append(" " if ch != "\t" else "\t")
                        i += 1
                elif in_string:
                    cleaned.append(ch)
                    if ch == "\\" and i + 1 < n:
                        cleaned.append(line[i + 1])
                        i += 2
                        continue
                    if ch == in_string:
                        in_string = None
                    i += 1
                else:
                    if ch == '"' or ch == "'":
                        in_string = ch
                        cleaned.append(ch)
                        i += 1
                    elif line[i:i + 2] == "//":
                        cleaned.append(" " * (n - i))
                        break
                    elif line[i:i + 2] == "/*":
                        in_block = True
                        cleaned.append("  ")
                        i += 2
                    else:
                        cleaned.append(ch)
                        i += 1
            in_string = None
            out.append("".join(cleaned))
        return out

    def _build_statements(self) -> list[Stmt]:
        """Reconstruit les énoncés logiques (multi-lignes) pour remediation.py & sink-scan."""
        stmts: list[Stmt] = []
        buf: list[str] = []
        depth = 0
        for idx, line in enumerate(self.lines, start=1):
            masked = _mask_strings(line)
            if not buf and not masked.strip():
                continue
            buf.append(line)
            depth += masked.count("(") - masked.count(")")
            stripped = masked.rstrip()
            if depth <= 0 and (
                stripped.endswith(";") or stripped.endswith("{") or stripped.endswith("}")
            ):
                parts: list[str] = []
                offs: list[int] = []
                lnos: list[int] = []
                off = 0
                first_line = idx - len(buf) + 1
                for j, ln in enumerate(buf):
                    if j > 0:
                        parts.append(" ")
                        off += 1
                    offs.append(off)
                    lnos.append(first_line + j)
                    parts.append(ln)
                    off += len(ln)
                stmts.append(Stmt(
                    start=first_line, end=idx,
                    text=_mask_strings("".join(parts)),
                    _offs=offs, _lnos=lnos,
                ))
                buf = []
                depth = 0
        return stmts

    def statements_in(self, start: int, end: int) -> list[Stmt]:
        if not self.statements:
            return []
        i = bisect.bisect_left(self._stmt_starts, start)
        j = bisect.bisect_right(self._stmt_starts, end, lo=i)
        return self.statements[i:j]

    def method_at(self, line: int) -> str:
        for name, start, end in self.methods:
            if start <= line <= end:
                return name
        return "<top-level>"

    def method_range(self, method_name: str) -> tuple[int, int] | None:
        for name, start, end in self.methods:
            if name == method_name:
                return start, end
        return None

    def method_range_at(self, line: int) -> tuple[int, int] | None:
        for name, start, end in self.methods:
            if start <= line <= end:
                return start, end
        return None

    def _ensure_analyzed(self) -> list[Finding]:
        if self._ast_findings is None:
            self._ast_findings = self._engine.run()
        return self._ast_findings

    def _state_for(self, start: int, end: int) -> TaintState:
        self._ensure_analyzed()
        env = self._engine.method_envs.get((start, end))
        if env is None:
            return TaintState()
        return TaintState(
            tainted=frozenset(env.vars.keys()),
            writers=frozenset(env.writers),
        )

    def line_has_taint(self, line_no: int, method_name: str | None = None) -> bool:
        """La ligne expose-t-elle une source/var teintée non assainie/validée ?"""
        if line_no < 1 or line_no > len(self.lines):
            return False
        self._ensure_analyzed()
        rng = self.method_range_at(line_no)
        env = self._engine.method_envs.get(rng) if rng else self._engine.method_envs.get((1, len(self.raw_lines)))
        if env is None:
            return False
        masked = _mask_strings(self.lines[line_no - 1])
        san_spans = _covered_spans(masked, _SANITIZER_RE)
        for m in _SOURCE_CALL_RE.finditer(masked):
            if not _in_spans(m.start(), san_spans):
                return True
        for var, cwes in env.vars.items():
            if not cwes:
                continue
            if not (cwes - env.validated.get(var, set())):
                continue
            for m in re.finditer(rf"\b{re.escape(var)}\b", masked):
                if not _in_spans(m.start(), san_spans):
                    return True
        return False

    def tainted_vars_in(self, method_name: str) -> frozenset[str]:
        rng = self.method_range(method_name)
        return self._state_for(*rng).tainted if rng else frozenset()

    def writer_vars_in(self, method_name: str) -> frozenset[str]:
        rng = self.method_range(method_name)
        return self._state_for(*rng).writers if rng else frozenset()

    def concat_query_vars_in(self, method_name: str) -> frozenset[str]:
        rng = self.method_range(method_name)
        if not rng:
            return frozenset()
        self._ensure_analyzed()
        env = self._engine.method_envs.get(rng)
        return frozenset(env.builders.keys()) if env else frozenset()

    def snippet_around(self, line: int, context: int = 1) -> str:
        lo = max(0, line - 1 - context)
        hi = min(len(self.raw_lines), line + context)
        return "\n".join(f"{i+1:>4} | {self.raw_lines[i]}" for i in range(lo, hi))



@dataclass
class Rule:
    id: str
    cwe: str
    kind: str
    severity: Severity = Severity.HIGH
    description: str = ""


RULE_CWE89_DIRECT = Rule("JAVA-SQL-001", "CWE-89", "sql_direct", description="Injection SQL (sink direct).")
RULE_CWE89_BUILDER = Rule("JAVA-SQL-004", "CWE-89", "sql_builder", description="Injection SQL (construction par concaténation).")
RULE_CWE89_SB = Rule("JAVA-SQL-005", "CWE-89", "sql_sb", description="Injection SQL (StringBuilder).")
RULE_CWE79_CHAIN = Rule("JAVA-XSS-001", "CWE-79", "xss_chain", description="XSS via getWriter().")
RULE_CWE79_STREAM = Rule("JAVA-XSS-002", "CWE-79", "xss_stream", description="XSS via getOutputStream().")
RULE_CWE79_JSP = Rule("JAVA-XSS-003", "CWE-79", "xss_jsp", description="XSS via expression JSP.")
RULE_CWE79_WRITER_VAR = Rule("JAVA-XSS-005", "CWE-79", "xss_writer_var", description="XSS via PrintWriter.")
RULE_CWE78_EXEC = Rule("JAVA-CMD-001", "CWE-78", "cmd_exec", description="Injection de commandes OS (Runtime.exec).")
RULE_CWE78_BUILDER = Rule("JAVA-CMD-004", "CWE-78", "cmd_builder", description="Injection de commandes OS (builder).")
RULE_CWE78_PB = Rule("JAVA-CMD-002", "CWE-78", "cmd_pb", description="Injection de commandes OS (ProcessBuilder).")
RULE_CWE78_SB = Rule("JAVA-CMD-005", "CWE-78", "cmd_sb", description="Injection de commandes OS (StringBuilder).")
RULE_CWE78_COMMAND = Rule("JAVA-CMD-003", "CWE-78", "cmd_command", description="Injection de commandes OS (ProcessBuilder.command).")

RULES: tuple[Rule, ...] = (
    RULE_CWE89_DIRECT, RULE_CWE89_BUILDER, RULE_CWE89_SB,
    RULE_CWE79_CHAIN, RULE_CWE79_STREAM, RULE_CWE79_JSP, RULE_CWE79_WRITER_VAR,
    RULE_CWE78_EXEC, RULE_CWE78_BUILDER, RULE_CWE78_PB, RULE_CWE78_COMMAND,
    RULE_CWE78_SB,
)


def extract_project_summaries(files: dict[str, str]) -> dict[str, MethodSummary]:
    """Construit les résumés inter-méthodes sur un ensemble de fichiers Java (ZIP / projet)."""
    summaries: dict[str, MethodSummary] = {}
    for fname, code in files.items():
        if not fname.endswith(".java"):
            continue
        try:
            js = JavaSource(code, fname, taint_params=False, param_boundary_taint=False)
            js._ensure_analyzed()
            for key, s in js._engine.summaries.items():
                if s.returns_source_cwes or s.return_param_deps:
                    summaries[f"{s.decl.name}/{len(s.decl.params)}"] = s
        except Exception:
            continue
    return summaries


class SASTAnalyzer:
    """Analyseur SAST AST + taint tracking intra- et inter-méthodes."""

    def __init__(
        self,
        rules: Iterable[Rule] = RULES,
        taint_params: bool = False,
        param_boundary_taint: bool = True,
    ):
        self.rules = tuple(rules)
        self.taint_params = taint_params
        self.param_boundary_taint = param_boundary_taint

    def analyze(
        self,
        code: str,
        filename: str = "<unknown>",
        taint_params: bool | None = None,
        external_summaries: Optional[dict[str, MethodSummary]] = None,
    ) -> list[Finding]:
        tp = self.taint_params if taint_params is None else taint_params
        source = JavaSource(
            code,
            filename,
            taint_params=tp,
            param_boundary_taint=self.param_boundary_taint,
            external_summaries=external_summaries,
        )
        return list(source._ensure_analyzed())

    def analyze_file_report(
        self,
        code: str,
        filename: str = "<unknown>",
        taint_params: bool | None = None,
    ) -> FileReport:
        tp = self.taint_params if taint_params is None else taint_params
        source = JavaSource(
            code, filename, taint_params=tp, param_boundary_taint=self.param_boundary_taint
        )
        findings = list(source._ensure_analyzed())
        if findings:
            verdict = "vulnerable"
        elif not source.parse_ok:
            verdict = "inconclusive"
        else:
            verdict = "clean"
        return FileReport(file=filename, verdict=verdict, language="java", findings=findings)

    def rule_ids_for(self, cwe: str) -> list[str]:
        return [r.id for r in self.rules if r.cwe == cwe]


def file_hash(code: str) -> str:
    return hashlib.sha1(code.encode("utf-8")).hexdigest()[:12]
