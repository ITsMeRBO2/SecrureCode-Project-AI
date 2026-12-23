"""Lightweight pure-Python Java Lexer & AST Parser for SAST taint analysis.

Zero external dependencies. Tolerant of incomplete snippets (undeclared fields,
missing imports, bare statements without a class/method wrapper) while accurately
preserving 1-based line numbers and exact character/column positions for every
AST node.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional



_KEYWORDS = frozenset({
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
    "class", "const", "continue", "default", "do", "double", "else", "enum",
    "extends", "final", "finally", "float", "for", "goto", "if", "implements",
    "import", "instanceof", "int", "interface", "long", "native", "new",
    "package", "private", "protected", "public", "record", "return", "short",
    "static", "strictfp", "super", "switch", "synchronized", "this", "throw",
    "throws", "transient", "try", "void", "volatile", "while",
    "true", "false", "null",
})

_MULTI_OPS = (
    ">>>=", ">>=", "<<=", ">>>", ">>", "<<", "->", "::",
    "==", "!=", "<=", ">=", "&&", "||", "++", "--",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
)


@dataclass(slots=True)
class Token:
    kind: str
    value: str
    line: int
    col: int
    end_line: int
    end_col: int


def tokenize_java(code: str) -> list[Token]:
    """Tokenize Java source code, stripping comments while keeping exact line/col."""
    tokens: list[Token] = []
    n = len(code)
    i = 0
    line = 1
    col = 1

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i >= n:
                return
            ch = code[i]
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    while i < n:
        ch = code[i]

        if ch in " \t\r\n\f\v":
            advance()
            continue

        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            advance(2)
            while i < n and code[i] != "\n":
                advance()
            continue

        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            advance(2)
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    advance(2)
                    break
                advance()
            continue

        if ch == "<" and code[i:i + 3] == "<%=":
            sl, sc = line, col
            advance(3)
            buf = []
            while i < n:
                if code[i:i + 2] == "%>":
                    advance(2)
                    break
                buf.append(code[i])
                advance()
            tokens.append(Token("JSP", "".join(buf).strip(), sl, sc, line, col))
            continue

        if ch == '"' and code[i:i + 3] == '"""':
            sl, sc = line, col
            advance(3)
            buf = []
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    buf.append(code[i:i + 2])
                    advance(2)
                    continue
                if code[i:i + 3] == '"""':
                    advance(3)
                    break
                buf.append(code[i])
                advance()
            tokens.append(Token("TEXT_BLOCK", "".join(buf), sl, sc, line, col))
            continue

        if ch == '"':
            sl, sc = line, col
            advance()
            buf = []
            while i < n:
                c = code[i]
                if c == "\\" and i + 1 < n:
                    buf.append(code[i:i + 2])
                    advance(2)
                    continue
                if c == '"':
                    advance()
                    break
                if c == "\n":
                    break
                buf.append(c)
                advance()
            tokens.append(Token("STRING", "".join(buf), sl, sc, line, col))
            continue

        if ch == "'":
            sl, sc = line, col
            advance()
            buf = []
            while i < n:
                c = code[i]
                if c == "\\" and i + 1 < n:
                    buf.append(code[i:i + 2])
                    advance(2)
                    continue
                if c == "'":
                    advance()
                    break
                if c == "\n":
                    break
                buf.append(c)
                advance()
            tokens.append(Token("CHAR", "".join(buf), sl, sc, line, col))
            continue

        if ch.isdigit() or (ch == "." and i + 1 < n and code[i + 1].isdigit()):
            sl, sc = line, col
            start = i
            if code[i:i + 2].lower() in ("0x", "0b"):
                advance(2)
                while i < n and (code[i].isalnum() or code[i] == "_"):
                    advance()
            else:
                while i < n and (code[i].isalnum() or code[i] in "._"):
                    if code[i] in "eE" and i + 1 < n and code[i + 1] in "+-":
                        advance(2)
                        continue
                    advance()
            tokens.append(Token("NUMBER", code[start:i], sl, sc, line, col))
            continue

        if ch.isalpha() or ch in "_$":
            sl, sc = line, col
            start = i
            while i < n and (code[i].isalnum() or code[i] in "_$"):
                advance()
            val = code[start:i]
            kind = "KEYWORD" if val in _KEYWORDS else "IDENT"
            tokens.append(Token(kind, val, sl, sc, line, col))
            continue

        matched_op = None
        for op in _MULTI_OPS:
            if code.startswith(op, i):
                matched_op = op
                break
        if matched_op is not None:
            sl, sc = line, col
            advance(len(matched_op))
            tokens.append(Token("OP", matched_op, sl, sc, line, col))
            continue

        sl, sc = line, col
        advance()
        if ch in "(){}[];,.@":
            tokens.append(Token("SEP", ch, sl, sc, line, col))
        else:
            tokens.append(Token("OP", ch, sl, sc, line, col))

    tokens.append(Token("EOF", "", line, col, line, col))
    return tokens



@dataclass
class Param:
    type_name: str
    name: str
    line: int


@dataclass
class Expr:
    line: int
    col: int = 1
    end_line: int = 0


@dataclass
class LiteralExpr(Expr):
    kind: str = "STRING"
    value: str = ""


@dataclass
class IdentExpr(Expr):
    name: str = ""


@dataclass
class FieldAccessExpr(Expr):
    target: Expr = field(default_factory=lambda: IdentExpr(0))
    name: str = ""


@dataclass
class ArrayAccessExpr(Expr):
    target: Expr = field(default_factory=lambda: IdentExpr(0))
    index: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class CallExpr(Expr):
    target: Optional[Expr] = None
    name: str = ""
    args: list[Expr] = field(default_factory=list)
    name_line: int = 0
    name_col: int = 1


@dataclass
class NewExpr(Expr):
    type_name: str = ""
    args: list[Expr] = field(default_factory=list)
    array_init: list[Expr] = field(default_factory=list)


@dataclass
class BinaryExpr(Expr):
    op: str = ""
    left: Expr = field(default_factory=lambda: IdentExpr(0))
    right: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class UnaryExpr(Expr):
    op: str = ""
    operand: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class AssignExpr(Expr):
    op: str = "="
    target: Expr = field(default_factory=lambda: IdentExpr(0))
    value: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class TernaryExpr(Expr):
    cond: Expr = field(default_factory=lambda: IdentExpr(0))
    then_expr: Expr = field(default_factory=lambda: IdentExpr(0))
    else_expr: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class CastExpr(Expr):
    type_name: str = ""
    expr: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class LambdaExpr(Expr):
    params: list[str] = field(default_factory=list)
    body_stmts: list["Stmt"] = field(default_factory=list)
    body_expr: Optional[Expr] = None


@dataclass
class JspOutExpr(Expr):
    code: str = ""


@dataclass
class Stmt:
    line: int
    end_line: int = 0


@dataclass
class BlockStmt(Stmt):
    stmts: list[Stmt] = field(default_factory=list)


@dataclass
class VarDeclItem:
    name: str
    init: Optional[Expr]
    line: int


@dataclass
class VarDeclStmt(Stmt):
    type_name: str = ""
    items: list[VarDeclItem] = field(default_factory=list)


@dataclass
class ExprStmt(Stmt):
    expr: Expr = field(default_factory=lambda: IdentExpr(0))


@dataclass
class ReturnStmt(Stmt):
    expr: Optional[Expr] = None


@dataclass
class IfStmt(Stmt):
    cond: Expr = field(default_factory=lambda: IdentExpr(0))
    then_stmt: Stmt = field(default_factory=lambda: BlockStmt(0))
    else_stmt: Optional[Stmt] = None


@dataclass
class LoopStmt(Stmt):
    kind: str = "for"
    init_stmts: list[Stmt] = field(default_factory=list)
    cond: Optional[Expr] = None
    iterable: Optional[Expr] = None
    iter_var: Optional[tuple[str, str]] = None
    updates: list[Expr] = field(default_factory=list)
    body: Stmt = field(default_factory=lambda: BlockStmt(0))


@dataclass
class TryStmt(Stmt):
    resources: list[Stmt] = field(default_factory=list)
    try_block: BlockStmt = field(default_factory=lambda: BlockStmt(0))
    catches: list[tuple[str, str, BlockStmt]] = field(default_factory=list)
    finally_block: Optional[BlockStmt] = None


@dataclass
class SwitchStmt(Stmt):
    expr: Expr = field(default_factory=lambda: IdentExpr(0))
    stmts: list[Stmt] = field(default_factory=list)


@dataclass
class ThrowStmt(Stmt):
    expr: Optional[Expr] = None


@dataclass
class MethodDecl:
    name: str
    class_name: str
    return_type: str
    params: list[Param]
    body: Optional[BlockStmt]
    start_line: int
    end_line: int
    modifiers: set[str] = field(default_factory=set)


@dataclass
class FieldDecl:
    type_name: str
    name: str
    init: Optional[Expr]
    line: int
    class_name: str
    modifiers: set[str] = field(default_factory=set)


@dataclass
class ClassDecl:
    name: str
    start_line: int
    end_line: int
    fields: list[FieldDecl] = field(default_factory=list)
    methods: list[MethodDecl] = field(default_factory=list)
    inner_classes: list["ClassDecl"] = field(default_factory=list)


@dataclass
class CompilationUnit:
    package: str = ""
    imports: list[str] = field(default_factory=list)
    classes: list[ClassDecl] = field(default_factory=list)
    top_stmts: list[Stmt] = field(default_factory=list)
    parse_errors: int = 0
    unclosed_braces: int = 0
    total_tokens: int = 0

    @property
    def all_methods(self) -> list[MethodDecl]:
        out: list[MethodDecl] = []

        def _walk(cls: ClassDecl) -> None:
            out.extend(cls.methods)
            for inner in cls.inner_classes:
                _walk(inner)

        for c in self.classes:
            _walk(c)
        return out

    @property
    def all_fields(self) -> list[FieldDecl]:
        out: list[FieldDecl] = []

        def _walk(cls: ClassDecl) -> None:
            out.extend(cls.fields)
            for inner in cls.inner_classes:
                _walk(inner)

        for c in self.classes:
            _walk(c)
        return out



_MODIFIER_KW = frozenset({
    "public", "private", "protected", "static", "final", "abstract",
    "synchronized", "native", "strictfp", "transient", "volatile", "default",
})

_TYPE_DECL_KW = frozenset({"class", "interface", "enum", "record"})

_PRIM_TYPES = frozenset({
    "boolean", "byte", "short", "char", "int", "long", "float", "double", "void",
})


class _JavaParser:
    def __init__(self, tokens: list[Token]):
        self.toks = tokens
        self.pos = 0
        self.errors = 0
        self.unclosed_braces = 0

    def cur(self, offset: int = 0) -> Token:
        idx = self.pos + offset
        if idx < 0:
            return self.toks[0]
        if idx >= len(self.toks):
            return self.toks[-1]
        return self.toks[idx]

    def at_eof(self) -> bool:
        return self.cur().kind == "EOF"

    def match(self, value: str) -> bool:
        if self.cur().value == value and self.cur().kind != "EOF":
            self.pos += 1
            return True
        return False

    def expect(self, value: str) -> bool:
        if self.match(value):
            return True
        self.errors += 1
        return False

    def skip_balanced(self, open_ch: str, close_ch: str) -> None:
        if self.cur().value != open_ch:
            return
        depth = 0
        while not self.at_eof():
            v = self.cur().value
            self.pos += 1
            if v == open_ch:
                depth += 1
            elif v == close_ch:
                depth -= 1
                if depth <= 0:
                    return

    def skip_annotations(self) -> None:
        while self.cur().value == "@":
            self.pos += 1
            if self.cur().value == "interface":
                self.pos -= 1
                return
            while self.cur().kind in ("IDENT", "KEYWORD") or self.cur().value == ".":
                self.pos += 1
                if self.cur().value != "." and self.cur(-1).value != ".":
                    break
            if self.cur().value == "(":
                self.skip_balanced("(", ")")

    def parse_modifiers(self) -> set[str]:
        mods: set[str] = set()
        while True:
            if self.cur().value == "@":
                if self.cur(1).value == "interface":
                    break
                self.skip_annotations()
                continue
            if self.cur().kind == "KEYWORD" and self.cur().value in _MODIFIER_KW:
                mods.add(self.cur().value)
                self.pos += 1
                continue
            break
        return mods

    def _scan_type_at(self, idx: int) -> Optional[tuple[str, int]]:
        """Try to parse a Java type starting at `idx`. Returns (type_str, next_idx) or None."""
        n = len(self.toks)
        if idx >= n:
            return None
        t = self.toks[idx]
        while t.value == "@":
            idx += 1
            while idx < n and self.toks[idx].kind == "IDENT":
                idx += 1
                if idx < n and self.toks[idx].value == ".":
                    idx += 1
                else:
                    break
            if idx < n and self.toks[idx].value == "(":
                d = 0
                while idx < n:
                    if self.toks[idx].value == "(":
                        d += 1
                    elif self.toks[idx].value == ")":
                        d -= 1
                        if d == 0:
                            idx += 1
                            break
                    idx += 1
            if idx >= n:
                return None
            t = self.toks[idx]

        parts: list[str] = []
        if t.kind == "KEYWORD" and t.value in _PRIM_TYPES:
            parts.append(t.value)
            idx += 1
        elif t.kind == "IDENT":
            parts.append(t.value)
            idx += 1
            while idx + 1 < n and self.toks[idx].value == "." and self.toks[idx + 1].kind == "IDENT":
                parts.append("." + self.toks[idx + 1].value)
                idx += 2
        else:
            return None

        if idx < n and self.toks[idx].value == "<":
            gstart = idx
            depth = 0
            valid_generic = True
            gparts = []
            while idx < n:
                tv = self.toks[idx].value
                tk = self.toks[idx].kind
                if tv == "<":
                    depth += 1
                    gparts.append(tv)
                elif tv == ">":
                    depth -= 1
                    gparts.append(tv)
                    if depth == 0:
                        idx += 1
                        break
                elif tv == ">>":
                    depth -= 2
                    gparts.append(tv)
                    if depth <= 0:
                        idx += 1
                        break
                elif tv in (";", "{", "}", "=", "+", "-", "*", "/", "(", ")", "&&", "||", "=="):
                    valid_generic = False
                    break
                else:
                    if gparts and gparts[-1] not in ("<", ".", "@") and tv not in (",", ".", ">", "[", "]"):
                        gparts.append(" ")
                    gparts.append(tv)
                idx += 1
            if not valid_generic or depth > 0:
                idx = gstart
            else:
                parts.append("".join(gparts))

        while idx + 1 < n and self.toks[idx].value == "[" and self.toks[idx + 1].value == "]":
            parts.append("[]")
            idx += 2
        if idx + 2 < n and self.toks[idx].value == "." and self.toks[idx + 1].value == "." and self.toks[idx + 2].value == ".":
            parts.append("...")
            idx += 3

        return "".join(parts), idx

    def _looks_like_var_decl(self) -> bool:
        """Check whether current position starts a local variable declaration."""
        idx = self.pos
        while idx < len(self.toks):
            if self.toks[idx].value == "@":
                idx += 1
                while idx < len(self.toks) and self.toks[idx].kind == "IDENT":
                    idx += 1
                    if idx < len(self.toks) and self.toks[idx].value == ".":
                        idx += 1
                    else:
                        break
                if idx < len(self.toks) and self.toks[idx].value == "(":
                    d = 0
                    while idx < len(self.toks):
                        if self.toks[idx].value == "(":
                            d += 1
                        elif self.toks[idx].value == ")":
                            d -= 1
                            if d == 0:
                                idx += 1
                                break
                        idx += 1
                continue
            if self.toks[idx].value == "final":
                idx += 1
                continue
            break
        res = self._scan_type_at(idx)
        if res is None:
            return False
        _, after = res
        if after >= len(self.toks):
            return False
        nxt = self.toks[after]
        if nxt.kind != "IDENT":
            return False
        if after + 1 >= len(self.toks):
            return False
        after_name = self.toks[after + 1].value
        return after_name in ("=", ",", ";", "[", ":")

    def parse_compilation_unit(self) -> CompilationUnit:
        cu = CompilationUnit(total_tokens=max(0, len(self.toks) - 1))
        while not self.at_eof():
            if self.cur().value == "package":
                self.pos += 1
                parts = []
                while not self.at_eof() and self.cur().value != ";":
                    parts.append(self.cur().value)
                    self.pos += 1
                self.match(";")
                cu.package = "".join(parts)
                continue
            if self.cur().value == "import":
                self.pos += 1
                parts = []
                while not self.at_eof() and self.cur().value != ";":
                    parts.append(self.cur().value)
                    self.pos += 1
                self.match(";")
                cu.imports.append(" ".join(parts))
                continue

            saved = self.pos
            self.parse_modifiers()
            if self.cur().value in _TYPE_DECL_KW or (self.cur().value == "@" and self.cur(1).value == "interface"):
                self.pos = saved
                cls = self.parse_class_decl()
                if cls is not None:
                    cu.classes.append(cls)
                continue

            self.pos = saved
            if self._looks_like_method_in_class("<top-level>"):
                m = self._parse_method_or_field("<top-level>")
                if isinstance(m, MethodDecl):
                    if not cu.classes:
                        cu.classes.append(ClassDecl("<top-level>", 1, self.cur().line))
                    cu.classes[0].methods.append(m)
                    continue
            stmt = self.parse_stmt()
            if stmt is not None:
                cu.top_stmts.append(stmt)
            else:
                self.pos += 1

        cu.parse_errors = self.errors
        cu.unclosed_braces = self.unclosed_braces
        return cu

    def parse_class_decl(self) -> Optional[ClassDecl]:
        start_line = self.cur().line
        self.parse_modifiers()
        if self.cur().value == "@" and self.cur(1).value == "interface":
            self.pos += 2
        elif self.cur().value in _TYPE_DECL_KW:
            self.pos += 1
        else:
            return None
        name = self.cur().value if self.cur().kind == "IDENT" else "<anonymous>"
        if self.cur().kind == "IDENT":
            self.pos += 1
        while not self.at_eof() and self.cur().value != "{":
            if self.cur().value == "(":
                self.skip_balanced("(", ")")
            elif self.cur().value == ";":
                self.pos += 1
                return ClassDecl(name, start_line, self.cur().line)
            else:
                self.pos += 1
        if not self.match("{"):
            self.unclosed_braces += 1
            return ClassDecl(name, start_line, self.cur().line)

        cls = ClassDecl(name, start_line, start_line)
        while not self.at_eof() and self.cur().value != "}":
            if self.cur().value == ";":
                self.pos += 1
                continue
            saved = self.pos
            mods = self.parse_modifiers()
            if self.cur().value in _TYPE_DECL_KW or (self.cur().value == "@" and self.cur(1).value == "interface"):
                self.pos = saved
                inner = self.parse_class_decl()
                if inner is not None:
                    cls.inner_classes.append(inner)
                continue
            if self.cur().value == "{":
                blk = self.parse_block()
                cls.methods.append(MethodDecl("<init_block>", name, "void", [], blk, blk.line, blk.end_line, mods))
                continue

            self.pos = saved
            member = self._parse_method_or_field(name)
            if isinstance(member, MethodDecl):
                cls.methods.append(member)
            elif isinstance(member, list):
                cls.fields.extend(member)
            else:
                if self.pos == saved and not self.at_eof():
                    self.errors += 1
                    self.pos += 1

        if not self.match("}"):
            self.unclosed_braces += 1
        cls.end_line = self.cur(-1).end_line if self.pos > 0 else start_line
        return cls

    def _looks_like_method_in_class(self, class_name: str) -> bool:
        idx = self.pos
        while idx < len(self.toks):
            t = self.toks[idx]
            if t.value == "@":
                idx += 1
                while idx < len(self.toks) and self.toks[idx].kind == "IDENT":
                    idx += 1
                    if idx < len(self.toks) and self.toks[idx].value == ".":
                        idx += 1
                    else:
                        break
                if idx < len(self.toks) and self.toks[idx].value == "(":
                    d = 0
                    while idx < len(self.toks):
                        if self.toks[idx].value == "(":
                            d += 1
                        elif self.toks[idx].value == ")":
                            d -= 1
                            if d == 0:
                                idx += 1
                                break
                        idx += 1
                continue
            if t.kind == "KEYWORD" and t.value in _MODIFIER_KW:
                idx += 1
                continue
            break
        if idx >= len(self.toks):
            return False
        if self.toks[idx].value == "<":
            d = 0
            while idx < len(self.toks):
                if self.toks[idx].value == "<":
                    d += 1
                elif self.toks[idx].value == ">":
                    d -= 1
                    if d == 0:
                        idx += 1
                        break
                idx += 1
        if idx + 1 < len(self.toks) and self.toks[idx].kind == "IDENT" and self.toks[idx + 1].value == "(":
            j = idx + 1
            d = 0
            while j < len(self.toks):
                if self.toks[j].value == "(":
                    d += 1
                elif self.toks[j].value == ")":
                    d -= 1
                    if d == 0:
                        j += 1
                        break
                j += 1
            if j < len(self.toks) and self.toks[j].value in ("{", "throws"):
                return True
        res = self._scan_type_at(idx)
        if res is None:
            return False
        _, after = res
        if after + 1 < len(self.toks) and self.toks[after].kind == "IDENT" and self.toks[after + 1].value == "(":
            return True
        return False

    def _parse_method_or_field(self, class_name: str):
        start_line = self.cur().line
        mods = self.parse_modifiers()
        if self.cur().value == "<":
            d = 0
            while not self.at_eof():
                v = self.cur().value
                self.pos += 1
                if v == "<":
                    d += 1
                elif v == ">":
                    d -= 1
                    if d <= 0:
                        break

        if self.cur().kind == "IDENT" and self.cur(1).value == "(":
            mname = self.cur().value
            self.pos += 1
            params = self._parse_params()
            if self.cur().value == "throws":
                self.pos += 1
                while not self.at_eof() and self.cur().value not in ("{", ";"):
                    self.pos += 1
            if self.cur().value == "{":
                body = self.parse_block()
                return MethodDecl(mname, class_name, class_name, params, body, start_line, body.end_line, mods)
            self.match(";")
            return MethodDecl(mname, class_name, class_name, params, None, start_line, self.cur(-1).end_line, mods)

        res = self._scan_type_at(self.pos)
        if res is None:
            while not self.at_eof() and self.cur().value not in (";", "}", "{"):
                self.pos += 1
            if self.cur().value == "{":
                self.skip_balanced("{", "}")
            else:
                self.match(";")
            return None
        ret_type, next_idx = res
        self.pos = next_idx

        if self.cur().kind != "IDENT":
            while not self.at_eof() and self.cur().value not in (";", "}"):
                self.pos += 1
            self.match(";")
            return None

        member_name = self.cur().value
        member_line = self.cur().line
        self.pos += 1

        if self.cur().value == "(":
            params = self._parse_params()
            while self.cur().value == "[" and self.cur(1).value == "]":
                ret_type += "[]"
                self.pos += 2
            if self.cur().value == "throws":
                self.pos += 1
                while not self.at_eof() and self.cur().value not in ("{", ";"):
                    self.pos += 1
            if self.cur().value == "{":
                body = self.parse_block()
                return MethodDecl(member_name, class_name, ret_type, params, body, start_line, body.end_line, mods)
            if self.cur().value == "default":
                while not self.at_eof() and self.cur().value != ";":
                    self.pos += 1
            self.match(";")
            return MethodDecl(member_name, class_name, ret_type, params, None, start_line, self.cur(-1).end_line, mods)

        fields: list[FieldDecl] = []
        while True:
            while self.cur().value == "[" and self.cur(1).value == "]":
                ret_type += "[]"
                self.pos += 2
            init = None
            if self.match("="):
                init = self.parse_expr()
            fields.append(FieldDecl(ret_type, member_name, init, member_line, class_name, mods))
            if self.match(","):
                if self.cur().kind == "IDENT":
                    member_name = self.cur().value
                    member_line = self.cur().line
                    self.pos += 1
                    continue
            break
        self.match(";")
        return fields

    def _parse_params(self) -> list[Param]:
        params: list[Param] = []
        if not self.match("("):
            return params
        while not self.at_eof() and self.cur().value != ")":
            p_line = self.cur().line
            while self.cur().value == "@" or self.cur().value == "final":
                if self.cur().value == "@":
                    self.skip_annotations()
                else:
                    self.pos += 1
            res = self._scan_type_at(self.pos)
            if res is None:
                while not self.at_eof() and self.cur().value not in (",", ")"):
                    self.pos += 1
                if not self.match(","):
                    break
                continue
            ptype, next_idx = res
            self.pos = next_idx
            if self.cur().value == "this":
                self.pos += 1
                if not self.match(","):
                    break
                continue
            pname = ""
            if self.cur().kind == "IDENT":
                pname = self.cur().value
                p_line = self.cur().line
                self.pos += 1
            while self.cur().value == "[" and self.cur(1).value == "]":
                ptype += "[]"
                self.pos += 2
            if pname:
                params.append(Param(ptype, pname, p_line))
            if not self.match(","):
                break
        self.match(")")
        return params


    def parse_block(self) -> BlockStmt:
        start_line = self.cur().line
        if not self.match("{"):
            return BlockStmt(start_line, start_line, [])
        stmts: list[Stmt] = []
        while not self.at_eof() and self.cur().value != "}":
            s = self.parse_stmt()
            if s is not None:
                stmts.append(s)
            else:
                self.pos += 1
        end_line = self.cur().end_line
        if not self.match("}"):
            self.unclosed_braces += 1
        return BlockStmt(start_line, end_line, stmts)

    def parse_stmt(self) -> Optional[Stmt]:
        if self.at_eof():
            return None
        t = self.cur()

        if t.value == ";":
            self.pos += 1
            return BlockStmt(t.line, t.line, [])

        if t.value == "{":
            return self.parse_block()

        if t.kind == "JSP":
            self.pos += 1
            return ExprStmt(t.line, t.end_line, JspOutExpr(t.line, t.col, t.end_line, t.value))

        if t.kind == "IDENT" and self.cur(1).value == ":":
            self.pos += 2
            return self.parse_stmt()

        if t.value in _TYPE_DECL_KW or (
            t.value in _MODIFIER_KW and self._looks_like_local_class()
        ):
            cls = self.parse_class_decl()
            if cls is not None:
                stmts = [m.body for m in cls.methods if m.body is not None]
                return BlockStmt(cls.start_line, cls.end_line, stmts)

        if t.value == "if":
            return self._parse_if()
        if t.value == "for":
            return self._parse_for()
        if t.value == "while":
            return self._parse_while()
        if t.value == "do":
            return self._parse_do()
        if t.value == "try":
            return self._parse_try()
        if t.value == "switch":
            return self._parse_switch()
        if t.value == "synchronized":
            return self._parse_synchronized()
        if t.value == "return":
            return self._parse_return()
        if t.value == "throw":
            return self._parse_throw()
        if t.value in ("break", "continue"):
            self.pos += 1
            if self.cur().kind == "IDENT":
                self.pos += 1
            self.match(";")
            return BlockStmt(t.line, t.line, [])
        if t.value == "assert":
            self.pos += 1
            e = self.parse_expr()
            if self.match(":"):
                self.parse_expr()
            self.match(";")
            return ExprStmt(t.line, self.cur(-1).end_line, e)

        if self._looks_like_var_decl():
            return self._parse_var_decl()

        e = self.parse_expr()
        end_line = self.cur(-1).end_line if self.pos > 0 else t.line
        self.match(";")
        return ExprStmt(t.line, max(t.line, end_line), e)

    def _looks_like_local_class(self) -> bool:
        idx = self.pos
        while idx < len(self.toks) and self.toks[idx].value in _MODIFIER_KW:
            idx += 1
        return idx < len(self.toks) and self.toks[idx].value in _TYPE_DECL_KW

    def _parse_var_decl(self) -> VarDeclStmt:
        start_line = self.cur().line
        while self.cur().value == "@" or self.cur().value == "final":
            if self.cur().value == "@":
                self.skip_annotations()
            else:
                self.pos += 1
        res = self._scan_type_at(self.pos)
        if res is None:
            e = self.parse_expr()
            self.match(";")
            return VarDeclStmt(start_line, start_line, "", [])
        vtype, next_idx = res
        self.pos = next_idx
        items: list[VarDeclItem] = []
        while not self.at_eof():
            if self.cur().kind != "IDENT":
                break
            vname = self.cur().value
            vline = self.cur().line
            self.pos += 1
            while self.cur().value == "[" and self.cur(1).value == "]":
                vtype += "[]"
                self.pos += 2
            init = None
            if self.match("="):
                init = self.parse_expr()
            items.append(VarDeclItem(vname, init, vline))
            if not self.match(","):
                break
        end_line = self.cur(-1).end_line if self.pos > 0 else start_line
        self.match(";")
        return VarDeclStmt(start_line, max(start_line, end_line), vtype, items)

    def _parse_if(self) -> IfStmt:
        line = self.cur().line
        self.pos += 1
        self.match("(")
        cond = self.parse_expr()
        self.match(")")
        then_s = self.parse_stmt() or BlockStmt(line, line, [])
        else_s = None
        if self.match("else"):
            else_s = self.parse_stmt()
        end_line = else_s.end_line if else_s else then_s.end_line
        return IfStmt(line, max(line, end_line), cond, then_s, else_s)

    def _parse_for(self) -> LoopStmt:
        line = self.cur().line
        self.pos += 1
        self.match("(")
        init_stmts: list[Stmt] = []
        cond: Optional[Expr] = None
        updates: list[Expr] = []
        iterable: Optional[Expr] = None
        iter_var: Optional[tuple[str, str]] = None

        if self._looks_like_var_decl():
            saved = self.pos
            while self.cur().value in ("final", "@"):
                if self.cur().value == "@":
                    self.skip_annotations()
                else:
                    self.pos += 1
            res = self._scan_type_at(self.pos)
            if res and res[1] + 1 < len(self.toks) and self.toks[res[1]].kind == "IDENT" and self.toks[res[1] + 1].value == ":":
                vtype, next_idx = res
                vname = self.toks[next_idx].value
                self.pos = next_idx + 2
                iterable = self.parse_expr()
                self.match(")")
                body = self.parse_stmt() or BlockStmt(line, line, [])
                return LoopStmt(line, body.end_line, "foreach", [], None, iterable, (vtype, vname), [], body)
            self.pos = saved
            init_stmts.append(self._parse_var_decl())
        elif self.cur().value != ";":
            while not self.at_eof() and self.cur().value not in (";", ")"):
                init_stmts.append(ExprStmt(self.cur().line, self.cur().line, self.parse_expr()))
                if not self.match(","):
                    break
            self.match(";")
        else:
            self.match(";")

        if self.cur().value != ";" and self.cur().value != ")":
            cond = self.parse_expr()
        self.match(";")
        while not self.at_eof() and self.cur().value != ")":
            updates.append(self.parse_expr())
            if not self.match(","):
                break
        self.match(")")
        body = self.parse_stmt() or BlockStmt(line, line, [])
        return LoopStmt(line, body.end_line, "for", init_stmts, cond, None, None, updates, body)

    def _parse_while(self) -> LoopStmt:
        line = self.cur().line
        self.pos += 1
        self.match("(")
        cond = self.parse_expr()
        self.match(")")
        body = self.parse_stmt() or BlockStmt(line, line, [])
        return LoopStmt(line, body.end_line, "while", body=body, cond=cond)

    def _parse_do(self) -> LoopStmt:
        line = self.cur().line
        self.pos += 1
        body = self.parse_stmt() or BlockStmt(line, line, [])
        self.match("while")
        self.match("(")
        cond = self.parse_expr()
        self.match(")")
        self.match(";")
        return LoopStmt(line, self.cur(-1).end_line, "do", body=body, cond=cond)

    def _parse_try(self) -> TryStmt:
        line = self.cur().line
        self.pos += 1
        resources: list[Stmt] = []
        if self.match("("):
            while not self.at_eof() and self.cur().value != ")":
                if self._looks_like_var_decl():
                    resources.append(self._parse_var_decl())
                else:
                    e = self.parse_expr()
                    resources.append(ExprStmt(e.line, e.line, e))
                    self.match(";")
            self.match(")")
        try_block = self.parse_block()
        catches = []
        while self.match("catch"):
            self.match("(")
            ctypes = []
            while not self.at_eof() and self.cur().value != ")":
                if self.cur().kind == "IDENT" and self.cur(1).value == ")":
                    cname = self.cur().value
                    self.pos += 1
                    break
                ctypes.append(self.cur().value)
                self.pos += 1
            else:
                cname = ""
            self.match(")")
            cblk = self.parse_block()
            catches.append(("".join(ctypes), cname, cblk))
        finally_blk = None
        if self.match("finally"):
            finally_blk = self.parse_block()
        end_line = finally_blk.end_line if finally_blk else (catches[-1][2].end_line if catches else try_block.end_line)
        return TryStmt(line, end_line, resources, try_block, catches, finally_blk)

    def _parse_switch(self) -> SwitchStmt:
        line = self.cur().line
        self.pos += 1
        self.match("(")
        expr = self.parse_expr()
        self.match(")")
        stmts: list[Stmt] = []
        if self.match("{"):
            while not self.at_eof() and self.cur().value != "}":
                if self.cur().value in ("case", "default"):
                    self.pos += 1
                    if self.cur(-1).value == "case":
                        while not self.at_eof() and self.cur().value not in (":", "->", "}"):
                            self.pos += 1
                    if self.cur().value in (":", "->"):
                        self.pos += 1
                    continue
                s = self.parse_stmt()
                if s is not None:
                    stmts.append(s)
                else:
                    self.pos += 1
            end_line = self.cur().end_line
            self.match("}")
        else:
            end_line = line
        return SwitchStmt(line, end_line, expr, stmts)

    def _parse_synchronized(self) -> BlockStmt:
        line = self.cur().line
        self.pos += 1
        if self.match("("):
            self.parse_expr()
            self.match(")")
        return self.parse_block()

    def _parse_return(self) -> ReturnStmt:
        line = self.cur().line
        self.pos += 1
        if self.cur().value == ";":
            self.pos += 1
            return ReturnStmt(line, line, None)
        e = self.parse_expr()
        end_line = self.cur(-1).end_line if self.pos > 0 else line
        self.match(";")
        return ReturnStmt(line, max(line, end_line), e)

    def _parse_throw(self) -> ThrowStmt:
        line = self.cur().line
        self.pos += 1
        e = self.parse_expr()
        end_line = self.cur(-1).end_line if self.pos > 0 else line
        self.match(";")
        return ThrowStmt(line, max(line, end_line), e)


    def parse_expr(self) -> Expr:
        return self._parse_assign()

    def _parse_assign(self) -> Expr:
        left = self._parse_ternary()
        if self.cur().value in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>="):
            op = self.cur().value
            line = self.cur().line
            self.pos += 1
            right = self._parse_assign()
            return AssignExpr(left.line, left.col, max(left.line, right.end_line or right.line), op, left, right)
        return left

    def _parse_ternary(self) -> Expr:
        cond = self._parse_binary(1)
        if self.match("?"):
            then_e = self.parse_expr()
            self.expect(":")
            else_e = self._parse_ternary()
            return TernaryExpr(cond.line, cond.col, else_e.end_line or else_e.line, cond, then_e, else_e)
        return cond

    _PREC = {
        "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5,
        "==": 6, "!=": 6,
        "<": 7, ">": 7, "<=": 7, ">=": 7, "instanceof": 7,
        "<<": 8, ">>": 8, ">>>": 8,
        "+": 9, "-": 9,
        "*": 10, "/": 10, "%": 10,
    }

    def _parse_binary(self, min_prec: int) -> Expr:
        left = self._parse_unary()
        while True:
            op = self.cur().value
            prec = self._PREC.get(op)
            if prec is None or prec < min_prec:
                break
            op_line = self.cur().line
            self.pos += 1
            if op == "instanceof":
                res = self._scan_type_at(self.pos)
                if res:
                    tname, next_idx = res
                    self.pos = next_idx
                    if self.cur().kind == "IDENT":
                        self.pos += 1
                    right: Expr = IdentExpr(op_line, 1, op_line, tname)
                else:
                    right = self._parse_unary()
            else:
                right = self._parse_binary(prec + 1)
            left = BinaryExpr(left.line, left.col, right.end_line or right.line, op, left, right)
        return left

    def _looks_like_cast(self) -> Optional[tuple[str, int]]:
        if self.cur().value != "(":
            return None
        res = self._scan_type_at(self.pos + 1)
        if res is None:
            return None
        tname, after = res
        if after >= len(self.toks) or self.toks[after].value != ")":
            return None
        if after + 1 >= len(self.toks):
            return None
        nxt = self.toks[after + 1]
        if nxt.kind in ("IDENT", "NUMBER", "STRING", "TEXT_BLOCK", "CHAR") or nxt.value in (
            "(", "new", "this", "super", "true", "false", "null", "!", "~", "+", "-"
        ):
            return tname, after + 1
        return None

    def _parse_unary(self) -> Expr:
        t = self.cur()
        if t.value in ("!", "~", "+", "-", "++", "--"):
            self.pos += 1
            operand = self._parse_unary()
            return UnaryExpr(t.line, t.col, operand.end_line or operand.line, t.value, operand)
        cast = self._looks_like_cast()
        if cast is not None:
            tname, after_paren = cast
            self.pos = after_paren
            expr = self._parse_unary()
            return CastExpr(t.line, t.col, expr.end_line or expr.line, tname, expr)
        return self._parse_postfix()

    def _parse_postfix(self) -> Expr:
        expr = self._parse_primary()
        while not self.at_eof():
            if self.match("."):
                if self.cur().value == "<":
                    self.skip_balanced("<", ">")
                if self.cur().kind in ("IDENT", "KEYWORD"):
                    name_tok = self.cur()
                    self.pos += 1
                    if self.cur().value == "(":
                        args = self._parse_arg_list()
                        end_ln = self.cur(-1).end_line
                        expr = CallExpr(expr.line, expr.col, end_ln, expr, name_tok.value, args, name_tok.line, name_tok.col)
                    else:
                        expr = FieldAccessExpr(expr.line, expr.col, name_tok.end_line, expr, name_tok.value)
                    continue
                break
            if self.cur().value == "(":
                args = self._parse_arg_list()
                end_ln = self.cur(-1).end_line
                if isinstance(expr, IdentExpr):
                    expr = CallExpr(expr.line, expr.col, end_ln, None, expr.name, args, expr.line, expr.col)
                else:
                    expr = CallExpr(expr.line, expr.col, end_ln, expr, "<call>", args, expr.line, expr.col)
                continue
            if self.match("["):
                idx_expr = self.parse_expr()
                self.match("]")
                expr = ArrayAccessExpr(expr.line, expr.col, self.cur(-1).end_line, expr, idx_expr)
                continue
            if self.cur().value in ("++", "--"):
                op = self.cur().value
                self.pos += 1
                expr = UnaryExpr(expr.line, expr.col, self.cur(-1).end_line, "post" + op, expr)
                continue
            if self.match("::"):
                if self.cur().kind in ("IDENT", "KEYWORD"):
                    mname = self.cur().value
                    self.pos += 1
                    expr = FieldAccessExpr(expr.line, expr.col, self.cur(-1).end_line, expr, mname)
                continue
            break
        return expr

    def _parse_arg_list(self) -> list[Expr]:
        args: list[Expr] = []
        if not self.match("("):
            return args
        while not self.at_eof() and self.cur().value != ")":
            args.append(self.parse_expr())
            if not self.match(","):
                break
        self.match(")")
        return args

    def _looks_like_lambda(self) -> bool:
        if self.cur().kind == "IDENT" and self.cur(1).value == "->":
            return True
        if self.cur().value == "(":
            idx = self.pos + 1
            depth = 1
            while idx < len(self.toks) and depth > 0:
                v = self.toks[idx].value
                if v == "(":
                    depth += 1
                elif v == ")":
                    depth -= 1
                idx += 1
            if idx < len(self.toks) and self.toks[idx].value == "->":
                return True
        return False

    def _parse_lambda(self) -> LambdaExpr:
        line = self.cur().line
        col = self.cur().col
        params: list[str] = []
        if self.match("("):
            while not self.at_eof() and self.cur().value != ")":
                if self.cur().kind == "IDENT":
                    params.append(self.cur().value)
                self.pos += 1
            self.match(")")
        elif self.cur().kind == "IDENT":
            params.append(self.cur().value)
            self.pos += 1
        self.match("->")
        if self.cur().value == "{":
            blk = self.parse_block()
            return LambdaExpr(line, col, blk.end_line, params, blk.stmts, None)
        e = self.parse_expr()
        return LambdaExpr(line, col, e.end_line or e.line, params, [], e)

    def _parse_primary(self) -> Expr:
        t = self.cur()
        if self._looks_like_lambda():
            return self._parse_lambda()

        if t.kind in ("STRING", "TEXT_BLOCK", "CHAR", "NUMBER"):
            self.pos += 1
            return LiteralExpr(t.line, t.col, t.end_line, t.kind, t.value)

        if t.value in ("true", "false"):
            self.pos += 1
            return LiteralExpr(t.line, t.col, t.end_line, "BOOL", t.value)

        if t.value == "null":
            self.pos += 1
            return LiteralExpr(t.line, t.col, t.end_line, "NULL", "null")

        if t.value in ("this", "super") or t.kind == "IDENT":
            self.pos += 1
            return IdentExpr(t.line, t.col, t.end_line, t.value)

        if t.value == "new":
            self.pos += 1
            res = self._scan_type_at(self.pos)
            tname = ""
            if res is not None:
                tname, next_idx = res
                self.pos = next_idx
            args: list[Expr] = []
            arr_init: list[Expr] = []
            if self.cur().value == "(":
                args = self._parse_arg_list()
                if self.cur().value == "{":
                    self.skip_balanced("{", "}")
            else:
                while self.match("["):
                    if self.cur().value != "]":
                        args.append(self.parse_expr())
                    self.match("]")
                if self.match("{"):
                    while not self.at_eof() and self.cur().value != "}":
                        arr_init.append(self.parse_expr())
                        if not self.match(","):
                            break
                    self.match("}")
            return NewExpr(t.line, t.col, self.cur(-1).end_line, tname, args, arr_init)

        if self.match("("):
            e = self.parse_expr()
            self.match(")")
            return e

        if self.match("{"):
            items: list[Expr] = []
            while not self.at_eof() and self.cur().value != "}":
                items.append(self.parse_expr())
                if not self.match(","):
                    break
            self.match("}")
            return NewExpr(t.line, t.col, self.cur(-1).end_line, "Array", [], items)

        self.pos += 1
        return IdentExpr(t.line, t.col, t.end_line, t.value)


def parse_java(code: str) -> CompilationUnit:
    """Parse Java source code into a lightweight CompilationUnit AST."""
    tokens = tokenize_java(code)
    parser = _JavaParser(tokens)
    return parser.parse_compilation_unit()
