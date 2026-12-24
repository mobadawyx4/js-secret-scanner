"""A tolerant, streaming JavaScript tokenizer (no AST, stdlib only).

It is intentionally forgiving of minified and malformed bundles. Tokens carry
1-based line/column positions so findings can be traced back to source.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, List, Optional


@dataclass
class Token:
    kind: str  # ident, punct, string, template, number, regex
    value: str
    raw: str
    start: int
    end: int
    line: int
    col: int


_REGEX_PREV_KEYWORDS = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
    "throw", "case", "do", "else", "yield", "await",
}
_PUNCTS = [
    ">>>=", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
    "...", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**",
]


def _is_ident_start(c: str) -> bool:
    return c.isalpha() or c in "_$" or ord(c) > 127


def _is_ident_part(c: str) -> bool:
    return c.isalnum() or c in "_$" or ord(c) > 127


class _Lexer:
    __slots__ = ("s", "n", "i", "line", "col")

    def __init__(self, source: str):
        self.s = source
        self.n = len(source)
        self.i = 0
        self.line = 1
        self.col = 1

    def _newline(self, ch: str, width: int = 1) -> None:
        self.i += width
        self.line += 1
        self.col = 1

    def _plain(self, count: int = 1) -> None:
        self.i += count
        self.col += count

    def _skip_line_comment(self) -> None:
        self._plain(2)
        while self.i < self.n and self.s[self.i] not in "\n\r\u2028\u2029":
            self._plain(1)

    def _skip_block_comment(self) -> None:
        self._plain(2)
        while self.i < self.n:
            c = self.s[self.i]
            if c == "*" and self.i + 1 < self.n and self.s[self.i + 1] == "/":
                self._plain(2)
                return
            if c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
            elif c in "\n\u2028\u2029":
                self._newline(c)
            else:
                self._plain(1)

    def _read_escape(self) -> str:
        # self.i points at backslash
        self._plain(1)
        if self.i >= self.n:
            return ""
        c = self.s[self.i]
        if c == "\r":
            self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
            return ""
        if c in "\n\u2028\u2029":
            self._newline(c)
            return ""
        simple = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
        if c in simple:
            self._plain(1)
            return simple[c]
        if c == "x":
            h = self.s[self.i + 1:self.i + 3]
            if len(h) == 2 and all(x in "0123456789abcdefABCDEF" for x in h):
                self._plain(3)
                return chr(int(h, 16))
        if c == "u":
            if self.i + 1 < self.n and self.s[self.i + 1] == "{":
                j = self.s.find("}", self.i + 2)
                if j != -1:
                    h = self.s[self.i + 2:j]
                    if h and all(x in "0123456789abcdefABCDEF" for x in h) and len(h) <= 6:
                        self._plain(j - self.i + 1)
                        try:
                            return chr(int(h, 16))
                        except ValueError:
                            return "\ufffd"
            else:
                h = self.s[self.i + 1:self.i + 5]
                if len(h) == 4 and all(x in "0123456789abcdefABCDEF" for x in h):
                    self._plain(5)
                    try:
                        return chr(int(h, 16))
                    except ValueError:
                        return "\ufffd"
        self._plain(1)
        return c

    def _read_string(self) -> Token:
        quote = self.s[self.i]
        start, line, col = self.i, self.line, self.col
        self._plain(1)
        parts: List[str] = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == quote:
                self._plain(1)
                break
            if c == "\\":
                parts.append(self._read_escape())
            elif c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
                parts.append("\n")
            elif c in "\n\u2028\u2029":
                self._newline(c)
                parts.append("\n")
            else:
                parts.append(c)
                self._plain(1)
        return Token("string", "".join(parts), self.s[start:self.i], start, self.i, line, col)

    def _skip_nested_string(self) -> None:
        quote = self.s[self.i]
        self._plain(1)
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self._read_escape()
            elif c == quote:
                self._plain(1)
                return
            elif c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
            elif c in "\n\u2028\u2029":
                self._newline(c)
            else:
                self._plain(1)

    def _skip_template_expr(self) -> None:
        # self.i just after ${
        depth = 1
        while self.i < self.n and depth > 0:
            c = self.s[self.i]
            if c in "'\"":
                self._skip_nested_string()
            elif c == "`":
                self._plain(1)
                self._skip_template_body()
            elif c == "/" and self.i + 1 < self.n and self.s[self.i + 1] == "/":
                self._skip_line_comment()
            elif c == "/" and self.i + 1 < self.n and self.s[self.i + 1] == "*":
                self._skip_block_comment()
            elif c == "{":
                depth += 1
                self._plain(1)
            elif c == "}":
                depth -= 1
                self._plain(1)
            elif c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
            elif c in "\n\u2028\u2029":
                self._newline(c)
            else:
                self._plain(1)

    def _skip_template_body(self) -> None:
        # self.i just after opening backtick
        while self.i < self.n:
            c = self.s[self.i]
            if c == "`":
                self._plain(1)
                return
            if c == "\\":
                self._read_escape()
            elif c == "$" and self.i + 1 < self.n and self.s[self.i + 1] == "{":
                self._plain(2)
                self._skip_template_expr()
            elif c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
            elif c in "\n\u2028\u2029":
                self._newline(c)
            else:
                self._plain(1)

    def _read_template(self) -> Token:
        start, line, col = self.i, self.line, self.col
        self._plain(1)
        parts: List[str] = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "`":
                self._plain(1)
                break
            if c == "\\":
                parts.append(self._read_escape())
            elif c == "$" and self.i + 1 < self.n and self.s[self.i + 1] == "{":
                self._plain(2)
                self._skip_template_expr()
            elif c == "\r":
                self._newline(c, 2 if self.i + 1 < self.n and self.s[self.i + 1] == "\n" else 1)
                parts.append("\n")
            elif c in "\n\u2028\u2029":
                self._newline(c)
                parts.append("\n")
            else:
                parts.append(c)
                self._plain(1)
        return Token("template", "".join(parts), self.s[start:self.i], start, self.i, line, col)

    def _read_regex(self) -> Token:
        start, line, col = self.i, self.line, self.col
        self._plain(1)
        in_class = False
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self._plain(2 if self.i + 1 < self.n else 1)
                continue
            if c == "\n" or c == "\r":
                break
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                self._plain(1)
                break
            self._plain(1)
        while self.i < self.n and _is_ident_part(self.s[self.i]):
            self._plain(1)
        raw = self.s[start:self.i]
        return Token("regex", raw, raw, start, self.i, line, col)

    def _read_number(self) -> Token:
        start, line, col = self.i, self.line, self.col
        s, n = self.s, self.n
        if s[self.i] == "0" and self.i + 1 < n and s[self.i + 1] in "xXoObB":
            self._plain(2)
            while self.i < n and (s[self.i].isalnum() or s[self.i] == "_"):
                self._plain(1)
        else:
            while self.i < n and (s[self.i].isdigit() or s[self.i] in "._"):
                self._plain(1)
            if self.i < n and s[self.i] in "eE":
                self._plain(1)
                if self.i < n and s[self.i] in "+-":
                    self._plain(1)
                while self.i < n and (s[self.i].isdigit() or s[self.i] == "_"):
                    self._plain(1)
        raw = s[start:self.i]
        return Token("number", raw, raw, start, self.i, line, col)


def tokenize(source: str) -> Iterator[Token]:
    """Yield tokens lazily. Comments and whitespace are skipped."""
    lx = _Lexer(source)
    s, n = lx.s, lx.n
    prev_kind: Optional[str] = None
    prev_val: str = ""
    while lx.i < n:
        c = s[lx.i]
        if c == "\r":
            lx._newline(c, 2 if lx.i + 1 < n and s[lx.i + 1] == "\n" else 1)
            continue
        if c in "\n\u2028\u2029":
            lx._newline(c)
            continue
        if c in " \t\v\f\ufeff\xa0":
            lx._plain(1)
            continue
        if c == "/" and lx.i + 1 < n:
            nxt = s[lx.i + 1]
            if nxt == "/":
                lx._skip_line_comment()
                continue
            if nxt == "*":
                lx._skip_block_comment()
                continue
        if c in "'\"":
            tok = lx._read_string()
        elif c == "`":
            tok = lx._read_template()
        elif _is_ident_start(c):
            start, line, col = lx.i, lx.line, lx.col
            while lx.i < n and _is_ident_part(s[lx.i]):
                lx._plain(1)
            raw = s[start:lx.i]
            tok = Token("ident", raw, raw, start, lx.i, line, col)
        elif c.isdigit() or (c == "." and lx.i + 1 < n and s[lx.i + 1].isdigit()):
            tok = lx._read_number()
        elif c == "/" and (
            prev_kind is None
            or (prev_kind == "punct" and prev_val not in (")", "]", "}"))
            or (prev_kind == "ident" and prev_val in _REGEX_PREV_KEYWORDS)
        ):
            tok = lx._read_regex()
        else:
            start, line, col = lx.i, lx.line, lx.col
            raw = ""
            for p in _PUNCTS:
                if s.startswith(p, lx.i):
                    raw = p
                    break
            if not raw:
                raw = c
            lx._plain(len(raw))
            tok = Token("punct", raw, raw, start, lx.i, line, col)
        prev_kind, prev_val = tok.kind, tok.value
        yield tok
