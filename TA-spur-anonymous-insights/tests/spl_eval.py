"""A small evaluator for the subset of SPL eval used by this add-on's generated props and macros.

It lets the tests run the generated calculated fields and detection conditions against sample events,
instead of a hand-written copy of them. Semantics follow Splunk: null propagates through concatenation and
comparisons, if()/case() treat null as false, "." concatenates, regexes are PCRE (\\z supported).
"""

import json
import re

NULL = None


class Lexer:
    TOKEN = re.compile(r"""
        (?P<ws>\s+)
      | (?P<number>\d+(?:\.\d+)?)
      | (?P<string>"(?:[^"\\]|\\.)*")
      | (?P<field>'[^']+')
      | (?P<op>==|!=|<=|>=|[=<>().,+\-*/])
      | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    """, re.X)

    def __init__(self, text):
        self.tokens = []
        pos = 0
        while pos < len(text):
            m = self.TOKEN.match(text, pos)
            if not m:
                raise SyntaxError("bad token at {}: {!r}".format(pos, text[pos:pos + 30]))
            pos = m.end()
            kind = m.lastgroup
            if kind != "ws":
                self.tokens.append((kind, m.group()))
        self.tokens.append(("end", ""))
        self.i = 0

    def peek(self):
        return self.tokens[self.i]

    def next(self):
        t = self.tokens[self.i]
        self.i += 1
        return t

    def accept(self, value):
        if self.peek()[1] == value and self.peek()[0] in ("op", "name"):
            self.i += 1
            return True
        return False

    def expect(self, value):
        if not self.accept(value):
            raise SyntaxError("expected {!r}, got {!r}".format(value, self.peek()))


def unescape(s):
    body = s[1:-1]
    return re.sub(r'\\(["\\])', r"\1", body)


def pcre(rx):
    return re.compile(rx.replace("\\z", "\\Z"))


def truthy(v):
    return v is not NULL and v is not False


def num(v):
    if isinstance(v, bool) or v is NULL:
        return NULL
    if isinstance(v, (int, float)):
        return v
    try:
        f = float(v)
        return int(f) if f.is_integer() else f
    except (TypeError, ValueError):
        return NULL


def to_str(v):
    if v is NULL:
        return NULL
    if isinstance(v, list):
        return v[0] if v else NULL
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def json_extract(doc, path):
    if doc is NULL:
        return NULL
    try:
        obj = json.loads(doc)
    except (TypeError, ValueError):
        return NULL
    for part in re.findall(r"[^.{}]+|\{\d+\}", path):
        if part.startswith("{"):
            idx = int(part[1:-1])
            if not isinstance(obj, list) or idx >= len(obj):
                return NULL
            obj = obj[idx]
        else:
            if not isinstance(obj, dict) or part not in obj:
                return NULL
            obj = obj[part]
    if obj is None:
        return NULL
    if isinstance(obj, (dict, list)):
        return json.dumps(obj, separators=(",", ":"))
    return to_str(obj)


def compare(op, a, b):
    if a is NULL or b is NULL:
        return NULL
    na, nb = num(a), num(b)
    if na is not NULL and nb is not NULL and not (isinstance(a, str) and isinstance(b, str) and op in ("==", "=", "!=")):
        a, b = na, nb
    else:
        a, b = to_str(a), to_str(b)
    return {"==": a == b, "=": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]


class Evaluator:
    def __init__(self, fields):
        self.fields = fields

    def run(self, text):
        self.lx = Lexer(text)
        v = self.expr()
        if self.lx.peek()[0] != "end":
            raise SyntaxError("trailing input: {!r}".format(self.lx.peek()))
        return v

    # grammar ---------------------------------------------------------------
    def expr(self):
        v = self.and_()
        while self.lx.accept("OR"):
            w = self.and_()
            v = True if (truthy(v) or truthy(w)) else (NULL if (v is NULL and w is NULL) else False)
        return v

    def and_(self):
        v = self.not_()
        while self.lx.accept("AND"):
            w = self.not_()
            v = truthy(v) and truthy(w)
        return v

    def not_(self):
        if self.lx.accept("NOT"):
            v = self.not_()
            return NULL if v is NULL else not truthy(v)
        return self.cmp()

    def cmp(self):
        v = self.concat()
        t = self.lx.peek()
        if t[0] == "op" and t[1] in ("==", "=", "!=", "<", "<=", ">", ">="):
            self.lx.next()
            return compare(t[1], v, self.concat())
        return v

    def concat(self):
        v = self.add()
        while self.lx.accept("."):
            w = self.add()
            v = NULL if (v is NULL or w is NULL) else to_str(v) + to_str(w)
        return v

    def add(self):
        v = self.mul()
        while self.lx.peek()[1] in ("+", "-") and self.lx.peek()[0] == "op":
            op = self.lx.next()[1]
            w = self.mul()
            a, b = num(v), num(w)
            v = NULL if (a is NULL or b is NULL) else (a + b if op == "+" else a - b)
        return v

    def mul(self):
        v = self.primary()
        while self.lx.peek()[1] in ("*", "/") and self.lx.peek()[0] == "op":
            op = self.lx.next()[1]
            w = self.primary()
            a, b = num(v), num(w)
            v = NULL if (a is NULL or b is NULL) else (a * b if op == "*" else a / b)
        return v

    def args(self):
        out = []
        self.lx.expect("(")
        if self.lx.accept(")"):
            return out
        while True:
            out.append(self.expr_lazy())
            if self.lx.accept(")"):
                return out
            self.lx.expect(",")

    def expr_lazy(self):
        return self.expr()

    def primary(self):
        kind, value = self.lx.next()
        if kind == "number":
            return num(value)
        if kind == "string":
            return unescape(value)
        if kind == "field":
            return self.fields.get(value[1:-1], NULL)
        if kind == "op" and value == "(":
            v = self.expr()
            self.lx.expect(")")
            return v
        if kind == "name":
            if self.lx.peek()[1] == "(":
                return self.call(value.lower(), self.args())
            return self.fields.get(value, NULL)
        raise SyntaxError("unexpected {!r}".format(value))

    # functions -------------------------------------------------------------
    def call(self, fn, a):
        if fn == "null":
            return NULL
        if fn == "true":
            return True
        if fn == "if":
            return a[1] if truthy(a[0]) else a[2]
        if fn == "case":
            for i in range(0, len(a), 2):
                if truthy(a[i]):
                    return a[i + 1]
            return NULL
        if fn == "coalesce":
            for v in a:
                if v is not NULL:
                    return v
            return NULL
        if fn == "isnull":
            return a[0] is NULL
        if fn == "isnotnull":
            return a[0] is not NULL
        if fn == "match":
            return NULL if a[0] is NULL else bool(pcre(a[1]).search(to_str(a[0])))
        if fn == "replace":
            return NULL if a[0] is NULL else pcre(a[1]).sub(a[2].replace("\\", "\\"), to_str(a[0]))
        if fn == "lower":
            return NULL if a[0] is NULL else to_str(a[0]).lower()
        if fn == "tostring":
            return to_str(a[0])
        if fn == "tonumber":
            return num(a[0])
        if fn == "json_extract":
            return json_extract(to_str(a[0]), a[1])
        if fn == "json_array_to_mv":
            if a[0] is NULL:
                return NULL
            try:
                arr = json.loads(a[0])
            except ValueError:
                return NULL
            return [to_str(x) for x in arr] if isinstance(arr, list) else NULL
        if fn == "cidrmatch":
            import ipaddress
            try:
                return ipaddress.ip_address(to_str(a[1])) in ipaddress.ip_network(a[0])
            except ValueError:
                return False
        if fn == "in":
            if a[0] is NULL:
                return False
            return to_str(a[0]) in [to_str(x) for x in a[1:]]
        raise NameError(fn)


def evaluate(expression, fields):
    return Evaluator(fields).run(expression)
