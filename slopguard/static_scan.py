"""
Static vulnerability scan.

Implemented as a lightweight, dependency-free rule engine (Python AST +
regex for JS/TS) rather than shelling out to Semgrep. This keeps the
scanner fast and installable anywhere, at the cost of being less
comprehensive than a full Semgrep ruleset. See ARCHITECTURE.md if you
later want to swap this module for a real Semgrep subprocess call --
the Finding-producing interface (`scan_file`) is designed to make that
swap a drop-in replacement.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from slopguard.code_context import extract_snippet
from slopguard.models import Finding, Severity


@dataclass
class FileToScan:
    path: str
    content: str
    language: str  # "python" | "javascript" | "typescript" | "unknown"


def detect_language(path: str) -> str:
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in (".js", ".jsx", ".mjs"):
        return "javascript"
    if suffix in (".ts", ".tsx"):
        return "typescript"
    return "unknown"


# ---------------------------------------------------------------------------
# Python rules (AST-based -- reliable, no false positives from string matching)
# ---------------------------------------------------------------------------

_SECRET_KEY_PATTERN = re.compile(r"(?i)(key|secret|token|password|passwd|api_key)")
_SECRET_VALUE_PATTERN = re.compile(r"^(sk-|AKIA|ghp_|xox[baprs]-|AIza)")


def _scan_python(file: FileToScan) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(file.content, filename=file.path)
    except (SyntaxError, ValueError, RecursionError):
        # Can't parse (bad syntax, null bytes, or nesting deeper than the parser allows) --
        # skip AST rules for this file rather than crash the whole scan.
        return findings

    pickle_calls = _pickle_loader_calls(tree)

    for node in ast.walk(tree):
        # Rule: hardcoded-secret
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and _SECRET_KEY_PATTERN.search(target.id)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                    and (
                        _SECRET_VALUE_PATTERN.match(node.value.value) or len(node.value.value) >= 20
                    )
                ):
                    findings.append(
                        Finding(
                            id=f"static-{file.path}-{node.lineno}-secret",
                            source="static",
                            severity=Severity.CRITICAL,
                            file=file.path,
                            line=node.lineno,
                            title="Hardcoded credential-like value",
                            explanation=(
                                f"'{target.id}' is assigned a hardcoded string that looks "
                                "like a secret or API key -- move it to an environment "
                                "variable instead."
                            ),
                            confidence=0.75,
                            rule_id="hardcoded-secret",
                        )
                    )

        # Rule: eval-exec-on-input
        if isinstance(node, ast.Call):
            func_name = _call_name(node)
            if func_name in ("eval", "exec"):
                findings.append(
                    Finding(
                        id=f"static-{file.path}-{node.lineno}-eval",
                        source="static",
                        severity=Severity.HIGH,
                        file=file.path,
                        line=node.lineno,
                        title=f"Use of {func_name}()",
                        explanation=(
                            f"{func_name}() executes arbitrary code -- if any part of its "
                            "argument can come from user input, this is a code-injection risk."
                        ),
                        confidence=0.6,
                        rule_id="eval-on-input",
                    )
                )
            elif id(node) in pickle_calls:
                findings.append(
                    Finding(
                        id=f"static-{file.path}-{node.lineno}-pickle",
                        source="static",
                        severity=Severity.HIGH,
                        file=file.path,
                        line=node.lineno,
                        title="Unpickling untrusted data",
                        explanation=(
                            "This call unpickles data (directly, or by passing a pickle loader "
                            "such as pickle.loads), which can execute arbitrary code if the data "
                            "isn't fully trusted."
                        ),
                        confidence=0.6,
                        rule_id="pickle-loads",
                    )
                )

            # Rule: sql-string-format -- .execute() called with an f-string or %-formatted string
            if _is_execute_call(node) and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr):  # f-string
                    findings.append(_sql_finding(file.path, node.lineno, "an f-string"))
                elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                    findings.append(_sql_finding(file.path, node.lineno, "string concatenation"))
                elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                    findings.append(_sql_finding(file.path, node.lineno, "%-style formatting"))

            # Rule: cors-allow-all
            for kw in node.keywords:
                if (
                    kw.arg == "allow_origins"
                    and isinstance(kw.value, ast.List)
                    and any(
                        isinstance(elt, ast.Constant) and elt.value == "*" for elt in kw.value.elts
                    )
                ):
                    findings.append(
                        Finding(
                            id=f"static-{file.path}-{node.lineno}-cors",
                            source="static",
                            severity=Severity.MEDIUM,
                            file=file.path,
                            line=node.lineno,
                            title="CORS allows all origins",
                            explanation=(
                                "allow_origins=['*'] lets any website call this API from a "
                                "browser -- fine for a demo, risky in production."
                            ),
                            confidence=0.9,
                            rule_id="cors-allow-all",
                        )
                    )

            # Rule: weak-crypto -- md5/sha1 used for hashing (fine for checksums,
            # weak for passwords/tokens; flagged at medium confidence since we
            # can't always tell the intent from the call site alone)
            if func_name in ("hashlib.md5", "hashlib.sha1"):
                algo = func_name.split(".")[1]
                findings.append(
                    Finding(
                        id=f"static-{file.path}-{node.lineno}-weakcrypto",
                        source="static",
                        severity=Severity.MEDIUM,
                        file=file.path,
                        line=node.lineno,
                        title=f"Weak hash algorithm ({algo})",
                        explanation=(
                            f"{algo.upper()} is broken for security purposes (password hashing, "
                            "signing, tokens). Fine for non-security checksums; use bcrypt/"
                            "argon2/scrypt for passwords or sha256+ for integrity checks."
                        ),
                        confidence=0.5,
                        rule_id="weak-crypto",
                    )
                )

            # Rule: unsafe-yaml-load -- yaml.load() without a safe Loader can
            # execute arbitrary Python objects during deserialization.
            if func_name == "yaml.load":
                loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
                is_safe = False
                if loader_kw is not None:
                    loader_name = _attribute_chain(loader_kw.value)
                    if "SafeLoader" in loader_name or "safe_load" in loader_name:
                        is_safe = True
                if not is_safe:
                    findings.append(
                        Finding(
                            id=f"static-{file.path}-{node.lineno}-yaml",
                            source="static",
                            severity=Severity.HIGH,
                            file=file.path,
                            line=node.lineno,
                            title="Unsafe YAML deserialization",
                            explanation=(
                                "yaml.load() without Loader=yaml.SafeLoader can construct "
                                "arbitrary Python objects from the input, which can lead to "
                                "code execution. Use yaml.safe_load() instead."
                            ),
                            confidence=0.65,
                            rule_id="unsafe-yaml-load",
                        )
                    )

            # Rule: debug-mode-enabled -- app.run(debug=True) should never ship
            if func_name.endswith(".run") or func_name == "run":
                for kw in node.keywords:
                    if (
                        kw.arg == "debug"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        findings.append(
                            Finding(
                                id=f"static-{file.path}-{node.lineno}-debug",
                                source="static",
                                severity=Severity.MEDIUM,
                                file=file.path,
                                line=node.lineno,
                                title="Debug mode enabled",
                                explanation=(
                                    "debug=True exposes an interactive debugger and stack traces "
                                    "to anyone who can trigger an error -- fine for local dev, "
                                    "must be off in production."
                                ),
                                confidence=0.8,
                                rule_id="debug-mode-enabled",
                            )
                        )

            # Rule: path-traversal -- open()/os.path.join() called with a
            # dynamically-built path (f-string or concatenation), which can
            # allow '../' traversal if the input isn't validated.
            if func_name in ("open", "os.path.join") and node.args:
                arg = node.args[0] if func_name == "open" else node.args[-1]
                if isinstance(arg, (ast.JoinedStr,)) or (
                    isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add)
                ):
                    findings.append(
                        Finding(
                            id=f"static-{file.path}-{node.lineno}-pathtraversal",
                            source="static",
                            severity=Severity.MEDIUM,
                            file=file.path,
                            line=node.lineno,
                            title="Possible path traversal",
                            explanation=(
                                f"{func_name}() is called with a dynamically-built path -- if "
                                "any part of it comes from user input without validation, "
                                "'../' sequences could escape the intended directory."
                            ),
                            confidence=0.4,
                            rule_id="path-traversal",
                        )
                    )

        # Rule: missing-auth-decorator -- a route handler (@app.get/post/etc)
        # with no auth-suggestive decorator and no Depends()-style default
        # argument. Deliberately INFO severity and low confidence: auth may
        # well be enforced via middleware, which this heuristic can't see.
        if isinstance(node, ast.FunctionDef):
            route_decorator = _find_route_decorator(node)
            if route_decorator is not None and not _looks_auth_protected(node):
                findings.append(
                    Finding(
                        id=f"static-{file.path}-{node.lineno}-authcheck",
                        source="static",
                        severity=Severity.INFO,
                        file=file.path,
                        line=node.lineno,
                        title=f"Route handler '{node.name}' has no visible auth check",
                        explanation=(
                            "No auth-related decorator or Depends()-style dependency was found "
                            "on this route. May be a false positive if auth is enforced via "
                            "middleware -- worth a quick manual check."
                        ),
                        confidence=0.3,
                        rule_id="missing-auth-decorator",
                    )
                )

    return findings


_ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "route"}
_AUTH_HINTS = re.compile(r"(?i)(auth|login|permission|current_user|require|protected)")


def _find_route_decorator(node: ast.FunctionDef) -> ast.expr | None:
    for dec in node.decorator_list:
        call = dec if isinstance(dec, ast.Call) else None
        func = call.func if call else dec
        name = _call_name(call) if call else (func.attr if isinstance(func, ast.Attribute) else "")
        if name and name.split(".")[-1] in _ROUTE_METHODS:
            return dec
    return None


def _looks_auth_protected(node: ast.FunctionDef) -> bool:
    # Any decorator mentioning auth/login/permission/etc.
    for dec in node.decorator_list:
        src = ast.dump(dec)
        if _AUTH_HINTS.search(src):
            return True
    # Any default argument value that looks like FastAPI's Depends(get_current_user)
    for default in node.args.defaults:
        if isinstance(default, ast.Call) and _AUTH_HINTS.search(ast.dump(default)):
            return True
    return False


def _call_name(node: ast.Call) -> str:
    return _attribute_chain(node.func)


def _attribute_chain(node: ast.expr) -> str:
    """Extract a dotted name like 'yaml.SafeLoader' from an arbitrary expr node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parts = []
        cur: ast.expr = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


# Modules whose load/loads deserialize pickles (and can run arbitrary code). joblib only
# exposes `load`.
_PICKLE_LOADERS_BY_MODULE: dict[str, frozenset[str]] = {
    **{
        m: frozenset({"load", "loads"})
        for m in ("pickle", "cPickle", "_pickle", "pickle5", "dill", "cloudpickle")
    },
    "joblib": frozenset({"load"}),
}
_PICKLE_LOADERS = frozenset({"load", "loads"})
# A value of unknown origin with one of these names is treated as the pickle module.
_PICKLE_MODULE_NAMES = frozenset({"pickle", "cPickle", "_pickle"})
_MAX_ALIAS_DEPTH = 10


@dataclass
class _Binding:
    line: int
    kind: str  # "module" | "loader" | "expr" | "other"
    module: str = ""  # kind == "module": full imported module name
    value: ast.expr | None = None  # kind == "expr": the bound expression
    scope: _Scope | None = None  # kind == "expr": scope the expression is evaluated in


@dataclass
class _Scope:
    parent: _Scope | None
    is_class: bool
    bindings: dict[str, list[_Binding]] = field(default_factory=dict)
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)

    def module(self) -> _Scope:
        scope = self
        while scope.parent is not None:
            scope = scope.parent
        return scope


def _bind(scope: _Scope, name: str, binding: _Binding) -> None:
    target = scope
    if name in scope.globals:
        target = scope.module()
    elif name in scope.nonlocals:
        target = scope.parent or scope
        while target.is_class and target.parent is not None:
            target = target.parent
    target.bindings.setdefault(name, []).append(binding)


def _bind_targets(scope: _Scope, target: ast.expr, value: ast.expr | None, line: int) -> None:
    """Bind assignment targets, pairing `a, b = x, y` element-wise when possible."""
    if isinstance(target, ast.Name):
        if value is None:
            _bind(scope, target.id, _Binding(line, "other"))
        else:
            _bind(scope, target.id, _Binding(line, "expr", value=value, scope=scope))
    elif isinstance(target, (ast.Tuple, ast.List)):
        paired = (
            isinstance(value, (ast.Tuple, ast.List))
            and len(value.elts) == len(target.elts)
            and not any(isinstance(e, ast.Starred) for e in target.elts)
        )
        for i, elt in enumerate(target.elts):
            _bind_targets(scope, elt, value.elts[i] if paired else None, line)
    elif isinstance(target, ast.Starred):
        _bind_targets(scope, target.value, None, line)


def _collect(tree: ast.Module) -> list[tuple[ast.Call, _Scope]]:
    """
    Record every name binding per scope and every call with the scope it appears in.
    Iterative (explicit stack), so deeply nested but valid code cannot hit the recursion
    limit. Children are pushed in reverse so statements are processed in source order.
    """
    calls: list[tuple[ast.Call, _Scope]] = []
    module = _Scope(None, False)
    stack: list[tuple[ast.AST, _Scope]] = [(tree, module)]

    def push(nodes: list, scope: _Scope) -> None:
        stack.extend((n, scope) for n in reversed([n for n in nodes if n is not None]))

    while stack:
        node, scope = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            inner = _Scope(scope, False)
            a = node.args
            positional = [*a.posonlyargs, *a.args]
            defaults = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
            # Parameters: a default is evaluated in the enclosing scope, so `loads=loads`
            # binds the parameter to whatever `loads` means outside the function.
            pairs = [
                *zip(positional, defaults, strict=True),
                *zip(a.kwonlyargs, a.kw_defaults, strict=True),
            ]
            for arg, default in pairs:
                kind = "other" if default is None else "expr"
                _bind(inner, arg.arg, _Binding(node.lineno, kind, value=default, scope=scope))
            for arg in (a.vararg, a.kwarg):
                if arg is not None:
                    _bind(inner, arg.arg, _Binding(node.lineno, "other"))
            body = node.body if isinstance(node.body, list) else [node.body]
            push(body, inner)
            outer = [*a.defaults, *a.kw_defaults]
            if not isinstance(node, ast.Lambda):
                _bind(scope, node.name, _Binding(node.lineno, "other"))
                outer = [*node.decorator_list, *outer]
            push(outer, scope)
            continue
        if isinstance(node, ast.ClassDef):
            _bind(scope, node.name, _Binding(node.lineno, "other"))
            push(node.body, _Scope(scope, True))
            push([*node.decorator_list, *node.bases, *node.keywords], scope)
            continue
        if isinstance(node, ast.Global):
            scope.globals.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            scope.nonlocals.update(node.names)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                local, module_name = (alias.asname, alias.name) if alias.asname else (top, top)
                _bind(scope, local, _Binding(node.lineno, "module", module_name))
        elif isinstance(node, ast.ImportFrom):
            # Relative imports (`from .pickle import loads`) are package-local, never stdlib.
            source = node.module if node.level == 0 else None
            for alias in node.names:
                if alias.name == "*":
                    continue
                loaders = _PICKLE_LOADERS_BY_MODULE.get(source or "", frozenset())
                kind = "loader" if alias.name in loaders else "other"
                _bind(scope, alias.asname or alias.name, _Binding(node.lineno, kind))
        elif isinstance(node, ast.Assign):
            for target in node.targets:  # `a = b = pickle.loads` binds both
                _bind_targets(scope, target, node.value, node.lineno)
            push([node.value], scope)
            continue
        elif (isinstance(node, ast.AnnAssign) and node.value is not None) or isinstance(
            node, ast.NamedExpr
        ):
            # `loads: Callable = pickle.loads` and `(pk := pickle)` alias like plain `=`.
            _bind_targets(scope, node.target, node.value, node.lineno)
            push([node.value], scope)
            continue
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            _bind(scope, node.id, _Binding(node.lineno, "other"))  # for/with/del targets
        elif isinstance(node, ast.ExceptHandler) and node.name:
            _bind(scope, node.name, _Binding(node.lineno, "other"))
        elif isinstance(node, ast.Call):
            calls.append((node, scope))
        push(list(ast.iter_child_nodes(node)), scope)
    return calls


def _candidates(scope: _Scope, name: str, line: int) -> list[_Binding] | None:
    """
    Every binding of `name` that may be in effect at `line` (may-alias, as a security rule
    needs: if/else and try/except imports are alternatives, not a sequence). In the call's
    own scope that is every binding at or before the line (or all of them if none precede
    it); in an enclosing function or the module it is every binding, because enclosing code
    has normally run by the time an inner function is called. Class bodies are not visible
    from functions nested in them. None means the name is unbound.
    """
    current: _Scope | None = scope
    own = True
    while current is not None:
        if current.is_class and not own:
            current = current.parent
            continue
        bindings = current.bindings.get(name)
        if bindings:
            if own:
                return [b for b in bindings if b.line <= line] or bindings
            return bindings
        current = current.parent
        own = False
    return None


def _is_import_of_pickle(call: ast.Call) -> bool:
    """`importlib.import_module("pickle")` or `__import__("pickle")`."""
    name = _call_name(call)
    if name not in ("importlib.import_module", "import_module", "__import__"):
        return False
    arg = call.args[0] if call.args else None
    return isinstance(arg, ast.Constant) and arg.value in _PICKLE_LOADERS_BY_MODULE


def _pickle_module_of(
    expr: ast.expr, scope: _Scope, line: int, depth: int = 0
) -> tuple[bool, str | None]:
    """
    Whether `expr` may be a pickle-compatible module. Returns (definitely_or_maybe, module):
    module is the resolved module name when known (to pick its loader names), else None.
    A name that resolves only to things we can't follow (a parameter, a call result, None)
    is treated as pickle when it is literally named after the pickle module.
    """
    if depth > _MAX_ALIAS_DEPTH:
        return False, None
    if isinstance(expr, ast.IfExp):
        return _first_pickle_module([expr.body, expr.orelse], scope, line, depth)
    if isinstance(expr, ast.BoolOp):
        return _first_pickle_module(expr.values, scope, line, depth)
    if isinstance(expr, ast.Call) and _is_import_of_pickle(expr):
        arg = expr.args[0]
        return True, arg.value if isinstance(arg, ast.Constant) else None
    if not isinstance(expr, ast.Name):
        return False, None
    candidates = _candidates(scope, expr.id, line)
    literal = expr.id in _PICKLE_MODULE_NAMES
    if candidates is None:
        return literal, expr.id if literal else None
    unknown = False
    for b in candidates:
        if b.kind == "module":
            top = b.module.split(".")[0]
            if top in _PICKLE_LOADERS_BY_MODULE:
                return True, top
        elif b.kind == "expr" and b.value is not None and b.scope is not None:
            hit, module = _pickle_module_of(b.value, b.scope, b.line, depth + 1)
            if hit:
                return True, module
            if not isinstance(b.value, (ast.Name, ast.IfExp, ast.BoolOp)):
                unknown = True  # a call result, attribute chain, None...: can't follow it
        elif b.kind == "other":
            unknown = True
    if unknown and literal:
        return True, expr.id
    return False, None


def _first_pickle_module(
    exprs: list[ast.expr], scope: _Scope, line: int, depth: int
) -> tuple[bool, str | None]:
    for e in exprs:
        hit, module = _pickle_module_of(e, scope, line, depth + 1)
        if hit:
            return True, module
    return False, None


def _is_pickle_loader(expr: ast.expr, scope: _Scope, line: int, depth: int = 0) -> bool:
    if depth > _MAX_ALIAS_DEPTH:
        return False
    if isinstance(expr, ast.Attribute):
        if expr.attr not in _PICKLE_LOADERS:
            return False
        hit, module = _pickle_module_of(expr.value, scope, line, depth + 1)
        return hit and expr.attr in _PICKLE_LOADERS_BY_MODULE.get(module or "pickle", frozenset())
    if isinstance(expr, (ast.IfExp, ast.BoolOp)):
        parts = [expr.body, expr.orelse] if isinstance(expr, ast.IfExp) else expr.values
        return any(_is_pickle_loader(p, scope, line, depth + 1) for p in parts)
    if isinstance(expr, ast.Name):
        for b in _candidates(scope, expr.id, line) or []:
            if b.kind == "loader":
                return True
            if (
                b.kind == "expr"
                and b.value is not None
                and b.scope is not None
                and _is_pickle_loader(b.value, b.scope, b.line, depth + 1)
            ):
                return True
    return False


def _pickle_loader_calls(tree: ast.Module) -> set[int]:
    """
    ids of Call nodes that unpickle: calling a pickle loader (`pickle.loads(...)`, via
    `import pickle as pk`, `from pickle import loads`, an alias, or a pickle-compatible
    module such as dill), or passing one as an argument (`map(pickle.loads, rows)`,
    `df.apply(pickle.loads)`). Names are resolved per scope, so `from json import loads` in
    one function is not confused with `from pickle import loads` in another.
    """
    found: set[int] = set()
    for call, scope in _collect(tree):
        line = call.lineno
        arguments = [*call.args, *(k.value for k in call.keywords)]
        if _is_pickle_loader(call.func, scope, line) or any(
            _is_pickle_loader(a, scope, line) for a in arguments
        ):
            found.add(id(call))
    return found


def _is_execute_call(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Attribute) and node.func.attr == "execute"


def _sql_finding(path: str, line: int, technique: str) -> Finding:
    return Finding(
        id=f"static-{path}-{line}-sql",
        source="static",
        severity=Severity.HIGH,
        file=path,
        line=line,
        title="Possible SQL injection",
        explanation=(
            f"A SQL query is built using {technique} instead of parameterized "
            "query placeholders -- this is a classic injection risk that AI "
            "assistants reproduce often."
        ),
        confidence=0.65,
        rule_id="sql-string-concat",
    )


# ---------------------------------------------------------------------------
# JS/TS rules (regex-based v1 -- see ARCHITECTURE.md open question)
# ---------------------------------------------------------------------------

_JS_SECRET_RE = re.compile(
    r"(?i)(const|let|var)\s+(\w*(key|secret|token|password)\w*)\s*=\s*[\"'](sk-|AKIA|ghp_|xox)[^\"']{10,}[\"']"
)
_JS_EVAL_RE = re.compile(r"\beval\s*\(")
_JS_CORS_RE = re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"']")
_JS_WEAK_CRYPTO_RE = re.compile(r"createHash\(\s*[\"'](md5|sha1)[\"']\s*\)")


def _scan_js(file: FileToScan) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(file.content.splitlines(), start=1):
        if _JS_SECRET_RE.search(line):
            findings.append(
                Finding(
                    id=f"static-{file.path}-{i}-secret",
                    source="static",
                    severity=Severity.CRITICAL,
                    file=file.path,
                    line=i,
                    title="Hardcoded credential-like value",
                    explanation="This line assigns a hardcoded string that looks like a secret or API key.",
                    confidence=0.7,
                    rule_id="hardcoded-secret",
                )
            )
        if _JS_EVAL_RE.search(line):
            findings.append(
                Finding(
                    id=f"static-{file.path}-{i}-eval",
                    source="static",
                    severity=Severity.HIGH,
                    file=file.path,
                    line=i,
                    title="Use of eval()",
                    explanation="eval() executes arbitrary code -- risky if any input reaches it.",
                    confidence=0.55,
                    rule_id="eval-on-input",
                )
            )
        if _JS_CORS_RE.search(line):
            findings.append(
                Finding(
                    id=f"static-{file.path}-{i}-cors",
                    source="static",
                    severity=Severity.MEDIUM,
                    file=file.path,
                    line=i,
                    title="CORS allows all origins",
                    explanation="Access-Control-Allow-Origin is set to '*' -- review before production.",
                    confidence=0.8,
                    rule_id="cors-allow-all",
                )
            )
        match = _JS_WEAK_CRYPTO_RE.search(line)
        if match:
            algo = match.group(1)
            findings.append(
                Finding(
                    id=f"static-{file.path}-{i}-weakcrypto",
                    source="static",
                    severity=Severity.MEDIUM,
                    file=file.path,
                    line=i,
                    title=f"Weak hash algorithm ({algo})",
                    explanation=(
                        f"{algo.upper()} is broken for security purposes. Fine for non-security "
                        "checksums; avoid it for passwords, tokens, or signatures."
                    ),
                    confidence=0.5,
                    rule_id="weak-crypto",
                )
            )
    return findings


def scan_file(file: FileToScan) -> list[Finding]:
    """Entry point: dispatch to the right rule set for the file's language."""
    if file.language == "python":
        findings = _scan_python(file)
    elif file.language in ("javascript", "typescript"):
        findings = _scan_js(file)
    else:
        findings = []

    # Attach source-line context in one place rather than at every
    # individual Finding() call site above -- lower risk of missing one,
    # and keeps the rule functions focused on detection, not display.
    for finding in findings:
        if finding.line is not None:
            finding.snippet = extract_snippet(file.content, finding.line)

    return findings


def scan_files(files: list[FileToScan]) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        findings.extend(scan_file(f))
    return findings
