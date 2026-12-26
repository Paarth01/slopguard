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
import bisect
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


def safe_parse(source: str, filename: str = "<unknown>") -> ast.Module | None:
    """
    Parse Python source, or return None if it can't be parsed: bad syntax, null bytes, or
    nesting deeper than the parser allows (RecursionError, or MemoryError "Parser stack
    overflowed"). A leading UTF-8 byte-order mark is ignored, as the interpreter does.
    """
    try:
        return ast.parse(source.removeprefix("\ufeff"), filename=filename)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _scan_python(file: FileToScan) -> list[Finding]:
    findings: list[Finding] = []
    tree = safe_parse(file.content, file.path)
    if tree is None:
        # Can't parse -- skip AST rules for this file rather than crash the whole scan.
        return findings

    pickle_calls = _pickle_loader_calls(tree, file.content)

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
# Serializers known not to be pickle: `import json as pickle` is not flagged.
_NON_PICKLE_MODULES = frozenset(
    {"json", "simplejson", "ujson", "orjson", "yaml", "toml", "tomllib", "msgpack", "marshal"}
)
# Every way the rule can fire needs one of these in the source (cPickle, _pickle, pickle5
# and cloudpickle all contain "pickle"), so files without them skip the resolver.
_PICKLE_TRIGGERS = ("pickle", "dill", "joblib")

# Module resolution is three-state: known safe < unknown < pickle.
_SAFE, _UNKNOWN, _PICKLE = 0, 1, 2
_IN_PROGRESS = object()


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


def _evaluated_parts(target: ast.expr) -> list[ast.expr]:
    """Parts of an assignment target that are evaluated, not bound: `d[k]`, `obj.attr`."""
    if isinstance(target, (ast.Tuple, ast.List)):
        return [p for e in target.elts for p in _evaluated_parts(e)]
    if isinstance(target, ast.Starred):
        return _evaluated_parts(target.value)
    return [] if isinstance(target, ast.Name) else [target]


def _collect(tree: ast.Module) -> list[tuple[ast.Call, _Scope]]:
    """
    Record every name binding per scope and every call with the scope it appears in.
    Iterative (explicit stack), so deeply nested but valid code cannot hit the recursion
    limit. Children are pushed in reverse so statements are processed in source order.
    """
    calls: list[tuple[ast.Call, _Scope]] = []
    scopes = [_Scope(None, False)]
    stack: list[tuple[ast.AST, _Scope]] = [(tree, scopes[0])]

    def push(nodes: list, scope: _Scope) -> None:
        stack.extend((n, scope) for n in reversed([n for n in nodes if n is not None]))

    while stack:
        node, scope = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            inner = _Scope(scope, False)
            scopes.append(inner)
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
            # Decorators, defaults and annotations are evaluated in the enclosing scope.
            outer = [*a.defaults, *a.kw_defaults]
            if not isinstance(node, ast.Lambda):
                _bind(scope, node.name, _Binding(node.lineno, "other"))
                params = [*positional, a.vararg, *a.kwonlyargs, a.kwarg]
                annotations = [p.annotation for p in params if p is not None]
                outer = [*node.decorator_list, *outer, *annotations, node.returns]
            push(outer, scope)
            continue
        if isinstance(node, ast.ClassDef):
            _bind(scope, node.name, _Binding(node.lineno, "other"))
            inner = _Scope(scope, True)
            scopes.append(inner)
            push(node.body, inner)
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
            push([node.value, *(p for t in node.targets for p in _evaluated_parts(t))], scope)
            continue
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            # `loads: Callable = pickle.loads` aliases like plain `=`.
            _bind_targets(scope, node.target, node.value, node.lineno)
            push([node.value, node.annotation, *_evaluated_parts(node.target)], scope)
            continue
        elif isinstance(node, ast.NamedExpr):
            _bind_targets(scope, node.target, node.value, node.lineno)  # `(pk := pickle)`
            push([node.value], scope)
            continue
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            _bind(scope, node.id, _Binding(node.lineno, "other"))  # for/with/del targets
        elif isinstance(node, ast.ExceptHandler) and node.name:
            _bind(scope, node.name, _Binding(node.lineno, "other"))
        elif isinstance(node, ast.Call):
            calls.append((node, scope))
        push(list(ast.iter_child_nodes(node)), scope)

    for scope in scopes:  # source order, so candidate sets are prefixes (see _Resolver)
        for bindings in scope.bindings.values():
            bindings.sort(key=lambda b: b.line)
    return calls


def _classify_module(name: str) -> tuple[int, str | None]:
    """`ray.cloudpickle` / `six.moves.cPickle` are pickle: any path component counts."""
    parts = name.split(".")
    for part in reversed(parts):
        if part in _PICKLE_LOADERS_BY_MODULE:
            return _PICKLE, part
    if len(parts) == 1 and parts[0] in _NON_PICKLE_MODULES:
        return _SAFE, None
    return _UNKNOWN, None


def _combine(a: tuple[int, str | None], b: tuple[int, str | None]) -> tuple[int, str | None]:
    return a if a[0] >= b[0] else b


def _is_import_call(call: ast.Call) -> bool:
    return _call_name(call) in ("importlib.import_module", "import_module", "__import__")


class _Resolver:
    """
    Resolves whether an expression may be a pickle module or loader, may-alias: if any
    binding that may reach a use is pickle, the use is pickle (if/else and try/except
    imports are alternatives, not a sequence).

    Each binding is evaluated at most once per mode (memoised; an in-progress marker cuts
    cycles), and results over a name's candidate bindings are accumulated once per binding
    list, so heavily rebound names stay linear instead of quadratic or exponential.
    """

    def __init__(self) -> None:
        self._memo: dict[tuple[int, str], object] = {}
        self._prefixes: dict[tuple[int, str], list] = {}

    def _lookup(
        self, scope: _Scope, name: str, line: int, strict: bool
    ) -> tuple[list[_Binding], int] | None:
        """
        The bindings of `name` that may be in effect at `line`, as (bindings, k): the first
        k of the list. In the use's own scope: those at or before the line (all of them if
        none precede it) -- or, for an assignment's right-hand side (`strict`), those
        strictly before it, falling through to enclosing scopes if there are none, as Python
        evaluates the RHS before binding. In an enclosing function or the module: every
        binding, since enclosing code has normally run by the time an inner function is
        called. Class bodies are not visible from functions nested in them.
        """
        current: _Scope | None = scope
        own = True
        while current is not None:
            if current.is_class and not own:
                current = current.parent
                continue
            bindings = current.bindings.get(name)
            if bindings:
                if not own:
                    return bindings, len(bindings)
                if strict:
                    k = bisect.bisect_left(bindings, line, key=lambda b: b.line)
                else:
                    k = bisect.bisect_right(bindings, line, key=lambda b: b.line)
                if k:
                    return bindings, k
                if not strict:
                    return bindings, len(bindings)
            current = current.parent
            own = False
        return None

    def _accumulate(self, bindings: list[_Binding], k: int, mode: str) -> object:
        acc = self._prefixes.setdefault((id(bindings), mode), [])
        while len(acc) < k:
            i = len(acc)
            result = self._binding(bindings[i], mode)
            if len(acc) != i:  # a cyclic nested lookup already filled this slot
                continue
            if acc:
                previous = acc[-1]
                result = (previous or result) if mode == "loader" else _combine(previous, result)
            acc.append(result)
        return acc[k - 1]

    def _binding(self, b: _Binding, mode: str) -> object:
        key = (id(b), mode)
        cached = self._memo.get(key)
        if cached is _IN_PROGRESS:
            return False if mode == "loader" else (_UNKNOWN, None)
        if cached is not None:
            return cached
        self._memo[key] = _IN_PROGRESS
        if mode == "loader":
            result: object = b.kind == "loader" or (
                b.kind == "expr"
                and b.value is not None
                and b.scope is not None
                and self.is_loader(b.value, b.scope, b.line, strict=True)
            )
        elif b.kind == "module":
            result = _classify_module(b.module)
        elif b.kind == "expr" and b.value is not None and b.scope is not None:
            result = self.module_of(b.value, b.scope, b.line, strict=True)
        elif b.kind == "loader":
            result = (_SAFE, None)
        else:
            result = (_UNKNOWN, None)  # a parameter, loop variable, function...: can't follow
        self._memo[key] = result
        return result

    def module_of(
        self, expr: ast.expr, scope: _Scope, line: int, strict: bool = False
    ) -> tuple[int, str | None]:
        if isinstance(expr, ast.Name):
            found = self._lookup(scope, expr.id, line, strict)
            if found is None:
                return _UNKNOWN, None  # unbound, e.g. a snippet using `pickle` unimported
            return self._accumulate(found[0], found[1], "module")  # type: ignore[return-value]
        if isinstance(expr, ast.IfExp):
            return _combine(
                self.module_of(expr.body, scope, line, strict),
                self.module_of(expr.orelse, scope, line, strict),
            )
        if isinstance(expr, ast.BoolOp):
            result: tuple[int, str | None] = (_SAFE, None)
            for value in expr.values:
                result = _combine(result, self.module_of(value, scope, line, strict))
            return result
        if isinstance(expr, ast.Attribute) and expr.attr in _PICKLE_LOADERS_BY_MODULE:
            return _PICKLE, expr.attr  # `six.moves.cPickle`, `ray.cloudpickle`
        if isinstance(expr, ast.Call) and _is_import_call(expr):
            arg = expr.args[0] if expr.args else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return _classify_module(arg.value)
        return _UNKNOWN, None  # other calls, attribute chains, None, ...: can't follow

    def is_loader(self, expr: ast.expr, scope: _Scope, line: int, strict: bool = False) -> bool:
        if isinstance(expr, ast.Attribute):
            if expr.attr not in _PICKLE_LOADERS:
                return False
            state, module = self.module_of(expr.value, scope, line, strict)
            if state == _PICKLE:
                return expr.attr in _PICKLE_LOADERS_BY_MODULE[module or "pickle"]
            # Can't tell what it is, but it is literally named after the pickle module.
            return (
                state == _UNKNOWN
                and isinstance(expr.value, ast.Name)
                and expr.value.id in _PICKLE_MODULE_NAMES
            )
        if isinstance(expr, ast.Name):
            found = self._lookup(scope, expr.id, line, strict)
            return bool(found) and bool(self._accumulate(found[0], found[1], "loader"))
        if isinstance(expr, ast.IfExp):
            return self.is_loader(expr.body, scope, line, strict) or self.is_loader(
                expr.orelse, scope, line, strict
            )
        if isinstance(expr, ast.BoolOp):
            return any(self.is_loader(v, scope, line, strict) for v in expr.values)
        return False


def _pickle_loader_calls(tree: ast.Module, source: str) -> set[int]:
    """
    ids of Call nodes that unpickle: calling a pickle loader (`pickle.loads(...)`, via
    `import pickle as pk`, `from pickle import loads`, an alias, or a pickle-compatible
    module such as dill), or passing one as an argument (`map(pickle.loads, rows)`,
    `df.apply(pickle.loads)`). Names are resolved per scope, so `from json import loads` in
    one function is not confused with `from pickle import loads` in another.
    """
    if not any(trigger in source for trigger in _PICKLE_TRIGGERS):
        return set()
    resolver = _Resolver()
    found: set[int] = set()
    for call, scope in _collect(tree):
        line = call.lineno
        arguments = [*call.args, *(k.value for k in call.keywords)]
        if resolver.is_loader(call.func, scope, line) or any(
            resolver.is_loader(a, scope, line) for a in arguments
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
