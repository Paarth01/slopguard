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
# Serializers known not to be pickle: `import json as pickle` is not flagged.
_NON_PICKLE_MODULES = frozenset(
    {"json", "simplejson", "ujson", "orjson", "yaml", "toml", "tomllib", "msgpack", "marshal"}
)
# The rule can only fire if one of these appears as a name, attribute, imported module or
# string constant (checked on the parsed tree, not the raw text).
_PICKLE_TRIGGERS = frozenset(_PICKLE_LOADERS_BY_MODULE) | _PICKLE_MODULE_NAMES

# Module values form a lattice: known safe < unknown < pickle (with the loader names the
# pickle modules it may be provide). Values only grow while solving, so solving terminates.
_SAFE, _UNKNOWN, _PICKLE = 0, 1, 2
_Mod = tuple[int, frozenset[str]]
_SAFE_MOD: _Mod = (_SAFE, frozenset())
_UNKNOWN_MOD: _Mod = (_UNKNOWN, frozenset())


def _join(a: _Mod, b: _Mod) -> _Mod:
    if a[0] == b[0] == _PICKLE:
        return _PICKLE, a[1] | b[1]  # `import joblib as m` + `import pickle as m`
    return a if a[0] >= b[0] else b


def _classify_module(name: str) -> _Mod:
    """`ray.cloudpickle` / `six.moves.cPickle` are pickle: any path component counts."""
    parts = name.split(".")
    for part in reversed(parts):
        if part in _PICKLE_LOADERS_BY_MODULE:
            return _PICKLE, _PICKLE_LOADERS_BY_MODULE[part]
    if len(parts) == 1 and parts[0] in _NON_PICKLE_MODULES:
        return _SAFE_MOD
    return _UNKNOWN_MOD


@dataclass(eq=False)
class _Binding:
    seq: int  # creation order == source order within a scope
    kind: str  # "module" | "loader" | "expr" | "other"
    module: str = ""  # kind == "module": full imported module name
    value: ast.expr | None = None  # kind == "expr": the bound expression
    scope: _Scope | None = None  # kind == "expr": scope the expression is evaluated in


@dataclass(eq=False)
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


class _Collector:
    """
    One iterative pass (explicit stack, so deep code cannot hit the recursion limit) that
    records every name binding per scope and every call, each with a sequence number in
    source order. Statements are processed in source order (children are pushed reversed).
    """

    def __init__(self) -> None:
        self.seq = 0
        self.scopes: list[_Scope] = []
        self.calls: list[tuple[ast.Call, _Scope, int]] = []
        self.pending_nonlocal: list[tuple[_Scope, str, _Binding]] = []

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def new_scope(self, parent: _Scope | None, is_class: bool) -> _Scope:
        scope = _Scope(parent, is_class)
        self.scopes.append(scope)
        return scope

    def bind(self, where: _Scope, name: str, kind: str, **extra: object) -> None:
        binding = _Binding(self.next_seq(), kind, **extra)  # type: ignore[arg-type]
        if name in where.nonlocals:
            # The owner may be bound later in the enclosing function: attach at the end.
            self.pending_nonlocal.append((where, name, binding))
            return
        target = where.module() if name in where.globals else where
        target.bindings.setdefault(name, []).append(binding)

    def bind_targets(self, scope: _Scope, target: ast.expr, value: ast.expr | None) -> None:
        """Bind assignment targets, pairing `a, b = x, y` element-wise when possible."""
        stack: list[tuple[ast.expr, ast.expr | None]] = [(target, value)]
        while stack:
            t, v = stack.pop()
            if isinstance(t, ast.Name):
                if v is None:
                    self.bind(scope, t.id, "other")
                else:
                    self.bind(scope, t.id, "expr", value=v, scope=scope)
            elif isinstance(t, (ast.Tuple, ast.List)):
                paired = (
                    isinstance(v, (ast.Tuple, ast.List))
                    and len(v.elts) == len(t.elts)
                    and not any(isinstance(e, ast.Starred) for e in t.elts)
                )
                pairs = [(e, v.elts[i] if paired else None) for i, e in enumerate(t.elts)]  # type: ignore[union-attr]
                stack.extend(reversed(pairs))
            elif isinstance(t, ast.Starred):
                stack.append((t.value, None))

    def collect(self, tree: ast.Module) -> None:
        stack: list[tuple[ast.AST, _Scope]] = [(tree, self.new_scope(None, False))]

        def push(nodes: list, scope: _Scope) -> None:
            stack.extend((n, scope) for n in reversed([n for n in nodes if n is not None]))

        while stack:
            node, scope = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                self._function(node, scope, push)
                continue
            if isinstance(node, ast.ClassDef):
                self.bind(scope, node.name, "other")
                push([*node.decorator_list, *node.bases, *node.keywords], scope)
                push(node.body, self.new_scope(scope, True))
                continue
            if isinstance(node, ast.Global):
                scope.globals.update(node.names)
            elif isinstance(node, ast.Nonlocal):
                scope.nonlocals.update(node.names)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    local, module_name = (alias.asname, alias.name) if alias.asname else (top, top)
                    self.bind(scope, local, "module", module=module_name)
            elif isinstance(node, ast.ImportFrom):
                self._import_from(node, scope)
            elif isinstance(node, ast.Assign):
                for target in node.targets:  # `a = b = pickle.loads` binds both
                    self.bind_targets(scope, target, node.value)
                evaluated = [p for t in node.targets for p in _evaluated_parts(t)]
                push([node.value, *evaluated], scope)
                continue
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self.bind_targets(scope, node.target, node.value)
                push([node.value, node.annotation, *_evaluated_parts(node.target)], scope)
                continue
            elif isinstance(node, ast.NamedExpr):
                self.bind_targets(scope, node.target, node.value)  # `(pk := pickle)`
                push([node.value], scope)
                continue
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.bind(scope, node.id, "other")  # for/with/del targets
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.bind(scope, node.name, "other")
            elif isinstance(node, ast.Call):
                self.calls.append((node, scope, self.next_seq()))
            push(list(ast.iter_child_nodes(node)), scope)
        self._attach_nonlocals()
        for scope in self.scopes:
            for bindings in scope.bindings.values():
                bindings.sort(key=lambda b: b.seq)

    def _function(self, node: ast.AST, scope: _Scope, push) -> None:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        a = node.args
        positional = [*a.posonlyargs, *a.args]
        defaults = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
        # Decorators, defaults and annotations are evaluated in the enclosing scope.
        outer = [*a.defaults, *a.kw_defaults]
        if not isinstance(node, ast.Lambda):
            self.bind(scope, node.name, "other")
            params = [*positional, a.vararg, *a.kwonlyargs, a.kwarg]
            annotations = [p.annotation for p in params if p is not None]
            outer = [*node.decorator_list, *outer, *annotations, node.returns]
        push(outer, scope)
        inner = self.new_scope(scope, False)
        # A default is evaluated in the enclosing scope, so `loads=loads` binds the
        # parameter to whatever `loads` means outside the function.
        pairs = [
            *zip(positional, defaults, strict=True),
            *zip(a.kwonlyargs, a.kw_defaults, strict=True),
        ]
        for arg, default in pairs:
            if default is None:
                self.bind(inner, arg.arg, "other")
            else:
                self.bind(inner, arg.arg, "expr", value=default, scope=scope)
        for arg in (a.vararg, a.kwarg):
            if arg is not None:
                self.bind(inner, arg.arg, "other")
        push(node.body if isinstance(node.body, list) else [node.body], inner)

    def _import_from(self, node: ast.ImportFrom, scope: _Scope) -> None:
        if node.level != 0:
            # Relative imports are package-local: never a stdlib loader. A name such as
            # `from . import pickle` stays unknown, so the literal-name rule still applies.
            for alias in node.names:
                if alias.name != "*":
                    self.bind(scope, alias.asname or alias.name, "other")
            return
        source = _classify_module(node.module or "")
        for alias in node.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            if source[0] == _PICKLE and alias.name in source[1]:
                self.bind(scope, local, "loader")  # from (ray.cloud)pickle import loads
            elif alias.name in _PICKLE_LOADERS_BY_MODULE:
                # from ray import cloudpickle / from six.moves import cPickle
                self.bind(scope, local, "module", module=f"{node.module}.{alias.name}")
            else:
                self.bind(scope, local, "other")

    def _attach_nonlocals(self) -> None:
        for scope, name, binding in self.pending_nonlocal:
            owner = scope.parent
            while owner is not None and owner.parent is not None:
                if owner.is_class or name in owner.nonlocals:
                    owner = owner.parent
                    continue
                if name in owner.bindings or name in owner.globals:
                    break
                owner = owner.parent
            if owner is None or owner.parent is None or name in owner.globals:
                owner = (owner or scope).module()
            owner.bindings.setdefault(name, []).append(binding)


def _evaluated_parts(target: ast.expr) -> list[ast.expr]:
    """Parts of an assignment target that are evaluated, not bound: `d[k]`, `obj.attr`."""
    parts, stack = [], [target]
    while stack:
        t = stack.pop()
        if isinstance(t, (ast.Tuple, ast.List)):
            stack.extend(t.elts)
        elif isinstance(t, ast.Starred):
            stack.append(t.value)
        elif not isinstance(t, ast.Name):
            parts.append(t)
    return parts


def _alternatives(expr: ast.expr) -> list[ast.expr]:
    """The values `a if c else b` / `a or b` may take, flattened without recursion."""
    leaves, stack = [], [expr]
    while stack:
        e = stack.pop()
        if isinstance(e, ast.IfExp):
            stack.extend((e.body, e.orelse))
        elif isinstance(e, ast.BoolOp):
            stack.extend(e.values)
        else:
            leaves.append(e)
    return leaves


def _is_import_call(call: ast.Call) -> bool:
    return _call_name(call) in ("importlib.import_module", "import_module", "__import__")


class _Resolver:
    """
    Decides, may-alias, whether an expression may be a pickle module or loader: if any
    binding that may reach a use is pickle, the use is pickle (if/else and try/except
    imports are alternatives, not a sequence).

    Alias bindings (`x = <expr>`) are solved as a fixed point: every alias starts at the
    bottom (not a loader, known safe) and is re-evaluated until nothing changes. Values only
    grow, so this terminates, handles cycles (e.g. through `global`) without caching a
    premature "no", and uses no recursion, so long alias chains cannot overflow the stack.
    Per round, results over a name's bindings are accumulated once per binding list.
    """

    def __init__(self, collector: _Collector) -> None:
        self.loader: dict[_Binding, bool] = {}
        self.module: dict[_Binding, _Mod] = {}
        aliases: list[_Binding] = []
        for scope in collector.scopes:
            for bindings in scope.bindings.values():
                for b in bindings:
                    self.loader[b] = b.kind == "loader"
                    if b.kind == "module":
                        self.module[b] = _classify_module(b.module)
                    elif b.kind == "other":
                        self.module[b] = _UNKNOWN_MOD  # parameter, loop variable...: unknown
                    else:
                        self.module[b] = _SAFE_MOD
                    if b.kind == "expr" and b.value is not None:
                        aliases.append(b)
        self._prefix: dict[tuple[int, str], list] = {}
        changed = True
        while changed:
            changed = False
            self._prefix.clear()
            # Alternate sweep direction so alias chains pointing either way converge in a
            # couple of rounds rather than one round per link.
            for b in aliases:
                assert b.value is not None and b.scope is not None
                if not self.loader[b] and self.is_loader(b.value, b.scope, b.seq, strict=True):
                    self.loader[b] = True
                    changed = True
                joined = _join(self.module[b], self.module_of(b.value, b.scope, b.seq, strict=True))
                if joined != self.module[b]:
                    self.module[b] = joined
                    changed = True
            aliases.reverse()

    @staticmethod
    def _lookup(
        scope: _Scope, name: str, seq: int, strict: bool
    ) -> tuple[list[_Binding], int] | None:
        """
        The bindings of `name` that may be in effect at position `seq`, as (bindings, k):
        the first k of the list. In the use's own scope: those before it (all of them if
        none precede it) -- or, for an alias's right-hand side (`strict`), those strictly
        before the alias, falling through to enclosing scopes if there are none, as Python
        evaluates the RHS before binding. In an enclosing function or the module: every
        binding. Class bodies are invisible to nested functions; `global` names resolve in
        the module and `nonlocal` names in an enclosing function.
        """
        current: _Scope | None = scope
        own = True
        while current is not None:
            if current.parent is not None and name in current.globals:
                current = current.module()
                own = False
                continue
            if (current.is_class and not own) or name in current.nonlocals:
                current = current.parent
                own = False
                continue
            bindings = current.bindings.get(name)
            if bindings:
                if not own:
                    return bindings, len(bindings)
                k = bisect.bisect_left(bindings, seq, key=lambda b: b.seq)
                if k:
                    return bindings, k
                if not strict:
                    return bindings, len(bindings)
            current = current.parent
            own = False
        return None

    def _accumulated(self, bindings: list[_Binding], k: int, mode: str) -> object:
        acc = self._prefix.setdefault((id(bindings), mode), [])
        while len(acc) < k:
            b = bindings[len(acc)]
            if mode == "loader":
                value: object = self.loader[b] or bool(acc and acc[-1])
            else:
                value = _join(acc[-1], self.module[b]) if acc else self.module[b]
            acc.append(value)
        return acc[k - 1]

    def _name_module(self, scope: _Scope, name: str, seq: int, strict: bool) -> _Mod:
        found = self._lookup(scope, name, seq, strict)
        if found is None:
            return _UNKNOWN_MOD  # unbound, e.g. a snippet using `pickle` unimported
        return self._accumulated(found[0], found[1], "module")  # type: ignore[return-value]

    def module_of(self, expr: ast.expr, scope: _Scope, seq: int, strict: bool = False) -> _Mod:
        result = _SAFE_MOD
        for leaf in _alternatives(expr):
            if isinstance(leaf, ast.Name):
                value = self._name_module(scope, leaf.id, seq, strict)
            elif isinstance(leaf, ast.Attribute) and leaf.attr in _PICKLE_LOADERS_BY_MODULE:
                value = _PICKLE, _PICKLE_LOADERS_BY_MODULE[leaf.attr]  # six.moves.cPickle
            elif (
                isinstance(leaf, ast.Call)
                and _is_import_call(leaf)
                and leaf.args
                and isinstance(leaf.args[0], ast.Constant)
                and isinstance(leaf.args[0].value, str)
            ):
                value = _classify_module(leaf.args[0].value)
            else:
                value = _UNKNOWN_MOD  # other calls, attribute chains, None...: can't follow
            result = _join(result, value)
        return result

    def is_loader(self, expr: ast.expr, scope: _Scope, seq: int, strict: bool = False) -> bool:
        for leaf in _alternatives(expr):
            if isinstance(leaf, ast.Attribute) and leaf.attr in _PICKLE_LOADERS:
                state, loaders = self.module_of(leaf.value, scope, seq, strict)
                if state == _PICKLE and leaf.attr in loaders:
                    return True
                # Can't tell what it is, but it is literally named after the pickle module.
                if (
                    state == _UNKNOWN
                    and isinstance(leaf.value, ast.Name)
                    and leaf.value.id in _PICKLE_MODULE_NAMES
                ):
                    return True
            elif isinstance(leaf, ast.Name):
                found = self._lookup(scope, leaf.id, seq, strict)
                if found and self._accumulated(found[0], found[1], "loader"):
                    return True
        return False


def _mentions_pickle(tree: ast.Module) -> bool:
    """Sound pre-check on the parsed tree (not raw text, so `cPickle` and escaped strings
    such as "\\x70ickle" are seen): can the pickle rule possibly fire in this file?"""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            words = [node.id]
        elif isinstance(node, ast.Attribute):
            words = [node.attr]
        elif isinstance(node, ast.alias):
            words = node.name.split(".")
        elif isinstance(node, ast.ImportFrom):
            words = (node.module or "").split(".")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            words = node.value.split(".")
        else:
            continue
        if any(w in _PICKLE_TRIGGERS for w in words):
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
    if not _mentions_pickle(tree):
        return set()
    collector = _Collector()
    collector.collect(tree)
    resolver = _Resolver(collector)
    found: set[int] = set()
    for call, scope, seq in collector.calls:
        arguments = [*call.args, *(k.value for k in call.keywords)]
        if resolver.is_loader(call.func, scope, seq) or any(
            resolver.is_loader(a, scope, seq) for a in arguments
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
