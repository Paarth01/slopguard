"""
Dependency hallucination checker ("slop check").

Extracts imports from Python/JS/TS files and checks each package name
against the real PyPI or npm registry. Flags:
  - names that don't exist at all -> hallucination candidate (an LLM
    invented a plausible-sounding package that a "slopsquatter" could
    register and load with malware)
  - names that exist but were only very recently published -> weaker
    signal, surfaced as a lower-severity note

Registry responses are cached to a local JSON file so repeated runs
(and CI runs across the same PR) don't hammer the public APIs.
"""

from __future__ import annotations

import ast
import contextlib
import json
import os
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import requests

from slopguard.models import Finding, Severity
from slopguard.static_scan import FileToScan, safe_parse

PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}"

# Cached registry answers are trusted for a day. Without an expiry, a "recently published"
# flag never cleared, and a name that did not exist when first checked but was registered
# later (possibly by a slopsquatter) stayed "missing" forever.
_CACHE_TTL_SECONDS = 24 * 60 * 60


class RegistryUnavailable(Exception):
    """The registry gave no definite answer (network error, unexpected status, bad JSON)."""

    def __init__(self, message: str, network: bool = False) -> None:
        super().__init__(message)
        # True for timeouts / connection errors: the whole registry is likely unreachable,
        # not just this package.
        self.network = network


# Standard library / built-in modules should never be looked up.
# sys.stdlib_module_names (Python 3.10+) gives the full, accurate list --
# far more complete than a hand-maintained set. An earlier hand-picked list
# here missed __future__, inspect, types, errno, operator, platform, and
# dozens more, which showed up as 66 false "hallucinated package" flags
# when this scanner was run against the real Flask codebase.
if hasattr(sys, "stdlib_module_names"):
    _PY_STDLIB_SKIP = set(sys.stdlib_module_names)
else:  # pragma: no cover -- fallback for Python < 3.10
    _PY_STDLIB_SKIP = {
        "os",
        "sys",
        "re",
        "json",
        "typing",
        "pathlib",
        "datetime",
        "collections",
        "itertools",
        "functools",
        "subprocess",
        "unittest",
        "logging",
        "math",
        "random",
        "time",
        "io",
        "abc",
        "enum",
        "dataclasses",
        "asyncio",
        "ast",
        "argparse",
        "hashlib",
        "base64",
        "uuid",
        "threading",
        "queue",
        "socket",
        "shutil",
        "tempfile",
        "copy",
        "csv",
        "sqlite3",
        "xml",
        "html",
        "http",
        "urllib",
        "email",
        "string",
        "textwrap",
        "traceback",
        "warnings",
        "weakref",
        "__future__",
        "inspect",
        "types",
        "errno",
        "operator",
        "platform",
        "code",
        "rlcompleter",
    }

# Typing-stub-only pseudo-modules: real under a type checker via typeshed,
# but never actually installed at runtime, so a PyPI lookup would always
# false-flag as "hallucinated".
_PY_STDLIB_SKIP |= {"_typeshed"}

# Python 2 stdlib modules that still show up in py2/py3 compat shims (e.g.
# `requests`' own tests/compat.py, found during real-world testing). Not
# in sys.stdlib_module_names since that reflects the running Python 3
# interpreter, but these are clearly first-party stdlib names, not
# hallucinations.
_PY2_STDLIB_SKIP = {
    "StringIO",
    "cStringIO",
    "BaseHTTPServer",
    "SimpleHTTPServer",
    "urllib2",
    "urlparse",
    "Queue",
    "ConfigParser",
    "cPickle",
    "httplib",
    "__builtin__",
    "Tkinter",
    "thread",
    "commands",
}
_PY_STDLIB_SKIP |= _PY2_STDLIB_SKIP

_NEW_PACKAGE_THRESHOLD_DAYS = 90

# Common cases where the import name doesn't match the PyPI package name --
# without this, a correct `import OpenSSL` (from the real pyOpenSSL
# package, found in requests' own codebase) would 404 against PyPI and
# falsely read as a hallucinated package. Not exhaustive by design.
_IMPORT_NAME_TO_PYPI_NAME = {
    "OpenSSL": "pyOpenSSL",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "yaml": "PyYAML",
    "PIL": "Pillow",
    "dateutil": "python-dateutil",
    "Crypto": "pycryptodome",
    "jwt": "PyJWT",
    "docx": "python-docx",
    "dotenv": "python-dotenv",
    "git": "GitPython",
    "attr": "attrs",
    "jose": "python-jose",
    "magic": "python-magic",
    "usb": "pyusb",
    "serial": "pyserial",
}


def _cache_path() -> Path:
    # SLOPGUARD_CACHE_DIR lets the container keep its cache in a directory the
    # non-root user owns; the default (current directory) is unchanged.
    return Path(os.environ.get("SLOPGUARD_CACHE_DIR", ".")) / ".slopguard_cache.json"


def _load_cache() -> dict:
    p = _cache_path()
    if p.exists():
        try:
            return json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_cache(cache: dict) -> None:
    # The API runs scans in worker threads, so two scans can save at once. Write to a
    # private temp file and atomically replace the cache, so readers never see a half-written
    # file (a lost update just means one more registry lookup later).
    path = _cache_path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with contextlib.suppress(OSError):
        try:
            tmp.write_text(json.dumps(cache, indent=2))
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)  # no-op after a successful replace


def extract_python_imports(content: str) -> list[str]:
    """Top-level package names imported in a Python file (via ast, no false positives)."""
    names: set[str] = set()
    tree = safe_parse(content)
    if tree is None:
        return []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            # level == 0 skips relative imports (from . import x)
            names.add(node.module.split(".")[0])
    return sorted(n for n in names if n and n not in _PY_STDLIB_SKIP)


_JS_IMPORT_RE = re.compile(
    r"""(?:import\s*\(|import\s+(?:type\s+)?(?:[\w*{}\s,]+\s+from\s+)?|export\s+(?:type\s+)?(?:[\w*{}\s,]+\s+from\s+|\*\s+from\s+)|require\()\s*['"]([^./][^'"]*)['"]"""
)

# Node.js built-in modules -- these resolve without npm and should never
# be looked up against the npm registry (a lookup would 404 and falsely
# read as a "hallucinated package").
_NODE_BUILTIN_SKIP = {
    "fs",
    "path",
    "http",
    "https",
    "crypto",
    "os",
    "util",
    "events",
    "stream",
    "child_process",
    "buffer",
    "url",
    "querystring",
    "assert",
    "net",
    "dns",
    "zlib",
    "tls",
    "readline",
    "cluster",
    "worker_threads",
    "process",
    "vm",
    "module",
    "timers",
    "string_decoder",
    "punycode",
    "v8",
    "perf_hooks",
    "async_hooks",
    "inspector",
    "trace_events",
    "diagnostics_channel",
}


def extract_js_imports(content: str) -> list[str]:
    """Package names imported/required in a JS/TS file (regex-based v1)."""
    names: set[str] = set()
    for match in _JS_IMPORT_RE.finditer(content):
        raw = match.group(1)
        # Modern Node builtins are often imported with an explicit
        # "node:" scheme (e.g. `import fs from "node:fs"`) -- strip it so
        # the builtin skip-list check below still applies.
        raw = raw.removeprefix("node:")
        if raw.startswith("@"):
            parts = raw.split("/")
            names.add("/".join(parts[:2]))
        else:
            names.add(raw.split("/")[0])
    return sorted(n for n in names if n and n not in _NODE_BUILTIN_SKIP)


def check_pypi_package(name: str, timeout: float = 5.0) -> tuple[bool, int | None]:
    """Returns (exists, age_in_days_or_None); raises RegistryUnavailable if PyPI can't answer."""
    try:
        resp = requests.get(PYPI_URL.format(name=name), timeout=timeout)
    except requests.RequestException as e:
        raise RegistryUnavailable(f"pypi lookup failed for {name!r}", network=True) from e
    if resp.status_code == 404:
        return False, None
    if resp.status_code != 200:
        raise RegistryUnavailable(f"pypi returned {resp.status_code} for {name!r}")
    try:
        data = resp.json()
        releases = data.get("releases", {})
        earliest = None
        for files in releases.values():
            for f in files:
                ts = f.get("upload_time_iso_8601")
                if ts:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if earliest is None or dt < earliest:
                        earliest = dt
        if earliest:
            age_days = (datetime.now(timezone.utc) - earliest).days
            return True, age_days
        return True, None
    except (ValueError, KeyError) as e:
        raise RegistryUnavailable(f"unreadable pypi response for {name!r}") from e


def check_npm_package(name: str, timeout: float = 5.0) -> tuple[bool, int | None]:
    """Returns (exists, age_in_days_or_None); raises RegistryUnavailable if npm can't answer."""
    try:
        resp = requests.get(NPM_URL.format(name=name), timeout=timeout)
    except requests.RequestException as e:
        raise RegistryUnavailable(f"npm lookup failed for {name!r}", network=True) from e
    if resp.status_code == 404:
        return False, None
    if resp.status_code != 200:
        raise RegistryUnavailable(f"npm returned {resp.status_code} for {name!r}")
    try:
        data = resp.json()
        created = data.get("time", {}).get("created")
        if created:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - dt).days
            return True, age_days
        return True, None
    except (ValueError, KeyError) as e:
        raise RegistryUnavailable(f"unreadable npm response for {name!r}") from e


def _finding_for(
    file_path: str, package: str, ecosystem: str, exists: bool, age_days: int | None
) -> Finding | None:
    if not exists:
        return Finding(
            id=f"slop-{file_path}-{package}",
            source="slop_check",
            severity=Severity.HIGH,
            file=file_path,
            line=None,
            title=f"Possibly hallucinated package: {package}",
            explanation=(
                f"'{package}' does not exist on {ecosystem}. This may be an LLM-invented "
                "package name -- if it does get registered by someone else later "
                "(a 'slopsquat'), installing it could pull in malicious code."
            ),
            confidence=0.7,
            rule_id="dependency-hallucination",
        )
    if age_days is not None and age_days < _NEW_PACKAGE_THRESHOLD_DAYS:
        return Finding(
            id=f"slop-{file_path}-{package}-new",
            source="slop_check",
            severity=Severity.LOW,
            file=file_path,
            line=None,
            title=f"Recently published package: {package}",
            explanation=(
                f"'{package}' exists on {ecosystem} but was only published {age_days} days ago -- "
                "worth a quick sanity check that this is the package you actually meant."
            ),
            confidence=0.4,
            rule_id="recently-published-package",
        )
    return None


def _local_module_names(files: list[FileToScan]) -> set[str]:
    """
    Names that appear as a directory or top-level module *within the
    scanned target itself*. A plain `import blueprintapp` that resolves
    to a local test-fixture package (common in test suites that
    manipulate sys.path -- found in Flask's own test suite) looks
    identical to a hallucinated PyPI package from an import name alone --
    cross-referencing against the target's own file tree lets us tell
    the difference without a network call.
    """
    names: set[str] = set()
    for f in files:
        for part in Path(f.path).parts:
            names.add(part.removesuffix(".py"))
    return names


def check_files_for_hallucinations(files: list[FileToScan]) -> list[Finding]:
    cache = _load_cache()
    now = datetime.now(timezone.utc).timestamp()
    findings: list[Finding] = []
    local_names = _local_module_names(files)
    # Scan-local outage state (never persisted, so the next scan asks the registry again):
    # keys whose lookup failed, and ecosystems whose registry was unreachable. A full outage
    # therefore costs one timeout per ecosystem, not one per package or per importing file.
    unavailable: set[str] = set()
    down: set[str] = set()
    unchecked: dict[str, tuple[str, set[str]]] = {}  # ecosystem -> (first file, packages)

    for file in files:
        if file.language == "python":
            packages = [(p, "pypi") for p in extract_python_imports(file.content)]
        elif file.language in ("javascript", "typescript"):
            packages = [(p, "npm") for p in extract_js_imports(file.content)]
        else:
            packages = []

        for package, ecosystem in packages:
            if package in local_names:
                continue  # first-party module local to this codebase, not a registry lookup candidate

            lookup_name = (
                _IMPORT_NAME_TO_PYPI_NAME.get(package, package) if ecosystem == "pypi" else package
            )
            cache_key = f"{ecosystem}:{lookup_name}"
            entry = cache.get(cache_key)
            # Entries without checked_at (older cache format) count as expired.
            if entry and now - entry.get("checked_at", 0) < _CACHE_TTL_SECONDS:
                exists, age_days = entry["exists"], entry["age_days"]
            else:
                answer = None
                if cache_key not in unavailable and ecosystem not in down:
                    check = check_pypi_package if ecosystem == "pypi" else check_npm_package
                    try:
                        answer = check(lookup_name)
                    except RegistryUnavailable as e:
                        unavailable.add(cache_key)
                        if e.network:
                            down.add(ecosystem)
                    else:
                        cache[cache_key] = {
                            "exists": answer[0],
                            "age_days": answer[1],
                            "checked_at": now,
                        }
                if answer is not None:
                    exists, age_days = answer
                elif entry and entry.get("checked_at") is not None:
                    # Stale-if-error: an expired answer beats no answer during an outage. Its
                    # age has grown since it was checked; without that, a package would be
                    # reported as "recently published" forever during an outage. Entries
                    # without checked_at predate this format (and older versions cached
                    # registry failures as "exists"), so they are reported as unchecked.
                    exists, age_days = entry["exists"], entry["age_days"]
                    if age_days is not None:
                        age_days += int((now - entry["checked_at"]) // 86400)
                else:
                    # Fail open (don't flag what we couldn't check), but report it below so
                    # an outage never reads as a clean result.
                    exists, age_days = True, None
                    unchecked.setdefault(ecosystem, (file.path, set()))[1].add(package)

            # Report using the name actually seen in the import statement,
            # even though the lookup used the aliased PyPI name.
            finding = _finding_for(file.path, package, ecosystem, exists, age_days)
            if finding:
                findings.append(finding)

    for ecosystem, (first_file, names) in sorted(unchecked.items()):
        shown = ", ".join(sorted(names)[:10]) + (", ..." if len(names) > 10 else "")
        findings.append(
            Finding(
                id=f"slop-registry-unavailable-{ecosystem}",
                source="slop_check",
                severity=Severity.INFO,
                file=first_file,
                line=None,
                title=f"Dependency check incomplete: {ecosystem} registry unavailable",
                explanation=(
                    f"{len(names)} package(s) could not be checked against {ecosystem} and were "
                    f"not flagged ({shown}). Re-run the scan when the registry is reachable."
                ),
                confidence=1.0,
                rule_id="registry-unavailable",
            )
        )

    _save_cache(cache)
    return findings
