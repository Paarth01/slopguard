from slopguard.slop_check import (
    _finding_for,
    check_files_for_hallucinations,
    extract_js_imports,
    extract_python_imports,
)
from slopguard.static_scan import FileToScan


def test_extract_python_imports_skips_stdlib():
    code = "import os\nimport requests\nfrom fastapi import FastAPI\nimport json\n"
    imports = extract_python_imports(code)
    assert "requests" in imports
    assert "fastapi" in imports
    assert "os" not in imports
    assert "json" not in imports


def test_extract_python_imports_skips_lesser_known_stdlib():
    # These were missed by an earlier hand-maintained skip list and caused
    # real false-positive "hallucinated package" flags when tested against
    # the actual Flask codebase -- regression test for that fix.
    code = "from __future__ import annotations\nimport inspect\nimport types\nimport errno\nimport operator\n"
    imports = extract_python_imports(code)
    assert imports == []


def test_extract_python_imports_skips_typeshed_stub_only_module():
    code = "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import _typeshed\n"
    imports = extract_python_imports(code)
    assert "_typeshed" not in imports


def test_import_alias_resolves_openssl_to_pyopenssl():
    from slopguard.slop_check import _IMPORT_NAME_TO_PYPI_NAME
    assert _IMPORT_NAME_TO_PYPI_NAME["OpenSSL"] == "pyOpenSSL"


def test_extract_python_imports_skips_py2_compat_modules():
    code = "try:\n    from cStringIO import StringIO\nexcept ImportError:\n    from io import StringIO\n"
    imports = extract_python_imports(code)
    assert "cStringIO" not in imports


def test_local_module_names_found_from_file_tree():
    from slopguard.slop_check import _local_module_names
    files = [
        FileToScan(path="tests/test_apps/blueprintapp/__init__.py", content="", language="python"),
        FileToScan(path="src/mypkg/core.py", content="", language="python"),
    ]
    names = _local_module_names(files)
    assert "blueprintapp" in names
    assert "tests" in names
    assert "mypkg" in names
    assert "core" in names


def test_check_files_skips_local_first_party_import(monkeypatch):
    # 'localthing' matches a directory in the scanned tree, so it should
    # never trigger a registry lookup or a finding, even though it isn't
    # a real PyPI package.
    def fail_if_called(*args, **kwargs):
        raise AssertionError("should not hit the registry for a local module")

    monkeypatch.setattr("slopguard.slop_check.check_pypi_package", fail_if_called)

    files = [
        FileToScan(path="localthing/__init__.py", content="", language="python"),
        FileToScan(path="app.py", content="import localthing\n", language="python"),
    ]
    findings = check_files_for_hallucinations(files)
    assert findings == []


def test_extract_python_imports_skips_relative():
    code = "from . import helpers\nfrom .models import Thing\n"
    imports = extract_python_imports(code)
    assert imports == []


def test_extract_js_imports_basic():
    code = 'import express from "express";\nconst axios = require("axios");\n'
    imports = extract_js_imports(code)
    assert "express" in imports
    assert "axios" in imports


def test_extract_js_imports_scoped_package():
    code = 'import { thing } from "@scope/package/sub";\n'
    imports = extract_js_imports(code)
    assert "@scope/package" in imports


def test_extract_js_imports_dynamic_import():
    code = 'import("some-lazy-package").then(m => m.default);\n'
    imports = extract_js_imports(code)
    assert "some-lazy-package" in imports


def test_extract_js_imports_export_from():
    code = 'export { default } from "re-exported-package";\n'
    imports = extract_js_imports(code)
    assert "re-exported-package" in imports


def test_extract_js_imports_export_star_from():
    code = 'export * from "another-package";\n'
    imports = extract_js_imports(code)
    assert "another-package" in imports


def test_extract_js_imports_side_effect_only():
    code = 'import "polyfill-package";\n'
    imports = extract_js_imports(code)
    assert "polyfill-package" in imports


def test_extract_js_imports_skips_node_builtins():
    code = 'import fs from "fs";\nimport path from "path";\nimport axios from "axios";\n'
    imports = extract_js_imports(code)
    assert "fs" not in imports
    assert "path" not in imports
    assert "axios" in imports


def test_extract_js_imports_skips_node_prefixed_builtins():
    # Modern Node code often imports builtins with an explicit "node:"
    # scheme -- caught as a real false-positive class when this scanner
    # was run against the real express.js codebase (87 false hallucination
    # flags, all "node:xxx" builtins).
    code = 'import assert from "node:assert";\nimport { Buffer } from "node:buffer";\n'
    imports = extract_js_imports(code)
    assert imports == []


def test_extract_js_imports_skips_relative():
    code = 'import { local } from "./local-file";\n'
    imports = extract_js_imports(code)
    assert imports == []


def test_finding_for_nonexistent_package_is_high():
    finding = _finding_for("app.py", "totally_fake_pkg_xyz", "pypi", exists=False, age_days=None)
    assert finding is not None
    assert finding.severity.value == "high"
    assert finding.rule_id == "dependency-hallucination"
    # No line number for a whole-file/whole-import finding -- correctly no snippet
    assert finding.line is None
    assert finding.snippet is None


def test_finding_for_existing_established_package_is_none():
    finding = _finding_for("app.py", "requests", "pypi", exists=True, age_days=3000)
    assert finding is None


def test_finding_for_recently_published_package_is_low():
    finding = _finding_for("app.py", "brand-new-pkg", "pypi", exists=True, age_days=5)
    assert finding is not None
    assert finding.severity.value == "low"
    assert finding.rule_id == "recently-published-package"


def test_cache_path_honours_slopguard_cache_dir(monkeypatch, tmp_path):
    from slopguard.slop_check import _cache_path

    monkeypatch.delenv("SLOPGUARD_CACHE_DIR", raising=False)
    assert str(_cache_path()) == ".slopguard_cache.json"  # default unchanged
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    assert _cache_path() == tmp_path / ".slopguard_cache.json"


# ---------------------------------------------------------------- registry cache
def _scan_one_import(name):
    return check_files_for_hallucinations(
        [FileToScan(path="app.py", content=f"import {name}\n", language="python")]
    )


def _write_cache(tmp_path, entries):
    import json

    (tmp_path / ".slopguard_cache.json").write_text(json.dumps(entries))


def test_fresh_cache_entry_skips_the_registry(monkeypatch, tmp_path):
    import time

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(tmp_path, {"pypi:fresh_pkg": {"exists": False, "age_days": None, "checked_at": time.time()}})
    monkeypatch.setattr(
        "slopguard.slop_check.check_pypi_package",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("registry should not be called")),
    )
    assert [f.rule_id for f in _scan_one_import("fresh_pkg")] == ["dependency-hallucination"]


def test_expired_and_legacy_cache_entries_are_rechecked(monkeypatch, tmp_path):
    # A name that was missing a week ago may have been registered since (possibly by a
    # slopsquatter); entries from the old format have no timestamp and count as expired.
    import time

    from slopguard.slop_check import _load_cache

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(
        tmp_path,
        {
            "pypi:old_pkg": {"exists": False, "age_days": None, "checked_at": time.time() - 7 * 86400},
            "pypi:legacy_pkg": {"exists": False, "age_days": None},
        },
    )
    calls = []
    monkeypatch.setattr(
        "slopguard.slop_check.check_pypi_package", lambda name: calls.append(name) or (True, 3)
    )
    findings = _scan_one_import("old_pkg") + _scan_one_import("legacy_pkg")
    assert calls == ["old_pkg", "legacy_pkg"]
    assert {f.rule_id for f in findings} == {"recently-published-package"}
    assert _load_cache()["pypi:old_pkg"]["exists"] is True


def test_registry_outage_fails_open_and_is_not_cached(monkeypatch, tmp_path):
    from slopguard.slop_check import RegistryUnavailable, _load_cache

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))

    def down(_name):
        raise RegistryUnavailable("pypi unreachable")

    monkeypatch.setattr("slopguard.slop_check.check_pypi_package", down)
    # fail open: no hallucination finding, but the gap is reported
    assert [f.rule_id for f in _scan_one_import("maybe_fake_pkg")] == ["registry-unavailable"]
    assert "pypi:maybe_fake_pkg" not in _load_cache()  # ...and ask again next time


def test_registry_errors_raise_instead_of_claiming_the_package_exists(monkeypatch):
    import pytest
    import requests

    from slopguard.slop_check import RegistryUnavailable, check_npm_package, check_pypi_package

    class _Resp:
        status_code = 503

    monkeypatch.setattr("slopguard.slop_check.requests.get", lambda *_a, **_k: _Resp())
    with pytest.raises(RegistryUnavailable):
        check_pypi_package("anything")
    with pytest.raises(RegistryUnavailable):
        check_npm_package("anything")

    def boom(*_a, **_k):
        raise requests.ConnectionError("no network")

    monkeypatch.setattr("slopguard.slop_check.requests.get", boom)
    with pytest.raises(RegistryUnavailable):
        check_pypi_package("anything")


def test_failed_lookup_is_not_retried_within_the_same_scan(monkeypatch, tmp_path):
    # During an outage, 5 files importing the same package must cost one timeout, not five.
    from slopguard.slop_check import RegistryUnavailable

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = []

    def down(name):
        calls.append(name)
        raise RegistryUnavailable("pypi unreachable")

    monkeypatch.setattr("slopguard.slop_check.check_pypi_package", down)
    files = [
        FileToScan(path=f"m{i}.py", content="import requests\n", language="python")
        for i in range(5)
    ]
    findings = check_files_for_hallucinations(files)
    assert [f.rule_id for f in findings] == ["registry-unavailable"]
    assert calls == ["requests"]

    check_files_for_hallucinations(files[:1])  # a new scan asks the registry again
    assert calls == ["requests", "requests"]



def _outage(monkeypatch, *, network, ecosystems=("pypi",), npm_missing=()):
    """Fake registries: listed ecosystems fail; npm answers 'missing' for npm_missing."""
    from slopguard.slop_check import RegistryUnavailable

    calls = []

    def make(ecosystem):
        def check(name):
            calls.append(f"{ecosystem}:{name}")
            if ecosystem in ecosystems:
                raise RegistryUnavailable(f"{ecosystem} down", network=network)
            return (name not in npm_missing), 5000

        return check

    monkeypatch.setattr("slopguard.slop_check.check_pypi_package", make("pypi"))
    monkeypatch.setattr("slopguard.slop_check.check_npm_package", make("npm"))
    return calls


def test_pypi_outage_does_not_stop_npm_checks(monkeypatch, tmp_path):
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = _outage(monkeypatch, network=True, npm_missing={"colorz"})
    files = [
        FileToScan(path="a.py", content="import colorz\n", language="python"),
        FileToScan(path="b.js", content="import c from 'colorz';\n", language="javascript"),
    ]
    findings = check_files_for_hallucinations(files)
    assert calls == ["pypi:colorz", "npm:colorz"]
    assert sorted((f.file, f.rule_id) for f in findings) == [
        ("a.py", "registry-unavailable"),
        ("b.js", "dependency-hallucination"),
    ]


def test_network_outage_costs_one_lookup_per_ecosystem(monkeypatch, tmp_path):
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = _outage(monkeypatch, network=True)
    files = [
        FileToScan(path=f"m{i}.py", content=f"import pkg{i}\nimport yaml\n", language="python")
        for i in range(4)
    ]
    findings = check_files_for_hallucinations(files)
    assert calls == ["pypi:pkg0"]  # the first timeout marks PyPI down for this scan
    (info,) = findings
    assert info.rule_id == "registry-unavailable" and info.severity.value == "info"
    assert "5 package(s)" in info.explanation  # pkg0-3 and yaml


def test_non_network_failure_is_memoised_per_package_including_aliases(monkeypatch, tmp_path):
    # A 5xx for one package must not stop other lookups; aliased imports (yaml -> PyYAML)
    # share one memo entry.
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = _outage(monkeypatch, network=False)
    files = [
        FileToScan(path=f"m{i}.py", content="import yaml\nimport requests\n", language="python")
        for i in range(3)
    ]
    check_files_for_hallucinations(files)
    assert sorted(calls) == ["pypi:PyYAML", "pypi:requests"]  # once each, not once per file


def test_expired_entry_is_used_when_the_registry_is_down(monkeypatch, tmp_path):
    import time

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(
        tmp_path,
        {"pypi:fastjsonx": {"exists": False, "age_days": None, "checked_at": time.time() - 7 * 86400}},
    )
    _outage(monkeypatch, network=True)
    findings = _scan_one_import("fastjsonx")
    assert [f.rule_id for f in findings] == ["dependency-hallucination"]  # stale beats nothing


def test_stale_answer_age_includes_time_since_it_was_checked(monkeypatch, tmp_path):
    # 60 days old when checked 60 days ago -> 120 days old now: not "recently published".
    import time

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(
        tmp_path,
        {"pypi:httpx": {"exists": True, "age_days": 60, "checked_at": time.time() - 60 * 86400}},
    )
    _outage(monkeypatch, network=True)
    assert _scan_one_import("httpx") == []


def test_successful_lookup_is_cached_with_a_timestamp(monkeypatch, tmp_path):
    from slopguard.slop_check import _load_cache

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = _outage(monkeypatch, network=True, ecosystems=())
    _scan_one_import("requests")
    _scan_one_import("requests")
    assert calls == ["pypi:requests"]  # second scan served from cache
    assert "checked_at" in _load_cache()["pypi:requests"]


def test_cache_still_answers_after_an_ecosystem_is_marked_down(monkeypatch, tmp_path):
    import time

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(
        tmp_path,
        {
            "pypi:fresh_missing": {"exists": False, "age_days": None, "checked_at": time.time()},
            "pypi:stale_missing": {"exists": False, "age_days": None, "checked_at": time.time() - 9 * 86400},
        },
    )
    calls = _outage(monkeypatch, network=True)
    files = [
        FileToScan(path="a.py", content="import aaa_first\n", language="python"),
        FileToScan(path="b.py", content="import fresh_missing\nimport stale_missing\n", language="python"),
    ]
    findings = check_files_for_hallucinations(files)
    assert calls == ["pypi:aaa_first"]
    assert sorted((f.file, f.rule_id) for f in findings) == [
        ("a.py", "registry-unavailable"),
        ("b.py", "dependency-hallucination"),
        ("b.py", "dependency-hallucination"),
    ]


def test_network_down_state_is_not_carried_into_the_next_scan(monkeypatch, tmp_path):
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    calls = _outage(monkeypatch, network=True)
    _scan_one_import("requests")
    calls2 = _outage(monkeypatch, network=True, ecosystems=())  # registry is back
    _scan_one_import("requests")
    assert calls == ["pypi:requests"] and calls2 == ["pypi:requests"]


def test_one_info_finding_per_ecosystem_and_stale_answers_on_non_network_errors(monkeypatch, tmp_path):
    import time

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(
        tmp_path,
        {"npm:stale_js": {"exists": False, "age_days": None, "checked_at": time.time() - 9 * 86400}},
    )
    _outage(monkeypatch, network=False, ecosystems=("pypi", "npm"))
    files = [
        FileToScan(path="a.py", content="import p1\nimport p2\n", language="python"),
        FileToScan(path="b.js", content="import a from 'j1';\nimport s from 'stale_js';\n", language="javascript"),
    ]
    findings = check_files_for_hallucinations(files)
    info = sorted((f.file, f.title) for f in findings if f.rule_id == "registry-unavailable")
    assert info == [
        ("a.py", "Dependency check incomplete: pypi registry unavailable"),
        ("b.js", "Dependency check incomplete: npm registry unavailable"),
    ]
    assert ("b.js", "dependency-hallucination") in [(f.file, f.rule_id) for f in findings]


def test_cache_temp_file_is_removed_when_replace_fails(monkeypatch, tmp_path):
    from slopguard.slop_check import _save_cache

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))

    def locked(*_a, **_k):
        raise PermissionError("cache file is open elsewhere")

    monkeypatch.setattr("slopguard.slop_check.os.replace", locked)
    _save_cache({"pypi:a": {"exists": True, "age_days": 1, "checked_at": 0}})
    assert list(tmp_path.iterdir()) == []


def test_legacy_entry_without_timestamp_is_reported_as_unchecked_during_outage(monkeypatch, tmp_path):
    # Old cache formats have no checked_at (and old versions cached registry failures as
    # "exists"), so during an outage they must not quietly count as checked.
    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _write_cache(tmp_path, {"pypi:httpx": {"exists": True, "age_days": None}})
    _outage(monkeypatch, network=True)
    assert [f.rule_id for f in _scan_one_import("httpx")] == ["registry-unavailable"]
