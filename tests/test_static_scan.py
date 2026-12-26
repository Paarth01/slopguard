from pathlib import Path

import pytest

from slopguard.static_scan import FileToScan, scan_file

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> FileToScan:
    path = FIXTURES / name
    return FileToScan(path=str(path), content=path.read_text(), language="python")


def test_hardcoded_secret_detected():
    findings = scan_file(_load("secret_example.py"))
    rule_ids = [f.rule_id for f in findings]
    assert "hardcoded-secret" in rule_ids

    finding = next(f for f in findings if f.rule_id == "hardcoded-secret")
    assert finding.snippet is not None
    assert any(s.is_target and s.line == finding.line for s in finding.snippet)


def test_eval_on_input_detected():
    findings = scan_file(_load("eval_example.py"))
    assert any(f.rule_id == "eval-on-input" for f in findings)
    assert any(f.severity.value == "high" for f in findings)


def test_sql_string_format_detected():
    findings = scan_file(_load("sql_example.py"))
    assert any(f.rule_id == "sql-string-concat" for f in findings)


def test_cors_allow_all_detected():
    findings = scan_file(_load("cors_example.py"))
    assert any(f.rule_id == "cors-allow-all" for f in findings)


def test_clean_file_has_no_findings():
    findings = scan_file(_load("clean_example.py"))
    assert findings == []


def test_unparseable_file_does_not_crash():
    broken = FileToScan(path="broken.py", content="def f(:\n  pass", language="python")
    findings = scan_file(broken)
    assert findings == []


def test_js_hardcoded_secret_detected():
    js = FileToScan(
        path="config.js",
        content='const apiKey = "sk-abcdefghijklmnopqrstuvwx";',
        language="javascript",
    )
    findings = scan_file(js)
    assert any(f.rule_id == "hardcoded-secret" for f in findings)


def test_js_eval_detected():
    js = FileToScan(path="app.js", content="eval(userInput);", language="javascript")
    findings = scan_file(js)
    assert any(f.rule_id == "eval-on-input" for f in findings)


def test_weak_crypto_md5_detected():
    findings = scan_file(_load("weak_crypto_example.py"))
    assert any(f.rule_id == "weak-crypto" for f in findings)


def test_unsafe_yaml_load_detected():
    findings = scan_file(_load("yaml_example.py"))
    assert any(f.rule_id == "unsafe-yaml-load" for f in findings)


def test_safe_yaml_load_not_flagged():
    safe = FileToScan(
        path="config.py",
        content="import yaml\ndata = yaml.load(raw, Loader=yaml.SafeLoader)\n",
        language="python",
    )
    findings = scan_file(safe)
    assert not any(f.rule_id == "unsafe-yaml-load" for f in findings)


def test_debug_mode_detected():
    findings = scan_file(_load("debug_example.py"))
    assert any(f.rule_id == "debug-mode-enabled" for f in findings)


def test_path_traversal_detected():
    findings = scan_file(_load("path_traversal_example.py"))
    assert any(f.rule_id == "path-traversal" for f in findings)


def test_missing_auth_decorator_flags_unprotected_route():
    findings = scan_file(_load("missing_auth_example.py"))
    auth_findings = [f for f in findings if f.rule_id == "missing-auth-decorator"]
    assert any("list_users" in f.title for f in auth_findings)
    assert not any("get_profile" in f.title for f in auth_findings)


def test_js_weak_crypto_detected():
    js = FileToScan(
        path="hash.js",
        content='const hash = crypto.createHash("md5").update(data).digest("hex");',
        language="javascript",
    )
    findings = scan_file(js)
    assert any(f.rule_id == "weak-crypto" for f in findings)



@pytest.mark.parametrize(
    "code",
    [
        "import pickle\nobj = pickle.loads(data)\n",
        "import pickle\nobj = pickle.load(fh)\n",
        "from pickle import loads\nobj = loads(data)\n",
        "from pickle import load as unpickle\nobj = unpickle(fh)\n",
        "import pickle as pk\nobj = pk.loads(data)\n",
        "import _pickle\nobj = _pickle.loads(data)\n",
    ],
)
def test_pickle_rule_catches_every_way_of_unpickling(code):
    findings = scan_file(FileToScan(path="p.py", content=code, language="python"))
    assert [f.rule_id for f in findings] == ["pickle-loads"]


@pytest.mark.parametrize(
    "code",
    [
        "from json import loads\nobj = loads(data)\n",  # same name, different module
        "import json\nobj = json.load(fh)\n",
        "import pickle\nblob = pickle.dumps(obj)\n",  # serialising is not the risk
    ],
)
def test_pickle_rule_ignores_non_pickle_loads(code):
    findings = scan_file(FileToScan(path="p.py", content=code, language="python"))
    assert not any(f.rule_id == "pickle-loads" for f in findings)


def _pickle_lines(code):
    findings = scan_file(FileToScan(path="p.py", content=code, language="python"))
    return sorted(f.line for f in findings if f.rule_id == "pickle-loads")


@pytest.mark.parametrize(
    ("code", "expected_lines"),
    [
        pytest.param(  # review case: an import in one function must not leak into another
            "def decode_pickle(data):\n    from pickle import loads\n    return loads(data)\n\n"
            "def decode_json(data):\n    from json import loads\n    return loads(data)\n",
            [3],
            id="function-local-imports",
        ),
        pytest.param(
            "from .pickle import loads\nobj = loads(data)\n", [], id="relative-import-is-not-stdlib"
        ),
        pytest.param(
            "def a(d):\n    import pickle as s\n    return s.loads(d)\n\n"
            "def b(d):\n    import json as s\n    return s.loads(d)\n",
            [3],
            id="module-alias-per-function",
        ),
        pytest.param(
            "def outer():\n    from pickle import loads\n\n"
            "    def inner(d):\n        return loads(d)\n\n    return inner\n",
            [5],
            id="nested-function-sees-enclosing-import",
        ),
        pytest.param(  # may-alias by design: a security rule prefers this false positive
            "from pickle import loads\nloads(a)\nfrom json import loads\nloads(b)\n",
            [2, 4],
            id="module-level-rebinding-is-conservative",
        ),
        pytest.param(
            "import pickle\nunpickle = pickle.loads\nobj = unpickle(d)\n", [3], id="alias-assignment"
        ),
        pytest.param(
            "def f(d):\n    return loads(d)\n\nfrom pickle import loads\n",
            [2],
            id="function-uses-later-module-import",
        ),
        pytest.param(
            "import json as pickle\nobj = pickle.loads(s)\n", [], id="pickle-name-bound-to-json"
        ),
        pytest.param(
            "def f(pickle, d):\n    return pickle.loads(d)\n",
            [2],
            id="unknown-value-named-pickle-stays-flagged",
        ),
    ],
)
def test_pickle_rule_resolves_names_by_scope(code, expected_lines):
    assert _pickle_lines(code) == expected_lines


@pytest.mark.parametrize(
    ("code", "expected_lines"),
    [
        # pickle-compatible modules, including the `import X as pickle` idiom
        pytest.param("import dill as pickle\nobj = pickle.loads(b)\n", [2], id="dill-as-pickle"),
        pytest.param("import cloudpickle\nobj = cloudpickle.loads(b)\n", [2], id="cloudpickle"),
        pytest.param("import joblib\nm = joblib.load(p)\n", [2], id="joblib-load"),
        pytest.param("import joblib\njoblib.dump(m, p)\n", [], id="joblib-dump-is-safe"),
        # alternatives are may-alias: any branch that imports pickle counts
        pytest.param(
            "import os\nif os.environ.get('S') == 'pickle':\n    import pickle as ser\nelse:\n"
            "    import json as ser\n\ndef load(b):\n    return ser.loads(b)\n",
            [8],
            id="if-else-module-alias",
        ),
        pytest.param(
            "def load(d, fmt):\n    if fmt == 'pickle':\n        from pickle import loads\n"
            "    else:\n        from json import loads\n    return loads(d)\n",
            [6],
            id="if-else-from-import",
        ),
        pytest.param(
            "try:\n    from _pickle import loads\nexcept ImportError:\n"
            "    from pickle import _loads as loads\nobj = loads(b)\n",
            [5],
            id="try-except-fallback",
        ),
        # dynamic imports and unfollowable values named pickle
        pytest.param(
            "import importlib\npickle = importlib.import_module('pickle')\nobj = pickle.loads(b)\n",
            [3],
            id="importlib",
        ),
        pytest.param("pk = __import__('pickle')\nobj = pk.loads(b)\n", [2], id="dunder-import"),
        pytest.param(
            "def load(b):\n    try:\n        import pickle\n    except ImportError:\n"
            "        pickle = None\n    return pickle.loads(b)\n",
            [6],
            id="none-fallback",
        ),
        pytest.param(
            "from . import pickle\nobj = pickle.loads(b)\n", [2], id="relative-compat-shim-named-pickle"
        ),
        # global / nonlocal
        pytest.param(
            "_pk = None\n\ndef _init():\n    global _pk\n    import pickle as _pk\n\n"
            "def load(b):\n    return _pk.loads(b)\n",
            [8],
            id="global-lazy-import",
        ),
        # parameters with pickle defaults (evaluated in the enclosing scope)
        pytest.param(
            "from pickle import loads\n\ndef f(b, loads=loads):\n    return loads(b)\n",
            [4],
            id="default-arg-local-binding",
        ),
        pytest.param(
            "import pickle\n\ndef f(b, _loads=pickle.loads):\n    return _loads(b)\n",
            [4],
            id="default-arg-attribute",
        ),
        # alias forms
        pytest.param(
            "import pickle\nfrom typing import Callable\nloads: Callable = pickle.loads\nobj = loads(b)\n",
            [4],
            id="annotated-alias",
        ),
        pytest.param(
            "import pickle, json\nl, d = pickle.loads, json.dumps\nobj = l(b)\ns = d(o)\n",
            [3],
            id="tuple-alias",
        ),
        pytest.param("import pickle\na = b = pickle.loads\nobj = b(x)\n", [3], id="chained-alias"),
        pytest.param(
            "import pickle, json\nser = pickle if binary else json\nobj = ser.loads(b)\n",
            [3],
            id="conditional-alias",
        ),
        # loaders passed as values
        pytest.param("import pickle\nrows = list(map(pickle.loads, blobs))\n", [2], id="map"),
        pytest.param("import pickle\ndf['o'] = df['b'].apply(pickle.loads)\n", [2], id="apply"),
        pytest.param(
            "import functools, pickle\nload = functools.partial(pickle.loads, fix_imports=False)\n",
            [2],
            id="partial",
        ),
        pytest.param("import json\nrows = list(map(json.loads, blobs))\n", [], id="map-json"),
        # scoping rules the review found untested
        pytest.param(
            "async def a(d):\n    from pickle import loads\n    return loads(d)\n\n"
            "async def b(d):\n    from json import loads\n    return loads(d)\n",
            [3],
            id="async-def-is-a-scope",
        ),
        pytest.param(
            "from json import loads\n\nclass C:\n    from pickle import loads\n\n"
            "    def m(self, d):\n        return loads(d)\n",
            [],
            id="class-body-invisible-to-methods",
        ),
        pytest.param(
            "from pickle import loads\nf = lambda loads: loads(b)\n", [], id="lambda-param-shadows"
        ),
        pytest.param(
            "from json import loads\n\ndef decode(d):\n    return loads(d)\n\nfrom pickle import loads\n",
            [4],
            id="enclosing-scope-considers-every-binding",
        ),
        pytest.param("x = y\ny = x\nx.loads(d)\n", [], id="cyclic-alias-terminates"),
    ],
)
def test_pickle_rule_review_cases(code, expected_lines):
    assert _pickle_lines(code) == expected_lines


def test_deeply_nested_code_does_not_crash_the_scan():
    # Generated code can nest hundreds of levels deep; one such file must not abort the scan
    # or hide findings in other files.
    from slopguard.static_scan import scan_files

    deep_concat = "x = " + " + ".join(["a"] * 600) + "\n"
    deep_elif = "if a == 0:\n    pass\n" + "".join(f"elif a == {i}:\n    pass\n" for i in range(1, 600))
    files = [
        FileToScan(path="concat.py", content=deep_concat, language="python"),
        FileToScan(path="elif.py", content=deep_elif, language="python"),
        FileToScan(path="app.py", content="import pickle\nobj = pickle.loads(b)\n", language="python"),
    ]
    findings = scan_files(files)
    assert [(f.file, f.rule_id) for f in findings if f.rule_id == "pickle-loads"] == [
        ("app.py", "pickle-loads")
    ]
