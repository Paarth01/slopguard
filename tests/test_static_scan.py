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


@pytest.mark.parametrize(
    ("code", "expected_lines"),
    [
        pytest.param("import ray.cloudpickle as pickle\nobj = pickle.loads(b)\n", [2], id="dotted-cloudpickle"),
        pytest.param("import six.moves.cPickle as pickle\nobj = pickle.loads(b)\n", [2], id="six-moves-cpickle"),
        pytest.param("import ray.cloudpickle\nobj = ray.cloudpickle.loads(b)\n", [2], id="attribute-chain"),
        pytest.param(
            "from mypkg.compat import pickle_module\npickle = pickle_module\nobj = pickle.loads(b)\n",
            [3],
            id="unknown-alias-named-pickle",
        ),
        pytest.param(
            "from .compat import cpickle_impl, json_impl\npickle, json = cpickle_impl, json_impl\n"
            "obj = pickle.loads(b)\n",
            [3],
            id="unknown-tuple-alias-named-pickle",
        ),
        pytest.param(
            "import pickle\nclass Codec:\n    pickle = pickle\n    DEFAULT = pickle.loads(BLOB)\n",
            [4],
            id="class-body-self-alias",
        ),
        # calls inside assignment targets and annotations are evaluated, so they count
        pytest.param("import pickle\nindex[pickle.loads(k)] = v\n", [2], id="subscript-target"),
        pytest.param("import pickle\npickle.loads(b).cached = True\n", [2], id="attribute-target"),
        pytest.param("import pickle\na, d[pickle.loads(k)] = 1, 2\n", [2], id="tuple-target"),
        pytest.param("import pickle\nd[pickle.loads(k)]: int = 3\n", [2], id="annotated-target"),
        pytest.param("import pickle\ndef f(x: T[pickle.loads(b)]): ...\n", [2], id="param-annotation"),
        pytest.param("import pickle\ndef f() -> pickle.loads(b): ...\n", [2], id="return-annotation"),
    ],
)
def test_pickle_rule_round_two_review_cases(code, expected_lines):
    assert _pickle_lines(code) == expected_lines


@pytest.mark.parametrize(
    "code",
    [
        # self-referential rebinding used to make resolution exponential
        pytest.param(
            "import pickle\ndef f(text, strip):\n"
            + "".join(f"    text = text.replace('a{i}', 'b') if strip else text\n" for i in range(30))
            + "    pickle.loads(text)\n",
            id="ifexp-self-rebind",
        ),
        pytest.param(
            "import pickle\ndef f(a, b):\n"
            + "".join("    a, b = b, a\n    step(a, b)\n" for _ in range(30))
            + "    pickle.loads(a)\n",
            id="swap-rebind",
        ),
        # heavy rebinding with many uses used to be quadratic
        pytest.param(
            "import pickle\n" + "".join(f"v = {i}.5\nrow = f(v)\n" for i in range(8000)),
            id="generated-module",
        ),
    ],
)
def test_pickle_resolution_stays_fast(code):
    import time

    start = time.perf_counter()
    scan_file(FileToScan(path="gen.py", content=code, language="python"))
    assert time.perf_counter() - start < 3.0


def test_files_with_a_utf8_bom_are_scanned(tmp_path):
    from slopguard.input_parser import collect_files
    from slopguard.static_scan import scan_files

    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbfimport pickle\nobj = pickle.loads(b)\n")
    findings = scan_files(collect_files(str(tmp_path)))
    assert [(f.rule_id, f.line) for f in findings] == [("pickle-loads", 2)]
    # content handed in directly (not via collect_files) is handled too
    direct = FileToScan(path="d.py", content="\ufeffimport pickle\npickle.loads(b)\n", language="python")
    assert [f.rule_id for f in scan_file(direct)] == ["pickle-loads"]


def test_unparseable_deep_files_do_not_crash_the_full_scan(tmp_path, monkeypatch):
    # The parser raises RecursionError or MemoryError ("Parser stack overflowed") on very
    # deep code; both the static scan and the dependency check must skip such files.
    from slopguard.scanner import run_scan

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path / "cache"))
    (tmp_path / "cache").mkdir()
    src = tmp_path / "src"
    src.mkdir()
    (src / "gen_pow.py").write_text("X = " + "**".join(["2"] * 3000) + "\n")
    (src / "gen_sum.py").write_text("T = " + " + ".join(["'s'"] * 3000) + "\n")
    (src / "app.py").write_text("import pickle\nobj = pickle.loads(b)\n")
    result = run_scan(str(src))
    assert [(f.file, f.rule_id) for f in result.findings if f.rule_id == "pickle-loads"] == [
        ("app.py", "pickle-loads")
    ]


def _chain(first, n, use):
    return "import pickle\n" + first + "".join(f"x{i} = x{i - 1}\n" for i in range(1, n + 1)) + use


@pytest.mark.parametrize(
    ("code", "expected_lines"),
    [
        pytest.param(  # nonlocal write two levels down binds in A, not B
            "import json\nimport pickle\ndef A(data):\n    loader = json.loads\n    def B():\n"
            "        def C():\n            nonlocal loader\n            loader = pickle.loads\n"
            "        C()\n    B()\n    loader(data)\n",
            [11],
            id="nonlocal-owner-bound-before",
        ),
        pytest.param(
            "import pickle\ndef A(data):\n    def B():\n        def C():\n            nonlocal loader\n"
            "            loader = pickle.loads\n        C()\n    loader = None\n    B()\n    loader(data)\n",
            [10],
            id="nonlocal-owner-bound-after",
        ),
        pytest.param("from ray.cloudpickle import loads\nloads(data)\n", [2], id="from-dotted-loader"),
        pytest.param("from ray import cloudpickle\ncloudpickle.loads(data)\n", [2], id="from-submodule"),
        pytest.param(
            "import joblib as pickle\nimport pickle\npickle.loads(data)\n", [3], id="joined-loader-sets"
        ),
        pytest.param(
            "import pickle\ndef outer():\n    import json as pickle\n    def inner(data):\n"
            "        global pickle\n        return pickle.loads(data)\n    return inner\n",
            [6],
            id="global-skips-enclosing-function",
        ),
        pytest.param(
            "import pickle as p; loader = p.loads\nloader(data)\n", [2], id="same-line-bindings"
        ),
        pytest.param(
            "import pickle\na = None\ndef init_a():\n    global a\n    a = b\ndef init_b():\n"
            "    global b\n    b = a\nb = pickle.loads\ninit_a()\na(data)\nb(data)\n",
            [11, 12],
            id="cycle-through-globals",
        ),
        pytest.param("import cPickle\ncPickle.loads(data)\n", [2], id="prefilter-cpickle"),
        pytest.param('cp = __import__("\\x70ickle")\ncp.loads(data)\n', [2], id="prefilter-escaped"),
        pytest.param("import json\nobj = json.loads(s)\n", [], id="prefilter-plain-json"),
        pytest.param(  # long flat chains: no recursion, so no RecursionError
            _chain("x0 = pickle.loads\n", 1500, "x1500(data)\n"), [1503], id="long-loader-chain"
        ),
        pytest.param(
            _chain("x0 = pickle\n", 1500, "x1500.loads(data)\n"), [1503], id="long-module-chain"
        ),
        pytest.param(_chain("x0 = 0\n", 1500, "print(x1500)\n"), [], id="long-plain-chain"),
    ],
)
def test_pickle_rule_coderabbit_round_three(code, expected_lines):
    assert _pickle_lines(code) == expected_lines
