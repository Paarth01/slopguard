import io
import zipfile
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from slopguard.api import MAX_UNCOMPRESSED_BYTES, MAX_UPLOAD_BYTES, MAX_ZIP_MEMBERS, app

client = TestClient(app)


def _make_zip(files: dict[str, str]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    buf.seek(0)
    return buf


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_scan_zip_with_vulnerabilities():
    zip_buf = _make_zip(
        {
            "app.py": 'def f(user_expr):\n    return eval(user_expr)\n',
        }
    )
    r = client.post("/scan", files={"file": ("test.zip", zip_buf, "application/zip")})
    assert r.status_code == 200
    data = r.json()
    assert data["files_scanned"] == 1
    assert any(f["rule_id"] == "eval-on-input" for f in data["findings"])


def test_scan_clean_zip_has_no_findings():
    zip_buf = _make_zip({"clean.py": "def add(a, b):\n    return a + b\n"})
    r = client.post("/scan", files={"file": ("clean.zip", zip_buf, "application/zip")})
    assert r.status_code == 200
    assert r.json()["findings"] == []


def test_scan_runs_off_the_event_loop(monkeypatch):
    # run_scan blocks on registry HTTP calls; if it ran on the event loop, one scan would
    # stall every other request. It must run in a worker thread with no running loop.
    import asyncio

    import slopguard.api as api

    seen = {}
    real_run_scan = api.run_scan

    def spy(*args, **kwargs):
        try:
            asyncio.get_running_loop()
            seen["on_event_loop"] = True
        except RuntimeError:
            seen["on_event_loop"] = False
        return real_run_scan(*args, **kwargs)

    monkeypatch.setattr(api, "run_scan", spy)
    zip_buf = _make_zip({"clean.py": "x = 1\n"})
    r = client.post("/scan", files={"file": ("clean.zip", zip_buf, "application/zip")})
    assert r.status_code == 200
    assert seen == {"on_event_loop": False}


def test_cache_save_is_atomic_and_leaves_no_temp_files(monkeypatch, tmp_path):
    from slopguard.slop_check import _load_cache, _save_cache

    monkeypatch.setenv("SLOPGUARD_CACHE_DIR", str(tmp_path))
    _save_cache({"pypi:requests": {"exists": True, "age_days": 5000}})
    assert _load_cache() == {"pypi:requests": {"exists": True, "age_days": 5000}}
    assert [p.name for p in tmp_path.iterdir()] == [".slopguard_cache.json"]


def test_scan_rejects_bad_zip():
    bad = io.BytesIO(b"not a zip file")
    r = client.post("/scan", files={"file": ("bad.zip", bad, "application/zip")})
    assert r.status_code == 400


def test_scan_with_exclude_param_skips_matching_files():
    zip_buf = _make_zip(
        {
            "app.py": "def add(a, b):\n    return a + b\n",
            "tests/test_app.py": 'def f(user_expr):\n    return eval(user_expr)\n',
        }
    )
    r = client.post(
        "/scan",
        files={"file": ("test.zip", zip_buf, "application/zip")},
        data={"exclude": "tests"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["files_scanned"] == 1
    assert data["findings"] == []


def test_index_serves_html():
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SlopGuard" in r.text
    assert "scan-repo" in r.text  # confirms the JS actually references the real endpoint


def test_scan_repo_rejects_non_github_url():
    r = client.post("/scan-repo", json={"repo_url": "https://evil.com/owner/repo"})
    assert r.status_code == 400
    assert "error" in r.json()


def test_scan_repo_rejects_malformed_url():
    r = client.post("/scan-repo", json={"repo_url": "not-a-url"})
    assert r.status_code == 400


@patch("slopguard.api.fetch_repo_zip")
def test_scan_repo_success_with_mocked_fetch(mock_fetch):
    zip_buf = _make_zip({"app.py": 'def f(x):\n    return eval(x)\n'})
    mock_fetch.return_value = zip_buf.getvalue()

    r = client.post("/scan-repo", json={"repo_url": "https://github.com/some/repo"})
    assert r.status_code == 200
    data = r.json()
    assert data["target"] == "https://github.com/some/repo"
    assert any(f["rule_id"] == "eval-on-input" for f in data["findings"])
    mock_fetch.assert_called_once_with("https://github.com/some/repo")


@patch("slopguard.api.fetch_repo_zip")
def test_scan_repo_with_exclude(mock_fetch):
    zip_buf = _make_zip(
        {
            "app.py": "def add(a, b):\n    return a + b\n",
            "tests/test_app.py": 'def f(x):\n    return eval(x)\n',
        }
    )
    mock_fetch.return_value = zip_buf.getvalue()

    r = client.post(
        "/scan-repo", json={"repo_url": "https://github.com/some/repo", "exclude": "tests"}
    )
    assert r.status_code == 200
    assert r.json()["findings"] == []


@patch("slopguard.api.fetch_repo_zip")
def test_scan_repo_handles_fetch_failure(mock_fetch):
    from slopguard.github_fetch import RepoFetchError

    mock_fetch.side_effect = RepoFetchError("repo not found")
    r = client.post("/scan-repo", json={"repo_url": "https://github.com/some/nonexistent"})
    assert r.status_code == 502
    assert "error" in r.json()


@patch("slopguard.api.MAX_UPLOAD_BYTES", 1024)
def test_scan_rejects_oversized_upload():
    big = io.BytesIO(b"x" * 2048)
    r = client.post("/scan", files={"file": ("big.zip", big, "application/zip")})
    assert r.status_code == 413
    assert "error" in r.json()


def test_scan_rejects_zip_bomb_by_declared_size():
    # Highly compressible: tiny upload, expands past the uncompressed limit.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"\0" * (MAX_UNCOMPRESSED_BYTES + 1))
    assert buf.tell() < MAX_UPLOAD_BYTES
    buf.seek(0)
    r = client.post("/scan", files={"file": ("bomb.zip", buf, "application/zip")})
    assert r.status_code == 413


def test_scan_rejects_too_many_members():
    zip_buf = _make_zip({f"f{i}.txt": "" for i in range(MAX_ZIP_MEMBERS + 1)})
    r = client.post("/scan", files={"file": ("many.zip", zip_buf, "application/zip")})
    assert r.status_code == 413


def test_scan_rejects_duplicate_member_names():
    # extractall() resolves a name to its last entry, so n duplicates of one
    # large entry would be decompressed n times while counted once.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for _ in range(5):
            zf.writestr("same.txt", "")
        zf.writestr("same.txt", b"\0" * 1024)
    buf.seek(0)
    r = client.post("/scan", files={"file": ("dup.zip", buf, "application/zip")})
    assert r.status_code == 400
    assert "duplicate" in r.json()["error"]


@pytest.mark.parametrize("name", ["../evil.py", "/abs.py", "a/../../evil.py", "C:/evil.py"])
def test_scan_rejects_unsafe_member_paths(name):
    zip_buf = _make_zip({name: "x = 1\n"})
    r = client.post("/scan", files={"file": ("evil.zip", zip_buf, "application/zip")})
    assert r.status_code == 400
    assert "unsafe path" in r.json()["error"]
