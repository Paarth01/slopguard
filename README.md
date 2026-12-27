# SlopGuard

> A security scanner for AI-generated code: it catches hallucinated dependencies through live PyPI/npm checks and runs AST-based vulnerability rules. It works as a CLI, a REST API and a GitHub Action.

[![CI](https://github.com/Paarth01/slopguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Paarth01/slopguard/actions/workflows/ci.yml)
[![Self-check](https://github.com/Paarth01/slopguard/actions/workflows/slopguard-self-check.yml/badge.svg)](https://github.com/Paarth01/slopguard/actions/workflows/slopguard-self-check.yml)
[![Live demo](https://img.shields.io/badge/demo-onrender.com-0ea5e9)](https://slopguard-nhri.onrender.com/docs)
![Python](https://img.shields.io/badge/python-3.10%2B-0ea5e9)
![License](https://img.shields.io/badge/license-MIT-0ea5e9)

**Live demo:** <https://slopguard-nhri.onrender.com>. It runs on Render's free tier, so the first request after idling takes about 30–60 s.

## Problem

LLM code assistants make two mistakes that ordinary scanners aren't built to catch:

1. **Hallucinated dependencies.** Models invent plausible package names that don't exist. Attackers register those names ("slopsquatting"), so the next `pip install` of the hallucinated package pulls in their code.
2. **Familiar insecure patterns, at volume.** Veracode's [2025 GenAI Code Security Report](https://www.veracode.com/resources/analyst-reports/2025-genai-code-security-report/) tested 100+ LLMs on 80 coding tasks. The generated code introduced a security flaw in 45% of cases, and newer models didn't do better.

## Solution

SlopGuard runs three independent checks in one pass and merges their results into a single severity-ranked report:

| Component | Checks | How |
|---|---|---|
| **Static scanner** | 10 vulnerability rules for Python, 4 for JS/TS | Python: the stdlib `ast` module. JS/TS: regex |
| **Dependency checker** | Imports that don't exist on PyPI/npm, or were published under 90 days ago | Live registry lookups with a stdlib skip-list, an alias table and a local cache |
| **Intent check** (optional) | Code that never mentions a concept its stated intent asks for, e.g. "validation" | Local keyword heuristic; no API key, no network |

## Key features

- **Four ways to use it, one result model:** CLI (`python -m slopguard scan`), FastAPI service (zip upload or public GitHub URL), GitHub Action that posts and updates a PR comment, and HTML/JSON reports.
- **CI gating:** `--fail-on high` exits non-zero so a pipeline can block a merge.
- **Hardened public API:** zip-bomb and zip-slip limits on uploads (size, member count, duplicate names, `..`/absolute paths). The GitHub fetch is SSRF-safe: a strict URL allowlist, a hard-coded `codeload` host, no redirects and a streamed size cap.
- **Low-noise PR comments:** the Action updates its existing comment (found by an HTML marker) instead of posting a new one on every push.
- **Tested and linted:** 207 tests (202 unit + 5 integration against real registries), with ruff and black in CI and a workflow that runs SlopGuard on its own PRs.

## Tech stack

| Layer | Tech |
|---|---|
| Core | Python 3.10+, stdlib `ast` / `re`, pydantic v2, requests |
| API & UI | FastAPI, uvicorn, Jinja2 |
| Delivery | Docker (non-root), GitHub Actions container action, Render |
| Quality | pytest (+ pytest-mock, httpx TestClient), ruff, black |

## Architecture

```mermaid
flowchart TD
    IN["Folder / zip upload / GitHub URL"] --> P[input_parser<br/>collect files, apply --exclude]
    P --> S[static_scan<br/>AST rules + JS/TS regex]
    P --> D[slop_check<br/>PyPI / npm lookups + cache]
    P -. "--judge" .-> J[judge<br/>intent heuristic]
    S & D & J --> A[scorer<br/>dedupe + severity sort]
    A --> CLI[CLI table + exit code]
    A --> R[HTML / JSON report]
    A --> API[FastAPI JSON response]
    A --> PR[GitHub PR comment]
```

All entry points share the pydantic models in [`slopguard/models.py`](slopguard/models.py), so the CLI, API and Action always return the same result shape.

## Rules

| Rule ID | Severity | Python | JS/TS | Catches |
|---|---|:-:|:-:|---|
| `hardcoded-secret` | Critical | ✓ | ✓ | Secret-looking string literals assigned to key/token/password names |
| `eval-on-input` | High | ✓ | ✓ | `eval()` / `exec()` |
| `pickle-loads` | High | ✓ | | `load`/`loads` from pickle and pickle-compatible modules (dill, cloudpickle, joblib), resolved per scope through aliases, imports and arguments such as `map(pickle.loads, …)` |
| `sql-string-concat` | High | ✓ | | SQL built with f-strings, `+` or `%` |
| `unsafe-yaml-load` | High | ✓ | | `yaml.load()` without a safe loader |
| `cors-allow-all` | Medium | ✓ | ✓ | `allow_origins=["*"]` |
| `weak-crypto` | Medium | ✓ | ✓ | `md5` / `sha1` |
| `debug-mode-enabled` | Medium | ✓ | | `app.run(debug=True)` |
| `path-traversal` | Medium | ✓ | | `open()` / `os.path.join()` on dynamic paths |
| `missing-auth-decorator` | Info | ✓ | | Route handlers with no visible auth check |
| `dependency-hallucination` | High | ✓ | ✓ | Imported package doesn't exist on the registry |
| `recently-published-package` | Low | ✓ | ✓ | Package published under 90 days ago |
| `registry-unavailable` | Info | ✓ | ✓ | Packages that couldn't be checked because the registry was down |
| `intent-drift-heuristic` | Low | ✓ | ✓ | Stated intent not reflected in the code (opt-in) |

## Getting started

```bash
git clone https://github.com/Paarth01/slopguard.git
cd slopguard
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

## Usage

```bash
# Scan a folder; print findings and write HTML + JSON reports
python -m slopguard scan ./path/to/code --report out

# CI mode: exit 1 if anything high or above is found
python -m slopguard scan ./path/to/code --fail-on high --exclude "tests,dist/*"

# Optional intent check (fully local)
python -m slopguard scan ./path/to/code --judge --intent "Add input validation to the login form"

# Run the API locally
docker compose up --build          # or: uvicorn slopguard.api:app --reload
```

Example output on the bundled fixtures:

```
[CRITICAL] secret_example.py:2   Hardcoded credential-like value
[HIGH    ] imports_example.py    Possibly hallucinated package: this_package_definitely_does_not_exist_zzz_12345
Summary: critical=1, high=4, medium=3, info=1
```

### Configuration

Settings are command-line flags (`--fail-on`, `--exclude`, `--report`, `--judge`, `--intent`) and, for the Action, its inputs (`path`, `fail-on`, which defaults to `high`, and `exclude`). Two environment variables can be set:

| Variable | Used for |
|---|---|
| `SLOPGUARD_CACHE_DIR` | Where the registry-lookup cache (`.slopguard_cache.json`) is kept. Default: the current directory; the Docker image sets `/var/cache/slopguard` |
| `GITHUB_TOKEN` | Lets the Action post or update its PR comment |

To find the pull request, the Action also reads `GITHUB_EVENT_PATH` and `GITHUB_REPOSITORY`, which GitHub Actions sets itself. There is no config file.

### As a GitHub Action

```yaml
on: { pull_request: { branches: [main] } }
jobs:
  slopguard:
    runs-on: ubuntu-latest
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: actions/checkout@v4
      - uses: Paarth01/slopguard@v1.0.0
        with: { path: ., fail-on: high, exclude: "tests,dist/*" }
        env: { GITHUB_TOKEN: "${{ github.token }}" }
```

### As an API

```bash
curl -X POST https://slopguard-nhri.onrender.com/scan -F "file=@code.zip"
curl -X POST https://slopguard-nhri.onrender.com/scan-repo \
  -H "Content-Type: application/json" -d '{"repo_url": "https://github.com/owner/repo"}'
```

The interactive API docs are at [`/docs`](https://slopguard-nhri.onrender.com/docs).

## Testing

```bash
pytest -m "not integration"   # 202 tests, no network
pytest -m integration          # 5 tests against real PyPI / npm / GitHub
```

The suite covers every rule (with fixtures), the registry checker (mocked HTTP), exclude parsing, scoring, the API's upload limits and traversal cases, GitHub URL parsing, the PR-comment builder, and an end-to-end scan.

## Real-world validation

The scanner was run against three well-known repositories to find false positives that hand-written fixtures miss:

| Repo | False hallucination flags before | After fixes |
|---|---|---|
| [pallets/flask](https://github.com/pallets/flask) | 66 | 5 (documented) |
| [psf/requests](https://github.com/psf/requests) | 7 | 0 |
| [expressjs/express](https://github.com/expressjs/express) | 87 | 0 |

Each round exposed a real bug, and each fix is in the commit history:
- an incomplete stdlib list (replaced by `sys.stdlib_module_names`);
- the `_typeshed` pseudo-module;
- import-name vs. package-name mismatches (`OpenSSL` → `pyOpenSSL`);
- Python 2 shims;
- first-party test modules;
- `node:`-prefixed builtins.

Details are in [REAL_WORLD_TESTING.md](REAL_WORLD_TESTING.md).

## Project structure

```
slopguard/
├── slopguard/          # models, static_scan, slop_check, judge, scorer, input_parser,
│                       # report, scanner, github_fetch, cli, api
├── action/             # entrypoint.sh, post_comment.py (PR comment upsert)
├── templates/          # Jinja2 HTML report
├── tests/              # 207 tests + fixtures for every rule
├── action.yml          # Action metadata (reuses the root Dockerfile)
├── Dockerfile          # one image for both the API and the Action
└── render.yaml         # Render deploy blueprint
```

## Challenges & engineering decisions

| Decision / problem | What happened | Outcome |
|---|---|---|
| Hand-rolled rules instead of Semgrep | Ten rules didn't justify a heavy dependency and a rule DSL | Fast install; revisit past ~20 rules |
| Local intent heuristic instead of an LLM API | An earlier version called an LLM API | Replaced so the tool needs no credentials and runs offline, at the cost of accuracy |
| Docker build context for the Action | A separate `action/Dockerfile` failed every `COPY`, because the build context is the Dockerfile's own directory | `action.yml` now reuses the working root `Dockerfile` and overrides the entrypoint |
| `${{ github.token }}` in `action.yml` | The `github` context isn't available in `runs.env` | The token is passed at step level by the calling workflow |
| Render deploy | A hard-coded port, and a package directory missing from the image | Shell-form `CMD` with `${PORT:-8000}`, and the missing `COPY` added |
| CI-only lint failures | Unpinned ruff defaults differed between local and CI | Rule selection pinned in `pyproject.toml` |

## Limitations & future work

- JS/TS rules are regex-based, so they can't tell code from string literals. A proper fix needs a JS parser.
- The import→package alias table covers about 18 common cases, so expect occasional false positives.
- Registry outages fail open: a package that can't be checked isn't flagged, but an Info finding lists it. An expired cached answer is used if one exists, and one network failure stops further lookups to that registry for the rest of the scan. Cached answers expire after 24 hours.
- `pickle-loads` resolves names conservatively: if any import or assignment that may reach a call is pickle, the call is flagged, so a name rebound after a pickle import can still be reported. `pickle.Unpickler(...).load()` is not covered.
- The intent check is CLI-only; the API doesn't expose it yet.
- `missing-auth-decorator` is noisy on intentionally public routes, which is why it is Info severity.
- Next: reproducible validation scripts with saved outputs, and precision/recall on a labelled set of real vs. invented package names.

## License

MIT — see [LICENSE](LICENSE).
