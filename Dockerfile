FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml requirements.txt ./
COPY slopguard ./slopguard
COPY action ./action
COPY templates ./templates
COPY README.md .

RUN pip install --no-cache-dir -e .

# Run as an unprivileged user. UID 1001 matches the runner user on
# GitHub-hosted runners, so the GitHub Action can still read the mounted
# /github/workspace; reports go to /tmp. The registry cache lives in a
# directory the user owns (application code stays root-owned), so it is
# written in both the API and the Action and never lands in the scanned
# checkout. Caveat: on self-hosted runners whose workspace is owned by a
# different UID, the checkout must be world-readable for the scan to work.
RUN useradd --uid 1001 --no-create-home --shell /usr/sbin/nologin slopguard \
    && mkdir -p /var/cache/slopguard \
    && chown slopguard:slopguard /var/cache/slopguard
ENV SLOPGUARD_CACHE_DIR=/var/cache/slopguard
USER slopguard

EXPOSE 8000

# Uses shell form so $PORT expands -- Render (and most PaaS providers) set
# PORT at runtime and expect the app to bind to it; falls back to 8000 for
# local `docker compose up`.
CMD uvicorn slopguard.api:app --host 0.0.0.0 --port ${PORT:-8000}
