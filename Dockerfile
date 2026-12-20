# OpenHandoff v0.1 — core server image
# Static review only: the build is not exercised in the dev sandbox.
FROM python:3.12-slim

# Never run as root.
RUN groupadd --system openhandoff \
    && useradd --system --gid openhandoff --create-home --home-dir /home/openhandoff openhandoff

WORKDIR /app

# Package metadata first for better layer caching.
# pyproject.toml references README.md (readme) and LICENSE (license file).
COPY pyproject.toml README.md LICENSE ./
COPY openhandoff ./openhandoff
RUN pip install --no-cache-dir .

# Default SQLite location; mount a volume here in production.
RUN mkdir -p /app/data && chown -R openhandoff:openhandoff /app

USER openhandoff

EXPOSE 8000

# No curl in slim images — probe with the standard library instead.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1

CMD ["uvicorn", "openhandoff.app:app", "--host", "0.0.0.0", "--port", "8000"]