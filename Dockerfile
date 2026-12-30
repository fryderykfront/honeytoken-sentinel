FROM python:3.12-slim

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY pyproject.toml README.md ./
COPY src/ src/
COPY scripts/ scripts/

RUN uv sync --no-editable --no-dev

EXPOSE 8080

ENV SENTINEL_DB_PATH=/app/data/sentinel.db
ENV SENTINEL_BASE_URL=http://localhost:8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["uv", "run", "sentinel", "serve", "--host", "0.0.0.0", "--port", "8080"]
