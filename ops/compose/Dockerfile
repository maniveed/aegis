# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN pip install --no-cache-dir uv==0.13.12

COPY pyproject.toml uv.lock README.md ./
COPY apps ./apps

RUN uv sync --frozen --no-dev --no-editable


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

RUN groupadd --gid 10001 aegis \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin aegis

WORKDIR /app

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 alembic.ini ./
COPY --chown=10001:10001 apps/api/aegis/db/migrations ./apps/api/aegis/db/migrations

USER aegis

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/v1/readyz', timeout=2)"]

CMD ["sh", "-c", "exec uvicorn aegis.main:create_app --factory --host 0.0.0.0 --port 8000 --workers ${AEGIS_WEB_CONCURRENCY:-4} --loop uvloop --http httptools --backlog 2048"]
