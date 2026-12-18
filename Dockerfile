# Two stages: the first installs the locked dependencies, the second runs the app without root.
FROM python:3.14.11-slim-trixie AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.15 /uv /uvx /bin/
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --no-install-project
COPY gatekeeper/ gatekeeper/
COPY migrations/ migrations/
COPY scripts/ scripts/
COPY alembic.ini ./

FROM python:3.14.11-slim-trixie
ARG BUILD_SHA=dev
# uvx stays in the image for upstreams that run as a local command (stdio transport).
COPY --from=ghcr.io/astral-sh/uv:0.13.15 /uv /uvx /bin/
RUN useradd --create-home --uid 10001 gatekeeper
ENV BUILD_SHA=$BUILD_SHA \
    PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    UV_CACHE_DIR=/home/gatekeeper/.cache/uv \
    UV_TOOL_DIR=/home/gatekeeper/.local/share/uv/tools
WORKDIR /app
COPY --from=build /app /app
USER gatekeeper
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=3).status == 200 else 1)"
CMD ["uvicorn", "gatekeeper.main:app", "--host", "0.0.0.0", "--port", "8000"]
