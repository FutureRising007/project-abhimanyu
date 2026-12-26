# Build context is the repo root (see infra/docker-compose.yml: context: ..)
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
COPY shared/ ./shared/
COPY agents/ ./agents/
WORKDIR /app/agents
RUN uv sync --no-dev
# Run as non-root. Invoke .venv/bin/python directly in CMD (never `uv run` at runtime,
# which would attempt a dev-group sync from PyPI on container start).
RUN useradd --create-home --uid 10001 rts && chown -R rts:rts /app
ENV HOME=/home/rts PYTHONDONTWRITEBYTECODE=1
USER rts
# Placeholder process until the squad worker command is enabled; `exec` CLIs unaffected.
CMD ["/app/agents/.venv/bin/python", "-c", "import time, src; print('rts-agents up', src.__version__, flush=True); time.sleep(31536000)"]
