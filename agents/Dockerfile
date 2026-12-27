# Build context is the repo root (see infra/docker-compose.yml: context: ..)
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
COPY shared/ ./shared/
COPY agents/ ./agents/
WORKDIR /app/agents
RUN uv sync --no-dev
# Playwright Chromium + its OS libs for the headless DOM-XSS oracle (squads/browser.dom_xss_probe).
# Installed into a world-shared path so the non-root runtime user can launch it; libatomic1 is
# needed by Playwright's node driver to start the installer on the slim base, --with-deps pulls
# the rest of Chromium's libraries.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
RUN /app/agents/.venv/bin/python -m playwright install --with-deps chromium
# Run as non-root. Invoke .venv/bin/python directly in CMD (never `uv run` at runtime,
# which would attempt a dev-group sync from PyPI on container start).
RUN useradd --create-home --uid 10001 rts && chown -R rts:rts /app /ms-playwright
ENV HOME=/home/rts PYTHONDONTWRITEBYTECODE=1
USER rts
# Placeholder process until the squad worker command is enabled; `exec` CLIs unaffected.
CMD ["/app/agents/.venv/bin/python", "-c", "import time, src; print('rts-agents up', src.__version__, flush=True); time.sleep(31536000)"]
