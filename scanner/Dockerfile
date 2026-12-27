# Build context is the repo root (see infra/docker-compose.yml: context: ..)

# ---- katana crawler (ProjectDiscovery) — Go build stage -------------------
# Deep crawler used by recon THROUGH the scope proxy (tools.katana_crawl). Shipped as a
# static binary so the scanner image needs no Go toolchain at runtime.
FROM golang:1.23-bookworm AS katana
# katana pins a newer Go than the base image ships; GOTOOLCHAIN=auto lets `go install`
# fetch the required toolchain instead of failing with GOTOOLCHAIN=local.
RUN GOTOOLCHAIN=auto GOBIN=/out go install github.com/projectdiscovery/katana/cmd/katana@latest

# ---- scanner image --------------------------------------------------------
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
# Dependency manifests + the editable local dep (shared/py) FIRST, so the heavy katana /
# Playwright layers below stay cached across ordinary source edits — only a dependency
# change (pyproject/uv.lock) re-runs them. Application source is copied LAST.
COPY shared/ ./shared/
COPY scanner/pyproject.toml scanner/uv.lock ./scanner/
WORKDIR /app/scanner
RUN uv sync --no-dev
# katana binary (crawl role; tools.py detects it on PATH).
COPY --from=katana /out/katana /usr/local/bin/katana
# Playwright Chromium + its OS libraries for the headless DOM crawl (browser.crawl_dom).
# Installed as root into a world-shared path so the non-root runtime user can launch it.
# libatomic1 is needed by Playwright's bundled node driver to even start the installer
# (the slim base image omits it); --with-deps then pulls the rest of Chromium's libs.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
RUN /app/scanner/.venv/bin/python -m playwright install --with-deps chromium
# Application source LAST — editing scanner code does not re-trigger the installs above.
# Absolute dest: WORKDIR is /app/scanner here, so a relative './scanner/' would nest to
# /app/scanner/scanner/ and break `import src`.
COPY scanner/ /app/scanner/
# Run as non-root with the built venv interpreter (no runtime uv dependency sync).
RUN useradd --create-home --uid 10001 rts && chown -R rts:rts /app /ms-playwright
ENV HOME=/home/rts PYTHONDONTWRITEBYTECODE=1
USER rts
# Placeholder process; `docker compose exec` scanner CLIs are unaffected.
CMD ["/app/scanner/.venv/bin/python", "-c", "import time, src; print('rts-scanner up', src.__version__, flush=True); time.sleep(31536000)"]
