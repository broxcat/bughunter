# bughunter — runtime image: Python orchestrator + the Go recon toolchain.
#
# The LLM is NOT in this image: bughunter talks to the cloud endpoint named by the
# model card (models/*.yaml) — the native Anthropic API, https://api.anthropic.com.
# The container therefore needs HTTPS egress to api.anthropic.com; the key
# (ANTHROPIC_API_KEY) is passed at run time via .env, never baked into the image.

# ---- Stage 1: build the Go recon tools -------------------------------------
# Versions are pinned to explicit tags for reproducible images (kept in sync with the
# README install lines). To bump a tool, resolve its latest stable tag
# (e.g. `go list -m github.com/projectdiscovery/nuclei/v3@latest`) and update both here
# and README.md.
# Go base: the pinned tools' go.mod require Go >= 1.26 (ffuf: >= 1.20), and the official golang
# images set GOTOOLCHAIN=local (no implicit toolchain download), so the image MUST carry
# Go >= 1.26.
# Kept equal to GO_VERSION of scripts/install-recon-tools.sh (tests/test_recon_install_script.py).
FROM golang:1.27.4-bookworm AS gotools
ENV GOBIN=/out
RUN mkdir -p /out \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0 \
    && go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0 \
    && go install github.com/lc/gau/v2/cmd/gau@v2.2.4 \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && go install github.com/ffuf/ffuf/v2@v2.3.0

# ---- Stage 2: Python runtime ----------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

# ca-certificates: the recon tools make outbound TLS requests (scope-gated by bughunter).
# nmap: the distribution package — NOT pinned (follows the distribution's security updates;
# bughunter only depends on its -oX XML format), run as a TCP connect scan by the non-root user.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nmap \
    && rm -rf /var/lib/apt/lists/*

# uv: pinned, copied from the official distroless image (matches the dev toolchain).
COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /usr/local/bin/

# The recon binaries, onto PATH. `bughunter status` will now list them as present.
COPY --from=gotools /out/subfinder /out/httpx /out/katana /out/gau /out/nuclei /out/ffuf \
    /usr/local/bin/

WORKDIR /app

# uv knobs: copy the interpreter into the venv (portable), don't try to manage Python.
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:${PATH}"

# Dependency layer first (cached across source-only changes).
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# Then the project itself.
COPY src ./src
COPY models ./models
RUN uv sync --frozen --no-dev

# Drop privileges. `state/` holds raw evidence and is created/owned by the runtime user.
RUN useradd --create-home --uid 10001 hunter \
    && mkdir -p /app/state \
    && chown -R hunter:hunter /app
USER hunter

# Set BUGHUNTER_STATE_DIR to a mounted volume to persist evidence (compose: /app/state holds
# bughunter_<target>/ and .runner/); unset, targets land in ./workspaces/bughunter_<target>/
# (S10-WS).
ENTRYPOINT ["bughunter"]
CMD ["status"]
