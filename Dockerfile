# bughunter — runtime image: Python orchestrator + the Go recon toolchain.
#
# The LLM is NOT in this image. bughunter talks to an OpenAI-compatible endpoint
# named by the model card (models/*.yaml). When you run bughunter in this container
# and serve the model on the host, point the card's `endpoint` at
# http://host.docker.internal:<port> (docker-compose wires that host alias for you).

# ---- Stage 1: build the Go recon tools -------------------------------------
# Pinning to @latest mirrors README.md. For reproducible images, pin each tool to
# an explicit version tag (e.g. subfinder/v2@v2.6.6) once you've chosen them.
FROM golang:1.23-bookworm AS gotools
ENV GOBIN=/out
RUN mkdir -p /out \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/lc/gau/v2/cmd/gau@latest \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# ---- Stage 2: Python runtime ----------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

# ca-certificates: the recon tools make outbound TLS requests (scope-gated by bughunter).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# uv: pinned, copied from the official distroless image (matches the dev toolchain).
COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /usr/local/bin/

# The recon binaries, onto PATH. `bughunter status` will now list them as present.
COPY --from=gotools /out/subfinder /out/httpx /out/katana /out/gau /out/nuclei /usr/local/bin/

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

# BUGHUNTER_STATE_DIR defaults to ./state; mount a volume there to persist evidence.
ENTRYPOINT ["bughunter"]
CMD ["status"]
