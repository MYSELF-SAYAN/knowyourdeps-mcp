# syntax=docker/dockerfile:1
FROM python:3.12-slim-bookworm AS base

# Install uv for ultra-fast dependency resolution and curl for health checks
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*

# Security: Create non-root application user
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -s /bin/bash -m appuser

WORKDIR /app

# Set environment defaults and ensure uv virtualenv binaries are on PATH
ENV PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    PORT=8000 \
    HOST=0.0.0.0

# Copy dependency manifests first for layer caching
COPY pyproject.toml uv.lock README.md ./

# Install project dependencies into system Python environment
RUN uv sync --frozen --no-dev --no-install-project

# Copy application source code
COPY src ./src

# Install package in non-editable mode
RUN uv pip install --no-deps .

# Ensure app directory permissions belong to non-root user
RUN chown -R appuser:appgroup /app

USER appuser

# Expose network port (default: 8000)
EXPOSE 8000

# Healthcheck validating service availability
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:${PORT:-8000}/health || exit 1

# Launch MCP Server serving both Streamable HTTP (/mcp) and legacy SSE (/sse) with dynamic PORT binding
CMD ["sh", "-c", "exec /app/.venv/bin/knowyourdeps-mcp --transport dual --host 0.0.0.0 --port ${PORT:-8000}"]
