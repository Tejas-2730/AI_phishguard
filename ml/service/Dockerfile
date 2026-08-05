# syntax=docker/dockerfile:1
# ===================================================================
# PhishGuard – ML Inference Service image
# Build context: repository root (phishguard/) — see docker-compose.yml
#   docker build -f ml/service/Dockerfile -t phishguard-ml .
# ===================================================================

# ── Stage 1: builder — install inference deps into a virtualenv ──
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY ml/service/requirements.txt .
RUN python -m venv /opt/venv \
    && . /opt/venv/bin/activate \
    && pip install --upgrade pip \
    && pip install -r requirements.txt

# ── Stage 2: runtime — minimal, non-root ──
FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOME=/app

RUN apt-get update && apt-get install -y --no-install-recommends \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10002 appuser \
    && useradd --uid 10002 --gid appuser --shell /usr/sbin/nologin --create-home appuser

WORKDIR $APP_HOME

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appuser ml/ ml/
COPY --chown=appuser:appuser models/ models/

USER appuser
EXPOSE 8001

# Python-based healthcheck so the slim image needs no curl/wget
HEALTHCHECK --interval=30s --timeout=10s --start-period=180s --retries=3 \
    CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8001/health', timeout=5)"

CMD ["python", "-m", "uvicorn", "ml.service.main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "2"]
