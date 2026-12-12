# syntax=docker/dockerfile:1
# IaC Security Auditor: one Dockerfile, two runtime targets.
#   docker build --target api       -t guardrail-api .
#   docker build --target dashboard -t guardrail-dashboard .
# Both run as a non-root user, contain no compilers or build tools, and define a HEALTHCHECK.

ARG PYTHON_IMAGE=python:3.11-slim

# --- API dependencies (read from pyproject.toml, so there is one source of truth) ---------
FROM ${PYTHON_IMAGE} AS api-deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# EXTRAS="" (SQLite only) or "postgres" to add the PostgreSQL driver.
ARG EXTRAS=""
COPY pyproject.toml /tmp/pyproject.toml
RUN python - <<'PY' > /tmp/requirements.txt
import os, tomllib
project = tomllib.load(open("/tmp/pyproject.toml", "rb"))["project"]
deps = list(project["dependencies"])
for extra in filter(None, os.environ.get("EXTRAS", "").split(",")):
    deps += project["optional-dependencies"][extra]
print("\n".join(deps))
PY
RUN python -m venv /opt/venv && /opt/venv/bin/pip install -r /tmp/requirements.txt

# --- Dashboard dependencies: a pure REST client needs no auditor packages ------------------
FROM ${PYTHON_IMAGE} AS dashboard-deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY pyproject.toml /tmp/pyproject.toml
RUN python - <<'PY' > /tmp/requirements.txt
import tomllib
project = tomllib.load(open("/tmp/pyproject.toml", "rb"))["project"]
httpx = [d for d in project["dependencies"] if d.startswith("httpx")]
print("\n".join(project["optional-dependencies"]["dashboard"] + httpx))
PY
RUN python -m venv /opt/venv && /opt/venv/bin/pip install -r /tmp/requirements.txt

# --- Shared runtime base: non-root user, writable /data only ------------------------------
FROM ${PYTHON_IMAGE} AS runtime-base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app PATH="/opt/venv/bin:$PATH"
RUN groupadd --system --gid 10001 auditor \
 && useradd --system --uid 10001 --gid auditor --no-create-home --home-dir /tmp --shell /usr/sbin/nologin auditor \
 && mkdir -p /app /data && chown auditor:auditor /data
WORKDIR /app

# --- API: FastAPI + uvicorn -----------------------------------------------------------------
FROM runtime-base AS api
COPY --from=api-deps /opt/venv /opt/venv
COPY auditor ./auditor
COPY rules ./rules
COPY samples ./samples
COPY scripts/init_db.py scripts/seed.py ./scripts/
ENV DATABASE_URL=sqlite:////data/auditor.db
USER auditor
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status != 200)"]
# Create or verify the schema explicitly, then serve (no auto-reload in containers).
CMD ["sh", "-c", "python scripts/init_db.py && exec uvicorn auditor.bootstrap.asgi:create_app --factory --host 0.0.0.0 --port 8000 --no-server-header"]

# --- Dashboard: Streamlit -------------------------------------------------------------------
FROM runtime-base AS dashboard
COPY --from=dashboard-deps /opt/venv /opt/venv
COPY dashboard ./dashboard
COPY .streamlit ./.streamlit
ENV AUDITOR_API_BASE_URL=http://api:8000
USER auditor
EXPOSE 8501
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=2).status != 200)"]
# 0.0.0.0 inside the container only; compose publishes the port on 127.0.0.1.
CMD ["streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true", "--browser.gatherUsageStats=false"]
