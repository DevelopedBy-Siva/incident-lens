FROM python:3.11-slim

ARG INCIDENTLENS_GIT_SHA=unknown
ARG INCIDENTLENS_GIT_DIRTY=

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INCIDENTLENS_GIT_SHA=${INCIDENTLENS_GIT_SHA} \
    INCIDENTLENS_GIT_DIRTY=${INCIDENTLENS_GIT_DIRTY}

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
# Include synthetic scenario telemetry fixtures; exclude evaluation reference answers.
COPY fixtures/scenarios/ ./fixtures/scenarios/

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=5)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
