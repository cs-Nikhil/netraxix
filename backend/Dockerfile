FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_ENV=production \
    PORT=8000

WORKDIR /app

# Create non-root runtime user
RUN groupadd --system netraxis && useradd --system --gid netraxis --create-home netraxis

COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy only runtime backend code and trained model artifact (no .env, raw data, or frontend)
COPY preprocessing.py ./
COPY src/ ./src/

RUN chown -R netraxis:netraxis /app
USER netraxis

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os, urllib.request; port = os.getenv('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=4)"

# Single worker by default so the in-memory login rate limiter remains consistent.
CMD ["sh", "-c", "exec uvicorn src.api:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*' --workers 1"]
