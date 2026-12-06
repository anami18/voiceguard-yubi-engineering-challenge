# syntax=docker/dockerfile:1
FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# dependencies first (cached layer); every package is pinned in requirements.txt
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN useradd --create-home --uid 10001 voiceguard && mkdir -p /app/data && chown -R voiceguard /app
USER voiceguard

EXPOSE 8000 8501
VOLUME ["/app/data"]
HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=5 \
  CMD python -c "import httpx,sys; sys.exit(0 if httpx.get('http://127.0.0.1:8000/ready', timeout=2).status_code==200 else 1)"

CMD ["bash", "scripts/start.sh"]
