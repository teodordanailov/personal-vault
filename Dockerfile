FROM python:3.12-slim

ARG APP_VERSION=v0.1.0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PORT=8000 \
    APP_VERSION="${APP_VERSION}"

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

ARG VAULT_UID=1000
ARG VAULT_GID=1000

RUN groupadd --gid "${VAULT_GID}" vault \
    && useradd --no-log-init --uid "${VAULT_UID}" --gid "${VAULT_GID}" --home-dir /data --no-create-home vault \
    && mkdir -p /data \
    && chown -R "${VAULT_UID}:${VAULT_GID}" /data

COPY app ./app
COPY static ./static

USER vault

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
