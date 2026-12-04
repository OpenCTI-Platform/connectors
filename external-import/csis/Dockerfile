ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-alpine AS base

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# hadolint ignore=DL3003
RUN apk update && apk upgrade && \
    apk --no-cache add git build-base libmagic libffi-dev libxml2-dev libxslt-dev

COPY src /opt/opencti-connector-csis
WORKDIR /opt/opencti-connector-csis

RUN pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base

# Row fingerprints for changes-only runs (CSIS_CACHE_DIR); writable by any UID
RUN mkdir -p /var/lib/opencti-connector-csis && \
    chmod 1777 /var/lib/opencti-connector-csis

# No root at runtime
RUN adduser -D -H -u 10001 connector
USER connector

ENTRYPOINT ["python", "main.py"]
