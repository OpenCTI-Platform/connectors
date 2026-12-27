FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

WORKDIR /opt/opencti-connector-checkfirst-import-connector

# System deps
# - ca-certificates: HTTPS/TLS trust store for OpenCTI/API calls
# - libffi: common runtime dep for wheels using libffi
RUN apk --no-cache upgrade && \
    apk add --no-cache \
    ca-certificates \
    libffi

COPY requirements.txt /opt/opencti-connector-checkfirst-import-connector/requirements.txt
COPY src /opt/opencti-connector-checkfirst-import-connector

RUN apk add --no-cache --virtual .build-deps \
        build-base \
        git \
        libffi-dev \
    && pip install --no-cache-dir -r requirements.txt \
    && apk del .build-deps

ENV PYTHONUNBUFFERED=1

CMD ["python3", "main.py"]
