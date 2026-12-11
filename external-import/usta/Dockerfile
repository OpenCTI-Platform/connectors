FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

RUN apk --no-cache upgrade && \
    apk add --no-cache git build-base libffi-dev openssl-dev

COPY requirements.txt /opt/opencti-connector-usta/requirements.txt
COPY src /opt/opencti-connector-usta

RUN cd /opt/opencti-connector-usta && \
    pip install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev openssl-dev

WORKDIR /opt/opencti-connector-usta

ENTRYPOINT ["python", "main.py"]
