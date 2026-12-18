FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-reporthub/requirements.txt
COPY src /opt/opencti-connector-reporthub

# Install dependencies
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base && \
    cd /opt/opencti-connector-reporthub && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base

WORKDIR /opt/opencti-connector-reporthub

CMD ["python3", "main.py"]