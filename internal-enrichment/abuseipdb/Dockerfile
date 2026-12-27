FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-abuseipdb/requirements.txt
COPY src /opt/opencti-connector-abuseipdb/src
WORKDIR /opt/opencti-connector-abuseipdb

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-abuseipdb && \
    pip3 install --no-cache-dir -r /opt/opencti-connector-abuseipdb/requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev && \
    rm -rf /var/cache/apk/*

CMD ["python", "-m", "src"]
