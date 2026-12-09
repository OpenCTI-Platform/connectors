FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-cve/requirements.txt
COPY src /opt/opencti-connector-cve/src
WORKDIR /opt/opencti-connector-cve

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev

RUN cd /opt/opencti-connector-cve && \
    pip3 install --no-cache-dir -r /opt/opencti-connector-cve/requirements.txt && \
    apk del git build-base libffi-dev && \
    rm -rf /var/cache/apk/*

CMD ["python", "-m", "src"]
