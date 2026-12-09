FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

# Copy the worker
COPY requirements.txt /opt/opencti-connector-cape-sandbox/requirements.txt
COPY src /opt/opencti-connector-cape-sandbox

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libmagic libffi-dev && \
    cd /opt/opencti-connector-cape-sandbox && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
