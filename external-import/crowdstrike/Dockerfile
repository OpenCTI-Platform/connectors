FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-crowdstrike/requirements.txt
COPY src /opt/opencti-connector-crowdstrike

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxslt-dev libxml2-dev && \
    cd /opt/opencti-connector-crowdstrike && \
    pip install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxslt-dev libxml2-dev && \
    rm -rf /var/cache/apk/*

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
