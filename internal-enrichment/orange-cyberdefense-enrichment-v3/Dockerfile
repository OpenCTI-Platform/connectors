FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-orange-cyberdefense-enrichment-v3/requirements.txt
COPY src /opt/opencti-connector-orange-cyberdefense-enrichment-v3

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-orange-cyberdefense-enrichment-v3 && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
