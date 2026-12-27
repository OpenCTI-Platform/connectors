FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-silobreaker/requirements.txt
COPY src /opt/opencti-connector-silobreaker

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxslt-dev libxml2-dev && \
    cd /opt/opencti-connector-silobreaker && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxslt-dev libxml2-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
