FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-cisco-sma/requirements.txt
COPY src /opt/opencti-connector-cisco-sma

# Install Python modules
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libxslt-dev libxml2-dev && \
    cd /opt/opencti-connector-cisco-sma && \
    pip install --no-cache-dir -r requirements.txt && \
    apk del git build-base libxslt-dev libxml2-dev && \
    rm -rf /var/cache/apk/*

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]