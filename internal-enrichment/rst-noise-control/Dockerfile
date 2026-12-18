FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-noisecontrol/requirements.txt
COPY src /opt/opencti-connector-noisecontrol

# Install dependencies
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base && \
    cd /opt/opencti-connector-noisecontrol && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
