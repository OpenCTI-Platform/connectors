FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-elastic-security-intel/requirements.txt
COPY src /opt/opencti-connector-elastic-security-intel

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    cd /opt/opencti-connector-elastic-security-intel && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
WORKDIR /opt/opencti-connector-elastic-security-intel
ENTRYPOINT ["python", "main.py"]
