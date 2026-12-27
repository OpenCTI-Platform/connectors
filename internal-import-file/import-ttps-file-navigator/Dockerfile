FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_IMPORT_FILE

# Copy the connector
COPY requirements.txt /opt/opencti-connector-import-ttps-file-navigator/requirements.txt
COPY src /opt/opencti-connector-import-ttps-file-navigator

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev gfortran musl-dev g++ openblas-dev && \
    cd /opt/opencti-connector-import-ttps-file-navigator && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base gfortran musl-dev g++ openblas-dev libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh && chmod -R 0777 /opt/opencti-connector-import-ttps-file-navigator
WORKDIR /opt/opencti-connector-import-ttps-file-navigator
ENV HOME=/opt/opencti-connector-import-ttps-file-navigator
ENTRYPOINT ["/entrypoint.sh"]
