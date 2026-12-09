FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_EXPORT_FILE

# Copy the worker
COPY requirements.txt /opt/opencti-connector-export-file-stix/requirements.txt
COPY src /opt/opencti-connector-export-file-stix

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-export-file-stix && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

WORKDIR /opt/opencti-connector-export-file-stix
CMD ["python3", "export-file-stix.py"]
