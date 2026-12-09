FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_IMPORT_FILE

# Copy the connector
COPY requirements.txt /opt/opencti-connector-import-document/requirements.txt
COPY src /opt/opencti-connector-import-document

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git libffi-dev libxml2-dev libxslt-dev libffi-dev openssl-dev && \
    cd /opt/opencti-connector-import-document && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git libffi-dev libxml2-dev libxslt-dev libffi-dev openssl-dev

RUN chmod -R 0777 /opt/opencti-connector-import-document
WORKDIR /opt/opencti-connector-import-document
CMD ["python3", "main.py"]
