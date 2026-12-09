FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-assetnote-import/requirements.txt
COPY src /opt/opencti-connector-assetnote-import

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-assetnote-import && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

WORKDIR /opt/opencti-connector-assetnote-import
CMD ["python3", "main.py"]
