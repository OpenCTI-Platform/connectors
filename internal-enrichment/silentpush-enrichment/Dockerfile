FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-silentpush-enrichment/requirements.txt
COPY src /opt/opencti-connector-silentpush-enrichment
WORKDIR /opt/opencti-connector-silentpush-enrichment

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-silentpush-enrichment && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

CMD ["python", "main.py"]
