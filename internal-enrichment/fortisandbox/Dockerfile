FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-fortisandbox/requirements.txt
COPY src /opt/opencti-connector-fortisandbox
WORKDIR /opt/opencti-connector-fortisandbox

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

ENTRYPOINT ["python", "main.py"]
