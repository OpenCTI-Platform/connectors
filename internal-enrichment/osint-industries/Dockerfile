FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

# Copy the connector
COPY requirements.txt /opt/connector/requirements.txt
COPY src /opt/connector/src

WORKDIR /opt/connector

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/connector && \
    pip3 install --no-cache-dir -r /opt/connector/requirements.txt && \
    apk del git build-base libffi-dev

CMD ["python", "-m", "src"]
