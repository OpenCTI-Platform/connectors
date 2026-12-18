FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

# Copy the worker
COPY requirements.txt /opt/opencti-connector-shodan/requirements.txt
COPY src /opt/opencti-connector-shodan

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-shodan && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
WORKDIR /opt/opencti-connector-shodan
ENTRYPOINT ["python3", "main.py"]
