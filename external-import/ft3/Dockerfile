FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the worker
COPY requirements.txt /opt/opencti-connector-ft3/requirements.txt
COPY src /opt/opencti-connector-ft3/src

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    cd /opt/opencti-connector-ft3 && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
WORKDIR /opt/opencti-connector-ft3
CMD ["python3", "-m", "src"]
