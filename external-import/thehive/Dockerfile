FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
WORKDIR /opt/opencti-connector-thehive
COPY requirements.txt /opt/opencti-connector-thehive/requirements.txt
COPY src /opt/opencti-connector-thehive

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

ENTRYPOINT ["python", "main.py"]
