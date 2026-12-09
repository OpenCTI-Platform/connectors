FROM python:3.12-alpine
ENV CONNECTOR_TYPE=STREAM

# Copy the connector
COPY requirements.txt /opt/opencti-connector-redpanda/requirements.txt
COPY src /opt/opencti-connector-redpanda
WORKDIR /opt/opencti-connector-redpanda

# Install Python modules
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

ENTRYPOINT ["python3", "main.py"]
