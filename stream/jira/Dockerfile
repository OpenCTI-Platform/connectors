FROM python:3.12-alpine
ENV CONNECTOR_TYPE=STREAM

# Copy the connector
COPY requirements.txt /opt/opencti-connector-jira/requirements.txt
COPY src /opt/opencti-connector-jira

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    cd /opt/opencti-connector-jira && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

WORKDIR /opt/opencti-connector-jira

# Start the connector
CMD ["python3", "main.py"]
