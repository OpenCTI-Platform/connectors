FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-email-intel-microsoft/requirements.txt
COPY src/base_connector/requirements.txt /opt/opencti-connector-email-intel-microsoft/src/base_connector/requirements.txt
COPY src /opt/opencti-connector-email-intel-microsoft

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-email-intel-microsoft && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
