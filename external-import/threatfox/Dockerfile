FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-threatfox/requirements.txt
COPY src /opt/opencti-connector-threatfox/src
WORKDIR /opt/opencti-connector-threatfox

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-threatfox && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

CMD ["python", "-m", "src"]