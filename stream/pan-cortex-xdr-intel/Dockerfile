FROM python:3.12-alpine
ENV CONNECTOR_TYPE=STREAM
# Copy the connector
COPY requirements.txt /opt/opencti-connector-pan-cortex-xdr-intel/requirements.txt
COPY src /opt/opencti-connector-pan-cortex-xdr-intel
WORKDIR /opt/opencti-connector-pan-cortex-xdr-intel

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-pan-cortex-xdr-intel && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

ENTRYPOINT ["python3", "main.py"]
