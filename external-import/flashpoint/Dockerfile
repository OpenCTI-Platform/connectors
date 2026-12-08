FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY src /opt/opencti-connector-flashpoint
WORKDIR /opt/opencti-connector-flashpoint

# Install Python modules
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxslt-dev libxml2-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxslt-dev libxml2-dev

# Expose and entrypoint
ENTRYPOINT ["python3", "main.py"]
