FROM python:3.12-alpine

# Copy the connector
COPY src /opt/opencti-crowdsec-import
WORKDIR /opt/opencti-crowdsec-import

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
CMD ["python3", "main.py"]
