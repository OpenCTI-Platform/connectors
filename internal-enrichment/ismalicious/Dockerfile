FROM python:3.12-alpine

# Copy the connector source
COPY requirements.txt /opt/opencti-connector-ismalicious/requirements.txt
COPY src /opt/opencti-connector-ismalicious

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-ismalicious && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
WORKDIR /opt/opencti-connector-ismalicious
ENTRYPOINT ["python3", "main.py"]
