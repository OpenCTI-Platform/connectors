FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-malcore/requirements.txt
COPY src /opt/opencti-malcore

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev && \
    cd /opt/opencti-malcore && \
    pip install --upgrade pip && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
WORKDIR /opt/opencti-malcore
CMD ["python3", "main.py"]
