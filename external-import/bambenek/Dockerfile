FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-bambenek/requirements.txt
COPY src /opt/opencti-connector-bambenek
WORKDIR /opt/opencti-connector-bambenek

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev && \
    rm -rf /var/cache/apk/*

# Expose and entrypoint
ENTRYPOINT ["python3", "main.py"]
