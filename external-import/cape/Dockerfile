FROM python:3.12-alpine

# Copy the connector
COPY src /opt/opencti-cape
WORKDIR /opt/opencti-cape

# Install Python modules
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libxslt-dev libxml2-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libxslt-dev libxml2-dev && \
    rm -rf /var/cache/apk/*

# Expose and entrypoint
ENTRYPOINT ["python", "main.py"]
