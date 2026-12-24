FROM python:3.12-alpine

# Copy the worker
COPY requirements.txt /opt/opencti-connector-logrhythm/requirements.txt
COPY src /opt/opencti-connector-logrhythm

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-logrhythm && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Run the connector from its source directory
WORKDIR /opt/opencti-connector-logrhythm
ENTRYPOINT ["python3", "main.py"]
