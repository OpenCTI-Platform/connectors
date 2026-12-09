FROM python:3.12-alpine
ENV CONNECTOR_TYPE=STREAM

# Copy the connector
COPY requirements.txt /opt/opencti-connector-fortisiem/requirements.txt
COPY src /opt/opencti-connector-fortisiem
WORKDIR /opt/opencti-connector-fortisiem

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Entrypoint
ENTRYPOINT ["python3", "main.py"]
