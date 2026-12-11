FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-threatfeed/requirements.txt
COPY src /opt/opencti-connector-threatfeed

# Install dependencies
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base && \
    cd /opt/opencti-connector-threatfeed && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base

WORKDIR /opt/opencti-connector-threatfeed
CMD ["python3", "main.py"]