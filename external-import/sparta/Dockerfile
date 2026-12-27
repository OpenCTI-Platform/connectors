FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-sparta/requirements.txt
COPY src /opt/opencti-connector-sparta
WORKDIR /opt/opencti-connector-sparta

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-sparta && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev && \
    rm -rf /var/cache/apk/*

CMD [ "python", "main.py" ]