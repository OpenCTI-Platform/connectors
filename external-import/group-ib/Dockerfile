FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# DEPRECATED: see DEPRECATION.md
LABEL org.opencontainers.image.description="[DEPRECATED] Group-IB connector, use group-ib-ti"

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

# Copy the connector
COPY requirements.txt /opt/connector/requirements.txt
COPY src /opt/connector/src
WORKDIR /opt/connector/src

RUN pip3 install --no-cache-dir -r /opt/connector/requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev
RUN rm -rf /var/cache/apk/*

# Support arbitrary user id
RUN chown -R :root /opt/connector && chmod -R g+rwX /opt/connector

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
