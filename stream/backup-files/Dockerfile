FROM python:3.12-alpine
ENV CONNECTOR_TYPE=STREAM

# Copy the worker
COPY requirements.txt /opt/opencti-connector-backup-files/requirements.txt
COPY src /opt/opencti-connector-backup-files

# Install Python modules
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev

RUN cd /opt/opencti-connector-backup-files && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
