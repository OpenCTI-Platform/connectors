FROM python:3.12-alpine

# Copy the worker
COPY requirements.txt /opt/opencti-connector-shadowtrackr/requirements.txt
COPY src /opt/opencti-connector-shadowtrackr
WORKDIR /opt/opencti-connector-shadowtrackr

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git && \ 
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git

# Expose and entrypoint
CMD [ "python", "main.py" ]
