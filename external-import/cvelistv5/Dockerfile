FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-connector-cvelistv5/requirements.txt
COPY src /opt/opencti-connector-cvelistv5
WORKDIR /opt/opencti-connector-cvelistv5

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del build-base libffi-dev

# GitPython relies on `uname` being on $PATH (see GitPython issue 1979).
RUN ln -sv "$(which uname)" /usr/bin/uname

COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
