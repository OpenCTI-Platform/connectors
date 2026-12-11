FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-sekoia-intel/requirements.txt
COPY src /opt/opencti-sekoia-intel

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-sekoia-intel && \
    pip3 install "setuptools~=78.1.0" && pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev
# explicit setuptools version due to https://github.com/OpenCTI-Platform/connectors/issues/3742

# Expose and entrypoint
WORKDIR /opt/opencti-sekoia-intel
ENTRYPOINT ["python", "main.py"]
