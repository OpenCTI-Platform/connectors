FROM python:3.12-alpine

# Copy the connector
COPY requirements.txt /opt/opencti-harfanglab-intel/requirements.txt
COPY src /opt/opencti-harfanglab-intel
WORKDIR /opt/opencti-harfanglab-intel

# Install Python modules
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN pip3 install "setuptools~=78.1.0" && pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev
# explicit setuptools version due to https://github.com/OpenCTI-Platform/connectors/issues/3742

# Expose and entrypoint
ENTRYPOINT ["python3", "main.py"]
