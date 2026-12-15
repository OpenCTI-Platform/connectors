ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-alpine AS base

# Prevents Python from writing pyc files.
ENV PYTHONDONTWRITEBYTECODE=1

# Keeps Python from buffering stdout and stderr to avoid situations where
# the application crashes without emitting any logs due to buffering.
ENV PYTHONUNBUFFERED=1

# Install Python modules
# hadolint ignore=DL3003
RUN apk update && apk upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

# Copy the connector (pyproject.toml declares README.md as its readme)
COPY pyproject.toml README.md /opt/opencti-connector-spur-enrichment/
COPY src /opt/opencti-connector-spur-enrichment/src
WORKDIR /opt/opencti-connector-spur-enrichment

# Install the connector, then drop the build inputs and build dependencies
RUN pip3 install --no-cache-dir . && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev && \
    rm -rf src pyproject.toml README.md build

# The connector is found through its `opencti.connector` entry point
ENTRYPOINT ["python", "-m", "connectors_sdk", "spur-enrichment"]
