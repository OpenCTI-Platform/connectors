FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-mattermost/requirements.txt
COPY src /opt/opencti-connector-mattermost

# Install Python modules. ``git``, ``build-base`` and ``libffi-dev`` are
# install-time only and are removed after ``pip install`` to keep the
# image slim; the ``libffi`` library Python uses stays. None of the pinned dependencies (``pycti``,
# ``mattermostdriver``, ``stix2``) require ``libxml2`` / ``libxslt``, so
# we do not pull those in either.
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-mattermost && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
