FROM python:3.12-alpine
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy the connector
COPY requirements.txt /opt/opencti-connector-portspoof/requirements.txt
COPY src /opt/opencti-connector-portspoof

# Install system + Python dependencies. ``git`` + ``build-base`` are
# required *at install time* because the repository's image build action rewrites
# the pinned ``pycti==X.Y.Z`` line to ``pycti @ git+https://...``
# for rolling / prerelease builds (see
# ``.github/actions/build-connector-image/action.yml``),
# and pip needs the ``git`` binary on ``PATH`` to install VCS
# dependencies plus a C toolchain for any wheels that have to build
# from source. The build deps are removed in the same layer so the
# final image stays small.
# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

RUN cd /opt/opencti-connector-portspoof && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
