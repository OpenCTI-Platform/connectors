FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT

RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev libxml2-dev libxslt-dev

COPY requirements.txt /opt/connector/requirements.txt
COPY src /opt/connector/src
WORKDIR /opt/connector

RUN pip install -r /opt/connector/requirements.txt

RUN apk del git build-base libffi-dev libxml2-dev libxslt-dev

# Expose and entrypoint
CMD ["python", "-m", "src"]