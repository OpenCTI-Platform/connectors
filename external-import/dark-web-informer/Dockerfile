FROM python:3.12-alpine

ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

COPY requirements.txt /opt/opencti-connector-dark-web-informer/requirements.txt
COPY src /opt/opencti-connector-dark-web-informer

RUN apk --no-cache upgrade && \
    apk --no-cache add git build-base libffi-dev && \
    cd /opt/opencti-connector-dark-web-informer && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del git build-base libffi-dev

WORKDIR /opt/opencti-connector-dark-web-informer

CMD ["python3", "main.py"]
