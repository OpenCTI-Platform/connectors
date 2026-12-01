import os
import sys

import pytest
from pydantic import SecretStr

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

ELASTIC_URL = "http://elastic.test:9200"
INDEX_NAME = "logs-ti_custom_opencti.indicator"
DELETE_URL = f"{ELASTIC_URL}/{INDEX_NAME}/_delete_by_query"
DOC_URL = f"{ELASTIC_URL}/{INDEX_NAME}/_doc"


class FakeLogger:
    def info(self, *args, **kwargs):
        pass

    debug = warning = error = info


class FakeHelper:
    connector_logger = FakeLogger()


class FakeOpenCTIConfig:
    url = "http://opencti.test"


class FakeElasticSecurityConfig:
    url = ELASTIC_URL
    api_key = SecretStr("dummy")
    client_cert = None
    client_key = None
    ca_cert = None
    verify_ssl = False
    index_name = INDEX_NAME
    kibana_url = None
    opencti_external_url = "http://opencti.test"
    indicator_expire_time = 90
    batch_size = 100


class FakeConfig:
    opencti = FakeOpenCTIConfig()
    elastic_security = FakeElasticSecurityConfig()


@pytest.fixture
def helper():
    return FakeHelper()


@pytest.fixture
def config():
    return FakeConfig()
