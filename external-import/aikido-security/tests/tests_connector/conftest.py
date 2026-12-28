"""Fixtures shared by the client and processor tests."""

import pytest
from aikido_api_mocks import TOKEN_URL


@pytest.fixture
def token_mock(requests_mock):
    """Mock of the OAuth2 token endpoint."""
    return requests_mock.post(
        TOKEN_URL,
        json={"access_token": "test-token", "token_type": "bearer", "expires_in": 3600},
    )
