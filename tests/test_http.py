import logging

import mock
import pytest
import requests
import urllib3

from sgx import SgxClient
from sgx.http import SgxUnreachableError, send_request

URL = 'http://127.0.0.1:1026'
INVALID_URL = 'http://127.0.0.1:1033'

TEST_MAX_RETRIES = 5
MIN_TIME_DELTA = 15


def test_send_request_failed_sgx_down():
    method = 'POST'
    params = {'data': 'test'}
    with pytest.raises(SgxUnreachableError):
        send_request(INVALID_URL, method, params)


def test_send_request_failed_sgx_up():
    method = 'POST'
    params = {'data': 'test'}

    def post_mock(*args, **kwargs):
        err = requests.exceptions.ConnectionError('Test')
        err.args = (urllib3.exceptions.MaxRetryError(URL, 'test'),)
        raise err

    with mock.patch('requests.post', post_mock):
        with pytest.raises(SgxUnreachableError):
            send_request(URL, method, params)


def test_send_request_logs_redacted_params(caplog):
    response = mock.Mock(**{'json.return_value': {'result': {'status': 0}}})
    with mock.patch('requests.post', return_value=response), caplog.at_level(logging.INFO):
        send_request(URL, 'importBLSKeyShare', {'keyShare': 'a' * 64, 'keyShareName': 'b' * 64})
    assert "'keyShare': '<redacted>'" in caplog.text
    assert 'a' * 50 not in caplog.text
    assert 'b' * 50 + '...' in caplog.text
    assert 'b' * 51 not in caplog.text


def test_client_timeout_reaches_request():
    response = mock.Mock(**{'json.return_value': {'result': {'status': 0}}})
    with mock.patch('requests.post', return_value=response) as post:
        SgxClient(URL, timeout=3).get_server_status()
    assert post.call_args.kwargs['timeout'] == 3
