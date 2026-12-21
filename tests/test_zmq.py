import time

import mock
import pytest

from sgx.sgx_zmq import SgxZmq, SgxZmqUnreachableError

UNREACHABLE_URL = 'https://192.0.2.1:1026'


def test_unanswered_request_times_out():
    with mock.patch.object(SgxZmq, '_SgxZmq__read_cert'):
        client = SgxZmq(UNREACHABLE_URL, timeout=0.5)
    start = time.monotonic()
    with pytest.raises(SgxZmqUnreachableError):
        client.get_server_status()
    assert time.monotonic() - start < 2
    assert client.sockets == {}
