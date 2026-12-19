"""Synthetic protocol runner; only real Linux worker tests attest wall deadlines."""

import threading
from unittest.mock import patch

import httpx

from shadai.utils.bounded_http import BoundedHTTPError, decode_result, encode_result
from shadai.utils.bounded_http_worker import _dispatch

_LOCK = threading.RLock()


class SyntheticHTTPRunner:
    poisoned = False

    def __init__(self, handler):
        self.handler = handler
        self.closed = False

    def request(self, operation, control, *, body=b"", deadline=None, stop=None):
        if self.closed or stop is not None and stop.is_set():
            raise BoundedHTTPError("http_request_cancelled")
        def handler(request):
            response = self.handler(request)
            if response.is_stream_consumed:
                # Response(json=...) eagerly reads test ByteStreams. Recreate an
                # actual unread wire stream; production never uses this helper.
                raw = b"".join(response.stream)
                return httpx.Response(response.status_code, headers=response.headers, stream=httpx.ByteStream(raw))
            return response
        def client(context):
            return httpx.Client(transport=httpx.MockTransport(handler), trust_env=False)
        with _LOCK, patch("shadai.utils.bounded_http_worker._http_client", client):
            result, frames = _dispatch({"op": operation, **control}, body)
            return decode_result(b"".join(encode_result(result, frames)), operation)

    def cancel_active(self):
        pass

    def close(self):
        self.closed = True
