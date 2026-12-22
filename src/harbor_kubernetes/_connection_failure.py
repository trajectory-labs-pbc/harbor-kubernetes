"""Tell a failed Kubernetes connection from an answer of the API server."""

from __future__ import annotations

from urllib3.exceptions import (
    ConnectTimeoutError,
    HTTPError,
    MaxRetryError,
    ProtocolError,
)


def is_connection_failure(error: HTTPError) -> bool:
    """Whether *error* is a connection that broke or never opened.

    urllib3 raises ``ProtocolError`` for a connection that broke after the request was
    sent, and ``MaxRetryError`` around the last cause once its own immediate retries are
    spent. A refused connection is a ``ConnectTimeoutError`` subclass. A TLS or proxy
    error is not one of these: the next attempt would fail the same way.
    """
    cause = error.reason if isinstance(error, MaxRetryError) else error
    return isinstance(cause, (ProtocolError, ConnectTimeoutError))
