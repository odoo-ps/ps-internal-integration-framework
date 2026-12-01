from contextlib import contextmanager
from unittest.mock import patch

from odoo.tests.common import TransactionCase


class ConnectorCase(TransactionCase):
    """Keep the connector's own cursors (logs, token refresh) on the test transaction."""

    def setUp(self):
        super().setUp()

        @contextmanager
        def test_cursor(*args, **kwargs):
            yield self.env.cr

        patcher = patch.object(self.env.registry, "cursor", test_cursor)
        patcher.start()
        self.addCleanup(patcher.stop)


class FakeResponse:
    def __init__(self, status_code=200, content=b"", encoding: str | None = "utf-8", json_data=None, headers=None):
        self.status_code = status_code
        self.content = content
        self.encoding = encoding
        self._json = json_data
        self.headers = headers or {}

    @property
    def text(self):
        return self.content.decode(self.encoding or "utf-8", "replace") if self.content else ""

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        return self._json


class FakeLogModel:
    def log(self, *args, **kwargs):
        pass


class FakeConnector:
    id = -1
    env = {"integration.connector.log": FakeLogModel()}

    def _log_max_length(self):
        return 4096
