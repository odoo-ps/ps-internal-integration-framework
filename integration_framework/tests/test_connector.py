import base64
from datetime import timedelta
from unittest.mock import patch

import paramiko
from psycopg2 import errors

from odoo import fields
from odoo.exceptions import UserError
from odoo.tests.common import tagged
from odoo.tools import mute_logger

from ..models.integration_connector_log import MAX_LOG_LENGTH
from ..utils.http import HttpTransport
from .common import ConnectorCase, FakeResponse


@tagged("post_install", "-at_install")
class TestConnector(ConnectorCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.connector = cls.env["integration.connector"].create({
            "name": "Test HTTP",
            "provider": "base",
            "protocol": "http",
            "http_base_url": "https://api.example.com/v1/",
            "http_auth_token": "Bearer secret",
        })
        cls.env.flush_all()

    def _logs(self):
        return self.env["integration.connector.log"].search([("connector_id", "=", self.connector.id)])

    def test_prepare_request_builds_url_and_auth(self):
        req = self.connector._prepare_request("GET", "items")
        self.assertEqual(req["url"], "https://api.example.com/v1/items")
        self.assertEqual(req["method"], "GET")
        self.assertEqual(req["headers"]["Authorization"], "Bearer secret")

    def test_prepare_request_custom_header_and_override(self):
        self.connector.http_auth_header_name = "X-API-Key"
        req = self.connector._prepare_request("POST", "/orders", headers={"X-Trace": "1", "X-API-Key": "caller value"})
        self.assertEqual(req["url"], "https://api.example.com/v1/orders")
        self.assertEqual(req["headers"]["X-API-Key"], "Bearer secret")
        self.assertEqual(req["headers"]["X-Trace"], "1")

    def test_inverse_protocol_clears_other_fields(self):
        self.connector.write({"protocol": "sftp", "sftp_host": "sftp.example.com", "sftp_host_key": "SHA256:abc"})
        self.assertFalse(self.connector.http_base_url)
        self.assertFalse(self.connector.http_auth_token)
        self.assertEqual(self.connector.sftp_host, "sftp.example.com")

        self.connector.protocol = "http"
        self.assertFalse(self.connector.sftp_host)
        self.assertFalse(self.connector.sftp_host_key)

    def test_inverse_protocol_keeps_defaulted_fields_usable(self):
        self.connector.write({"protocol": "sftp", "sftp_host": "sftp.example.com", "sftp_port": 2222})
        self.assertEqual(self.connector.http_auth_header_name, "Authorization")

        self.connector.protocol = "http"
        self.assertEqual(self.connector.sftp_port, 2222, "port 0 is not connectable")

    def test_sftp_goes_through_the_private_key_hook(self):
        self.connector.write({
            "protocol": "sftp",
            "sftp_host": "sftp.example.com",
            "sftp_private_key": base64.b64encode(b"whatever the override makes of it").decode(),
        })
        sentinel = object()
        with patch.object(type(self.connector), "_load_private_key", lambda _self, _pem: sentinel):
            self.assertIs(self.connector.sftp().pkey, sentinel)

    def _patch_sftp(self, fingerprint="SHA256:seen"):
        class _Connection:
            host_key_fingerprint = fingerprint

            def realpath(self, remote_path="."):
                return "/"

        return patch.object(type(self.connector), "sftp", lambda _self: _Connection())

    def test_sftp_connection_warns_while_the_host_key_is_unpinned(self):
        self.connector.write({"protocol": "sftp", "sftp_host": "sftp.example.com"})
        with self._patch_sftp():
            params = self.connector.action_test_connection()["params"]
        self.assertEqual(params["type"], "warning")

    def test_sftp_connection_failure_is_presented_as_prose(self):
        self.connector.write({"protocol": "sftp", "sftp_host": "sftp.example.com"})

        class _Connection:
            host_key_fingerprint = None

            def realpath(self, remote_path="."):
                raise paramiko.SSHException("Unable to connect to port 22")

        with (
            patch.object(type(self.connector), "sftp", lambda _self: _Connection()),
            self.assertRaises(UserError) as caught,  # type: ignore[attr-defined]
        ):
            self.connector.action_test_connection()
        self.assertIn("could not reach its target", str(caught.exception))
        self.assertIn("Unable to connect to port 22", str(caught.exception))

    def test_sftp_connection_is_clean_once_the_host_key_is_pinned(self):
        self.connector.write({
            "protocol": "sftp",
            "sftp_host": "sftp.example.com",
            "sftp_host_key": "SHA256:seen",
        })
        with self._patch_sftp():
            params = self.connector.action_test_connection()["params"]
        self.assertEqual(params["type"], "success")
        self.assertNotIn("SHA256", params["message"])

    def test_request_returns_the_response_and_logs(self):
        response = FakeResponse(200, b'{"value": 42}', json_data={"value": 42})
        with patch.object(HttpTransport, "send", return_value=response):
            result = self.connector.request("GET", "items")
        self.assertIs(result, response)
        log = self._logs()
        self.assertEqual(len(log), 1)
        self.assertEqual((log.log_type, log.state), ("sync", "success"))

    def test_request_log_says_which_call_it_was(self):
        """Several endpoints share one connector: a log line must name its own."""
        with patch.object(HttpTransport, "send", return_value=FakeResponse(200)):
            self.connector.request("POST", "orders", json={"id": 7})
        self.assertEqual(self._logs().request, "POST https://api.example.com/v1/orders\n{'json': {'id': 7}}")

    def test_request_refreshes_auth_on_401(self):
        responses = [FakeResponse(401), FakeResponse(200, b'{"ok": 1}', json_data={"ok": 1})]

        def fetch(connector):
            connector.http_auth_token = "Bearer refreshed"  # noqa: S105

        with (
            patch.object(HttpTransport, "send", side_effect=responses) as send,
            patch.object(type(self.connector), "_fetch_auth_token", fetch),
        ):
            result = self.connector.request("GET", "items")
        self.assertEqual(result.json(), {"ok": 1})
        self.assertEqual(send.call_count, 2, "a 401 with a new token must retry once")

    def test_a_refreshed_token_survives_its_own_cursor(self):
        """Under REPEATABLE READ, the token committed on its own cursor is invisible here.

        The fetched value must be carried over. The test shares one cursor, so only that carry-over is checked.
        """

        def fetch(connector):
            connector.http_auth_token = "Bearer refreshed"  # noqa: S105

        with patch.object(type(self.connector), "_fetch_auth_token", fetch):
            self.assertTrue(self.connector._refresh_auth())

        field = self.connector._fields["http_auth_token"]
        self.assertEqual(
            field._get_cache(self.env).get(self.connector.id),
            "Bearer refreshed",
            "the fetched token must outlive the invalidation that follows the grant",
        )

    def test_request_replays_with_a_token_refreshed_concurrently(self):
        """A worker that waited for the lock uses the token another worker committed."""

        def refreshed_meanwhile(connector, _old_token):
            self.env.cr.execute(
                "UPDATE integration_connector SET http_auth_token = %s WHERE id = %s",
                ("Bearer refreshed", connector.id),
            )
            # Mimics the fresh cache of the cursor that reads it in production.
            connector.invalidate_recordset(["http_auth_token"])
            raise errors.SerializationFailure("could not serialize access due to concurrent update")

        with (
            patch.object(HttpTransport, "send", side_effect=[FakeResponse(401), FakeResponse(200)]) as send,
            patch.object(type(self.connector), "_refresh_auth_token_locked", refreshed_meanwhile),
        ):
            self.connector.request("GET", "items")
        self.assertEqual(send.call_args_list[1].kwargs["headers"]["Authorization"], "Bearer refreshed")

    @mute_logger("odoo.addons.integration_framework.models.integration_connector")
    def test_request_gives_up_when_the_auth_lock_times_out(self):
        def locked(_connector, _old_token):
            raise errors.LockNotAvailable("canceling statement due to lock timeout")

        with (
            patch.object(HttpTransport, "send", return_value=FakeResponse(401)) as send,
            patch.object(type(self.connector), "_refresh_auth_token_locked", locked),
            self.assertRaises(UserError),
        ):
            self.connector.request("GET", "items")
        self.assertEqual(send.call_count, 1)

    def test_request_raises_and_logs_on_transport_error(self):
        with patch.object(HttpTransport, "send", side_effect=ConnectionError("unreachable")):
            raised = False
            try:
                self.connector.request("GET", "items")
            except ConnectionError:
                raised = True
        self.assertTrue(raised)
        log = self._logs()
        self.assertEqual(len(log), 1)
        self.assertEqual(log.state, "error")

    def test_request_raises_for_status_by_default(self):
        with patch.object(HttpTransport, "send", return_value=FakeResponse(500, b"boom")):
            raised = False
            try:
                self.connector.request("GET", "items")
            except UserError:
                raised = True
        self.assertTrue(raised)
        self.assertEqual(self._logs().state, "error")

    def test_request_error_shows_only_the_start_of_the_body(self):
        page = b"<html>" + b"x" * 5000 + b"</html>"
        error = None
        with patch.object(HttpTransport, "send", return_value=FakeResponse(502, page)):
            try:
                self.connector.request("GET", "items")
            except UserError as e:
                error = str(e)
        self.assertIn("HTTP 502", error)
        self.assertNotIn("</html>", error)

    def test_request_refuses_a_response_the_provider_cannot_use(self):
        response = FakeResponse(200, b"<html>maintenance</html>")
        # Not assertRaises: its savepoint rollback would drop the log written on this cursor.
        error = None
        with (
            patch.object(HttpTransport, "send", return_value=response),
            patch.object(type(self.connector), "_get_response_error", return_value="not JSON"),
        ):
            try:
                self.connector.request("GET", "items")
            except UserError as e:
                error = e
        self.assertIn("not JSON", str(error))
        log = self._logs()
        self.assertEqual((log.state, log.note), ("error", "not JSON"))

    def test_request_returns_an_unusable_response_when_asked_not_to_raise(self):
        response = FakeResponse(200, b"<html>maintenance</html>")
        with (
            patch.object(HttpTransport, "send", return_value=response),
            patch.object(type(self.connector), "_get_response_error", return_value="not JSON"),
        ):
            result = self.connector.request("GET", "items", raise_for_status=False)
        self.assertIs(result, response)
        self.assertEqual(self._logs().state, "error")

    def test_request_returns_a_failing_response_when_asked_not_to_raise(self):
        response = FakeResponse(500, b"boom")
        with patch.object(HttpTransport, "send", return_value=response):
            result = self.connector.request("GET", "items", raise_for_status=False)
        self.assertIs(result, response)
        self.assertEqual(self._logs().state, "error")

    def test_connection_success(self):
        with patch.object(HttpTransport, "send", return_value=FakeResponse(200)):
            result = self.connector.action_test_connection()
        self.assertEqual(result["params"]["type"], "success")
        self.assertNotIn("sticky", result["params"], "nothing is asked of the user")

    def test_connection_warns_on_an_error_status(self):
        with patch.object(HttpTransport, "send", return_value=FakeResponse(503)):
            params = self.connector.action_test_connection()["params"]
        self.assertEqual(params["type"], "warning")
        self.assertIn("503", params["message"])

    def test_connection_warns_on_a_response_the_provider_cannot_use(self):
        with (
            patch.object(HttpTransport, "send", return_value=FakeResponse(200)),
            patch.object(type(self.connector), "_get_response_error", return_value="not JSON"),
        ):
            params = self.connector.action_test_connection()["params"]
        self.assertEqual(params["type"], "warning")
        self.assertIn("not JSON", params["message"])

    def test_request_does_not_read_a_streamed_body(self):
        with (
            patch.object(HttpTransport, "send", return_value=FakeResponse(200, b"large export")),
            patch("odoo.addons.integration_framework.models.integration_connector.parse_log_body") as parse,
        ):
            self.connector.request("GET", "export", stream=True)
        parse.assert_not_called()
        self.assertEqual(self._logs().response, "<streamed>")

    def test_connection_rejects_bad_auth(self):
        with patch.object(HttpTransport, "send", return_value=FakeResponse(401)), self.assertRaises(UserError):
            self.connector.action_test_connection()

    def test_request_payload_goes_through_the_redaction_hook(self):
        """Credentials sent in a body must have a way out of a log kept for weeks."""
        with (
            patch.object(HttpTransport, "send", return_value=FakeResponse(200)),
            patch.object(type(self.connector), "_redact_log_payload", lambda _self, _payload: {"json": "***"}),
        ):
            self.connector.request("POST", "token", json={"api_key": "s3cret"})
        logged = self._logs().request
        self.assertNotIn("s3cret", logged)
        self.assertIn("***", logged)

    def test_log_is_skipped_with_no_log_context(self):
        self.env["integration.connector.log"].with_context(no_log=True).log(
            self.connector, log_type="sync", state="success", request="x"
        )
        self.assertFalse(self._logs())

    def test_log_body_is_truncated(self):
        self.env["integration.connector.log"].log(
            self.connector, log_type="process", state="success", note="x" * (MAX_LOG_LENGTH + 50)
        )
        note = self._logs().note
        self.assertTrue(note.endswith("chars)"))
        self.assertLess(len(note), MAX_LOG_LENGTH + 50)

    def test_compute_log_count(self):
        self.env["integration.connector.log"].log(self.connector, log_type="sync", state="success")
        self.env["integration.connector.log"].log(self.connector, log_type="process", state="error")
        self.connector.invalidate_recordset(["log_count"])
        self.assertEqual(self.connector.log_count, 2)

    def test_gc_removes_logs_past_retention(self):
        self.connector.log_retention_days = 30
        self.env["integration.connector.log"].log(self.connector, log_type="sync", state="success", note="stale")
        self.env["integration.connector.log"].log(self.connector, log_type="sync", state="success", note="fresh")
        stale, fresh = self._logs()[1], self._logs()[0]
        old_date = fields.Datetime.now() - timedelta(days=60)
        self.env.cr.execute("UPDATE integration_connector_log SET create_date = %s WHERE id = %s", (old_date, stale.id))
        stale.invalidate_recordset(["create_date"])

        self.env["integration.connector.log"]._gc_connector_logs()
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())

    def test_gc_removes_logs_of_archived_connectors(self):
        self.env["integration.connector.log"].log(self.connector, log_type="sync", state="success")
        stale = self._logs()
        old_date = fields.Datetime.now() - timedelta(days=60)
        self.env.cr.execute("UPDATE integration_connector_log SET create_date = %s WHERE id = %s", (old_date, stale.id))
        stale.invalidate_recordset(["create_date"])
        self.connector.action_archive()

        self.env["integration.connector.log"]._gc_connector_logs()
        self.assertFalse(stale.exists())
