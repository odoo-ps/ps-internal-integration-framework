import logging

from psycopg2 import errors

from odoo import api, fields, models
from odoo.exceptions import UserError
from odoo.tools import SQL

from ..utils.http import HttpTransport, parse_log_body
from ..utils.sftp import SftpConnection, load_private_key
from .integration_connector_log import MAX_LOG_LENGTH


_logger = logging.getLogger(__name__)

ERROR_BODY_LENGTH = 500

# Bounds the wait when the caller's own transaction holds the connector row.
AUTH_LOCK_TIMEOUT = "30s"


class Connector(models.Model):
    _name = "integration.connector"
    _description = "Integration Connector"
    _inherit = ["mail.thread"]

    name = fields.Char(required=True)
    active = fields.Boolean(default=True, tracking=True)
    log_retention_days = fields.Integer("Log Retention (days)", default=30)
    log_ids = fields.One2many("integration.connector.log", "connector_id")
    log_count = fields.Integer(compute="_compute_log_count")
    provider = fields.Selection([("base", "Generic")], required=True, default="base", tracking=True)
    protocol = fields.Selection(
        [("http", "HTTP"), ("sftp", "SFTP")],
        required=True,
        inverse="_inverse_protocol",
        tracking=True,
    )

    retry_max = fields.Integer(default=3)
    retry_backoff_factor = fields.Float(default=1.0, help="Base delay in seconds, doubled at each retry")

    http_base_url = fields.Char("Base URL", tracking=True)
    http_auth_token = fields.Char(
        "Auth Token",
        copy=False,
        help="Full header value, e.g. 'Bearer abc123'",
    )
    http_auth_header_name = fields.Char("Auth Header Name", default="Authorization", tracking=True)

    sftp_host = fields.Char("Host", tracking=True)
    sftp_port = fields.Integer("Port", default=22, tracking=True)
    sftp_username = fields.Char("Username", tracking=True)
    sftp_password = fields.Char("Password", copy=False)
    sftp_private_key = fields.Binary("Private Key (PEM)", copy=False)
    sftp_host_key = fields.Char("Host Key", tracking=True)

    @api.depends("log_ids")
    def _compute_log_count(self):
        counts = dict(
            self.env["integration.connector.log"]._read_group(
                [("connector_id", "in", self.ids)], ["connector_id"], ["__count"]
            )
        )
        for connector in self:
            connector.log_count = counts.get(connector, 0)

    def _inverse_protocol(self):
        for connector in self:
            if connector.protocol == "http":
                connector.sftp_host = False
                connector.sftp_username = False
                connector.sftp_password = False
                connector.sftp_private_key = False
                connector.sftp_host_key = False
            elif connector.protocol == "sftp":
                connector.http_base_url = False
                connector.http_auth_token = False

    def action_view_logs(self):
        return {
            "type": "ir.actions.act_window",
            "name": self.env._("Connector Logs"),
            "res_model": "integration.connector.log",
            "view_mode": "list,form",
            "domain": [("connector_id", "in", self.ids)],
        }

    def action_test_connection(self):
        self.ensure_one()
        try:
            warning = self.with_context(no_log=False)._provider_test_connection()
        except UserError:
            raise
        except Exception as err:
            raise UserError(
                self.env._("Connector %(name)s could not reach its target: %(error)s", name=self.name, error=err)
            ) from err
        message = self.env._("Connector %s reached its target.", self.name)
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "type": "warning" if warning else "success",
                "title": self.env._("Connection successful"),
                "message": f"{message}\n{warning}" if warning else message,
            },
        }

    @api.private
    def request(self, method, endpoint, *, raise_for_status=True, auth_retry=True, **kw):
        """Send an HTTP request to `endpoint`, relative to `http_base_url`.

        Extra keyword arguments go to `requests` unchanged. `headers` is merged with the
        auth header, which wins. `timeout` defaults to `utils.http.DEFAULT_TIMEOUT`, per attempt.

        The log stores the method, the URL as built by `_prepare_request` (keep credentials
        out of it) and `params`/`data`/`json` after `_redact_log_payload`. A `stream` body is not logged.

        Only `base.group_system` reads connectors: other users need `sudo()`.

        :param str method: HTTP verb.
        :param str endpoint: path appended to `http_base_url`.
        :param bool raise_for_status: raise a `UserError` on an error response.
        :param bool auth_retry: on a 401, call `_refresh_auth` and replay once.
        :rtype: requests.Response
        """
        self.ensure_one()
        payload = {key: kw[key] for key in ("params", "data", "json") if key in kw}
        payload = self._redact_log_payload(payload) or None
        max_length = self._log_max_length()
        transport = self._get_http_transport()

        # Logged as is if _prepare_request fails.
        url = endpoint

        def attempt():
            nonlocal url
            req = self._prepare_request(method, endpoint, **kw)
            url = req["url"]
            return req, transport.send(**req)

        def log_request():
            return f"{method} {url}" if payload is None else f"{method} {url}\n{payload}"

        try:
            req, response = attempt()
            if auth_retry and response.status_code == 401 and self._refresh_auth():
                req, response = attempt()
        except (UserError, ConnectionError) as e:
            self.env["integration.connector.log"].log(
                self,
                log_type="sync",
                state="error",
                max_length=max_length,
                request=log_request(),
                response=str(e),
            )
            raise

        error = self._get_response_error(response)
        # Reading a streamed body would load all of it into memory.
        body = "<streamed>" if kw.get("stream") else parse_log_body(response, limit=max_length)
        self.env["integration.connector.log"].log(
            self,
            log_type="sync",
            state="success" if response.ok and not error else "error",
            max_length=max_length,
            request=log_request(),
            response=self._redact_log_response(body),
            note=error or False,
        )
        if error and raise_for_status:
            raise UserError(error)

        return self._handle_response(response, url=req["url"], raise_for_status=raise_for_status)

    @api.private
    def sftp(self):
        """Return an `SftpConnection` for this connector.

        Authenticates with `sftp_private_key` if set, else `sftp_password`. Opens no socket:
        each operation connects on its own, or shares one connection inside `session()`.

        Only `base.group_system` reads connectors: other users need `sudo()`.
        """
        self.ensure_one()
        pkey = None
        password = None
        if self.sftp_private_key:
            pkey = self._load_private_key(self.sftp_private_key)
        else:
            password = self.sftp_password or None
        return SftpConnection(
            self,
            host=self.sftp_host,
            port=self.sftp_port,
            username=self.sftp_username or "",
            password=password,
            pkey=pkey,
            host_key=self.sftp_host_key,
            retry_max=self.retry_max,
            retry_backoff_factor=self.retry_backoff_factor,
        )

    def _load_private_key(self, pem_data):
        """Parse a PEM private key of any type paramiko supports. Override to restrict the types."""
        self.ensure_one()
        return load_private_key(pem_data)

    def _provider_test_connection(self):
        """Reach the target; return a warning, or None."""
        if self.protocol == "http":
            response = self.request("HEAD", "/", raise_for_status=False)
            if response.status_code in (401, 403):
                raise UserError(
                    self.env._(
                        "Connector %(name)s: authentication rejected (HTTP %(code)s).",
                        name=self.name,
                        code=response.status_code,
                    )
                )
            if not response.ok:
                return self.env._("Target answered HTTP %s.", response.status_code)
            return self._get_response_error(response)
        if self.protocol == "sftp":
            connection = self.sftp()
            connection.realpath()
            if not self.sftp_host_key and connection.host_key_fingerprint:
                self.message_post(
                    body=self.env._(
                        "Host key of %(host)s is unverified. Once the server's owner confirms "
                        "%(fingerprint)s, set it as Host Key.",
                        host=self.sftp_host,
                        fingerprint=connection.host_key_fingerprint,
                    )
                )
                return self.env._("Host key unverified: fingerprint posted in the chatter.")
            return None
        raise NotImplementedError(f"No connection test for protocol {self.protocol!r}")

    def _get_http_transport(self):
        self.ensure_one()
        return HttpTransport(retry_max=self.retry_max, retry_backoff_factor=self.retry_backoff_factor)

    def _prepare_request(self, method, endpoint, *, headers=None, **kw):
        """Return the `requests` kwargs of one call, auth header included.

        Override to sign requests or add provider parameters.
        """
        self.ensure_one()
        req_headers = dict(headers or {})
        token = self.http_auth_token
        if token:
            # Set last: the connector's credentials win over `headers`.
            req_headers[self.http_auth_header_name or "Authorization"] = token
        url = f"{(self.http_base_url or '').rstrip('/')}/{endpoint.lstrip('/')}"
        return {"method": method, "url": url, "headers": req_headers, **kw}

    def _redact_log_payload(self, payload):
        """Return the request payload (`params`/`data`/`json`) as stored on the log.

        Override when a body carries credentials (e.g. a token endpoint): logs are kept
        `log_retention_days` and every `base.group_system` user can read them.
        """
        return payload

    def _log_max_length(self):
        """Return how many characters of a request/response to log; None logs all."""
        return MAX_LOG_LENGTH

    def _redact_log_response(self, body):
        """Return the response body as stored on the log.

        Override when a provider returns credentials or personal data (see `_redact_log_payload`).

        :param str body: decoded body, already truncated.
        :rtype: str
        """
        return body

    def _get_response_error(self, response):
        """Return why `response` is unusable, or None.

        A gateway can serve an error page with a 200 or 302: override to detect it. The
        reason marks the log as an error and raises a `UserError` unless `raise_for_status=False`.

        :rtype: str | None
        """
        return

    def _handle_response(self, response, *, url, raise_for_status=True):
        if raise_for_status and not response.ok:
            # Error pages can be long HTML; the log keeps more of it.
            body = response.text
            if len(body) > ERROR_BODY_LENGTH:
                body = f"{body[:ERROR_BODY_LENGTH]}..."
            raise UserError(
                self.env._(
                    "Request to %(url)s failed (HTTP %(code)s).\n%(msg)s",
                    url=url,
                    code=response.status_code,
                    msg=body,
                )
            )
        return response

    def _refresh_auth(self):
        self.ensure_one()
        old_token = self.http_auth_token
        try:
            new_token = self._refresh_auth_token_locked(old_token)
        except errors.SerializationFailure:
            # Another worker refreshed the token while this one waited for the lock.
            new_token = self._read_committed_auth_token()
        except errors.LockNotAvailable:
            _logger.warning("Connector %s: timed out waiting to refresh its auth token", self.id)
            return False
        self.invalidate_recordset(["http_auth_token"])
        if not new_token or new_token == old_token:
            return False
        # This REPEATABLE READ snapshot predates the token's commit on the other cursor:
        # re-reading it would yield the expired one, so seed the cache.
        self.env.cache.set(self, self._fields["http_auth_token"], new_token)
        return True

    def _refresh_auth_token_locked(self, old_token):
        with self.pool.cursor() as cr:
            cr.execute(SQL("SET LOCAL lock_timeout = %s", AUTH_LOCK_TIMEOUT))
            cr.execute(
                SQL("SELECT 1 FROM %s WHERE id = %s FOR NO KEY UPDATE", SQL.identifier(self._table), self.id),
                log_exceptions=False,
            )
            connector = self.with_env(self.env(cr=cr))
            if not connector.http_auth_token or connector.http_auth_token == old_token:
                connector._fetch_auth_token()
            return connector.http_auth_token

    def _read_committed_auth_token(self):
        with self.pool.cursor() as cr:
            return self.with_env(self.env(cr=cr)).http_auth_token

    def _fetch_auth_token(self):
        """Fetch a fresh `http_auth_token` and write it on the connector.

        Runs on its own cursor under a row lock, so concurrent 401s refresh once.
        The default does nothing: the 401 reaches the caller.
        """
        self.ensure_one()
