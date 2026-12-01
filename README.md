# Integration Framework

HTTP and SFTP connectors with auth, retries and call logging, configured in the **Connectors** app (admins only).

## Usage

- **HTTP**: `connector.request(method, endpoint, **kw)` returns a `requests.Response`.
- **SFTP**: `connector.sftp()` returns an `SftpConnection` (`put`, `get`, `list_dir`, `rename`, ...); wrap several
  operations in `with connection.session():` to share one SSH connection.
- **Business steps**: `env["integration.connector.log"].log(connector, log_type="process", state=..., result=...)`.

Every `request()` and SFTP operation is logged on its own cursor: don't log them again. Connectors are admin-only: call
them through `sudo()`.

## Adding a provider

Extend `provider` with `selection_add` and override the hooks you need on `integration.connector`:

- `_fetch_auth_token`: refresh an expired `http_auth_token`
- `_prepare_request`: adjust the `requests` arguments (auth, signing, headers)
- `_get_response_error`: reject an unusable answer with a non-error status
- `_redact_log_payload`, `_redact_log_response`: strip secrets or personal data from logs
- `_log_max_length`: log truncation length (`None` keeps everything)
- `_provider_test_connection`: **Test Connection** check

```python
class IntegrationConnector(models.Model):
    _inherit = "integration.connector"

    provider = fields.Selection(selection_add=[("acme", "ACME")], ondelete={"acme": "set default"})

    def _get_response_error(self, response):
        if self.provider == "acme" and "json" not in response.headers.get("Content-Type", ""):
            return self.env._("ACME answered with something other than JSON.")
        return super()._get_response_error(response)
```

## Testing

Patch `utils.http.HttpTransport.send` to return a `tests.common.FakeResponse`, and inherit `tests.common.ConnectorCase`
so logs and token refresh stay on the test cursor.
