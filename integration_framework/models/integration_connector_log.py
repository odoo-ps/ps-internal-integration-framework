from datetime import timedelta

from odoo import api, fields, models


MAX_LOG_LENGTH = 4096

# Own copy: Odoo moved its constant between versions.
GC_UNLINK_LIMIT = 100_000


class ConnectorLog(models.Model):
    _name = "integration.connector.log"
    _description = "Connector Call Log"
    _order = "create_date desc, id desc"

    create_date = fields.Datetime(index=True)  # OVERRIDE
    connector_id = fields.Many2one("integration.connector", required=True, ondelete="cascade", index=True)
    log_type = fields.Selection(
        [("sync", "Synchronization"), ("process", "Processing")],
        required=True,
        index=True,
    )
    state = fields.Selection([("success", "Success"), ("error", "Error")], index=True)
    note = fields.Text()

    request = fields.Text()
    response = fields.Text()

    result = fields.Text()

    @api.private
    @api.model
    def log(self, connector, *, log_type, state, max_length=MAX_LOG_LENGTH, **vals):
        """Log a call of `connector`; `max_length=None` disables truncation."""
        if self.env.context.get("no_log"):
            return
        for key in ("request", "response", "result", "note"):
            val = vals.get(key)
            if max_length and isinstance(val, str) and len(val) > max_length:
                vals[key] = f"{val[:max_length]}... (+{len(val) - max_length} chars)"
        # Own cursor: the log survives a rollback of the caller's.
        with self.pool.cursor() as cr:
            self.with_env(self.env(cr=cr)).sudo().create({
                "connector_id": connector.id,
                "log_type": log_type,
                "state": state,
                **vals,
            })

    @api.autovacuum
    def _gc_connector_logs(self):
        connectors = (
            self.env["integration.connector"].with_context(active_test=False).search([("log_retention_days", ">", 0)])
        )
        logs = self.sudo().browse()
        for connector in connectors:
            logs |= self.sudo().search(
                [
                    ("connector_id", "=", connector.id),
                    ("create_date", "<", fields.Datetime.now() - timedelta(days=connector.log_retention_days)),
                ],
                limit=GC_UNLINK_LIMIT - len(logs),
            )
            if len(logs) == GC_UNLINK_LIMIT:
                break
        logs.unlink()
        return len(logs), len(logs) == GC_UNLINK_LIMIT  # done, remaining
