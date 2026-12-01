import logging


class ConnectorLoggerAdapter(logging.LoggerAdapter):
    """Pass-through logger of the SFTP utilities.

    Extension point: they run outside the ORM, so patch `process` to enrich or mask their messages.
    """

    def process(self, msg, kwargs):
        return msg, kwargs


def get_logger(name):
    return ConnectorLoggerAdapter(logging.getLogger(name), {})
