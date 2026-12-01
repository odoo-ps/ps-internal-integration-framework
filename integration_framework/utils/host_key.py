import base64
import hashlib

import paramiko

from .logging import get_logger


_logger = get_logger(__name__)


class HostKeyMismatchError(paramiko.SSHException):
    pass


def host_key_fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def parse_expected_host_key(value):
    value = (value or "").strip()
    if not value:
        return None
    if not value.startswith("SHA256:"):
        raise ValueError("Host Key must be a SHA256 fingerprint as printed by ssh-keygen, e.g. 'SHA256:abc...'.")
    return value.rstrip("=")


class HostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected=None, connector_id=None):
        self.expected = parse_expected_host_key(expected)
        self.connector_id = connector_id
        self.fingerprint = None

    def missing_host_key(self, client, hostname, key):
        self.fingerprint = host_key_fingerprint(key)
        if not self.expected:
            _logger.warning(
                "Connector %s: SFTP host %s has no pinned host key; accepting %s unverified. "
                "Set it as Host Key once the server's owner confirms it.",
                self.connector_id,
                hostname,
                self.fingerprint,
            )
        elif self.expected != self.fingerprint:
            raise HostKeyMismatchError(
                f"SFTP host {hostname} presented an unexpected host key.\n"
                f"Expected: {self.expected}\n"
                f"Received: {self.fingerprint}\n"
                "The key changed or the connection is intercepted."
            )
