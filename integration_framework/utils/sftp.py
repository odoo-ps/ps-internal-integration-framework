import posixpath
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from io import BytesIO, StringIO
from typing import Any

import paramiko

from .host_key import HostKeyMismatchError, HostKeyPolicy
from .logging import get_logger


_logger = get_logger(__name__)

# paramiko's 32 KB reads mean many round trips to a distant server. OpenSSH's sftp-server
# caps reads at 255 KB: a larger one comes back short and costs an extra request.
MAX_REQUEST_SIZE = 255 * 1024

# paramiko's prefetch is unbounded, which most servers penalize.
MAX_CONCURRENT_PREFETCH = 64

CONNECT_TIMEOUT = 30

NON_RETRYABLE_ERRORS = (
    FileNotFoundError,
    PermissionError,
    paramiko.AuthenticationException,
    paramiko.BadHostKeyException,
    HostKeyMismatchError,
)


def _path_exists(sftp, path):
    try:
        sftp.stat(path)
    except FileNotFoundError:
        return False
    return True


def _parse_response(result, limit=4096):
    if result is None:
        return ""
    if isinstance(result, bytes | bytearray):
        return f"<{len(result)} bytes>"
    return str(result)[:limit]


class _SftpClient(paramiko.SFTPClient):
    """SFTP channel whose files use `max_request_size`.

    Set per file: on `SFTPFile` it would affect every paramiko user in the process.
    """

    max_request_size = MAX_REQUEST_SIZE

    def open(self, filename, mode="r", bufsize=-1):
        remote_file = super().open(filename, mode, bufsize)
        remote_file.MAX_REQUEST_SIZE = self.max_request_size
        return remote_file

    # paramiko's `file` alias binds its own `open`, and `put` uses it.
    file = open  # noqa: A003


def load_private_key(pem_data):
    if not pem_data:
        raise ValueError("No private key.")
    pem_text = bytes(pem_data).decode("utf-8")

    failures = []
    for key_cls in paramiko.key_classes:
        try:
            return key_cls.from_private_key(StringIO(pem_text))
        except paramiko.PasswordRequiredException as err:
            # A passphrase stored next to the key protects nothing.
            raise ValueError(
                'Keys with a passphrase are not supported: remove it with `ssh-keygen -p -N "" -f <key file>`.'
            ) from err
        except paramiko.SSHException as err:
            failures.append(f"{key_cls.__name__}: {err}")
    _logger.debug("Private key rejected by every supported type:\n%s", "\n".join(failures))
    raise ValueError("Unsupported or malformed private key.")


@dataclass
class SftpConnection:
    connector: Any
    host: str
    username: str
    port: int = 22
    password: str | None = None
    pkey: Any = None
    host_key: str | None = None
    retry_max: int = 0
    retry_backoff_factor: float = 0.0
    # Lower it for a server that refuses large read requests.
    max_request_size: int = MAX_REQUEST_SIZE
    host_key_policy: HostKeyPolicy = field(init=False, repr=False)
    _session_depth: int = field(default=0, init=False, repr=False)
    _client_and_sftp: tuple | None = field(default=None, init=False, repr=False)

    def __post_init__(self):
        self.host_key_policy = HostKeyPolicy(self.host_key, connector_id=self.connector.id)

    @contextmanager
    def session(self):
        """Run the block's operations on one SSH connection, opened by the first, closed at the end.

        Otherwise each operation connects, authenticates and opens a channel of its own.
        """
        self._session_depth += 1
        try:
            yield self
        finally:
            self._session_depth -= 1
            if not self._session_depth:
                self._close_client()

    @property
    def host_key_fingerprint(self):
        return self.host_key_policy.fingerprint

    def put(self, local_path, remote_path):
        self._run(lambda sftp: sftp.put(local_path, remote_path), f"put {remote_path}")

    def put_bytes(self, content, remote_path):
        self._run(lambda sftp: sftp.putfo(BytesIO(content), remote_path), f"put_bytes {remote_path}")

    def get(self, remote_path, local_path):
        self._run(
            lambda sftp: sftp.get(remote_path, local_path, max_concurrent_prefetch_requests=MAX_CONCURRENT_PREFETCH),
            f"get {remote_path}",
        )

    def get_bytes(self, remote_path, size=None):
        """Download a file into memory. Pass `size` if known (e.g. from `list_dir_attr`) to skip a stat."""

        def _get(sftp):
            with sftp.open(remote_path, "rb") as remote_file:
                expected = remote_file.stat().st_size if size is None else size
                remote_file.prefetch(expected, max_concurrent_requests=MAX_CONCURRENT_PREFETCH)
                data = remote_file.read()
            if len(data) != expected:
                # paramiko silently returns a short read when the connection drops.
                raise EOFError(f"{remote_path}: got {len(data)} of {expected} bytes")
            return data

        return self._run(_get, f"get_bytes {remote_path}")

    def realpath(self, remote_path="."):
        return self._run(lambda sftp: sftp.normalize(remote_path), f"realpath {remote_path}")

    def list_dir(self, remote_dir="."):
        return self._run(lambda sftp: sftp.listdir(remote_dir), f"list_dir {remote_dir}")

    def list_dir_attr(self, remote_dir="."):
        return self._run(lambda sftp: sftp.listdir_attr(remote_dir), f"list_dir_attr {remote_dir}")

    def exists(self, remote_path):
        return self._run(lambda sftp: _path_exists(sftp, remote_path), f"exists {remote_path}")

    def remove(self, remote_path):
        self._run(
            lambda sftp: sftp.remove(remote_path),
            f"remove {remote_path}",
            done_on_retry=lambda sftp: not _path_exists(sftp, remote_path),
        )

    def rename(self, old_path, new_path):
        def _rename(sftp):
            # paramiko cannot tell a missing posix-rename extension from a failed rename.
            # A real filesystem error fails again, with the errno _run needs.
            try:
                sftp.posix_rename(old_path, new_path)
            except OSError as err:
                _logger.debug(
                    "posix-rename failed on %s (%s), retrying with a plain rename",
                    self.host,
                    err,
                )
                sftp.rename(old_path, new_path)

        self._run(
            _rename,
            f"rename {old_path} -> {new_path}",
            done_on_retry=lambda sftp: not _path_exists(sftp, old_path) and _path_exists(sftp, new_path),
        )

    def makedirs(self, remote_dir):
        parts = [p for p in remote_dir.split("/") if p]

        def _makedirs(sftp):
            current = "/" if remote_dir.startswith("/") else ""
            for part in parts:
                current = posixpath.join(current, part) if current else part
                try:
                    sftp.stat(current)
                except FileNotFoundError:
                    sftp.mkdir(current)

        self._run(_makedirs, f"makedirs {remote_dir}")

    def _build_client(self):
        if not self.host:
            raise ValueError("No SFTP host configured.")
        password = self.password
        if password is None and self.pkey is None:
            password = ""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(self.host_key_policy)
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=password,
                pkey=self.pkey,
                look_for_keys=False,
                allow_agent=False,
                timeout=CONNECT_TIMEOUT,
                banner_timeout=CONNECT_TIMEOUT,
                auth_timeout=CONNECT_TIMEOUT,
            )
        except BaseException:
            # paramiko leaves the transport (socket and thread) open on a failed connect.
            self._close_quietly(client, "client")
            raise
        return client

    def _sftp(self):
        """Return the SFTP channel, connecting if needed."""
        if self._client_and_sftp is None:
            client = self._build_client()
            try:
                self._client_and_sftp = (client, self._open_sftp(client))
            except BaseException:
                self._close_quietly(client, "client")
                raise
        return self._client_and_sftp[1]

    def _open_sftp(self, client):
        sftp = _SftpClient.from_transport(client.get_transport())
        sftp.max_request_size = self.max_request_size
        return sftp

    def _close_client(self):
        if self._client_and_sftp is not None:
            (client, sftp), self._client_and_sftp = self._client_and_sftp, None
            self._close_quietly(sftp, "channel")
            self._close_quietly(client, "client")

    def _close_quietly(self, closeable, label):
        try:
            closeable.close()
        except Exception as err:  # noqa: BLE001
            _logger.warning("Could not close SFTP %s of connector %s: %s", label, self.connector.id, err)

    def _run(self, op, operation, done_on_retry=None):
        """Run `op` with retries. `done_on_retry` tells whether a dropped attempt already did the work."""
        attempts = max(self.retry_max, 0) + 1
        log = self.connector.env["integration.connector.log"]
        max_length = self.connector._log_max_length()
        try:
            for attempt in range(attempts):
                try:
                    sftp = self._sftp()
                    result = None if attempt and done_on_retry and done_on_retry(sftp) else op(sftp)
                except (paramiko.SSHException, OSError, EOFError) as err:
                    if isinstance(err, NON_RETRYABLE_ERRORS):
                        raise
                    # The connection itself may be broken: reconnect.
                    self._close_client()
                    if attempt == attempts - 1:
                        raise
                    time.sleep(self.retry_backoff_factor * 2**attempt)
                else:
                    log.log(
                        self.connector,
                        log_type="sync",
                        state="success",
                        max_length=max_length,
                        request=operation,
                        response=_parse_response(result, limit=max_length),
                    )
                    return result
        except Exception as err:
            log.log(
                self.connector,
                log_type="sync",
                state="error",
                max_length=max_length,
                request=operation,
                response=str(err),
            )
            raise
        finally:
            if not self._session_depth:
                self._close_client()
