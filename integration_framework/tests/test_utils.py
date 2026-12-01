from io import StringIO
from unittest.mock import MagicMock, Mock, patch

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from urllib3.response import HTTPResponse

from odoo.tests.common import BaseCase, tagged

from ..utils.host_key import HostKeyMismatchError, HostKeyPolicy, host_key_fingerprint, parse_expected_host_key
from ..utils.http import MAX_RETRY_AFTER, CappedRetry, parse_log_body
from ..utils.sftp import SftpConnection, _SftpClient, load_private_key
from .common import FakeConnector, FakeResponse


class SftpCase(BaseCase):
    def setUp(self):
        super().setUp()
        # Mocked clients open their channel like paramiko's.
        patcher = patch.object(SftpConnection, "_open_sftp", lambda _self, client: client.open_sftp())
        patcher.start()
        self.addCleanup(patcher.stop)


@tagged("post_install", "-at_install")
class TestHttpParsing(BaseCase):
    def test_parse_log_body_truncates_and_decodes(self):
        self.assertEqual(parse_log_body(FakeResponse(content=b"")), "")
        body = parse_log_body(FakeResponse(content=b"x" * 5000), limit=100)
        self.assertEqual(body, "x" * 100)

    def test_retry_after_is_capped(self):
        def retry_after(value):
            return CappedRetry().get_retry_after(HTTPResponse(headers={"Retry-After": value}))

        self.assertEqual(retry_after("3600"), MAX_RETRY_AFTER)
        self.assertEqual(retry_after("5"), 5)


@tagged("post_install", "-at_install")
class TestSftpRetry(SftpCase):
    def _attempts_before(self, error, retry_max=2):
        connection = SftpConnection(
            FakeConnector(), host="h", username="u", retry_max=retry_max, retry_backoff_factor=0.0
        )

        def op(_sftp):
            raise error

        with patch.object(SftpConnection, "_build_client") as build, self.assertRaises(type(error)):
            connection._run(op, "test")
        return build.call_count

    def test_definitive_errors_are_not_retried(self):
        self.assertEqual(self._attempts_before(FileNotFoundError(2, "no such file")), 1)
        self.assertEqual(self._attempts_before(PermissionError(13, "denied")), 1)

    def test_transient_errors_are_retried(self):
        self.assertEqual(self._attempts_before(OSError("failure")), 3)
        self.assertEqual(self._attempts_before(paramiko.SSHException("dropped")), 3)

    def test_a_negative_retry_max_still_runs_the_operation_once(self):
        self.assertEqual(self._attempts_before(OSError("failure"), retry_max=-1), 1)

    def _connect_attempts(self, error, retry_max=2):
        """Fail the real connect() and return how many times it was attempted."""
        connection = SftpConnection(
            FakeConnector(), host="h", username="u", retry_max=retry_max, retry_backoff_factor=0.0
        )
        with (
            patch.object(paramiko.SSHClient, "connect", side_effect=error) as connect,
            self.assertRaises(type(error)),
        ):
            connection.realpath()
        return connect.call_count

    def test_failing_to_connect_is_retried(self):
        for error in (
            paramiko.SSHException("Unable to connect to port 22"),
            ConnectionRefusedError(111, "refused"),
            EOFError("banner"),
        ):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(self._connect_attempts(error), 3)

    def test_failing_to_authenticate_is_not_retried(self):
        self.assertEqual(self._connect_attempts(paramiko.AuthenticationException("denied")), 1)


@tagged("post_install", "-at_install")
class TestSftpSession(SftpCase):
    def test_a_transient_failure_retries_on_a_new_connection(self):
        """Retrying on the connection that just failed would only fail again."""
        connection = SftpConnection(FakeConnector(), host="h", username="u", retry_max=1)
        clients = [Mock(), Mock()]

        with patch.object(SftpConnection, "_build_client", side_effect=clients), connection.session():
            connection.list_dir("/out")
            clients[0].open_sftp.return_value.remove.side_effect = OSError("connection reset")
            connection.remove("/out/a")
        clients[1].open_sftp.return_value.remove.assert_called_once_with("/out/a")

    def test_a_nested_session_keeps_the_outer_connection(self):
        connection = SftpConnection(FakeConnector(), host="h", username="u")
        with patch.object(SftpConnection, "_build_client", return_value=Mock()) as build, connection.session():
            with connection.session():
                connection.list_dir("/a")
            connection.list_dir("/b")
        self.assertEqual(build.call_count, 1)

    def _retry_after_drop(self, operation, clients):
        connection = SftpConnection(FakeConnector(), host="h", username="u", retry_max=1)
        with patch.object(SftpConnection, "_build_client", side_effect=clients):
            operation(connection)

    def test_a_remove_done_before_the_drop_succeeds_on_retry(self):
        clients = [Mock(), Mock()]
        clients[0].open_sftp.return_value.remove.side_effect = OSError("connection reset")
        clients[1].open_sftp.return_value.stat.side_effect = FileNotFoundError(2, "no such file")
        self._retry_after_drop(lambda connection: connection.remove("/out/a"), clients)
        clients[1].open_sftp.return_value.remove.assert_not_called()

    def test_a_rename_done_before_the_drop_succeeds_on_retry(self):
        clients = [Mock(), Mock()]
        first = clients[0].open_sftp.return_value
        first.posix_rename.side_effect = first.rename.side_effect = OSError("connection reset")

        def stat(path):
            if path != "/done/a":
                raise FileNotFoundError(2, "no such file")

        clients[1].open_sftp.return_value.stat.side_effect = stat
        self._retry_after_drop(lambda connection: connection.rename("/in/a", "/done/a"), clients)
        clients[1].open_sftp.return_value.posix_rename.assert_not_called()

    def test_a_rename_is_replayed_while_the_source_remains(self):
        clients = [Mock(), Mock()]
        first = clients[0].open_sftp.return_value
        first.posix_rename.side_effect = first.rename.side_effect = OSError("connection reset")
        self._retry_after_drop(lambda connection: connection.rename("/in/a", "/done/a"), clients)
        clients[1].open_sftp.return_value.posix_rename.assert_called_once_with("/in/a", "/done/a")

    def test_a_download_cut_short_is_an_error(self):
        """Archiving half a file and deleting the remote copy would lose the rest."""
        connection = SftpConnection(FakeConnector(), host="h", username="u")
        client = MagicMock()
        client.open_sftp.return_value.open.return_value.__enter__.return_value.read.return_value = b"half"

        with patch.object(SftpConnection, "_build_client", return_value=client), self.assertRaises(EOFError):
            connection.get_bytes("/out/a", 8)

    def test_a_download_without_a_size_checks_against_the_remote_one(self):
        connection = SftpConnection(FakeConnector(), host="h", username="u")
        client = MagicMock()
        remote_file = client.open_sftp.return_value.open.return_value.__enter__.return_value
        remote_file.stat.return_value.st_size = 8
        remote_file.read.return_value = b"half"

        with patch.object(SftpConnection, "_build_client", return_value=client), self.assertRaises(EOFError):
            connection.get_bytes("/out/a")

    def test_a_failed_connect_closes_the_client(self):
        """paramiko leaves the socket and its thread open otherwise."""
        connection = SftpConnection(FakeConnector(), host="h", username="u")
        with (
            patch.object(paramiko.SSHClient, "connect", side_effect=paramiko.AuthenticationException("denied")),
            patch.object(paramiko.SSHClient, "close") as close,
            self.assertRaises(paramiko.AuthenticationException),
        ):
            connection.realpath()
        close.assert_called_once()


@tagged("post_install", "-at_install")
class TestSftpMakedirs(SftpCase):
    def _created_dirs(self, remote_dir, existing=()):
        connection = SftpConnection(FakeConnector(), host="h", username="u")
        client = Mock()
        sftp = client.open_sftp.return_value

        def stat(path):
            if path not in existing:
                raise FileNotFoundError(2, "no such file")

        sftp.stat.side_effect = stat
        with patch.object(SftpConnection, "_build_client", return_value=client):
            connection.makedirs(remote_dir)
        return [call.args[0] for call in sftp.mkdir.call_args_list]

    def test_absolute_path_creates_only_missing_dirs(self):
        self.assertEqual(self._created_dirs("/out/2026/12", existing={"/out"}), ["/out/2026", "/out/2026/12"])

    def test_relative_path_stays_relative(self):
        self.assertEqual(self._created_dirs("out//a/"), ["out", "out/a"])


@tagged("post_install", "-at_install")
class TestSftpRequestSize(BaseCase):
    def test_large_requests_stay_on_the_framework_channels(self):
        """Other paramiko users in the process must keep paramiko's own request size."""
        default = paramiko.SFTPFile.MAX_REQUEST_SIZE
        sftp = _SftpClient.__new__(_SftpClient)  # no server to open a channel to
        sftp.max_request_size = 1024
        with patch.object(paramiko.SFTPClient, "open", side_effect=lambda *_args: Mock()):
            self.assertEqual(sftp.open("/out/a").MAX_REQUEST_SIZE, 1024)
            self.assertEqual(sftp.file("/in/a", "wb").MAX_REQUEST_SIZE, 1024, "uploads open through `file`")
        self.assertEqual(paramiko.SFTPFile.MAX_REQUEST_SIZE, default)


@tagged("post_install", "-at_install")
class TestSftpRename(SftpCase):
    """Some servers have no ``posix-rename``, and every upload ends with a rename."""

    def _rename_on(self, sftp, retry_max=0):
        connection = SftpConnection(
            FakeConnector(), host="h", username="u", retry_max=retry_max, retry_backoff_factor=0.0
        )
        client = Mock()
        client.open_sftp.return_value = sftp

        with patch.object(SftpConnection, "_build_client", return_value=client):
            connection.rename("/in/f.XML.otmp", "/in/f.XML")

    def test_posix_rename_is_used_when_the_server_supports_it(self):
        sftp = Mock()
        self._rename_on(sftp)
        sftp.posix_rename.assert_called_once_with("/in/f.XML.otmp", "/in/f.XML")
        sftp.rename.assert_not_called()

    def test_a_refused_extension_falls_back_to_a_plain_rename(self):
        # paramiko's error for a status without errno: the server lacks the extension.
        sftp = Mock()
        sftp.posix_rename.side_effect = OSError("Extended Packettype")
        self._rename_on(sftp)
        sftp.rename.assert_called_once_with("/in/f.XML.otmp", "/in/f.XML")

    def test_a_real_filesystem_error_survives_the_fallback(self):
        """The fallback's error must reach the caller."""
        sftp = Mock()
        sftp.posix_rename.side_effect = FileNotFoundError(2, "no such file")
        sftp.rename.side_effect = FileNotFoundError(2, "no such file")
        with self.assertRaises(FileNotFoundError):
            self._rename_on(sftp, retry_max=2)
        # Once, not per retry: FileNotFoundError is not retried.
        sftp.rename.assert_called_once_with("/in/f.XML.otmp", "/in/f.XML")
        sftp.posix_rename.assert_called_once_with("/in/f.XML.otmp", "/in/f.XML")


@tagged("post_install", "-at_install")
class TestPrivateKey(BaseCase):
    def _pem(self, key_cls):
        if key_cls is paramiko.Ed25519Key:
            pem = Ed25519PrivateKey.generate().private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=serialization.NoEncryption(),
            )
            return key_cls.from_private_key(StringIO(pem.decode())), pem
        key = key_cls.generate(2048) if key_cls is paramiko.RSAKey else key_cls.generate()
        buffer = StringIO()
        key.write_private_key(buffer)
        return key, buffer.getvalue().encode()

    def test_load_private_key_detects_every_supported_type(self):
        for key_cls in paramiko.key_classes:
            with self.subTest(key_cls=key_cls.__name__):
                key, pem = self._pem(key_cls)
                loaded = load_private_key(pem)
                self.assertIsInstance(loaded, key_cls)
                self.assertEqual(loaded.get_fingerprint(), key.get_fingerprint())

    def test_load_private_key_rejects_passphrase_protected(self):
        buffer = StringIO()
        paramiko.RSAKey.generate(2048).write_private_key(buffer, password="secret")  # noqa: S106
        with self.assertRaises(ValueError) as caught:  # type: ignore[attr-defined]
            load_private_key(buffer.getvalue().encode())
        self.assertIn("passphrase", str(caught.exception))

    def test_load_private_key_rejects_empty(self):
        with self.assertRaises(ValueError):
            load_private_key(b"")

    def test_load_private_key_rejects_garbage(self):
        with self.assertRaises(ValueError):
            load_private_key(b"not a key")


@tagged("post_install", "-at_install")
class TestHostKeyVerification(BaseCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = paramiko.ECDSAKey.generate()
        cls.other_key = paramiko.ECDSAKey.generate()
        cls.fingerprint = host_key_fingerprint(cls.key)

    def _connect(self, host_key):
        policy = HostKeyPolicy(host_key, connector_id=1)
        policy.missing_host_key(paramiko.SSHClient(), "sftp.example.com", self.key)
        return policy

    def test_fingerprint_matches_ssh_keygen_format(self):
        self.assertNotIn("=", self.fingerprint, "ssh-keygen prints the digest unpadded")

    def test_parse_accepts_a_fingerprint(self):
        cases = {
            "as printed": self.fingerprint,
            "padded copy-paste": self.fingerprint + "==",
            "surrounding whitespace": f"  {self.fingerprint}\n",
        }
        for label, value in cases.items():
            with self.subTest(value=label):
                self.assertEqual(parse_expected_host_key(value), self.fingerprint)

    def test_parse_returns_none_when_unset(self):
        for empty in (None, "", "   ", False):
            with self.subTest(value=repr(empty)):
                self.assertIsNone(parse_expected_host_key(empty))

    def test_parse_rejects_anything_that_is_not_a_fingerprint(self):
        for value in ("hello", "MD5:aa:bb:cc", f"sftp.example.com {self.key.get_name()} {self.key.get_base64()}"):
            with self.subTest(value=value[:30]), self.assertRaises(ValueError) as caught:  # type: ignore[attr-defined]
                parse_expected_host_key(value)
            self.assertIn("ssh-keygen", str(caught.exception))

    def test_unpinned_host_is_accepted_but_reported(self):
        with self.assertLogs("odoo.addons.integration_framework.utils.host_key", "WARNING") as logs:
            policy = self._connect(None)
        self.assertEqual(policy.fingerprint, self.fingerprint)
        self.assertIn(self.fingerprint, logs.output[0])

    def test_matching_host_key_is_accepted(self):
        self.assertEqual(self._connect(self.fingerprint).fingerprint, self.fingerprint)

    def test_connection_exposes_the_fingerprint_seen_by_its_policy(self):
        connection = SftpConnection(FakeConnector(), host="sftp.example.com", username="u")
        self.assertIsNone(connection.host_key_fingerprint)
        with self.assertLogs("odoo.addons.integration_framework.utils.host_key", "WARNING"):
            connection.host_key_policy.missing_host_key(paramiko.SSHClient(), "sftp.example.com", self.key)
        self.assertEqual(connection.host_key_fingerprint, self.fingerprint)

    def test_malformed_pin_is_rejected_before_connecting(self):
        with self.assertRaises(ValueError):
            SftpConnection(FakeConnector(), host="sftp.example.com", username="u", host_key="typo123")

    def test_mismatching_host_key_is_refused(self):
        with self.assertRaises(HostKeyMismatchError) as caught:  # type: ignore[attr-defined]
            self._connect(host_key_fingerprint(self.other_key))
        message = str(caught.exception)
        self.assertIn(host_key_fingerprint(self.other_key), message)
        self.assertIn(self.fingerprint, message)
        self.assertIn("sftp.example.com", message)
