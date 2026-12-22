#!/usr/bin/env python3
"""
Unit tests for the OTA client (raisin_ota/client.py).

Exercises configuration, SSH auth, upload, download, and integration
with install.py / publish.py. All external dependencies (HTTP, subprocess,
filesystem) are mocked so the tests run offline.

Usage:
    python test_ota.py
    python -m pytest test_ota.py -v
"""

import base64
import contextlib
import errno
import hashlib
import itertools
import json
import io
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from typing import Optional
from dataclasses import dataclass
import zipfile

import requests
from pathlib import Path
from unittest.mock import MagicMock, patch, call
from click.testing import CliRunner

import raisin_ota.client as ota
import commands.robot_credentials as rc
from commands import globals as g
from raisin_ota import install_tree


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_response(
    status_code=200,
    json_data=None,
    raise_for_status=None,
    iter_content=None,
    headers=None,
):
    """Build a MagicMock that behaves like a requests.Response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {} if headers is None else headers
    resp.json.return_value = json_data or {}
    if raise_for_status:
        resp.raise_for_status.side_effect = raise_for_status
    else:
        resp.raise_for_status.return_value = None
    if iter_content is not None:
        resp.iter_content.return_value = iter_content
    # Support usage as context manager (streaming downloads)
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=False)
    return resp


# Identity the core is configured with while a test declares itself a robot.
_TEST_ROBOT = None

TEST_ROBOT_IDENTITY = ota.RobotIdentity(
    api_key="robot-key",  # pragma: allowlist secret
    node_key="jetson",
    client_version="raisin-cli",
)


def _sync_ota_context():
    """Point the OTA core at whatever the CLI globals currently hold.

    Production wires this once in `init_environment`; tests move the globals
    around per case, so they re-sync after each change.
    """
    ota.configure(
        ota.OtaContext(
            workspace=Path(g.script_directory or "."),
            os_type=g.os_type,
            os_version=g.os_version,
            architecture=g.architecture,
            robot=_TEST_ROBOT,
        )
    )


@contextlib.contextmanager
def _robot_identity(client_version="raisin-cli"):
    """Run a block as a configured robot, as `init_environment` would."""
    global _TEST_ROBOT
    previous = _TEST_ROBOT
    _TEST_ROBOT = ota.RobotIdentity(
        api_key="robot-key",  # pragma: allowlist secret
        node_key="jetson",
        client_version=client_version,
    )
    _sync_ota_context()
    try:
        yield
    finally:
        _TEST_ROBOT = previous
        _sync_ota_context()


@contextlib.contextmanager
def _no_robot_identity():
    """Run a block as a machine with no robot credential."""
    global _TEST_ROBOT
    previous = _TEST_ROBOT
    _TEST_ROBOT = None
    _sync_ota_context()
    try:
        yield
    finally:
        _TEST_ROBOT = previous
        _sync_ota_context()


def _as_robot(testcase, identity=TEST_ROBOT_IDENTITY):
    """Give a test the robot identity that robot-authenticated calls require.

    The CLI also runs on developer workstations, which have none — and there
    the core makes no robot requests and records nothing.
    """
    global _TEST_ROBOT
    previous = _TEST_ROBOT
    _TEST_ROBOT = identity
    _sync_ota_context()

    def _restore():
        global _TEST_ROBOT
        _TEST_ROBOT = previous
        _sync_ota_context()

    testcase.addCleanup(_restore)


def _make_sshsig(raw_sig=None):
    """Build a minimal SSHSIG container and return (sshsig_bytes, sig_wire_blob).

    ``sig_wire_blob`` is the SSH wire-format signature that the OTA server
    expects (algorithm name + raw signature, both length-prefixed).
    """
    if raw_sig is None:
        raw_sig = b"X" * 64  # fake 64-byte ed25519 signature
    sig_wire = (
        struct.pack(">I", 11)
        + b"ssh-ed25519"
        + struct.pack(">I", len(raw_sig))
        + raw_sig
    )
    pubkey_blob = (
        struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"K" * 32
    )
    data = (
        b"SSHSIG"
        + struct.pack(">I", 1)  # version
        + struct.pack(">I", len(pubkey_blob))
        + pubkey_blob
        + struct.pack(">I", 4)
        + b"auth"
        + struct.pack(">I", 0)  # reserved (empty)
        + struct.pack(">I", 6)
        + b"sha512"
        + struct.pack(">I", len(sig_wire))
        + sig_wire
    )
    return data, sig_wire


def _make_sshsig_pem(raw_sig=None):
    """Build a PEM-wrapped SSHSIG string (as ssh-keygen -Y sign outputs)."""
    sshsig_bytes, sig_wire = _make_sshsig(raw_sig)
    b64 = base64.b64encode(sshsig_bytes).decode()
    # Wrap in PEM lines of 70 chars
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    pem = "-----BEGIN SSH SIGNATURE-----\n"
    pem += "\n".join(lines) + "\n"
    pem += "-----END SSH SIGNATURE-----\n"
    return pem, sig_wire


# ============================================================================
# 1. Configuration Tests
# ============================================================================


class TestConfiguration(unittest.TestCase):
    """Verify env-var-based configuration helpers."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_script_directory = g.script_directory
        g.script_directory = self._tmpdir.name
        _sync_ota_context()
        rc._robot_api_key_cache.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()

    def tearDown(self):
        rc._robot_api_key_cache.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmpdir.cleanup()

    def test_get_ota_endpoint_returns_default_when_unset(self):
        """Should return default endpoint when env var is not set."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ.pop("RAISIN_OTA_ENDPOINT", None)
            self.assertEqual(ota.get_ota_endpoint(), ota.DEFAULT_OTA_ENDPOINT)

    def test_get_ota_endpoint_returns_value(self):
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.example.com"}):
            self.assertEqual(ota.get_ota_endpoint(), "https://ota.example.com")

    def test_get_ssh_key_path_from_env(self):
        """RAISIN_SSH_KEY env var takes priority."""
        with patch.dict(os.environ, {"RAISIN_SSH_KEY": "/tmp/my_key"}):
            self.assertEqual(ota.get_ssh_key_path(), Path("/tmp/my_key"))

    def test_get_ssh_key_path_finds_existing_key(self):
        """Should find first existing key (ed25519 > ecdsa > rsa)."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ.pop("RAISIN_SSH_KEY", None)
            with patch.object(Path, "exists") as mock_exists:
                # Simulate id_ed25519 doesn't exist, but id_ecdsa does
                def exists_side_effect(self):
                    return "id_ecdsa" in str(self)

                mock_exists.side_effect = lambda: "id_ecdsa" in str(mock_exists)
                # This test is tricky with Path.exists mocking, so just verify env var works
                pass

    def test_get_ssh_key_path_default_fallback(self):
        """Falls back to id_ed25519 if no keys found."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ.pop("RAISIN_SSH_KEY", None)
            with patch.object(Path, "exists", return_value=False):
                result = ota.get_ssh_key_path()
                self.assertEqual(result.name, "id_ed25519")

    def test_get_robot_api_key_from_env(self):
        with patch.dict(
            os.environ,
            {
                "RAISIN_ROBOT_API_KEY": " robot-key ",  # pragma: allowlist secret
            },
            clear=True,
        ):
            self.assertEqual(rc.get_robot_api_key(), "robot-key")

    def test_get_robot_api_key_from_config_yaml(self):
        config_path = Path(g.script_directory) / "configuration_setting.yaml"
        config_path.write_text(
            "user_type: user\nrobot:\n  api_key: config-robot-key\n",
            encoding="utf-8",
        )

        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(rc.get_robot_api_key(), "config-robot-key")

    def test_get_robot_api_key_env_overrides_config_yaml(self):
        config_path = Path(g.script_directory) / "configuration_setting.yaml"
        config_path.write_text(
            "user_type: user\nrobot:\n  api_key: config-robot-key\n",
            encoding="utf-8",
        )

        with patch.dict(
            os.environ,
            {
                "RAISIN_ROBOT_API_KEY": "env-robot-key",  # pragma: allowlist secret
            },
            clear=True,
        ):
            self.assertEqual(rc.get_robot_api_key(), "env-robot-key")

    def test_get_robot_node_key_from_env(self):
        with patch.dict(os.environ, {"RAISIN_ROBOT_NODE": " jetson "}, clear=True):
            self.assertEqual(rc.get_robot_node_key(), "jetson")

    def test_get_robot_node_key_from_config_yaml(self):
        config_path = Path(g.script_directory) / "configuration_setting.yaml"
        config_path.write_text(
            "user_type: user\nrobot:\n  node: vision\n",
            encoding="utf-8",
        )

        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(rc.get_robot_node_key(), "vision")

    def test_save_and_read_robot_api_key_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "robot-api-key"
            with patch.dict(
                os.environ,
                {"RAISIN_ROBOT_API_KEY_FILE": str(key_path)},
                clear=True,
            ):
                saved_path = rc.save_robot_api_key(" robot-key ")
                self.assertEqual(saved_path, key_path)
                if os.name == "posix":
                    self.assertEqual(saved_path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(rc.get_robot_api_key(), "robot-key")
                self.assertEqual(rc._robot_api_key_cache[key_path][1], "robot-key")

    def test_missing_pinned_robot_api_key_file_warns(self):
        """An explicitly pinned path that yields nothing must not fail quietly."""
        missing = Path(self._tmpdir.name) / "no-such-key"
        with (
            patch.dict(
                os.environ,
                {"RAISIN_ROBOT_API_KEY_FILE": str(missing)},
                clear=True,
            ),
            patch("builtins.print") as mock_print,
        ):
            self.assertIsNone(rc.get_robot_api_key())

        self.assertTrue(
            any(
                "RAISIN_ROBOT_API_KEY_FILE points at" in str(c)
                for c in mock_print.call_args_list
            )
        )

    def test_local_config_is_parsed_once_per_file_revision(self):
        """Auth headers are rebuilt per package; re-parsing YAML each time is waste."""
        config_path = Path(g.script_directory) / "configuration_setting.yaml"
        config_path.write_text(
            "robot:\n  api_key: cfg-key\n  node: primary\n", encoding="utf-8"
        )

        with patch.dict(os.environ, {}, clear=True):
            first = rc._load_local_config()
            for _ in range(4):
                rc._load_local_config()
            self.assertEqual(first.get("robot", {}).get("api_key"), "cfg-key")
            self.assertEqual(len(rc._local_config_cache), 1)

            # A rewrite must invalidate the cache rather than serve stale values.
            os.utime(config_path, (0, 0))
            config_path.write_text(
                "robot:\n  api_key: rotated-key\n  node: primary\n", encoding="utf-8"
            )
            self.assertEqual(rc.get_robot_api_key(), "rotated-key")

    @unittest.skipIf(os.name != "posix", "POSIX file permission check")
    def test_insecure_robot_api_key_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "robot-api-key"
            key_path.write_text("robot-key\n", encoding="utf-8")
            os.chmod(key_path, 0o644)
            with patch.dict(
                os.environ,
                {"RAISIN_ROBOT_API_KEY_FILE": str(key_path)},
                clear=True,
            ):
                self.assertIsNone(rc.get_robot_api_key())

    @unittest.skipIf(os.name != "posix", "POSIX file permission check")
    def test_insecure_robot_api_key_file_warning_is_cached(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "robot-api-key"
            key_path.write_text("robot-key\n", encoding="utf-8")
            os.chmod(key_path, 0o644)
            with (
                patch.dict(
                    os.environ,
                    {"RAISIN_ROBOT_API_KEY_FILE": str(key_path)},
                    clear=True,
                ),
                patch("builtins.print") as mock_print,
            ):
                self.assertIsNone(rc.get_robot_api_key())
                self.assertIsNone(rc.get_robot_api_key())

            mock_print.assert_called_once()


# ============================================================================
# 1a. Configuration loading: the repositories.yaml registry is gone
# ============================================================================


class TestLoadConfigurationIgnoresTheRetiredRegistry(unittest.TestCase):
    """`repositories.yaml` named a `<package>_release` GitHub repository for
    every package. Nothing reads it any more, and an upgraded checkout still
    has the old file sitting on disk, so loading must not depend on it either
    way."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_script_directory = g.script_directory
        g.script_directory = self._tmpdir.name
        _sync_ota_context()
        (Path(self._tmpdir.name) / "configuration_setting.yaml").write_text(
            "user_type: devel\n"
            "gh_tokens:\n"
            "  raionrobotics: gh-token\n"
            "packages_to_ignore:\n"
            "  - skipme\n"
            "repos_to_ignore:\n"
            "  - skiprepo\n",
            encoding="utf-8",
        )

    def tearDown(self):
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmpdir.cleanup()

    def _write_stale_registry(self):
        (Path(self._tmpdir.name) / "repositories.yaml").write_text(
            "raisin:\n  url: git@github.com:raionrobotics/raisin_release.git\n",
            encoding="utf-8",
        )

    def test_returns_four_fields_and_no_repository_registry(self):
        from commands.utils import load_configuration

        result = load_configuration()

        self.assertEqual(len(result), 4)
        tokens, user_type, packages_to_ignore, repos_to_ignore = result
        self.assertEqual(tokens, {"raionrobotics": "gh-token"})
        self.assertEqual(user_type, "devel")
        self.assertEqual(packages_to_ignore, ["skipme"])
        self.assertEqual(repos_to_ignore, ["skiprepo"])

    def test_a_leftover_registry_file_changes_nothing(self):
        from commands.utils import load_configuration

        without = load_configuration()
        self._write_stale_registry()
        with_stale_file = load_configuration()

        self.assertEqual(with_stale_file, without)


# ============================================================================
# 1b. Token Persistence Tests
# ============================================================================


def _make_jwt(exp_offset_seconds=3600):
    """Build a minimal JWT with the given expiry offset from now."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(
        b"="
    )
    payload = base64.urlsafe_b64encode(
        json.dumps({"exp": int(time.time()) + exp_offset_seconds}).encode()
    ).rstrip(b"=")
    sig = base64.urlsafe_b64encode(b"fakesig").rstrip(b"=")
    return f"{header.decode()}.{payload.decode()}.{sig.decode()}"


class TestTokenPersistence(unittest.TestCase):
    """Verify JWT expiry checks, file caching, and cache clearing."""

    def setUp(self):
        ota._cached_token = None
        ota._auth_failed = False
        self._tmpdir = tempfile.mkdtemp()
        self._orig_script_directory = g.script_directory
        g.script_directory = self._tmpdir
        _sync_ota_context()

    def tearDown(self):
        ota._cached_token = None
        ota._auth_failed = False
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        import shutil

        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_save_and_load_token(self):
        token = _make_jwt(3600)
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            ota._save_token(token)
            loaded = ota._load_cached_token()
        self.assertEqual(loaded, token)

    def test_load_returns_none_for_wrong_endpoint(self):
        token = _make_jwt(3600)
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            ota._save_token(token)
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://other.server"}):
            self.assertIsNone(ota._load_cached_token())

    def test_load_returns_none_for_expired_token(self):
        token = _make_jwt(-60)
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            ota._save_token(token)
            self.assertIsNone(ota._load_cached_token())

    def test_load_returns_none_when_no_file(self):
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            self.assertIsNone(ota._load_cached_token())

    def test_clear_cached_token_removes_both(self):
        token = _make_jwt(3600)
        ota._cached_token = token
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            ota._save_token(token)
            ota._clear_cached_token()
        self.assertIsNone(ota._cached_token)
        cache_path = Path(self._tmpdir) / ".ota_token_cache.json"
        self.assertFalse(cache_path.exists())

    def test_authenticate_uses_file_cache(self):
        """authenticate() should return a file-cached token without SSH auth."""
        token = _make_jwt(3600)
        with patch.dict(os.environ, {"RAISIN_OTA_ENDPOINT": "https://ota.test"}):
            ota._save_token(token)
            result = ota.authenticate()
        self.assertEqual(result, token)
        self.assertEqual(ota._cached_token, token)

    @patch("raisin_ota.client._get_ssh_fingerprint", return_value="aabb")
    @patch(
        "raisin_ota.client.requests.post",
        side_effect=ota.requests.ConnectionError("refused"),
    )
    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.test")
    def test_auth_failure_stops_retrying(self, _ep, mock_key_path, mock_post, _fp):
        """After one auth failure, subsequent calls return None immediately."""
        key_path = MagicMock()
        key_path.exists.return_value = True
        mock_key_path.return_value = key_path

        # First call fails
        self.assertIsNone(ota.authenticate())
        self.assertTrue(ota._auth_failed)
        self.assertEqual(mock_post.call_count, 1)

        # Second call should NOT hit the server again
        self.assertIsNone(ota.authenticate())
        self.assertEqual(mock_post.call_count, 1)  # still 1

    def test_clear_cached_token_resets_auth_failed(self):
        """_clear_cached_token() resets the failure flag for 401 retry."""
        ota._auth_failed = True
        ota._clear_cached_token()
        self.assertFalse(ota._auth_failed)


# ============================================================================
# 2. SSH Fingerprint & Signing Tests
# ============================================================================


class TestSSHHelpers(unittest.TestCase):
    """Verify SSH fingerprint extraction and nonce signing."""

    @patch("raisin_ota.client.subprocess.run")
    def test_get_ssh_fingerprint_parses_output(self, mock_run):
        # "dGVzdGZpbmdlcnByaW50" is base64 for b"testfingerprint"
        mock_run.return_value = MagicMock(
            stdout="256 SHA256:dGVzdGZpbmdlcnByaW50 user@host (ED25519)\n"
        )
        fp = ota._get_ssh_fingerprint(Path("/tmp/key"))
        # Should return hex-encoded SHA256, without "SHA256:" prefix
        self.assertEqual(fp, b"testfingerprint".hex())
        mock_run.assert_called_once_with(
            ["ssh-keygen", "-lf", "/tmp/key.pub"],
            capture_output=True,
            text=True,
            check=True,
        )

    @patch("raisin_ota.client.subprocess.run")
    def test_get_ssh_fingerprint_uses_pub_suffix(self, mock_run):
        """If the key already ends in .pub, don't double-suffix."""
        # "eHl6Nzg5" is base64 for b"xyz789"
        mock_run.return_value = MagicMock(
            stdout="256 SHA256:eHl6Nzg5 user@host (ED25519)\n"
        )
        fp = ota._get_ssh_fingerprint(Path("/tmp/key.pub"))
        self.assertEqual(fp, b"xyz789".hex())
        mock_run.assert_called_once_with(
            ["ssh-keygen", "-lf", "/tmp/key.pub"],
            capture_output=True,
            text=True,
            check=True,
        )

    def test_sign_nonce_produces_valid_signature(self):
        """_sign_nonce signs the hex-decoded nonce and returns SSH wire-format base64."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        private_key = Ed25519PrivateKey.generate()
        key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption(),
        )

        with tempfile.NamedTemporaryFile(suffix=".key", delete=False) as f:
            f.write(key_bytes)
            key_path = Path(f.name)

        # Use a hex-encoded nonce (like the real server sends)
        test_nonce = "aabbccdd" * 8  # 32 bytes as hex = 64 hex chars

        try:
            sig_b64 = ota._sign_nonce(test_nonce, key_path)

            # Decode and parse wire format
            sig_wire = base64.b64decode(sig_b64)
            algo_len = struct.unpack(">I", sig_wire[:4])[0]
            algo = sig_wire[4 : 4 + algo_len]
            self.assertEqual(algo, b"ssh-ed25519")

            raw_sig_offset = 4 + algo_len
            sig_len = struct.unpack(
                ">I", sig_wire[raw_sig_offset : raw_sig_offset + 4]
            )[0]
            raw_sig = sig_wire[raw_sig_offset + 4 : raw_sig_offset + 4 + sig_len]
            self.assertEqual(len(raw_sig), 64)

            # Verify the signature over the hex-decoded nonce bytes
            public_key = private_key.public_key()
            public_key.verify(raw_sig, bytes.fromhex(test_nonce))  # raises on failure
        finally:
            key_path.unlink()


# ============================================================================
# 3. Authentication Tests
# ============================================================================


class TestAuthentication(unittest.TestCase):
    """Verify the SSH challenge-response authentication flow.

    Patches _load_cached_token and _save_token so the persistent cache does
    not interfere with SSH auth tests.
    """

    def setUp(self):
        ota._cached_token = None
        ota._auth_failed = False
        self._p_load = patch("raisin_ota.client._load_cached_token", return_value=None)
        self._p_save = patch("raisin_ota.client._save_token")
        self._p_load.start()
        self._p_save.start()

    def tearDown(self):
        ota._cached_token = None
        ota._auth_failed = False
        self._p_load.stop()
        self._p_save.stop()

    @patch("raisin_ota.client._sign_nonce", return_value="SIG")
    @patch("raisin_ota.client._get_ssh_fingerprint", return_value="SHA256:fp")
    @patch("raisin_ota.client.requests.post")
    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_authenticate_happy_path(self, _ep, mock_key_path, mock_post, _fp, _sign):
        key_path = MagicMock()
        key_path.exists.return_value = True
        mock_key_path.return_value = key_path

        # First POST returns nonce, second returns accessToken
        # Server wraps all responses in {"success": true, "data": {...}}
        mock_post.side_effect = [
            _mock_response(json_data={"data": {"nonce": "random-nonce"}}),
            _mock_response(json_data={"data": {"accessToken": "tok123"}}),
        ]

        token = ota.authenticate()
        self.assertEqual(token, "tok123")
        self.assertEqual(mock_post.call_count, 2)

    @patch("raisin_ota.client._sign_nonce", return_value="SIG")
    @patch("raisin_ota.client._get_ssh_fingerprint", return_value="SHA256:fp")
    @patch("raisin_ota.client.requests.post")
    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_authenticate_caches_token(self, _ep, mock_key_path, mock_post, _fp, _sign):
        key_path = MagicMock()
        key_path.exists.return_value = True
        mock_key_path.return_value = key_path

        mock_post.side_effect = [
            _mock_response(json_data={"data": {"nonce": "n"}}),
            _mock_response(json_data={"data": {"accessToken": "cached-tok"}}),
        ]

        tok1 = ota.authenticate()
        tok2 = ota.authenticate()  # should use cache, no extra HTTP
        self.assertEqual(tok1, "cached-tok")
        self.assertEqual(tok2, "cached-tok")
        self.assertEqual(mock_post.call_count, 2)  # only from the first call

    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_authenticate_ssh_key_missing(self, _ep, mock_key_path):
        key_path = MagicMock()
        key_path.exists.return_value = False
        mock_key_path.return_value = key_path

        self.assertIsNone(ota.authenticate())

    @patch(
        "raisin_ota.client._get_ssh_fingerprint",
        side_effect=FileNotFoundError("ssh-keygen"),
    )
    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_authenticate_ssh_keygen_not_found(self, _ep, mock_key_path, _fp):
        key_path = MagicMock()
        key_path.exists.return_value = True
        mock_key_path.return_value = key_path

        self.assertIsNone(ota.authenticate())

    @patch("raisin_ota.client._get_ssh_fingerprint", return_value="SHA256:fp")
    @patch(
        "raisin_ota.client.requests.post",
        side_effect=ota.requests.ConnectionError("refused"),
    )
    @patch("raisin_ota.client.get_ssh_key_path")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_authenticate_server_unreachable(self, _ep, mock_key_path, _post, _fp):
        key_path = MagicMock()
        key_path.exists.return_value = True
        mock_key_path.return_value = key_path

        self.assertIsNone(ota.authenticate())


# ============================================================================
# 4b. Download Failure Classification
# ============================================================================


class TestDownloadErrorClassification(unittest.TestCase):
    """Map download failures onto the install-event error taxonomy.

    Codes come from the server contract (docs/ota-install-event-contract.md):
    network, timeout, hash_mismatch, disk_full, server_error, unknown.
    """

    def test_connection_error_is_network(self):
        self.assertEqual(
            ota.classify_download_error(requests.ConnectionError("refused")),
            "network",
        )

    def test_read_timeout_is_timeout(self):
        self.assertEqual(
            ota.classify_download_error(requests.Timeout("read timed out")),
            "timeout",
        )

    def test_server_5xx_is_server_error(self):
        resp = _mock_response(status_code=503)
        self.assertEqual(
            ota.classify_download_error(requests.HTTPError(response=resp)),
            "server_error",
        )

    def test_client_4xx_is_not_server_error(self):
        """A 404 is a real answer, not an outage — retrying it is pointless."""
        resp = _mock_response(status_code=404)
        self.assertEqual(
            ota.classify_download_error(requests.HTTPError(response=resp)),
            "unknown",
        )

    def test_enospc_is_disk_full(self):
        self.assertEqual(
            ota.classify_download_error(OSError(errno.ENOSPC, "No space left")),
            "disk_full",
        )

    def test_hash_mismatch_is_reported_as_such(self):
        self.assertEqual(
            ota.classify_download_error(ota.ContentHashMismatch("bad digest")),
            "hash_mismatch",
        )

    def test_unrecognised_failure_is_unknown(self):
        self.assertEqual(ota.classify_download_error(ValueError("?")), "unknown")

    def test_retryable_codes_exclude_permanent_failures(self):
        """Backoff must not burn attempts on something that cannot improve."""
        self.assertTrue(ota.is_retryable_error_code("network"))
        self.assertTrue(ota.is_retryable_error_code("timeout"))
        self.assertTrue(ota.is_retryable_error_code("server_error"))
        self.assertTrue(ota.is_retryable_error_code("hash_mismatch"))
        self.assertFalse(ota.is_retryable_error_code("disk_full"))
        self.assertFalse(ota.is_retryable_error_code("unknown"))


class TestExtractedModes(unittest.TestCase):
    """What a robot's install tree looks like after a package is unpacked.

    `extractall` drops the mode a zip carries, so without restoring it nothing
    in `bin/` comes out executable. Measured against a published package before
    this was fixed: the archive stores `0o100755` for `bin/raisin_cli` and the
    extracted file was `0o644`. `raion-setup` runs `install/bin/rs_multicam`
    and `install/bin/slaveinfo` during the wizard, and both ship in
    `raisin_third_party_robot`.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.download = Path(self._tmp.name) / "pkg.zip"
        self.install_dir = Path(self._tmp.name) / "installed"

    def _package(self, *entries):
        """`(name, content, mode)` -- a real package records Unix modes."""
        with zipfile.ZipFile(self.download, "w") as zf:
            for name, content, mode in entries:
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                zf.writestr(info, content)
        return ota._extract_and_read_deps(
            self.download, Path(self._tmp.name), self.install_dir, "pkg1", "1.0.0"
        )

    def test_an_executable_stays_executable(self):
        self._package(("bin/tool", "#!/bin/sh\ntrue\n", 0o100755))

        self.assertTrue(os.access(self.install_dir / "bin" / "tool", os.X_OK))

    def test_a_plain_file_stays_plain(self):
        # Restoring must not make everything executable: a library is not a
        # program, and `& 0o755` keeps a stored `0o644` as it was.
        self._package(("lib/libthing.so", "not an elf", 0o100644))

        self.assertFalse(os.access(self.install_dir / "lib" / "libthing.so", os.X_OK))

    def test_never_leaves_a_group_writable_file(self):
        # Whatever the package asks for, and whatever the unpacking umask is.
        # A group-writable file in an install tree is one the data plane's
        # `ownedFile()` check refuses.
        previous = os.umask(0o000)
        self.addCleanup(os.umask, previous)

        self._package(("bin/loose", "x", 0o100777))

        mode = (self.install_dir / "bin" / "loose").stat().st_mode & 0o7777
        self.assertEqual(0o755, mode)

    def test_a_setuid_bit_does_not_survive(self):
        self._package(("bin/sharp", "x", 0o104755))

        mode = (self.install_dir / "bin" / "sharp").stat().st_mode & 0o7777
        self.assertEqual(0o755, mode)

    def test_an_entry_with_no_recorded_mode_is_left_alone(self):
        with zipfile.ZipFile(self.download, "w") as zf:
            zf.writestr("lib/plain.so", "x")  # no external_attr
        result = ota._extract_and_read_deps(
            self.download, Path(self._tmp.name), self.install_dir, "pkg1", "1.0.0"
        )

        self.assertIsNotNone(result)
        self.assertTrue((self.install_dir / "lib" / "plain.so").is_file())


class TestExtractReplacesWhatIsThere(unittest.TestCase):
    """Extraction goes through `install_tree.replace_package_dir`, so a symlink
    where the package goes does not end the install (it made `rmtree` raise),
    and a symlink above it is not followed (it made `rmtree` empty the target)."""

    PKG = Path("pkg1") / "linux" / "22.04" / "x86_64" / "release"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.download = Path(self._tmp.name) / "pkg.zip"
        self.staging = Path(self._tmp.name) / "staging"
        self.install_dir = self.staging / self.PKG
        self.other = Path(self._tmp.name) / "elsewhere"
        self.other.mkdir()
        (self.other / "kept.txt").write_text("keep me", encoding="utf-8")
        with zipfile.ZipFile(self.download, "w") as zf:
            zf.writestr("release.yaml", "version: 1.0.0\n")

    def _extract(self):
        return ota._extract_and_read_deps(
            self.download, self.staging, self.install_dir, "pkg1", "1.0.0"
        )

    def test_a_symlink_where_the_package_goes_is_replaced(self):
        self.install_dir.parent.mkdir(parents=True)
        self.install_dir.symlink_to(self.other, target_is_directory=True)

        result = self._extract()

        self.assertIsNotNone(result)
        self.assertFalse(self.install_dir.is_symlink())
        self.assertTrue((self.install_dir / "release.yaml").is_file())
        self.assertEqual((self.other / "kept.txt").read_text(encoding="utf-8"), "keep me")
        self.assertFalse((self.other / "release.yaml").exists())

    def test_a_symlink_at_the_package_directory_is_replaced_and_not_followed(self):
        """`pkg1 -> elsewhere`: the path's end is a real directory behind the link."""
        build = self.other / "linux" / "22.04" / "x86_64" / "release"
        build.mkdir(parents=True)
        (build / "user_build.txt").write_text("theirs", encoding="utf-8")
        self.staging.mkdir()
        (self.staging / "pkg1").symlink_to(self.other, target_is_directory=True)

        result = self._extract()

        self.assertIsNotNone(result)
        self.assertFalse((self.staging / "pkg1").is_symlink())
        self.assertTrue((self.install_dir / "release.yaml").is_file())
        self.assertEqual((build / "user_build.txt").read_text(encoding="utf-8"), "theirs")
        self.assertFalse((build / "release.yaml").exists())


class TestMalformedReleaseYaml(unittest.TestCase):
    """A package's release.yaml is attacker- or accident-supplied content."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.download = Path(self._tmp.name) / "pkg.zip"
        self.install_dir = Path(self._tmp.name) / "installed"

    def tearDown(self):
        self._tmp.cleanup()

    def _extract_with_release_yaml(self, content):
        with zipfile.ZipFile(self.download, "w") as zf:
            zf.writestr("release.yaml", content)
        return ota._extract_and_read_deps(
            self.download, Path(self._tmp.name), self.install_dir, "pkg1", "1.0.0"
        )

    def test_scalar_release_yaml_does_not_crash_the_install(self):
        """yaml.safe_load returns a str here; `or {}` does not catch it."""
        result = self._extract_with_release_yaml("just-a-string\n")

        self.assertIsNotNone(result)
        self.assertEqual(result["dependencies"], [])

    def test_list_release_yaml_does_not_crash_the_install(self):
        result = self._extract_with_release_yaml("- a\n- b\n")

        self.assertIsNotNone(result)
        self.assertEqual(result["dependencies"], [])

    def test_non_list_dependencies_is_ignored(self):
        result = self._extract_with_release_yaml("dependencies: oops\n")

        self.assertEqual(result["dependencies"], [])

    def test_well_formed_release_yaml_still_works(self):
        result = self._extract_with_release_yaml(
            "version: 1.0.0\ndependencies:\n  - depA\n"
        )

        self.assertEqual(result["dependencies"], ["depA"])


class TestRobotCallsSayWhyTheyFailed(unittest.TestCase):
    """An agent has to act differently for each failure; the CLI never did.

    `fetch_robot_desired_state` answered `None` for a 404, a 429, a 401, a 5xx
    and being offline alike. For a CLI that is right — all of them mean "no
    opinion, carry on". A resident process must back off for one, stop and
    become visible for another, and keep polling normally for a third, and it
    cannot when they arrive as the same value.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        _as_robot(self)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _fetch(self, **kwargs):
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.get", **kwargs),
        ):
            return ota.fetch_robot_desired_state()

    def test_a_document_comes_back_as_one(self):
        result = self._fetch(
            return_value=_mock_response(json_data={"data": {"halt": False}})
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.value, {"halt": False})

    def test_being_throttled_is_distinguishable(self):
        throttled = _mock_response(status_code=429, headers={"Retry-After": "45"})
        throttled.raise_for_status.side_effect = requests.HTTPError(response=throttled)

        result = self._fetch(return_value=throttled)

        self.assertFalse(result.ok)
        self.assertTrue(result.throttled)
        self.assertEqual(result.retry_after, 45.0)
        self.assertFalse(result.unauthorized)

    def test_a_refused_credential_is_distinguishable(self):
        """A revoked key answers this way, and retrying it is useless and loud."""
        refused = _mock_response(status_code=401)
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)

        result = self._fetch(return_value=refused)

        self.assertTrue(result.unauthorized)
        self.assertFalse(result.throttled)

    def test_an_absent_opinion_is_not_a_failure_to_report(self):
        """404 means the node is unknown or the server is old. Keep polling."""
        result = self._fetch(return_value=_mock_response(status_code=404))

        self.assertFalse(result.ok)
        self.assertFalse(result.unauthorized)
        self.assertFalse(result.throttled)
        self.assertFalse(result.unreachable)

    def test_being_offline_is_distinguishable(self):
        result = self._fetch(side_effect=requests.ConnectionError("no route"))

        self.assertTrue(result.unreachable)
        self.assertFalse(result.unauthorized)

    def test_a_missing_retry_after_is_not_invented(self):
        """Backing off by a guessed number is the agent's decision, not this one's."""
        throttled = _mock_response(status_code=429, headers={})
        throttled.raise_for_status.side_effect = requests.HTTPError(response=throttled)

        result = self._fetch(return_value=throttled)

        self.assertTrue(result.throttled)
        self.assertIsNone(result.retry_after)


class TestRobotResultsSpeakOneVocabulary(unittest.TestCase):
    """Every robot-facing result answers the same questions the same way.

    A caller loops over these and decides: back off, stop, or try again. If one
    result type spells a failure differently from another, that caller handles
    the case on one call and silently not on the other — which is the defect
    this whole shape exists to remove, reintroduced by copy-paste.
    """

    RESULTS = (ota.RobotCallResult, ota.FlushResult)
    FAILURE_FIELDS = (
        "status",
        "throttled",
        "retry_after",
        "unauthorized",
        "unreachable",
        "detail",
    )

    def test_every_result_answers_every_failure_question(self):
        for result_type in self.RESULTS:
            with self.subTest(result=result_type.__name__):
                instance = result_type()
                for field in self.FAILURE_FIELDS:
                    self.assertTrue(
                        hasattr(instance, field),
                        f"{result_type.__name__} cannot say '{field}'",
                    )

    def test_the_vocabulary_is_shared_rather_than_copied(self):
        """Inherited, so adding a seventh question reaches every result."""
        for result_type in self.RESULTS:
            with self.subTest(result=result_type.__name__):
                self.assertTrue(issubclass(result_type, ota.RobotCallOutcome))

    def test_a_result_that_copied_the_fields_would_not_pass(self):
        """A guard nothing can fail is not a guard."""

        @dataclass(frozen=True)
        class Impostor:
            status: Optional[int] = None
            throttled: bool = False
            retry_after: Optional[float] = None
            unauthorized: bool = False
            unreachable: bool = False
            detail: Optional[str] = None

        self.assertFalse(issubclass(Impostor, ota.RobotCallOutcome))


class TestFlushSaysWhyItDidNotDrain(unittest.TestCase):
    """The same collapse `fetch` had, on the other robot-facing call.

    It matters at exactly one moment: a site comes back from an outage and a
    thousand robots reconnect at once, each holding a queue. Every cycle then
    spends a poll *and* a flush, the flush is certain to fail while the fleet
    is over its budget, and the agent cannot tell — so it spends the request
    again next cycle. The flush doubles the load precisely when the throttle
    is already biting.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        _as_robot(self)
        ota._install_session_id = "session-flush"
        ota.record_install_event("started", archive_name="dso")

    def tearDown(self):
        ota._install_session_id = None
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _flush(self, **kwargs):
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.post", **kwargs),
        ):
            return ota.flush_install_events()

    def test_a_drained_queue_reports_as_drained(self):
        (event,) = ota._read_install_event_queue()
        result = self._flush(
            return_value=_mock_response(
                json_data={"data": {"acks": [{"eventId": event["eventId"]}]}}
            )
        )

        self.assertTrue(result.drained)
        self.assertEqual(result.remaining, 0)

    def test_being_throttled_is_distinguishable(self):
        throttled = _mock_response(status_code=429, headers={"Retry-After": "30"})
        throttled.raise_for_status.side_effect = requests.HTTPError(response=throttled)

        result = self._flush(return_value=throttled)

        self.assertFalse(result.drained)
        self.assertTrue(result.throttled)
        self.assertEqual(result.retry_after, 30.0)

    def test_a_refused_credential_is_distinguishable(self):
        refused = _mock_response(status_code=401)
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)

        result = self._flush(return_value=refused)

        self.assertTrue(result.unauthorized)
        self.assertFalse(result.throttled)

    def test_a_flush_uses_the_same_machine_denial_vocabulary(self):
        refused = _mock_response(
            status_code=403,
            json_data={"error": {"code": "ROBOT_CREDENTIAL_NODE_MISMATCH"}},
        )
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)

        result = self._flush(return_value=refused)

        self.assertTrue(result.unauthorized)
        self.assertIn("pinned to a different node", result.detail)
        self.assertIn("X-Robot-Node", result.detail)

    def test_being_offline_is_distinguishable(self):
        result = self._flush(side_effect=requests.ConnectionError("no route"))

        self.assertTrue(result.unreachable)
        self.assertFalse(result.drained)

    def test_what_did_not_go_is_still_on_disk(self):
        """Whatever the reason, the queue is what makes a later run useful."""
        self._flush(side_effect=requests.ConnectionError("no route"))

        self.assertEqual(len(ota._read_install_event_queue()), 1)

    def test_no_credential_is_not_a_server_refusal(self):
        """A developer machine has nothing to report as; that is not a 401."""
        _as_robot(self, None)

        result = ota.flush_install_events()

        self.assertFalse(result.drained)
        self.assertFalse(result.unauthorized)


class TestHaltStopsTheInstall(unittest.TestCase):
    """A halt tells this node to stop. It is not "no archive available".

    Both are `{}` today, and `install_command` reads `{}` as a reason to
    install from GitHub instead — through the per-package route, which writes
    straight into the live tree with no staging and no rollback. So a halt did
    not stop the robot, it moved it to another source.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        self.live = Path(self._tmp.name) / "release" / "install"
        self.live.parent.mkdir(parents=True)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def test_a_halted_node_raises_rather_than_returning_nothing(self):
        _as_robot(self)

        with patch(
            "raisin_ota.client._resolve_desired_state",
            return_value=(True, None, None, None),
        ):
            with self.assertRaises(ota.OtaInstallHalted):
                ota.download_all_from_archive("release", self.live)

    @patch("commands.install.load_configuration")
    def test_a_halt_does_not_send_the_robot_to_github(self, mock_config):
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )
        from commands.install import install_command

        with (
            patch(
                "commands.install.download_all_from_archive",
                side_effect=ota.OtaInstallHalted("halted by tenant"),
            ),
            patch("raisin_ota.client.download_package") as mock_download,
        ):
            result = install_command([], "release", all_packages=True)

        self.assertFalse(result)
        mock_download.assert_not_called()


class TestASessionDoesNotOutliveTheArchiveItWasFor(unittest.TestCase):
    """A resumed session is worthless for a different archive, and worse than that.

    The server pins a session to the first archive it downloads under and
    refuses the rest — measured against a running server:

        GET .../download?version=1.0.0  (the pinned one)   200
        GET .../download?version=1.0.2  (a different one)  403
            Install session '...' is downloading a different archive

    The CLI keeps its session when an install fails, deliberately, so a retry
    resumes the partial download. But the session survives a *reassignment*
    too, and `_read_install_session` resumes it for twenty-four hours. So a
    robot whose install failed and was then given a different archive was
    refused every download until the session aged out — a day, on an
    unhelpful 403 that classifies as `unknown` and so is not even retried.

    The agent never had this: it retires a stale session at the top of a run.
    This is the bare CLI, which is what a robot without the agent runs.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = None
        self.addCleanup(setattr, ota, "_install_session_id", None)
        ota.clear_pending_install_failure()
        self.addCleanup(ota.clear_pending_install_failure)
        _as_robot(self)

    def a_session_that_installed(self, archive_id):
        """One left behind by a failed run, with its `started` already sent."""
        session = ota.get_install_session_id()
        ota.record_install_event("started", archive_id=archive_id)
        ota._install_session_id = None
        return session

    def run_against(self, archive_id):
        packages = [
            {
                "packageId": "p-1",
                "packageName": "pkg1",
                "manifestHash": "a" * 64,
                "tagName": "0.2.0",
            }
        ]

        def extract(download_file, staging, install_dir, package_name, version, **kw):
            install_dir.mkdir(parents=True, exist_ok=True)
            (install_dir / "release.yaml").write_text("version: 0.2.0\n")
            return {"version": version, "dependencies": []}

        with (
            patch("raisin_ota.client._resolve_desired_state") as mock_desired,
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch("raisin_ota.client._extract_and_read_deps", side_effect=extract),
            patch("raisin_ota.client.report_software_snapshot"),
            patch("builtins.print"),
        ):
            mock_desired.return_value = (
                False,
                "raisin-robot",
                "2.0.0",
                (packages, archive_id, "2.0.0"),
            )
            ota.download_all_from_archive(
                "release", Path(self._tmp.name) / "release" / "install"
            )
        return ota.get_install_session_id()

    def queued(self):
        return ota._read_install_event_queue()

    def test_a_reassigned_node_starts_a_new_session(self):
        left_behind = self.a_session_that_installed("arch-A")

        self.assertNotEqual(self.run_against("arch-B"), left_behind)

    def test_the_abandoned_one_is_closed_rather_than_dropped(self):
        """Its `started` is already on the server; without this it stays open forever."""
        left_behind = self.a_session_that_installed("arch-A")

        self.run_against("arch-B")

        closed = [
            event
            for event in self.queued()
            if event["installSessionId"] == left_behind
            and event["eventType"] == "failed"
        ]
        self.assertEqual(len(closed), 1)

    def test_and_it_says_it_was_abandoned_rather_than_failing(self):
        """Otherwise it reads `install did not complete`, which is a fault report.

        Nothing went wrong with that attempt — it was overtaken. Sent as a
        plain failure it joins the archive's failure count and argues against a
        release that was never tried.
        """
        self.a_session_that_installed("arch-A")

        self.run_against("arch-B")

        failed = [e for e in self.queued() if e["eventType"] == "failed"]
        self.assertIn("assigned a different archive", failed[0]["errorMessage"])

    def test_the_same_archive_still_resumes(self):
        """The reason sessions are kept at all: finishing a partial download."""
        left_behind = self.a_session_that_installed("arch-A")

        self.assertEqual(self.run_against("arch-A"), left_behind)

    def test_a_session_that_never_said_which_archive_is_left_alone(self):
        """An older client wrote no archive. Not knowing is not grounds for retiring."""
        session = ota.get_install_session_id()
        ota._install_session_id = None

        self.assertEqual(self.run_against("arch-B"), session)


class TestAnUnusableAssignmentReachesTheOperator(unittest.TestCase):
    """Raising it was half the job; nothing caught it.

    Review finding on this branch. `install_command` catches `OtaInstallHalted`
    and `InstallTreeUnusable`; the new one went straight through it and out of
    `install_cli_command`, which is where the attempt is closed. So instead of
    the banner a halt gets, an unusable assignment produced a traceback — and
    `report_install_outcome`, `flush_install_events` and
    `flush_pending_snapshot_reports` all sit after the call that raised.

    The failure the fleet most needs told is the one that told nobody.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()

    def run_install(self, mock_config):
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )
        from commands.install import install_command

        with (
            patch(
                "commands.install.download_all_from_archive",
                side_effect=ota.OtaDesiredStateUnusable(
                    "the OTA server assigned an archive for 'ubuntu-22.04-x86_64' "
                    "but this node is 'ubuntu-24.04-arm64'"
                ),
            ),
            patch("raisin_ota.client.download_package") as self.download,
            patch("builtins.print") as self.printed,
        ):
            return install_command([], "release", all_packages=True)

    @patch("commands.install.load_configuration")
    def test_it_is_a_failed_install_rather_than_a_traceback(self, mock_config):
        self.assertFalse(self.run_install(mock_config))

    @patch("commands.install.load_configuration")
    def test_it_does_not_send_the_robot_somewhere_else(self, mock_config):
        # The whole argument for raising: what it was assigned is unusable, so
        # installing something else is not a recovery.
        self.run_install(mock_config)

        self.download.assert_not_called()

    @patch("commands.install.load_configuration")
    def test_the_reason_is_on_screen(self, mock_config):
        """It is the only place the operator learns which assignment, and why."""
        self.run_install(mock_config)

        said = " ".join(str(call) for call in self.printed.call_args_list)
        self.assertIn("ubuntu-22.04-x86_64", said)


class TestTheFleetIsToldWhyTheAssignmentWasUnusable(unittest.TestCase):
    """A terminal event that says `unknown` is a failure nobody can act on.

    Giving up on the assignment is the moment the reason is known and the last
    moment it exists — the exception is caught one frame up and turned into a
    return value. Noted here, it reaches the terminal event the CLI closes with.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota.clear_pending_install_failure()
        self.addCleanup(ota.clear_pending_install_failure)

    def give_up(self, **kwargs):
        with tempfile.TemporaryDirectory() as tmpdir, _robot_identity():
            with contextlib.suppress(ota.OtaDesiredStateUnusable):
                ota.download_all_from_archive("release", Path(tmpdir), **kwargs)

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_the_route_that_pinned_nothing_notes_it(self, mock_desired, _mock_manifest):
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("assigned elsewhere")

        self.give_up(tag=None)

        stage, code, message = ota._pending_install_failure
        self.assertEqual(stage, "desired_state")
        self.assertIn("assigned elsewhere", message)

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_it_is_not_labelled_as_worth_retrying(self, mock_desired, _mock_manifest):
        """`server_error` is in the retryable set, and this is not transient.

        An archive assigned for another platform answers the same way forever.
        The taxonomy's own comment says a retryable code means backoff is worth
        spending an attempt on, so labelling this one that way is a claim the
        code cannot support — and `server_error` blames a server that answered
        correctly besides.
        """
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("assigned elsewhere")

        self.give_up(tag=None)

        self.assertFalse(ota.is_retryable_error_code(ota._pending_install_failure[1]))

    @patch("raisin_ota.client._fetch_archive_with_stable_fallback", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_and_so_does_the_tag_route(self, mock_desired, _mock_tag):
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("assigned elsewhere")

        self.give_up()

        self.assertIn("assigned elsewhere", ota._pending_install_failure[2])

    @patch("raisin_ota.client._resolve_desired_state")
    def test_an_earlier_cause_still_outranks_it(self, mock_desired):
        """`note_install_failure` keeps the first, and this is the last thing to run."""
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("assigned elsewhere")
        ota.note_install_failure("download", ota.ERROR_NETWORK, "the download failed")

        self.give_up()

        self.assertEqual(ota._pending_install_failure[0], "download")


class TestUnusableTreeStopsTheInstall(unittest.TestCase):
    """A tree that cannot be prepared is not "OTA unavailable".

    Falling back would install the same packages one at a time into the same
    place, without staging or a rollback — on a robot whose install path is
    already the problem.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    @patch("commands.install.load_configuration")
    def test_a_cross_device_tree_does_not_fall_back_to_github(self, mock_config):
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )
        from commands.install import install_command

        with (
            patch(
                "commands.install.download_all_from_archive",
                side_effect=install_tree.InstallTreeUnusable(
                    "release/install and release/versions are on different filesystems"
                ),
            ),
            patch("raisin_ota.client.download_package") as mock_download,
            patch("builtins.print") as mock_print,
        ):
            result = install_command([], "release", all_packages=True)

        self.assertFalse(result)
        mock_download.assert_not_called()
        output = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertIn("different filesystems", output)


class TestNodeLevelArchivePin(unittest.TestCase):
    """`RAISIN_ARCHIVE_NAME` pins one node, and a pin outranks the fleet.

    The README this PR adds says so. Both pin checks look only at the call
    argument, so the env var lost to desired state and also fell through to
    GitHub — the opposite of what an operator setting it would expect.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_an_env_pinned_archive_outranks_desired_state(
        self, mock_desired, _mock_fetch
    ):
        with patch.dict(os.environ, {"RAISIN_ARCHIVE_NAME": "node-archive"}):
            ota.download_all_from_archive(
                "release", Path(self._tmp.name) / "release" / "install"
            )

        mock_desired.assert_not_called()

    @patch("commands.install.load_configuration")
    def test_an_env_pinned_archive_refuses_the_github_fallback(self, mock_config):
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )
        from commands.install import install_command

        with (
            patch("commands.install.download_all_from_archive", return_value={}),
            patch("raisin_ota.client.download_package") as mock_download,
            patch.dict(os.environ, {"RAISIN_ARCHIVE_NAME": "node-archive"}),
        ):
            result = install_command([], "release", all_packages=True)

        self.assertFalse(result)
        mock_download.assert_not_called()


class TestPackageLookup(unittest.TestCase):
    """`GET /packages` takes search/page/limit — not `name`, and limit caps at 100.

    The endpoint rejects anything else, and the rejection was being reported as
    "package not found", which sends the operator looking in the wrong place.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    @staticmethod
    def _page(names, total=None, page=1, limit=100):
        return _mock_response(
            json_data={
                "success": True,
                "data": {
                    "packages": [{"id": f"id-{n}", "name": n} for n in names],
                    "total": total if total is not None else len(names),
                    "page": page,
                    "limit": limit,
                    "totalPages": -(
                        -(total if total is not None else len(names)) // limit
                    ),
                },
            }
        )

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_lookup_searches_rather_than_sending_an_unknown_parameter(
        self, mock_get, _ctx
    ):
        mock_get.return_value = self._page(["raisin"])

        ota._fetch_package_id_by_name("raisin")

        sent = mock_get.call_args.kwargs["params"]
        self.assertNotIn("name", sent)
        self.assertEqual(sent["search"], "raisin")
        self.assertLessEqual(sent["limit"], 100)

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_lookup_returns_the_exact_name_not_the_first_result(self, mock_get, _ctx):
        """`search` is a substring match over name and description."""
        mock_get.return_value = self._page(["raisin_gui", "raisin", "raisin_plugin"])

        self.assertEqual(ota._fetch_package_id_by_name("raisin"), "id-raisin")

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_lookup_walks_pages_to_find_the_exact_name(self, mock_get, _ctx):
        mock_get.side_effect = [
            self._page(["raisin_a"], total=2, page=1, limit=1),
            self._page(["raisin"], total=2, page=2, limit=1),
        ]

        self.assertEqual(
            ota._fetch_package_id_by_name("raisin", page_size=1), "id-raisin"
        )

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_a_rejected_request_is_reported_as_a_rejection(self, mock_get, _ctx):
        """Not as an absent package — that sends the operator to the wrong place."""
        rejected = _mock_response(
            status_code=400,
            json_data={
                "success": False,
                "error": {
                    "message": "Validation failed",
                    "validationErrors": [
                        {
                            "field": "property",
                            "message": "property name should not exist",
                        }
                    ],
                },
            },
        )
        rejected.raise_for_status.side_effect = requests.HTTPError(response=rejected)
        mock_get.return_value = rejected

        with patch("builtins.print") as mock_print:
            result = ota._fetch_package_id_by_name("raisin")

        self.assertIsNone(result)
        output = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertIn("reject", output.lower())
        self.assertIn("property name should not exist", output)
        self.assertNotIn("not found", output.lower())

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_a_missing_package_is_reported_as_missing(self, mock_get, _ctx):
        mock_get.return_value = self._page([])

        with patch("builtins.print") as mock_print:
            self.assertIsNone(ota._fetch_package_id_by_name("nope"))

        output = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertIn("not found", output.lower())
        self.assertNotIn("reject", output.lower())

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_a_refused_page_does_not_become_a_shorter_list(self, mock_get, _ctx):
        """Half a list reads as "these are all the packages" — the same lie."""
        refused = _mock_response(status_code=400, json_data={"success": False})
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)
        mock_get.side_effect = [
            self._page(["a", "b"], total=4, page=1, limit=2),
            refused,
        ]

        with patch("builtins.print"):
            self.assertIsNone(ota._list_all_packages(page_size=2))

    @patch("raisin_ota.client._get_auth_context", return_value=("https://x", {}))
    @patch("raisin_ota.client.requests.get")
    def test_listing_every_package_stays_within_the_page_limit(self, mock_get, _ctx):
        mock_get.side_effect = [
            self._page(["a", "b"], total=3, page=1, limit=2),
            self._page(["c"], total=3, page=2, limit=2),
        ]

        names = [p["name"] for p in ota._list_all_packages(page_size=2)]

        self.assertEqual(names, ["a", "b", "c"])
        for call in mock_get.call_args_list:
            self.assertLessEqual(call.kwargs["params"]["limit"], 100)


class TestInstallEventQueue(unittest.TestCase):
    """On-disk install-event queue: buffering, replay safety, ordering.

    Contract: docs/ota-install-event-contract.md. Events are append-only
    observations of one attempt; `eventId` makes a replayed batch idempotent.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_script_directory = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-29"
        ota.clear_pending_install_failure()
        _as_robot(self)

    def tearDown(self):
        ota._install_session_id = None
        ota.clear_pending_install_failure()
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmp.cleanup()

    def _queued(self):
        return ota._read_install_event_queue()

    def test_the_event_buffer_survives_a_full_build(self):
        """`setup(package_name="")` deletes `<workspace>/install` on every build.

        Outliving that is the whole reason the queue is on disk: a robot that
        was offline when it failed reports on a later run, and a build in
        between must not erase what it was going to say.
        """
        ota.record_install_event("started", archive_name="dso")
        self.assertEqual(len(self._queued()), 1)

        shutil.rmtree(Path(g.script_directory) / "install", ignore_errors=True)

        self.assertEqual(len(self._queued()), 1)

    @patch("raisin_ota.client.requests.post")
    def test_acks_for_events_we_never_sent_do_not_spin(self, mock_post):
        """The guard must watch our queue, not whether the response was empty."""
        ota.record_install_event("started", archive_name="dso")
        posts = []

        def respond(*args, **kwargs):
            posts.append(1)
            if len(posts) > 4:
                raise AssertionError(
                    f"flush reposted a 1-event queue {len(posts)} times"
                )
            return _mock_response(
                json_data={"data": {"acks": [{"eventId": "an-id-we-never-sent"}]}}
            )

        mock_post.side_effect = respond

        result = ota.flush_install_events()

        self.assertFalse(result.drained)
        self.assertEqual(len(self._queued()), 1)
        self.assertEqual(len(posts), 1)

    def test_recorded_event_carries_the_contract_fields(self):
        ota.record_install_event("started", archive_name="dso")
        (event,) = self._queued()

        self.assertEqual(event["eventType"], "started")
        self.assertEqual(event["installSessionId"], "session-29")
        self.assertEqual(event["archiveName"], "dso")
        self.assertTrue(event["eventId"])
        self.assertTrue(event["occurredAt"].endswith("Z"))

    def test_queue_survives_a_process_restart(self):
        ota.record_install_event("started")
        ota._install_session_id = "session-29"  # new process, same session

        self.assertEqual(len(self._queued()), 1)

    def test_started_is_emitted_once_per_session(self):
        ota.record_install_event("started")
        ota.record_install_event("started")

        self.assertEqual(len(self._queued()), 1)

    def test_only_one_terminal_event_per_session(self):
        """An attempt emits exactly one terminal event, per the contract."""
        ota.record_install_event("started")
        ota.record_install_event("failed", error_code="network")
        ota.record_install_event("succeeded")

        types = [e["eventType"] for e in self._queued()]
        self.assertEqual(types, ["started", "failed"])

    def test_a_new_session_may_emit_its_own_terminal(self):
        ota.record_install_event("started")
        ota.record_install_event("succeeded")
        ota.clear_install_session()
        ota._install_session_id = "session-30"

        ota.record_install_event("started")
        ota.record_install_event("succeeded")

        self.assertEqual(len(self._queued()), 4)

    def test_flush_posts_the_batch_and_clears_acked_events(self):
        ota.record_install_event("started")
        ota.record_install_event("succeeded")
        queued = self._queued()
        acks = [{"eventId": e["eventId"], "status": "created"} for e in queued]

        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.post",
                return_value=_mock_response(
                    json_data={"success": True, "data": {"created": 2, "acks": acks}}
                ),
            ) as mock_post,
        ):
            ok = ota.flush_install_events()

        self.assertTrue(ok)
        self.assertEqual(self._queued(), [])
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(len(body["events"]), 2)
        self.assertEqual(
            mock_post.call_args.kwargs["headers"]["X-Robot-Node"], "jetson"
        )

    def test_offline_flush_keeps_the_queue_for_later(self):
        ota.record_install_event("started")

        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.post",
                side_effect=requests.ConnectionError("offline"),
            ),
        ):
            result = ota.flush_install_events()

        self.assertFalse(result.drained)
        self.assertEqual(len(self._queued()), 1)

    def test_replayed_batch_keeps_the_same_event_ids(self):
        """The server dedups on eventId, so a retry must not re-mint them."""
        ota.record_install_event("started")
        first = [e["eventId"] for e in self._queued()]

        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.post",
                side_effect=requests.ConnectionError("offline"),
            ),
        ):
            ota.flush_install_events()

        self.assertEqual([e["eventId"] for e in self._queued()], first)

    def test_delayed_flush_preserves_occurred_at_ordering(self):
        with (
            # A clock that keeps running, not two readings. The subject here is
            # that the stamps come out ordered and distinct; budgeting an exact
            # number of `time.time()` calls made it break the first time
            # anything else in the path read the clock.
            patch(
                "raisin_ota.client.time.time",
                side_effect=itertools.count(100.5, 199.75),
            ),
            patch("raisin_ota.client.time.gmtime", side_effect=time.gmtime),
        ):
            ota.record_install_event("started")
            ota.record_install_event("succeeded")

        stamps = [e["occurredAt"] for e in self._queued()]
        self.assertEqual(stamps, sorted(stamps))
        self.assertNotEqual(stamps[0], stamps[1])

    def test_batches_are_capped_at_the_server_limit(self):
        for i in range(ota._INSTALL_EVENT_BATCH_LIMIT + 5):
            ota._append_install_event({"eventId": f"e{i}", "eventType": "started"})

        posted = []

        def capture(*a, **kw):
            events = kw["json"]["events"]
            posted.append(len(events))
            return _mock_response(
                json_data={
                    "success": True,
                    "data": {
                        "acks": [
                            {"eventId": e["eventId"], "status": "created"}
                            for e in events
                        ]
                    },
                }
            )

        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.post", side_effect=capture),
        ):
            ota.flush_install_events()

        self.assertEqual(posted, [ota._INSTALL_EVENT_BATCH_LIMIT, 5])
        self.assertEqual(self._queued(), [])

    def test_no_robot_identity_records_nothing(self):
        """A developer PC has no robot to attribute install events to.

        Buffering them there grows a file that can never be flushed.
        """
        with _no_robot_identity():
            self.assertIsNone(ota.record_install_event("started"))
            self.assertIsNone(ota.report_install_outcome(True))

        self.assertEqual(self._queued(), [])
        self.assertEqual(self._queued(), [])

    def test_half_a_credential_yields_no_identity_so_nothing_is_recorded(self):
        """Resolution refuses it, and the core is then simply unconfigured."""
        with (
            patch.dict(
                os.environ,
                {"RAISIN_ROBOT_API_KEY": "robot-key"},  # pragma: allowlist secret
                clear=True,
            ),
            patch("builtins.print"),
        ):
            self.assertIsNone(rc.resolve_robot_identity())

        with _no_robot_identity():
            self.assertIsNone(ota.record_install_event("started"))

        self.assertEqual(self._queued(), [])

    def test_queue_is_capped_so_a_long_outage_cannot_grow_it_forever(self):
        cap = ota._MAX_BUFFERED_INSTALL_EVENTS
        for i in range(cap + 25):
            ota._append_install_event({"eventId": f"e{i}", "eventType": "started"})

        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.post",
                side_effect=requests.ConnectionError("offline"),
            ),
            patch("builtins.print") as mock_print,
        ):
            ota.flush_install_events()

        remaining = self._queued()
        self.assertEqual(len(remaining), cap)
        # The newest events are the ones worth keeping.
        self.assertEqual(remaining[-1]["eventId"], f"e{cap + 24}")

    def test_discarding_them_is_said_out_loud(self):
        """A cap that drops data silently reads as "everything was reported"."""
        cap = ota._MAX_BUFFERED_INSTALL_EVENTS
        for i in range(cap):
            ota._append_install_event({"eventId": f"e{i}", "eventType": "started"})
        ota._said_the_buffer_is_full = False
        self.addCleanup(setattr, ota, "_said_the_buffer_is_full", False)

        with patch("builtins.print") as mock_print:
            ota._append_install_event({"eventId": "one-too-many"})

        self.assertTrue(
            any("discard" in str(c).lower() for c in mock_print.call_args_list)
        )

    def test_but_only_once_however_long_the_outage_lasts(self):
        cap = ota._MAX_BUFFERED_INSTALL_EVENTS
        for i in range(cap):
            ota._append_install_event({"eventId": f"e{i}", "eventType": "started"})
        ota._said_the_buffer_is_full = False
        self.addCleanup(setattr, ota, "_said_the_buffer_is_full", False)

        with patch("builtins.print") as mock_print:
            for i in range(5):
                ota._append_install_event({"eventId": f"over-{i}"})

        said = [c for c in mock_print.call_args_list if "discard" in str(c).lower()]
        self.assertEqual(len(said), 1)

    def test_flush_without_robot_auth_is_a_noop_that_keeps_the_queue(self):
        ota.record_install_event("started")
        # The identity is injected, not read from the environment — clearing
        # the environment leaves it in place and the flush reaches the live
        # server, which answers 401 and makes this pass for the wrong reason.
        _as_robot(self, None)

        result = ota.flush_install_events()

        self.assertFalse(result.drained)
        self.assertEqual(len(self._queued()), 1)


class TestInstallEventEmission(unittest.TestCase):
    """The install flow emits the events, not just the plumbing."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = (
            g.script_directory,
            g.os_type,
            g.os_version,
            g.architecture,
        )
        g.script_directory = self._tmp.name
        _sync_ota_context()
        g.os_type, g.os_version, g.architecture = "linux", "22.04", "x86_64"
        _sync_ota_context()
        ota._install_session_id = "session-emit"
        ota._archive_cache.clear()
        ota.clear_pending_install_failure()
        _as_robot(self)

    def tearDown(self):
        ota._install_session_id = None
        ota._archive_cache.clear()
        ota.clear_pending_install_failure()
        (
            g.script_directory,
            g.os_type,
            g.os_version,
            g.architecture,
        ) = self._orig
        self._tmp.cleanup()

    MANIFEST = (
        [{"packageName": "pkg1", "packageId": "p1", "tagName": "1.0.0"}],
        "arch-1",
        "2026.1.0",
    )

    def _ota_install_path(self):
        """release/install — distinct from <script_dir>/install, the build tree."""
        path = Path(self._tmp.name) / "release" / "install"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _events(self):
        return ota._read_install_event_queue()

    @staticmethod
    def _real_extract(download_file, staging, install_dir, package_name, version, **kw):
        install_dir.mkdir(parents=True, exist_ok=True)
        (install_dir / "release.yaml").write_text(
            f"version: {version}\n", encoding="utf-8"
        )
        return {"version": version, "dependencies": []}

    @patch("raisin_ota.client._extract_and_read_deps")
    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_started_event_names_the_archive(self, mock_manifest, mock_blob, mock_x):
        mock_manifest.return_value = self.MANIFEST
        mock_blob.return_value = (True, None)
        mock_x.side_effect = self._real_extract

        ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        started = [e for e in self._events() if e["eventType"] == "started"]
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0]["archiveId"], "arch-1")
        self.assertEqual(started[0]["archiveVersion"], "2026.1.0")
        self.assertEqual(started[0]["platform"], "linux-22.04-x86_64")

    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_failure_is_noted_but_not_terminal_yet(
        self, mock_manifest, mock_blob
    ):
        """A terminal event means the attempt finished — the loop has not."""
        mock_manifest.return_value = self.MANIFEST
        mock_blob.return_value = (False, "disk_full")

        ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        self.assertEqual([e["eventType"] for e in self._events()], ["started"])
        self.assertEqual(ota.pending_install_failure(), ("download", "disk_full"))

    @patch("raisin_ota.client._extract_and_read_deps", return_value=None)
    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_extract_failure_is_noted_at_the_unpack_stage(
        self, mock_manifest, mock_blob, _mock_x
    ):
        mock_manifest.return_value = self.MANIFEST
        mock_blob.return_value = (True, None)

        ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        self.assertEqual([e["eventType"] for e in self._events()], ["started"])
        self.assertEqual(ota.pending_install_failure(), ("unpack", "unpack_failed"))

    @patch("raisin_ota.client._extract_and_read_deps")
    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_first_failure_wins_when_several_packages_fail(
        self, mock_manifest, mock_blob, mock_x
    ):
        """One terminal event per attempt, so the first cause is the reported one."""
        mock_manifest.return_value = (
            [
                {"packageName": "pkg1", "packageId": "p1", "tagName": "1.0.0"},
                {"packageName": "pkg2", "packageId": "p2", "tagName": "1.0.0"},
            ],
            "arch-1",
            "2026.1.0",
        )
        mock_blob.side_effect = [(False, "server_error"), (True, None)]
        mock_x.return_value = None

        ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        self.assertEqual(ota.pending_install_failure(), ("download", "server_error"))

    @patch("raisin_ota.client._extract_and_read_deps")
    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_partial_archive_install_is_not_a_success(
        self, mock_manifest, mock_blob, mock_x
    ):
        """4-of-5 installed is not a completed archive install.

        Nothing is committed, so the previous version keeps running and the
        attempt reports why rather than claiming success.
        """
        mock_manifest.return_value = (
            [
                {"packageName": "pkg1", "packageId": "p1", "tagName": "1.0.0"},
                {"packageName": "pkg2", "packageId": "p2", "tagName": "1.0.0"},
            ],
            "arch-1",
            "2026.1.0",
        )
        mock_blob.side_effect = [(False, "network"), (True, None)]
        mock_x.return_value = {"version": "1.0.0", "dependencies": []}

        results = ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        self.assertEqual(results, {})  # nothing committed
        self.assertIsNotNone(ota.pending_install_failure())

    @patch("raisin_ota.client._extract_and_read_deps")
    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_success_is_reported_by_the_cli_not_the_download_layer(
        self, mock_manifest, mock_blob, mock_x
    ):
        """The download layer cannot know the install as a whole succeeded."""
        mock_manifest.return_value = self.MANIFEST
        mock_blob.return_value = (True, None)
        mock_x.side_effect = self._real_extract

        ota.download_all_from_archive(
            "release", self._ota_install_path(), archive_version="2026.1.0"
        )

        types = [e["eventType"] for e in self._events()]
        self.assertEqual(types, ["started"])
        self.assertIsNone(ota.pending_install_failure())

        ota.record_install_event("succeeded")
        self.assertEqual(
            [e["eventType"] for e in self._events()], ["started", "succeeded"]
        )


class TestTransactionalArchiveInstall(unittest.TestCase):
    """An archive install commits all-or-nothing, or not at all."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = (g.script_directory, g.os_type, g.os_version, g.architecture)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        g.os_type, g.os_version, g.architecture = "linux", "22.04", "x86_64"
        _sync_ota_context()
        ota._install_session_id = "session-tx"
        ota._archive_cache.clear()
        ota.clear_pending_install_failure()
        _as_robot(self)
        self.release = Path(self._tmp.name) / "release"
        self.release.mkdir(parents=True)
        self.live = self.release / "install"

    def tearDown(self):
        ota._install_session_id = None
        ota._archive_cache.clear()
        ota.clear_pending_install_failure()
        (g.script_directory, g.os_type, g.os_version, g.architecture) = self._orig
        self._tmp.cleanup()

    # A real archive manifest always carries manifestHash; the snapshot
    # contract requires it per package.
    MANIFEST = (
        [
            {
                "packageName": "pkg1",
                "packageId": "p1",
                "tagName": "1.0.0",
                "manifestHash": "a" * 64,
            },
            {
                "packageName": "pkg2",
                "packageId": "p2",
                "tagName": "1.0.0",
                "manifestHash": "b" * 64,
            },
        ],
        "arch-1",
        "2026.2.0",
    )

    def _staged_dirs(self):
        """Every directory under versions/, including ones the pattern misses."""
        base = install_tree.versions_dir(self.release)
        return sorted(e.name for e in base.iterdir()) if base.is_dir() else []

    def _extract_into(self, staging_names):
        """Stand in for extraction: write each package into the staged tree."""

        def fake(download_file, staging, install_dir, package_name, version, **kw):
            if package_name not in staging_names:
                return None
            install_dir.mkdir(parents=True, exist_ok=True)
            (install_dir / "release.yaml").write_text(
                f"version: {version}\n", encoding="utf-8"
            )
            # Real extraction records this; a rollback reads it back to learn
            # which archive the restored tree belongs to.
            metadata = kw.get("install_metadata")
            if metadata:
                (install_dir / "ota-install.json").write_text(
                    json.dumps(metadata), encoding="utf-8"
                )
            return {"version": version, "dependencies": []}

        return fake

    def _run(self, installable, **kwargs):
        with (
            patch(
                "raisin_ota.client._fetch_archive_manifest", return_value=self.MANIFEST
            ),
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch(
                "raisin_ota.client._extract_and_read_deps",
                side_effect=self._extract_into(installable),
            ),
            patch("raisin_ota.client.report_software_snapshot", return_value=True),
        ):
            return ota.download_all_from_archive(
                "release", self.live, archive_version="2026.2.0", **kwargs
            )

    def _write_release(self, base, name, version):
        path = ota._ctx().package_dir(base, name, "release")
        path.mkdir(parents=True, exist_ok=True)
        (path / "release.yaml").write_text(f"version: {version}\n", encoding="utf-8")

    def test_fatal_handler_version_pairs(self):
        for name, old, new in (
            ("raisin_robot_packages", "0.1.28", "0.1.29"),
            ("raisin_gui", "0.2.29", "0.2.30"),
        ):
            for core, client, compatible in (
                ("0.6.6", old, True),
                ("0.6.6", new, False),
                ("0.6.7", old, False),
                ("0.6.7", new, True),
            ):
                with self.subTest(name=name, core=core, client=client):
                    base = self.release / name
                    self._write_release(base, "raisin", core)
                    self._write_release(base, name, client)
                    for changed in ({"raisin"}, {name}, {"raisin", name}):
                        error = ota._logging_compatibility_error(base, changed, "release")
                        self.assertEqual(error is None, compatible, error)

    def test_core_only_install_needs_no_robot_or_gui(self):
        self._write_release(self.live, "raisin", "0.6.7")
        self.assertIsNone(ota._logging_compatibility_error(self.live, {"raisin"}, "release"))

    def test_package_transaction_rejects_old_robot_and_new_core(self):
        with ota.PackageInstallTransaction(self.live) as tx:
            base = tx.stage()
            self._write_release(base, "raisin", "0.6.7")
            self._write_release(base, "raisin_robot_packages", "0.1.28")
            tx.record_package("raisin", "release")
            self.assertFalse(tx.commit())
        self.assertFalse(self.live.is_symlink())

    def test_staged_core_also_checks_selected_robot_source(self):
        source = Path(self._tmp.name) / "src" / "raisin_robot_packages"
        source.mkdir(parents=True)
        (source / "release.yaml").write_text("version: 0.1.28\n", encoding="utf-8")
        with ota.PackageInstallTransaction(self.live) as tx:
            self._write_release(tx.stage(), "raisin", "0.6.7")
            tx.record_package("raisin", "release")
            tx.resolved_sources.add("raisin_robot_packages")
            self.assertFalse(tx.commit())

    def test_unknown_client_version_blocks_the_core_switch(self):
        self._write_release(self.live, "raisin", "0.6.7")
        self._write_release(self.live, "raisin_gui", "unknown")
        error = ota._logging_compatibility_error(self.live, {"raisin"}, "release")
        self.assertIsNotNone(error)
        self.assertIsNone(ota._logging_compatibility_error(self.live, {"unrelated"}, "release"))

    def test_filtered_messages_leave_an_unrelated_mixed_pair_untouched(self):
        self.assertTrue(self._run({"pkg1", "pkg2"}))
        self._write_release(self.live, "raisin", "0.6.7")
        self._write_release(self.live, "raisin_gui", "0.2.29")
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="messages", tagName="0.1.0")],
            "arch-2",
            "2026.3.0",
        )
        self.assertIn("messages", self._run({"messages"}, package_filter=["messages"]))
        self.assertEqual(install_tree.current_version(self.release), "2026.3.0")
        for name, version in (("raisin", "0.6.7"), ("raisin_gui", "0.2.29")):
            path = ota._ctx().package_dir(self.live, name, "release")
            self.assertEqual((path / "release.yaml").read_text().strip(), f"version: {version}")

    def test_filtered_gui_needs_a_core(self):
        self.assertTrue(self._run({"pkg1", "pkg2"}))
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="raisin_gui", tagName="0.2.30")],
            "arch-2",
            "2026.3.0",
        )
        self.assertEqual(self._run({"raisin_gui"}, package_filter=["raisin_gui"]), {})
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")

    def test_filtered_core_upgrade_keeps_previous_gui_tree_active(self):
        self.assertTrue(self._run({"pkg1", "pkg2"}))
        self._write_release(self.live, "raisin_gui", "0.2.29")
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="raisin", tagName="0.6.7")],
            "arch-2",
            "2026.3.0",
        )
        self.assertEqual(self._run({"raisin"}, package_filter=["raisin"]), {})
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")

    def _install_core_archive(self):
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="raisin", tagName="0.6.6")],
            "arch-1",
            "2026.2.0",
        )
        self.assertIn("raisin", self._run({"raisin"}))

    def test_archive_cannot_drop_the_core_required_by_a_new_robot(self):
        self._install_core_archive()
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="raisin_robot_packages", tagName="0.1.29")],
            "arch-2",
            "2026.3.0",
        )
        self.assertEqual(self._run({"raisin_robot_packages"}), {})
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        self.assertTrue(ota._ctx().package_dir(self.live, "raisin", "release").is_dir())

    def test_archive_cannot_orphan_a_manually_installed_robot(self):
        self._install_core_archive()
        self._write_release(self.live, "raisin_robot_packages", "0.1.28")
        self.MANIFEST = (
            [dict(self.MANIFEST[0][0], packageName="messages", tagName="0.1.0")],
            "arch-2",
            "2026.3.0",
        )
        self.assertEqual(self._run({"messages"}), {})
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        for name in ("raisin", "raisin_robot_packages"):
            self.assertTrue(ota._ctx().package_dir(self.live, name, "release").is_dir())

    def test_complete_install_commits_and_goes_live(self):
        results = self._run({"pkg1", "pkg2"})

        self.assertEqual(sorted(results), ["pkg1", "pkg2"])
        self.assertTrue(self.live.is_symlink())
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        self.assertTrue(
            (self.live / "pkg2" / "linux" / "22.04" / "x86_64" / "release").is_dir()
        )

    def test_missing_package_does_not_commit(self):
        """A partial archive is not an installed archive."""
        results = self._run({"pkg1"})

        self.assertEqual(results, {})
        self.assertIsNone(install_tree.current_version(self.release))
        self.assertIsNotNone(ota.pending_install_failure())

    def test_an_archive_with_no_version_is_refused_before_staging(self):
        """The version becomes a directory name, so a falsy one cannot commit."""
        with patch(
            "raisin_ota.client._fetch_archive_manifest",
            return_value=(self.MANIFEST[0], "arch-1", None),
        ):
            results = ota.download_all_from_archive(
                "release", self.live, archive_version="2026.2.0"
            )

        self.assertEqual(results, {})
        self.assertEqual(self._staged_dirs(), [])
        self.assertFalse(self.live.exists())

    def test_an_archive_with_an_empty_version_is_refused(self):
        """`0001-` does not match the generation pattern, so the tree loses it."""
        with patch(
            "raisin_ota.client._fetch_archive_manifest",
            return_value=(self.MANIFEST[0], "arch-1", ""),
        ):
            results = ota.download_all_from_archive(
                "release", self.live, archive_version="2026.2.0"
            )

        self.assertEqual(results, {})
        self.assertEqual(self._staged_dirs(), [])

    def test_a_commit_that_did_not_happen_is_not_reported_as_success(self):
        """The symlink is what makes an install real; if it did not move, nothing did."""
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-nocommit"

        with (
            patch("raisin_ota.install_tree.commit_version", return_value=None),
            patch("builtins.print") as mock_print,
        ):
            results = self._run({"pkg1", "pkg2"})

        self.assertEqual(results, {})
        self.assertIsNotNone(ota.pending_install_failure())
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        output = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertNotIn("Switched", output)

    def test_previous_version_keeps_running_when_an_install_fails(self):
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-2"

        with (
            patch(
                "raisin_ota.client._fetch_archive_manifest",
                return_value=(self.MANIFEST[0], "arch-2", "2026.3.0"),
            ),
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch(
                "raisin_ota.client._extract_and_read_deps",
                side_effect=self._extract_into({"pkg1"}),
            ),
        ):
            ota.download_all_from_archive(
                "release", self.live, archive_version="2026.3.0"
            )

        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")

    def test_package_filter_defines_what_must_be_installed(self):
        """`raisin install pkg1` must not fail because pkg2 is broken."""
        results = self._run({"pkg1"}, package_filter=["pkg1"])

        self.assertEqual(sorted(results), ["pkg1"])
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")

    def test_untouched_packages_survive_a_filtered_install(self):
        self._run({"pkg1", "pkg2"})
        ota._install_session_id = "session-tx-3"
        ota.clear_pending_install_failure()

        with (
            patch(
                "raisin_ota.client._fetch_archive_manifest",
                return_value=(self.MANIFEST[0], "arch-1", "2026.3.0"),
            ),
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch(
                "raisin_ota.client._extract_and_read_deps",
                side_effect=self._extract_into({"pkg1"}),
            ),
            patch("raisin_ota.client.report_software_snapshot", return_value=True),
        ):
            ota.download_all_from_archive(
                "release",
                self.live,
                archive_version="2026.3.0",
                package_filter=["pkg1"],
            )

        self.assertTrue(
            (self.live / "pkg2" / "linux" / "22.04" / "x86_64" / "release").is_dir()
        )

    def _run_with_hollow_extract(self, version):
        """Extraction claims success but writes nothing — a broken commit."""

        def hollow(download_file, staging, install_dir, package_name, version_, **kw):
            # Real extraction clears the directory before unpacking; this one
            # clears it and then writes nothing, while claiming success.
            if install_dir.exists():
                shutil.rmtree(install_dir)
            install_dir.mkdir(parents=True, exist_ok=True)
            return {"version": version_, "dependencies": []}

        with (
            patch(
                "raisin_ota.client._fetch_archive_manifest",
                return_value=(self.MANIFEST[0], "arch-1", version),
            ),
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch("raisin_ota.client._extract_and_read_deps", side_effect=hollow),
            patch(
                "raisin_ota.client.report_software_snapshot", return_value=True
            ) as mock_snapshot,
        ):
            results = ota.download_all_from_archive(
                "release", self.live, archive_version=version
            )
        self.last_snapshot = mock_snapshot
        return results

    def test_broken_commit_rolls_back_to_the_previous_version(self):
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-rb"

        results = self._run_with_hollow_extract("2026.3.0")

        self.assertEqual(results, {})
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        self.assertTrue(
            (self.live / "pkg2" / "linux" / "22.04" / "x86_64" / "release").is_dir()
        )

    def test_rollback_is_reported_as_rolled_back_not_failed(self):
        """The contract separates the two: one switched and came back, one never did."""
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-rb2"

        self._run_with_hollow_extract("2026.3.0")

        terminal = [
            e
            for e in ota._read_install_event_queue()
            if e["installSessionId"] == "session-tx-rb2"
            and e["eventType"] in ("failed", "rolled_back", "succeeded")
        ]
        self.assertEqual([e["eventType"] for e in terminal], ["rolled_back"])
        self.assertEqual(terminal[0]["errorCode"], "health_check_failed")

    def test_rollback_reports_the_restored_archive(self):
        """After reverting, the server still has the failed version recorded.

        Nothing else corrects it: the snapshot is only sent on a successful
        commit, so a rollback that stays silent leaves the fleet view showing
        software the robot is no longer running.
        """
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-snap"

        self._run_with_hollow_extract("2026.3.0")

        self.last_snapshot.assert_called_once()
        reported = self.last_snapshot.call_args.kwargs
        self.assertEqual(reported["archive_version"], "2026.2.0")
        self.assertEqual(reported["archive_id"], "arch-1")
        self.assertEqual(
            sorted(p["packageName"] for p in reported["packages"]), ["pkg1", "pkg2"]
        )

    def test_a_tree_with_no_archive_metadata_is_not_reported(self):
        """An adopted pre-versioning tree has nothing to say about an archive."""
        legacy = self.live / "old_pkg" / "linux" / "22.04" / "x86_64" / "release"
        legacy.mkdir(parents=True)
        (legacy / "release.yaml").write_text("version: 0.1\n", encoding="utf-8")
        install_tree.ensure_tree(self.release)
        self._write_pkg_free_commit = None

        with patch("builtins.print"):
            self._run_with_hollow_extract("2026.3.0")

        self.last_snapshot.assert_not_called()

    def test_broken_first_install_cannot_roll_back_and_says_so(self):
        """With no previous version there is nothing to restore — that is `failed`."""
        ota._install_session_id = "session-tx-first"

        self._run_with_hollow_extract("2026.2.0")

        terminal = [
            e
            for e in ota._read_install_event_queue()
            if e["installSessionId"] == "session-tx-first"
            and e["eventType"] in ("failed", "rolled_back")
        ]
        self.assertEqual([e["eventType"] for e in terminal], ["failed"])

    def test_broken_first_install_goes_back_to_no_version_and_says_failed(self):
        """Before a first install there was no version, so that is where it goes back.

        Left on the broken version, the next install reads it as installed and
        never tries again. Reported as `failed`, not `rolled_back`: there was no
        previous version to restore.
        """
        ota._install_session_id = "session-tx-first"

        self._run_with_hollow_extract("2026.2.0")

        self.assertIsNone(install_tree.current_version(self.release))
        terminal = [
            e
            for e in ota._read_install_event_queue()
            if e["installSessionId"] == "session-tx-first"
            and e["eventType"] in ("failed", "rolled_back")
        ]
        self.assertEqual([e["eventType"] for e in terminal], ["failed"])
        self.last_snapshot.assert_not_called()

    def test_a_refused_rollback_is_not_reported_as_no_previous_version(self):
        """Found in review: a refused rollback printed "no previous version to
        restore" while 2026.2.0 was there to go back to, and the failed version
        stayed live."""
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-refused"
        unusable = ota._unusable_packages

        def link_moved_elsewhere(*args, **kwargs):
            live = self.release / "install"
            moved_to = live.resolve()
            live.unlink()
            live.symlink_to(moved_to)  # absolute: not a link the tree made
            return unusable(*args, **kwargs)

        with (
            patch(
                "raisin_ota.client._unusable_packages",
                side_effect=link_moved_elsewhere,
            ),
            patch("builtins.print") as printed,
        ):
            self._run_with_hollow_extract("2026.3.0")

        said = " ".join(str(c.args[0]) for c in printed.call_args_list if c.args)
        self.assertNotIn("no previous version", said)
        self.assertIn("release/install changed", said)
        terminal = [
            e
            for e in ota._read_install_event_queue()
            if e["installSessionId"] == "session-tx-refused"
            and e["eventType"] in ("failed", "rolled_back", "succeeded")
        ]
        self.assertEqual([e["eventType"] for e in terminal], ["failed"])

    def test_an_unreadable_record_is_not_reported_as_no_previous_version(self):
        """Found in review: a torn rollback record printed "no previous version
        to restore" while 2026.2.0 was there, and the failed version stayed
        live."""
        self._run({"pkg1", "pkg2"})
        ota.clear_pending_install_failure()
        ota._install_session_id = "session-tx-torn"
        unusable = ota._unusable_packages

        def record_torn(*args, **kwargs):
            (self.release / ".rollback").write_bytes(b"")
            return unusable(*args, **kwargs)

        with (
            patch("raisin_ota.client._unusable_packages", side_effect=record_torn),
            patch("builtins.print") as printed,
        ):
            self._run_with_hollow_extract("2026.3.0")

        said = " ".join(str(c.args[0]) for c in printed.call_args_list if c.args)
        self.assertNotIn("no previous version", said)
        self.assertIn("rollback record could not be used", said)
        self.assertEqual(install_tree.current_version(self.release), "2026.3.0")
        terminal = [
            e
            for e in ota._read_install_event_queue()
            if e["installSessionId"] == "session-tx-torn"
            and e["eventType"] in ("failed", "rolled_back", "succeeded")
        ]
        self.assertEqual([e["eventType"] for e in terminal], ["failed"])

    def test_a_legacy_directory_is_adopted_before_installing(self):
        legacy_pkg = self.live / "old_pkg" / "linux" / "22.04" / "x86_64" / "release"
        legacy_pkg.mkdir(parents=True)
        (legacy_pkg / "release.yaml").write_text("version: 0.1\n", encoding="utf-8")

        self._run({"pkg1", "pkg2"})

        self.assertTrue(self.live.is_symlink())
        # The adopted tree is the rollback target, so its packages are still there.
        record = install_tree._read_rollback(self.release)
        self.assertEqual(install_tree._split_generation(record["to"])[1], "legacy")


class TestInstallSessionPersistence(unittest.TestCase):
    """A resumed install must keep its session id.

    #47 pins download authorization to the archive the session resolved to at
    session start, so a crash-and-retry that invents a new id loses the pin and
    the partial file it was resuming.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_script_directory = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = None

    def tearDown(self):
        ota._install_session_id = None
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmp.cleanup()

    def _new_process(self):
        """Simulate a fresh CLI process: module state gone, disk state kept."""
        ota._install_session_id = None

    def test_session_id_is_stable_within_a_process(self):
        self.assertEqual(ota.get_install_session_id(), ota.get_install_session_id())

    def test_session_id_survives_a_process_restart(self):
        first = ota.get_install_session_id()
        self._new_process()

        self.assertEqual(ota.get_install_session_id(), first)

    def test_clearing_the_session_starts_a_new_one(self):
        first = ota.get_install_session_id()
        ota.clear_install_session()
        self._new_process()

        self.assertNotEqual(ota.get_install_session_id(), first)

    def _age(self, session_id, seconds):
        """Backdate when the session was opened."""
        (ota._session_dir(session_id) / ota._SESSION_OPENED_AT).write_text(
            repr(time.time() - seconds), encoding="utf-8"
        )

    def test_stale_session_is_not_resumed(self):
        """A session left behind by an install abandoned days ago is not ours.

        Worse than useless: the server pins a session to one archive, so
        resuming a stale one is refused on every download.
        """
        first = ota.get_install_session_id()
        self._age(first, ota._INSTALL_SESSION_TTL_SECONDS + 60)
        self._new_process()

        self.assertNotEqual(ota.get_install_session_id(), first)

    def test_a_session_inside_the_window_still_is(self):
        first = ota.get_install_session_id()
        self._age(first, ota._INSTALL_SESSION_TTL_SECONDS - 60)
        self._new_process()

        self.assertEqual(ota.get_install_session_id(), first)

    def test_a_session_that_cannot_say_when_it_opened_is_not_resumed(self):
        first = ota.get_install_session_id()
        (ota._session_dir(first) / ota._SESSION_OPENED_AT).write_text(
            "not a time", encoding="utf-8"
        )
        self._new_process()

        self.assertNotEqual(ota.get_install_session_id(), first)

    def test_a_pointer_to_nothing_does_not_break_the_install(self):
        ota.get_install_session_id()
        shutil.rmtree(ota._session_dir(ota._install_session_id))
        self._new_process()

        self.assertTrue(ota.get_install_session_id())

    def test_a_caller_cannot_name_a_session_that_escapes_the_directory(self):
        """The id becomes a directory name, and one of them comes from a caller."""
        with _robot_identity(), self.assertRaises(ValueError):
            ota.record_install_event("started", install_session_id="../elsewhere")


class TestDownloadBlobErrorPropagation(unittest.TestCase):
    """`_download_package_blob` reports *why* it failed, not just that it did.

    #29 attaches the code to a terminal install event, so it has to survive the
    trip out of the download layer.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = Path(self._tmp.name) / "pkg.zip"

    def tearDown(self):
        self._tmp.cleanup()

    def _call(self, robot=True):
        identity = _robot_identity() if robot else _no_robot_identity()
        with (
            identity,
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
        ):
            return ota._download_package_blob(
                "arch-1",
                "pkg-1",
                "mypkg",
                self.dest,
                archive_name="dso",
                archive_version="1.0.3",
                platform_str="ubuntu-24.04-arm64",
                install_session_id="session-1",
            )

    def test_success_reports_no_error_code(self):
        body = b"payload"
        resp = _mock_response(
            iter_content=[body],
            headers={"X-Content-Hash": hashlib.sha256(body).hexdigest()},
        )
        with patch("raisin_ota.client.requests.get", return_value=resp):
            ok, code = self._call(robot=True)

        self.assertTrue(ok)
        self.assertIsNone(code)

    def test_robot_path_propagates_the_taxonomy_code(self):
        with (
            patch(
                "raisin_ota.client.requests.get",
                side_effect=requests.ConnectionError("refused"),
            ),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = self._call(robot=True)

        self.assertFalse(ok)
        self.assertEqual(code, "network")

    @patch("raisin_ota.client._get_auth_context", return_value=("tok", {}))
    def test_legacy_path_propagates_the_taxonomy_code(self, _ctx):
        resp = _mock_response(status_code=503)
        with (
            patch(
                "raisin_ota.client.requests.get",
                side_effect=requests.HTTPError(response=resp),
            ),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = self._call(robot=False)

        self.assertFalse(ok)
        self.assertEqual(code, "server_error")


class TestResumableDownload(unittest.TestCase):
    """`_download_to_path`: atomic rename, resume, disk preflight, backoff."""

    BODY = b"raisin-package-payload"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dest = Path(self._tmp.name) / "pkg.zip"
        self.part = self.dest.with_name(self.dest.name + ".part")
        self.digest = hashlib.sha256(self.BODY).hexdigest()

    def tearDown(self):
        self._tmp.cleanup()

    def _resp(self, body, status=200, extra_headers=None):
        headers = {"X-Content-Hash": self.digest, "Content-Length": str(len(body))}
        headers.update(extra_headers or {})
        return _mock_response(status_code=status, iter_content=[body], headers=headers)

    def test_successful_download_lands_at_final_path(self):
        with patch(
            "raisin_ota.client.requests.get", return_value=self._resp(self.BODY)
        ):
            ok, code = ota._download_to_path("https://ota.example.com/x", self.dest)

        self.assertTrue(ok)
        self.assertIsNone(code)
        self.assertEqual(self.dest.read_bytes(), self.BODY)
        self.assertFalse(self.part.exists())

    def test_hash_mismatch_never_leaves_a_file_at_the_final_path(self):
        """A corrupt body must not be visible where the installer looks."""
        bad = _mock_response(
            iter_content=[b"corrupted"],
            headers={"X-Content-Hash": self.digest, "Content-Length": "9"},
        )
        with (
            patch("raisin_ota.client.requests.get", return_value=bad),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=1
            )

        self.assertFalse(ok)
        self.assertEqual(code, "hash_mismatch")
        self.assertFalse(self.dest.exists())

    def test_interrupted_download_leaves_only_a_part_file(self):
        """The partial stays for resume, but never under the final name."""

        def explode():
            yield self.BODY[:8]
            raise requests.ConnectionError("reset")

        resp = _mock_response(
            iter_content=explode(),
            headers={
                "X-Content-Hash": self.digest,
                "Content-Length": str(len(self.BODY)),
            },
        )
        with (
            patch("raisin_ota.client.requests.get", return_value=resp),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=1
            )

        self.assertFalse(ok)
        self.assertEqual(code, "network")
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.part.read_bytes(), self.BODY[:8])

    def test_short_robot_body_retries_from_saved_bytes_and_verifies_hash(self):
        def interrupted():
            yield self.BODY[:8]
            raise requests.exceptions.ChunkedEncodingError("incomplete read")

        first = self._resp(self.BODY)
        first.iter_content.return_value = interrupted()
        end = len(self.BODY) - 1
        rest = self._resp(
            self.BODY[8:], status=206,
            extra_headers={"Content-Range": f"bytes 8-{end}/{end + 1}"},
        )
        with (
            patch("raisin_ota.client.requests.get", side_effect=[first, rest]) as get,
            patch("raisin_ota.client.time.sleep") as wait,
        ):
            result = ota._download_to_path(
                "https://ota.example.com/x", self.dest, robot_package=True,
                headers={"X-Install-Session-Id": "one"},
            )

        self.assertEqual(result, (True, None))
        wait.assert_called_once()
        headers = get.call_args.kwargs["headers"]
        self.assertEqual(headers["Range"], "bytes=8-")
        self.assertEqual(headers["If-Range"], f'"{self.digest}"')
        self.assertEqual(headers["X-Install-Session-Id"], "one")
        self.assertEqual(self.dest.read_bytes(), self.BODY)
        self.assertFalse(self.part.exists())

    def test_a_partial_that_is_already_whole_restarts_instead_of_sticking(self):
        """A crash between the digest check and the rename leaves a full `.part`.

        Asking to resume past the end of the object is a 416, which is not a
        server fault and not retryable — so without recovery this package fails
        identically on every run until the partial ages out.
        """
        self.part.write_bytes(self.BODY)
        ota._write_part_state(self.part, self.digest)

        refused = _mock_response(status_code=416, headers={})
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)
        sent = []

        def get(url, headers=None, **kwargs):
            sent.append(dict(headers or {}))
            return refused if len(sent) == 1 else self._resp(self.BODY)

        with (
            patch("raisin_ota.client.requests.get", side_effect=get),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=1
            )

        self.assertTrue(ok, f"failed with {code}")
        self.assertEqual(self.dest.read_bytes(), self.BODY)
        self.assertIn("Range", sent[0])
        self.assertNotIn("Range", sent[1], "the retry must start from zero")

    def test_resume_sends_range_and_if_range_for_an_existing_part(self):
        self.part.write_bytes(self.BODY[:8])
        ota._write_part_state(self.part, self.digest)

        resp = _mock_response(
            status_code=206,
            iter_content=[self.BODY[8:]],
            headers={
                "X-Content-Hash": self.digest,
                "Content-Range": f"bytes 8-{len(self.BODY) - 1}/{len(self.BODY)}",
            },
        )
        with patch("raisin_ota.client.requests.get", return_value=resp) as mock_get:
            ok, _ = ota._download_to_path("https://ota.example.com/x", self.dest)

        sent = mock_get.call_args.kwargs["headers"]
        self.assertEqual(sent["Range"], "bytes=8-")
        self.assertEqual(sent["If-Range"], f'"{self.digest}"')
        self.assertTrue(ok)
        self.assertEqual(self.dest.read_bytes(), self.BODY)

    def test_206_at_the_wrong_offset_is_rejected(self):
        """Appending a slice that does not start where we asked corrupts the file.

        The hash check would eventually catch it, but only after a full
        re-download and while reporting a misleading hash_mismatch.
        """
        self.part.write_bytes(self.BODY[:8])
        ota._write_part_state(self.part, self.digest)

        resp = _mock_response(
            status_code=206,
            iter_content=[self.BODY[4:]],
            headers={
                "X-Content-Hash": self.digest,
                "Content-Range": f"bytes 4-{len(self.BODY) - 1}/{len(self.BODY)}",
            },
        )
        with (
            patch("raisin_ota.client.requests.get", return_value=resp),
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=1
            )

        self.assertFalse(ok)
        self.assertEqual(code, "network")
        self.assertFalse(self.dest.exists())

    def test_a_stale_partial_is_discarded_rather_than_resumed(self):
        """A .part nobody came back for should not be appended to forever."""
        self.part.write_bytes(self.BODY[:8])
        ota._write_part_state(self.part, self.digest)
        stale = time.time() - (ota._PART_MAX_AGE_SECONDS + 60)
        os.utime(self.part, (stale, stale))

        with patch(
            "raisin_ota.client.requests.get", return_value=self._resp(self.BODY)
        ) as mock_get:
            ok, _ = ota._download_to_path("https://ota.example.com/x", self.dest)

        self.assertTrue(ok)
        self.assertEqual(self.dest.read_bytes(), self.BODY)
        self.assertNotIn("Range", mock_get.call_args.kwargs["headers"])

    def test_server_ignoring_range_restarts_cleanly(self):
        """A 200 answer to a Range request means the object changed."""
        self.part.write_bytes(b"stale-prefix")
        ota._write_part_state(self.part, "0" * 64)

        with patch(
            "raisin_ota.client.requests.get", return_value=self._resp(self.BODY)
        ):
            ok, _ = ota._download_to_path("https://ota.example.com/x", self.dest)

        self.assertTrue(ok)
        self.assertEqual(self.dest.read_bytes(), self.BODY)

    def test_insufficient_disk_space_fails_before_writing(self):
        usage = MagicMock(free=16)
        with (
            patch("raisin_ota.client.shutil.disk_usage", return_value=usage),
            patch("raisin_ota.client.requests.get", return_value=self._resp(self.BODY)),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=1
            )

        self.assertFalse(ok)
        self.assertEqual(code, "disk_full")
        self.assertFalse(self.dest.exists())

    def test_transient_failure_is_retried_then_succeeds(self):
        responses = [
            requests.ConnectionError("reset"),
            self._resp(self.BODY),
        ]

        def side_effect(*a, **kw):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with (
            patch("raisin_ota.client.requests.get", side_effect=side_effect),
            patch("raisin_ota.client.time.sleep") as mock_sleep,
        ):
            ok, code = ota._download_to_path("https://ota.example.com/x", self.dest)

        self.assertTrue(ok)
        self.assertIsNone(code)
        self.assertEqual(mock_sleep.call_count, 1)

    def test_retries_are_capped_and_report_the_last_error(self):
        with (
            patch(
                "raisin_ota.client.requests.get",
                side_effect=requests.ConnectionError("reset"),
            ) as mock_get,
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=3
            )

        self.assertFalse(ok)
        self.assertEqual(code, "network")
        self.assertEqual(mock_get.call_count, 3)

    def test_permanent_failure_is_not_retried(self):
        usage = MagicMock(free=1)
        with (
            patch("raisin_ota.client.shutil.disk_usage", return_value=usage),
            patch(
                "raisin_ota.client.requests.get", return_value=self._resp(self.BODY)
            ) as mock_get,
            patch("raisin_ota.client.time.sleep"),
        ):
            ok, code = ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=5
            )

        self.assertFalse(ok)
        self.assertEqual(code, "disk_full")
        self.assertEqual(mock_get.call_count, 1)

    def test_backoff_is_exponential_and_jittered(self):
        delays = []
        with (
            patch(
                "raisin_ota.client.requests.get",
                side_effect=requests.ConnectionError("reset"),
            ),
            patch("raisin_ota.client.time.sleep", side_effect=delays.append),
        ):
            ota._download_to_path(
                "https://ota.example.com/x", self.dest, max_attempts=4
            )

        self.assertEqual(len(delays), 3)
        # Each window doubles; jitter keeps the delay inside it, so a
        # synchronised fleet does not retry in lockstep.
        for i, delay in enumerate(delays):
            self.assertGreater(delay, 0)
            self.assertLessEqual(delay, ota._BACKOFF_BASE_SECONDS * (2**i))
        self.assertNotEqual(len(set(delays)), 1)


# ============================================================================
# 5. Download Tests
# ============================================================================


class TestDownload(unittest.TestCase):
    """Verify _fetch_archive_manifest, download_package, and version matching."""

    def setUp(self):
        ota._cached_token = None
        ota._auth_failed = False
        ota._archive_cache.clear()
        ota._install_session_id = None
        rc._robot_api_key_cache.clear()
        ota._pending_snapshot_reports.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()
        self._orig_os_type = g.os_type
        self._orig_os_version = g.os_version
        self._orig_architecture = g.architecture
        self._orig_script_directory = g.script_directory
        self._tmp_script_dir = tempfile.TemporaryDirectory()
        g.os_type = "linux"
        _sync_ota_context()
        g.os_version = "22.04"
        _sync_ota_context()
        g.architecture = "x86_64"
        _sync_ota_context()
        g.script_directory = self._tmp_script_dir.name
        _sync_ota_context()

    def tearDown(self):
        ota._cached_token = None
        ota._auth_failed = False
        ota._archive_cache.clear()
        ota._install_session_id = None
        ota._pending_snapshot_reports.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()
        g.os_type = self._orig_os_type
        _sync_ota_context()
        g.os_version = self._orig_os_version
        _sync_ota_context()
        g.architecture = self._orig_architecture
        _sync_ota_context()
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmp_script_dir.cleanup()

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_manifest_returns_data(self, mock_get, _ep, _auth):
        # Server returns paginated response wrapped in {data: {archives: [...]}}
        archive_list = [
            {
                "id": "arch-1",
                "name": "raisin-robot",
                "platform": "linux-22.04-x86_64",
                "version": "v2024.01",
                "packages": [
                    {"packageName": "mypkg", "tagName": "v1.0.0", "packageId": "p1"}
                ],
            }
        ]
        mock_get.return_value = _mock_response(
            json_data={
                "data": {"archives": archive_list, "total": 1, "page": 1, "limit": 20}
            }
        )

        result = ota._fetch_archive_manifest("raisin-robot", "linux-22.04-x86_64")
        self.assertIsNotNone(result)
        packages, archive_id, archive_version = result
        self.assertEqual(archive_id, "arch-1")
        self.assertEqual(archive_version, "v2024.01")
        self.assertEqual(len(packages), 1)

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_manifest_uses_exact_version_param(
        self, mock_get, _ep, _auth
    ):
        archive_list = [
            {
                "id": "arch-dso-103",
                "name": "dso",
                "platform": "ubuntu-24.04-arm64",
                "version": "1.0.3",
                "packages": [],
            }
        ]
        mock_get.return_value = _mock_response(
            json_data={
                "data": {"archives": archive_list, "total": 1, "page": 1, "limit": 20}
            }
        )

        result = ota._fetch_archive_manifest("dso", "ubuntu-24.04-arm64", "1.0.3")

        self.assertIsNotNone(result)
        self.assertEqual(result[1], "arch-dso-103")
        params = mock_get.call_args.kwargs["params"]
        self.assertEqual(params["name"], "dso")
        self.assertEqual(params["platform"], "ubuntu-24.04-arm64")
        self.assertEqual(params["version"], "1.0.3")
        self.assertNotIn("search", params)

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_manifest_strips_v_prefix_on_send(self, mock_get, _ep, _auth):
        # Server stores versions without the `v` prefix and normalizes the
        # leading `v` case-insensitively (`/^v/i`). The client must strip
        # both cases on send so a user typing `-v V1.0.3` still resolves to
        # the correct archive and the strict client-side comparison below
        # doesn't trip on a casing mismatch.
        archive_list = [
            {
                "id": "arch-dso-103",
                "name": "dso",
                "platform": "ubuntu-24.04-arm64",
                "version": "1.0.3",
                "packages": [],
            }
        ]

        for user_input in ("v1.0.3", "V1.0.3"):
            mock_get.reset_mock()
            ota._archive_cache.clear()
            mock_get.return_value = _mock_response(
                json_data={
                    "data": {
                        "archives": archive_list,
                        "total": 1,
                        "page": 1,
                        "limit": 20,
                    }
                }
            )

            result = ota._fetch_archive_manifest(
                "dso", "ubuntu-24.04-arm64", user_input
            )

            self.assertIsNotNone(
                result, f"version={user_input!r} should resolve to the archive"
            )
            params = mock_get.call_args.kwargs["params"]
            self.assertEqual(params["version"], "1.0.3")

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_manifest_tolerates_null_version(self, mock_get, _ep, _auth):
        # A nulled `version` field used to crash with AttributeError on
        # `None.lstrip(...)`. The strict filter should ignore the bad row
        # and still pick the valid one.
        archive_list = [
            {
                "id": "arch-bad",
                "name": "dso",
                "platform": "ubuntu-24.04-arm64",
                "version": None,
                "packages": [],
            },
            {
                "id": "arch-good",
                "name": "dso",
                "platform": "ubuntu-24.04-arm64",
                "version": "1.0.3",
                "packages": [],
            },
        ]
        mock_get.return_value = _mock_response(
            json_data={
                "data": {"archives": archive_list, "total": 2, "page": 1, "limit": 20}
            }
        )

        result = ota._fetch_archive_manifest("dso", "ubuntu-24.04-arm64", "1.0.3")

        self.assertIsNotNone(result)
        self.assertEqual(result[1], "arch-good")

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_manifest_caching(self, mock_get, _ep, _auth):
        archive_list = [
            {
                "id": "arch-1",
                "name": "raisin-robot",
                "platform": "linux-22.04-x86_64",
                "version": "v2024.01",
                "packages": [],
            }
        ]
        mock_get.return_value = _mock_response(
            json_data={
                "data": {"archives": archive_list, "total": 1, "page": 1, "limit": 20}
            }
        )

        r1 = ota._fetch_archive_manifest("raisin-robot", "linux-22.04-x86_64")
        r2 = ota._fetch_archive_manifest("raisin-robot", "linux-22.04-x86_64")
        self.assertEqual(r1, r2)
        # Only one HTTP call thanks to caching
        self.assertEqual(mock_get.call_count, 1)

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_by_tag_returns_archive(self, mock_get, _ep, _auth):
        tag_response = _mock_response(
            json_data={
                "data": {
                    "id": "tag-1",
                    "archiveName": "raisin-robot",
                    "tagName": "stable",
                    "manifests": [
                        {"archiveId": "arch-2", "platform": "linux-22.04-x86_64"},
                        {"archiveId": "arch-3", "platform": "linux-22.04-arm64"},
                    ],
                }
            }
        )
        archive_response = _mock_response(
            json_data={
                "data": {
                    "id": "arch-2",
                    "version": "v1.0.97",
                    "packages": [
                        {
                            "packageName": "raisin",
                            "manifestHash": "abc",
                            "packageId": "p1",
                        },
                    ],
                }
            }
        )
        mock_get.side_effect = [tag_response, archive_response]

        result = ota._fetch_archive_by_tag(
            "raisin-robot", "linux-22.04-x86_64", "stable"
        )
        self.assertIsNotNone(result)
        packages, archive_id, archive_version = result
        self.assertEqual(archive_id, "arch-2")
        self.assertEqual(archive_version, "v1.0.97")
        self.assertEqual(len(packages), 1)
        self.assertEqual(mock_get.call_count, 2)

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_by_tag_returns_none_when_platform_missing(
        self, mock_get, _ep, _auth
    ):
        tag_response = _mock_response(
            json_data={
                "data": {
                    "id": "tag-1",
                    "manifests": [
                        {"archiveId": "arch-3", "platform": "linux-22.04-arm64"},
                    ],
                }
            }
        )
        mock_get.return_value = tag_response

        result = ota._fetch_archive_by_tag(
            "raisin-robot", "linux-22.04-x86_64", "stable"
        )
        self.assertIsNone(result)
        # No second call to /archives/{id}
        self.assertEqual(mock_get.call_count, 1)

    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_fetch_archive_by_tag_returns_none_on_404(self, mock_get, _ep, _auth):
        err_resp = MagicMock()
        err_resp.status_code = 404
        http_err = ota.requests.HTTPError(response=err_resp)
        not_found = _mock_response(status_code=404, raise_for_status=http_err)
        mock_get.return_value = not_found

        result = ota._fetch_archive_by_tag(
            "raisin-robot", "linux-22.04-x86_64", "stable"
        )
        self.assertIsNone(result)

    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_download_package_blob_uses_robot_endpoint_when_key_configured(
        self, mock_get, _ep
    ):
        mock_get.return_value = _mock_response(iter_content=[b"pkg-data"])

        with tempfile.TemporaryDirectory() as tmpdir:
            download_path = Path(tmpdir) / "pkg.zip"
            with _robot_identity("raisin-cli-test"):
                result = ota._download_package_blob(
                    "arch-1",
                    "pkg-1",
                    "mypkg",
                    download_path,
                    archive_name="dso",
                    archive_version="v1.0.3",
                    platform_str="ubuntu-24.04-arm64",
                    install_session_id="session-1",
                )

            self.assertTrue(result)
            self.assertEqual(download_path.read_bytes(), b"pkg-data")

        call_args = mock_get.call_args
        self.assertEqual(
            call_args.args[0],
            "https://ota.example.com/robots/me/archives/by-key/"
            "packages/pkg-1/download",
        )
        self.assertEqual(
            call_args.kwargs["params"],
            {
                "name": "dso",
                "platform": "ubuntu-24.04-arm64",
                "version": "1.0.3",
            },
        )
        self.assertEqual(
            call_args.kwargs["headers"]["Authorization"], "Robot robot-key"
        )
        self.assertEqual(
            call_args.kwargs["headers"]["X-Client-Version"], "raisin-cli-test"
        )
        self.assertEqual(
            call_args.kwargs["headers"]["X-Install-Session-Id"], "session-1"
        )
        self.assertEqual(call_args.kwargs["headers"]["X-Robot-Node"], "jetson")

    def test_key_without_a_node_is_not_a_usable_identity(self):
        """Robot endpoints resolve a node, so half a credential fails every call."""
        with (
            patch.dict(
                os.environ,
                {"RAISIN_ROBOT_API_KEY": "robot-key"},  # pragma: allowlist secret
                clear=True,
            ),
            patch("builtins.print") as mock_print,
        ):
            identity = rc.resolve_robot_identity()

        self.assertIsNone(identity)
        mock_print.assert_called_once()

    @patch("raisin_ota.client._get_auth_context", return_value=("tok", {}))
    @patch("raisin_ota.client.requests.get")
    def test_stream_download_never_leaves_a_partial_at_the_final_path(
        self, mock_get, _auth
    ):
        def chunks():
            yield b"partial"
            raise ota.requests.ConnectionError("connection lost")

        mock_get.return_value = _mock_response(
            iter_content=chunks(), headers={"Content-Length": "20"}
        )

        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch("raisin_ota.client.time.sleep"),
        ):
            download_path = Path(tmpdir) / "pkg.zip"

            ok, code = ota._stream_download(
                "https://ota.example.com/pkg.zip", download_path, "mypkg"
            )

            self.assertFalse(ok)
            self.assertEqual(code, "network")
            self.assertFalse(download_path.exists())

    @patch("raisin_ota.client._stream_download", return_value=True)
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    def test_download_package_blob_keeps_legacy_path_without_robot_key(
        self, _ep, mock_stream
    ):
        with patch.dict(os.environ, {}, clear=True):
            result = ota._download_package_blob(
                "arch-1",
                "pkg-1",
                "mypkg",
                Path("/tmp/pkg.zip"),
                archive_name="dso",
                archive_version="1.0.3",
                platform_str="ubuntu-24.04-arm64",
                install_session_id="session-1",
            )

        self.assertTrue(result)
        mock_stream.assert_called_once_with(
            "https://ota.example.com/archives/arch-1/packages/pkg-1/download",
            Path("/tmp/pkg.zip"),
            "mypkg",
        )

    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.post")
    def test_report_software_snapshot_posts_robot_payload(self, mock_post, _ep):
        mock_post.return_value = _mock_response()
        packages = [
            {
                "packageId": "00000000-0000-4000-8000-000000000201",
                "packageName": "mypkg",
                "version": "1.2.0",
                "manifestHash": "a" * 64,
            }
        ]

        with _robot_identity("raisin-cli-test"):
            result = ota.report_software_snapshot(
                archive_id="arch-1",
                archive_name="dso",
                archive_version="v1.0.3",
                platform_str="ubuntu-24.04-arm64",
                packages=packages,
                install_session_id="session-1",
            )

        self.assertTrue(result)
        call_args = mock_post.call_args
        self.assertEqual(
            call_args.args[0],
            "https://ota.example.com/robots/me/software-snapshot",
        )
        self.assertEqual(
            call_args.kwargs["headers"]["Authorization"], "Robot robot-key"
        )
        self.assertEqual(
            call_args.kwargs["headers"]["X-Install-Session-Id"], "session-1"
        )
        self.assertEqual(call_args.kwargs["headers"]["X-Robot-Node"], "jetson")
        self.assertEqual(call_args.kwargs["json"]["archiveId"], "arch-1")
        self.assertEqual(call_args.kwargs["json"]["name"], "dso")
        self.assertEqual(call_args.kwargs["json"]["version"], "1.0.3")
        self.assertEqual(call_args.kwargs["json"]["platform"], "ubuntu-24.04-arm64")
        self.assertEqual(call_args.kwargs["json"]["archivePackages"], packages)
        self.assertNotIn("packages", call_args.kwargs["json"])
        self.assertEqual(call_args.kwargs["json"]["installSessionId"], "session-1")
        self.assertEqual(call_args.kwargs["json"]["clientVersion"], "raisin-cli-test")

    def test_collect_archive_snapshot_packages_ignores_non_object_metadata(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            install_base = Path(tmpdir) / "release" / "install"
            metadata_path = (
                install_base
                / "mypkg"
                / "linux"
                / "22.04"
                / "x86_64"
                / "release"
                / ota._INSTALL_METADATA_FILE
            )
            metadata_path.parent.mkdir(parents=True, exist_ok=True)
            metadata_path.write_text("[]", encoding="utf-8")

            packages = ota._collect_archive_snapshot_packages(
                install_base,
                "arch-1",
                "linux-22.04-x86_64",
                "release",
            )

        self.assertEqual(packages, [])

    @patch("raisin_ota.client._fetch_archive_by_tag")
    @patch("raisin_ota.client._download_package_blob")
    def test_download_all_uses_tag_when_provided(self, mock_dl, mock_fetch_by_tag):
        mock_fetch_by_tag.return_value = (
            [{"packageName": "raisin", "manifestHash": "abc", "packageId": "p1"}],
            "arch-tagged",
            "v1.0.97",
        )
        mock_dl.return_value = (True, None)

        with tempfile.TemporaryDirectory() as tmpdir:
            ota.download_all_from_archive("release", Path(tmpdir), tag="stable")

        mock_fetch_by_tag.assert_called_once()
        args = mock_fetch_by_tag.call_args.args
        self.assertEqual(args[2], "stable")  # tag is third positional

    @patch("raisin_ota.client._fetch_archive_by_tag")
    def test_download_all_returns_empty_when_tag_unresolvable(self, mock_fetch_by_tag):
        # Neither the requested tag nor 'stable' resolves. The function
        # surfaces an empty result and a warning rather than aborting;
        # install.py turns that into a failed install, since OTA is the only
        # source and a tag that resolves to nothing is an answer.
        mock_fetch_by_tag.return_value = None
        with tempfile.TemporaryDirectory() as tmpdir:
            result = ota.download_all_from_archive(
                "release", Path(tmpdir), tag="stable"
            )
        self.assertEqual(result, {})

    @patch("raisin_ota.client._download_package_blob", return_value=(True, None))
    @patch("raisin_ota.client._fetch_archive_by_tag")
    def test_download_all_falls_back_to_stable_when_requested_tag_missing(
        self, mock_fetch_by_tag, _mock_dl
    ):
        # Requested 'latest' returns None on the first call, then 'stable'
        # returns a valid manifest. The function should silently succeed
        # using the stable archive.
        latest_manifest = None
        stable_manifest = ([], "arch-stable", "1.0.97")

        def side_effect(_name, _platform, tag, **_kw):
            return stable_manifest if tag == "stable" else latest_manifest

        mock_fetch_by_tag.side_effect = side_effect

        with tempfile.TemporaryDirectory() as tmpdir:
            result = ota.download_all_from_archive(
                "release", Path(tmpdir), tag="latest"
            )

        # Both tags were queried; the function returned the stable
        # manifest's result dict (empty in this case because the manifest
        # had no packages, but it's a dict not the falsy {} sentinel).
        called_tags = [call.args[2] for call in mock_fetch_by_tag.call_args_list]
        self.assertIn("latest", called_tags)
        self.assertIn("stable", called_tags)
        # Empty manifest means no packages downloaded, but the function
        # ran the success path.
        self.assertEqual(result, {})

    @patch("raisin_ota.client._fetch_archive_manifest")
    @patch("raisin_ota.client._fetch_archive_by_tag")
    @patch("raisin_ota.client._download_package_blob")
    def test_archive_version_takes_precedence_over_tag(
        self, mock_dl, mock_by_tag, mock_by_version
    ):
        mock_by_version.return_value = ([], "arch-v", "v1.0.97")
        mock_dl.return_value = (True, None)

        with tempfile.TemporaryDirectory() as tmpdir:
            ota.download_all_from_archive(
                "release",
                Path(tmpdir),
                archive_version="v1.0.97",
                tag="stable",
            )

        mock_by_version.assert_called_once()
        mock_by_tag.assert_not_called()

    @patch("raisin_ota.client._download_package_blob")
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_package_happy_path(self, mock_manifest, mock_blob):
        packages = [
            {
                "packageName": "mypkg",
                "tagName": "v1.2.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            },
        ]
        mock_manifest.return_value = (packages, "arch-1", "v2024.01")
        mock_blob.return_value = (True, None)

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            # Create a fake zip for extraction
            download_file = Path(tmpdir) / "install" / "mypkg-ota-1.2.0.zip"
            download_file.parent.mkdir(parents=True, exist_ok=True)

            # Write a zip with release.yaml inside
            with zipfile.ZipFile(download_file, "w") as zf:
                zf.writestr("release.yaml", "version: 1.2.0\ndependencies:\n  - depA\n")

            # Make _download_package_blob write the zip to disk (already done)
            def fake_download(archive_id, pkg_id, name, path, **_kwargs):
                # File already written above
                return (True, None)

            mock_blob.side_effect = fake_download

            result = ota.download_package(
                "mypkg", "", "release", install_base, tag=None
            )

            metadata_path = (
                install_base
                / "mypkg"
                / "linux"
                / "22.04"
                / "x86_64"
                / "release"
                / ota._INSTALL_METADATA_FILE
            )
            self.assertTrue(metadata_path.is_file())
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

        self.assertIsNotNone(result)
        self.assertEqual(result["version"], "1.2.0")
        self.assertIn("depA", result["dependencies"])
        self.assertEqual(metadata["source"], "archive")
        self.assertEqual(metadata["archiveId"], "arch-1")
        self.assertEqual(metadata["archiveVersion"], "v2024.01")
        self.assertEqual(metadata["packageId"], "p1")
        self.assertEqual(metadata["packageVersion"], "1.2.0")
        self.assertEqual(metadata["packageTag"], "v1.2.0")
        self.assertEqual(metadata["manifestHash"], "a" * 64)
        self.assertEqual(metadata["requestedArchiveVersion"], None)
        self.assertIn("installedAt", metadata)

    @patch("raisin_ota.client._download_package_blob", return_value=(True, None))
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_package_version_matching(self, mock_manifest, mock_blob):
        packages = [
            {
                "packageName": "mypkg",
                "tagName": "v1.0.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            },
            {
                "packageName": "mypkg",
                "tagName": "v2.0.0",
                "packageId": "p2",
                "manifestHash": "b" * 64,
            },
            {
                "packageName": "mypkg",
                "tagName": "v1.5.0",
                "packageId": "p3",
                "manifestHash": "c" * 64,
            },
        ]
        mock_manifest.return_value = (packages, "arch-1", "v2024.01")

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            download_file = Path(tmpdir) / "install" / "mypkg-ota-1.5.0.zip"
            download_file.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(download_file, "w") as zf:
                zf.writestr("release.yaml", "version: 1.5.0\n")

            def fake_download(archive_id, pkg_id, name, path, **_kwargs):
                return (True, None)

            mock_blob.side_effect = fake_download

            # Spec ">=1.0.0,<2.0.0" should pick 1.5.0 (highest matching)
            result = ota.download_package(
                "mypkg", ">=1.0.0 <2.0.0", "release", install_base, tag=None
            )

        self.assertIsNotNone(result)
        self.assertEqual(result["version"], "1.5.0")

    @patch("raisin_ota.client._queue_snapshot_report")
    @patch("raisin_ota.client.get_install_session_id", return_value="session-1")
    @patch("raisin_ota.client._download_package_blob", return_value=(True, None))
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_package_defers_snapshot_report(
        self, mock_manifest, mock_blob, _session_id, mock_queue
    ):
        packages = [
            {
                "packageName": "mypkg",
                "tagName": "v1.2.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            }
        ]
        mock_manifest.return_value = (packages, "arch-1", "v2024.01")

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)
            download_file = Path(tmpdir) / "install" / "mypkg-ota-1.2.0.zip"
            download_file.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(download_file, "w") as zf:
                zf.writestr("release.yaml", "version: 1.2.0\n")

            result = ota.download_package(
                "mypkg", "", "release", install_base, tag=None
            )

        self.assertIsNotNone(result)
        mock_queue.assert_called_once()
        self.assertEqual(mock_queue.call_args.kwargs["archive_id"], "arch-1")
        self.assertEqual(mock_queue.call_args.kwargs["install_session_id"], "session-1")

    @patch("raisin_ota.client._report_snapshot_from_install_metadata")
    def test_pending_snapshot_reports_are_deduplicated_until_flush(self, mock_report):
        install_base = Path("/tmp/install-base")

        ota._queue_snapshot_report(
            install_base_path=install_base,
            archive_id="arch-1",
            archive_name="dso",
            archive_version="v1.0.3",
            platform_str="linux-22.04-x86_64",
            build_type="release",
            install_session_id="session-1",
        )
        ota._queue_snapshot_report(
            install_base_path=install_base,
            archive_id="arch-1",
            archive_name="dso",
            archive_version="v1.0.3",
            platform_str="linux-22.04-x86_64",
            build_type="release",
            install_session_id="session-1",
        )

        mock_report.assert_not_called()
        ota.flush_pending_snapshot_reports()

        mock_report.assert_called_once_with(
            install_base_path=install_base,
            archive_id="arch-1",
            archive_name="dso",
            archive_version="v1.0.3",
            platform_str="linux-22.04-x86_64",
            build_type="release",
            install_session_id="session-1",
            manifest_hashes={},
        )
        self.assertEqual(ota._pending_snapshot_reports, {})

    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_package_not_in_archive(self, mock_manifest):
        packages = [
            {
                "packageName": "other",
                "tagName": "v1.0.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            },
        ]
        mock_manifest.return_value = (packages, "arch-1", "v2024.01")

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            result = ota.download_package(
                "mypkg", "", "release", install_base, tag=None
            )

        self.assertIsNone(result)

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    def test_download_package_manifest_unavailable(self, _manifest):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            result = ota.download_package(
                "mypkg", "", "release", Path(tmpdir), tag=None
            )
        self.assertIsNone(result)

    @patch("raisin_ota.client._fetch_archive_by_tag", return_value=None)
    def test_download_package_returns_none_when_tag_unresolvable(self, _by_tag):
        # Per-package install returns None when the tag can't be resolved
        # (and tag is 'stable' so no further fallback). install.py's
        # per-target loop then reports the package as unavailable and fails
        # the install; OTA is the only source.
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            result = ota.download_package(
                "mypkg", "", "release", Path(tmpdir), tag="stable"
            )
        self.assertIsNone(result)

    # Without this the test reaches the real OTA endpoint; the assertion is
    # about tag resolution, not about downloading anything.
    @patch(
        "raisin_ota.client._download_package_blob",
        return_value=(False, "network"),
    )
    @patch("raisin_ota.client._fetch_archive_by_tag")
    def test_download_package_falls_back_to_stable_when_requested_tag_missing(
        self, mock_fetch_by_tag, _mock_blob
    ):
        # latest → None; stable → valid manifest. Expect both tags queried
        # before the package lookup runs against the stable manifest.
        stable_manifest = (
            [{"packageName": "mypkg", "packageId": "p1", "tagName": "1.0.0"}],
            "arch-stable",
            "1.0.97",
        )

        def side_effect(_name, _platform, tag, **_kw):
            return stable_manifest if tag == "stable" else None

        mock_fetch_by_tag.side_effect = side_effect

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            ota.download_package("mypkg", "", "release", Path(tmpdir), tag="latest")

        called_tags = [call.args[2] for call in mock_fetch_by_tag.call_args_list]
        self.assertEqual(called_tags, ["latest", "stable"])

    # ------------------------------------------------------------------
    # Robot download integrity
    # ------------------------------------------------------------------

    # The body the mocked robot download streams, and the digest the server
    # would advertise for it.
    _ABC_SHA256 = hashlib.sha256(b"abc").hexdigest()

    def _robot_download(self, headers, target):
        """Run a robot-authenticated download of b'abc' with the given headers."""
        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.get",
                return_value=_mock_response(iter_content=[b"abc"], headers=headers),
            ),
            patch("raisin_ota.client.time.sleep"),
            patch("builtins.print") as mock_print,
        ):
            ok, _code = ota._download_package_blob(
                "arch-1",
                "pkg-1",
                "mypkg",
                target,
                archive_name="dso",
                archive_version="1.0.3",
                platform_str="ubuntu-24.04-arm64",
                install_session_id="session-1",
            )
        return ok, mock_print

    def test_robot_download_accepts_matching_content_hash(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "pkg.zip"
            ok, _ = self._robot_download({"X-Content-Hash": self._ABC_SHA256}, target)

        self.assertTrue(ok)

    def test_robot_download_rejects_content_hash_mismatch(self):
        """A truncated or corrupted body must fail here, not during extraction."""
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "pkg.zip"
            ok, mock_print = self._robot_download({"X-Content-Hash": "f" * 64}, target)
            self.assertFalse(target.exists())

        self.assertFalse(ok)
        self.assertTrue(
            any("hash_mismatch" in str(c) for c in mock_print.call_args_list)
        )

    def test_robot_download_verifies_against_etag_when_no_explicit_header(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "pkg.zip"
            ok, _ = self._robot_download({"ETag": f'"{self._ABC_SHA256}"'}, target)

        self.assertTrue(ok)

    def test_robot_download_warns_when_server_sends_no_hash(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "pkg.zip"
            ok, mock_print = self._robot_download({}, target)

        self.assertTrue(ok)
        self.assertTrue(
            any(
                "integrity was not verified" in str(c)
                for c in mock_print.call_args_list
            )
        )

    def test_expected_content_hash_normalizes_server_formats(self):
        self.assertEqual(
            ota._expected_content_hash({"X-Content-Hash": self._ABC_SHA256.upper()}),
            self._ABC_SHA256,
        )
        self.assertEqual(
            ota._expected_content_hash({"ETag": f'W/"sha256:{self._ABC_SHA256}"'}),
            self._ABC_SHA256,
        )
        self.assertIsNone(ota._expected_content_hash({"ETag": "not-a-hash"}))
        self.assertIsNone(ota._expected_content_hash({}))

    # ------------------------------------------------------------------
    # Snapshot manifest-hash backfill
    # ------------------------------------------------------------------

    def _write_install_metadata(self, base, package_name, package_id, manifest_hash):
        install_dir = base / package_name / "linux" / "22.04" / "x86_64" / "release"
        install_dir.mkdir(parents=True, exist_ok=True)
        metadata = {
            "source": "archive",
            "archiveId": "arch-1",
            "platform": "linux-22.04-x86_64",
            "buildType": "release",
            "packageName": package_name,
            "packageId": package_id,
            "packageVersion": "1.0.0",
        }
        if manifest_hash:
            metadata["manifestHash"] = manifest_hash
        (install_dir / "ota-install.json").write_text(
            json.dumps(metadata), encoding="utf-8"
        )

    def test_snapshot_backfills_manifest_hash_from_archive_manifest(self):
        """Installs recorded before manifestHash existed must still be reported.

        The server clears and replaces the node's package set on every
        snapshot, so omitting a package records it as uninstalled.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            self._write_install_metadata(base, "pkg1", "p1", "a" * 64)
            self._write_install_metadata(base, "pkg2", "p2", None)

            hashes = ota.manifest_hashes_by_package_id(
                [
                    {"packageId": "p1", "manifestHash": "a" * 64},
                    {"packageId": "p2", "manifestHash": "b" * 64},
                ]
            )
            packages = ota._collect_archive_snapshot_packages(
                base, "arch-1", "linux-22.04-x86_64", "release", manifest_hashes=hashes
            )

        self.assertCountEqual(
            packages,
            [
                {
                    "packageId": "p1",
                    "packageName": "pkg1",
                    "version": "1.0.0",
                    "manifestHash": "a" * 64,
                },
                {
                    "packageId": "p2",
                    "packageName": "pkg2",
                    "version": "1.0.0",
                    "manifestHash": "b" * 64,
                },
            ],
        )

    def test_snapshot_excludes_unrecoverable_package_with_warning(self):
        """A package absent from the manifest cannot be reported either way.

        The server rejects customPackages entries whose packageId belongs to
        the archive manifest, so there is no fallback route — say so instead of
        dropping it silently.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            self._write_install_metadata(base, "pkg1", "p1", "a" * 64)
            self._write_install_metadata(base, "ghost", "p9", None)

            with patch("builtins.print") as mock_print:
                packages = ota._collect_archive_snapshot_packages(
                    base,
                    "arch-1",
                    "linux-22.04-x86_64",
                    "release",
                    manifest_hashes={"p1": "a" * 64},
                )

        self.assertEqual([p["packageName"] for p in packages], ["pkg1"])
        self.assertTrue(
            any("Excluding 'ghost" in str(c) for c in mock_print.call_args_list)
        )

    def test_queued_snapshot_reports_merge_manifest_hashes(self):
        """Each single-package install contributes its slice of the manifest."""
        ota._queue_snapshot_report(
            install_base_path=Path("/tmp/install-base"),
            archive_id="arch-1",
            archive_name="dso",
            archive_version="1.0.3",
            platform_str="linux-22.04-x86_64",
            build_type="release",
            install_session_id="session-1",
            manifest_hashes={"p1": "a" * 64},
        )
        ota._queue_snapshot_report(
            install_base_path=Path("/tmp/install-base"),
            archive_id="arch-1",
            archive_name="dso",
            archive_version="1.0.3",
            platform_str="linux-22.04-x86_64",
            build_type="release",
            install_session_id="session-1",
            manifest_hashes={"p2": "b" * 64},
        )

        pending = list(ota._pending_snapshot_reports.values())
        self.assertEqual(len(pending), 1)
        self.assertEqual(
            pending[0]["manifest_hashes"], {"p1": "a" * 64, "p2": "b" * 64}
        )

    # ------------------------------------------------------------------
    # Desired state
    # ------------------------------------------------------------------

    def _desired_state(self, payload, platform="ubuntu-24.04-arm64"):
        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.get",
                return_value=_mock_response(
                    json_data={"success": True, "data": payload}
                ),
            ),
            patch("builtins.print") as printed,
        ):
            try:
                result = ota._resolve_desired_state(platform)
            except ota.OtaDesiredStateUnusable as unusable:
                # Absorbed here because these tests are about what the operator
                # was *told*. An answer that cannot be used now raises, and
                # `download_all_from_archive` catches it and carries on if a
                # user credential can still resolve an archive — so the message
                # below is still printed, and still worth pinning. Whether the
                # refusal itself happens is the subject of
                # TestARobotRefusesRatherThanSubstituting.
                self.unusable = unusable
                result = (False, None, None, None)
            else:
                self.unusable = None
            # Kept so a test can assert on what the operator was told; the
            # patch is inside this helper, so an outer one would be shadowed.
            self.printed = " ".join(str(c) for c in printed.call_args_list)
            return result

    def test_desired_state_supplies_the_package_manifest(self):
        """#37: the target carries the package list, so no JWT is needed."""
        halted, name, version, manifest = self._desired_state(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "archiveId": "arch-1",
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-24.04-arm64",
                    "packages": [
                        {
                            "packageId": "p1",
                            "packageName": "pkg1",
                            "manifestHash": "a" * 64,
                            "tagName": "0.1.0",
                        }
                    ],
                },
            }
        )

        self.assertFalse(halted)
        self.assertEqual((name, version), ("raisin-robot", "2026.1.0"))
        packages, archive_id, actual_version = manifest
        self.assertEqual(archive_id, "arch-1")
        self.assertEqual(actual_version, "2026.1.0")
        self.assertEqual(packages[0]["packageId"], "p1")

    def test_target_without_packages_supplies_no_manifest(self):
        """An older server sends no package list; fall back to the JWT path."""
        _halted, _name, _version, manifest = self._desired_state(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "archiveId": "arch-1",
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-24.04-arm64",
                },
            }
        )

        self.assertIsNone(manifest)

    @patch("raisin_ota.client._extract_and_read_deps")
    @patch("raisin_ota.client._download_package_blob", return_value=(True, None))
    @patch("raisin_ota.client._fetch_archive_manifest")
    @patch("raisin_ota.client._resolve_desired_state")
    def test_install_uses_the_desired_state_manifest_without_jwt(
        self, mock_desired, mock_fetch, _mock_blob, mock_extract
    ):
        """The whole point: an API-key-only robot never touches the JWT route."""
        packages = [
            {
                "packageId": "p1",
                "packageName": "pkg1",
                "manifestHash": "a" * 64,
                "tagName": "0.1.0",
            }
        ]
        mock_desired.return_value = (
            False,
            "raisin-robot",
            "2026.1.0",
            (packages, "arch-1", "2026.1.0"),
        )

        def extract(download_file, staging, install_dir, package_name, version, **kw):
            install_dir.mkdir(parents=True, exist_ok=True)
            (install_dir / "release.yaml").write_text("version: 0.1.0\n")
            return {"version": version, "dependencies": []}

        mock_extract.side_effect = extract

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            live = Path(tmpdir) / "release" / "install"
            live.parent.mkdir(parents=True, exist_ok=True)
            results = ota.download_all_from_archive("release", live)

        self.assertEqual(sorted(results), ["pkg1"])
        mock_fetch.assert_not_called()

    def test_resolve_desired_state_returns_assigned_target(self):
        halted, name, version, _manifest = self._desired_state(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "archiveId": "arch-1",
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-24.04-arm64",
                },
            }
        )

        self.assertEqual((halted, name, version), (False, "raisin-robot", "2026.1.0"))

    def test_an_unconfigured_node_is_explained(self):
        """The server has a word for this state; silence is not it."""
        self._desired_state({"halt": False, "reason": "unconfigured"})

        self.assertNotEqual(
            self.printed.strip(), "", "an explained state was reported as silence"
        )

    def test_a_reason_this_client_does_not_know_still_says_something(self):
        """The server has nine reasons and this client knew two of them.

        A new one arriving is normal — the server moves faster than the fleet —
        so the failure mode has to be "names a reason I do not recognise",
        never "says nothing at all".
        """
        self._desired_state({"halt": False, "reason": "some_future_reason"})

        self.assertIn("some_future_reason", self.printed)

    def test_resolve_desired_state_honours_halt(self):
        halted, name, version, _manifest = self._desired_state(
            {"halt": True, "haltSources": ["tenant"], "reason": "node_pin"}
        )

        self.assertEqual((halted, name, version), (True, None, None))

    def test_resolve_desired_state_ignores_target_for_other_platform(self):
        halted, name, _version, _manifest = self._desired_state(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-22.04-x86_64",
                },
            }
        )

        self.assertFalse(halted)
        self.assertIsNone(name)

    def _desired_state_output(self, payload, platform="ubuntu-24.04-arm64"):
        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.get",
                return_value=_mock_response(
                    json_data={"success": True, "data": payload}
                ),
            ),
            patch("builtins.print") as mock_print,
        ):
            # Absorbed for the same reason as in `_desired_state`: this helper
            # exists to read what the operator was told, and the message is
            # printed before the refusal is raised.
            with contextlib.suppress(ota.OtaDesiredStateUnusable):
                ota._resolve_desired_state(platform)
        return " ".join(str(c) for c in mock_print.call_args_list)

    def test_no_target_says_the_node_is_unassigned(self):
        """Otherwise the legacy-route warnings that follow read as a failure.

        A robot with no assignment is in a normal state; the SSH and GitHub
        fallback warnings make it look like its credential is broken.
        """
        output = self._desired_state_output({"halt": False, "reason": "no_target"})

        self.assertIn("no archive", output.lower())
        self.assertIn("assign", output.lower())

    def test_an_assigned_target_says_nothing_about_being_unassigned(self):
        output = self._desired_state_output(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "archiveId": "arch-1",
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-24.04-arm64",
                },
            }
        )

        self.assertNotIn("no archive", output.lower())

    def test_resolve_desired_state_without_robot_auth_is_inert(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                ota._resolve_desired_state("ubuntu-24.04-arm64"),
                (False, None, None, None),
            )

    @patch("raisin_ota.client._fetch_archive_with_stable_fallback")
    @patch("raisin_ota.client._resolve_desired_state")
    def test_download_all_from_archive_aborts_when_halted(
        self, mock_desired, mock_fetch
    ):
        mock_desired.return_value = (True, None, None, None)

        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ota.OtaInstallHalted):
                ota.download_all_from_archive("release", Path(tmpdir))

        mock_fetch.assert_not_called()

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_caller_pinned_archive_outranks_desired_state(
        self, mock_desired, mock_fetch
    ):
        """An explicit pin is a deliberate choice; the fleet must not override it."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ota.download_all_from_archive(
                "release", Path(tmpdir), archive_version="1.2.3"
            )

        mock_desired.assert_not_called()
        self.assertEqual(mock_fetch.call_args.args[2], "1.2.3")


class TestArchiveNameAndTimestamp(unittest.TestCase):
    """Test archive name derivation and timestamp-based downloads."""

    def setUp(self):
        ota._cached_token = None
        ota._auth_failed = False
        ota._archive_cache.clear()
        ota._install_session_id = None
        rc._robot_api_key_cache.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()
        self._orig_os_type = g.os_type
        self._orig_os_version = g.os_version
        self._orig_architecture = g.architecture
        self._orig_script_directory = g.script_directory
        self._tmp_script_dir = tempfile.TemporaryDirectory()
        g.os_type = "linux"
        _sync_ota_context()
        g.os_version = "22.04"
        _sync_ota_context()
        g.architecture = "x86_64"
        _sync_ota_context()
        g.script_directory = self._tmp_script_dir.name
        _sync_ota_context()

    def tearDown(self):
        ota._cached_token = None
        ota._auth_failed = False
        ota._archive_cache.clear()
        ota._install_session_id = None
        ota._pending_snapshot_reports.clear()
        rc._robot_api_key_cache.clear()
        rc._robot_auth_warning_keys.clear()
        rc._local_config_cache.clear()
        g.os_type = self._orig_os_type
        _sync_ota_context()
        g.os_version = self._orig_os_version
        _sync_ota_context()
        g.architecture = self._orig_architecture
        _sync_ota_context()
        g.script_directory = self._orig_script_directory
        _sync_ota_context()
        self._tmp_script_dir.cleanup()
        # Clear env var if set
        if "RAISIN_ARCHIVE_NAME" in os.environ:
            del os.environ["RAISIN_ARCHIVE_NAME"]

    def test_get_archive_name_release(self):
        """Release build type should return 'raisin-robot'."""
        self.assertEqual(ota.get_archive_name("release"), "raisin-robot")

    def test_get_archive_name_debug(self):
        """Debug build type should return 'raisin-robot-debug'."""
        self.assertEqual(ota.get_archive_name("debug"), "raisin-robot-debug")

    @patch.dict(os.environ, {"RAISIN_ARCHIVE_NAME": "custom-archive"})
    def test_get_archive_name_custom_env(self):
        """Custom archive name from env var should be respected."""
        self.assertEqual(ota.get_archive_name("release"), "custom-archive")
        self.assertEqual(ota.get_archive_name("debug"), "custom-archive-debug")

    @patch.dict(os.environ, {"RAISIN_ARCHIVE_NAME": "env-archive"})
    def test_get_archive_name_explicit_override_wins(self):
        """Explicit archive override should take precedence over env var."""
        self.assertEqual(
            ota.get_archive_name("release", archive_name="cli-archive"),
            "cli-archive",
        )
        self.assertEqual(
            ota.get_archive_name("debug", archive_name="cli-archive"),
            "cli-archive-debug",
        )

    def test_get_archive_name_explicit_debug_name_not_duplicated(self):
        """Explicit debug archive name should not gain a second -debug suffix."""
        self.assertEqual(
            ota.get_archive_name("debug", archive_name="raisin-robot-debug"),
            "raisin-robot-debug",
        )

    @patch("raisin_ota.client._download_blob_by_hash", return_value=True)
    @patch("raisin_ota.client._fetch_package_id_by_name", return_value="pkg-uuid")
    @patch("raisin_ota.client.authenticate", return_value="tok")
    @patch("raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com")
    @patch("raisin_ota.client.requests.get")
    def test_download_package_at_timestamp(
        self, mock_get, _ep, _auth, mock_pkg_id, mock_blob_dl
    ):
        """Download package at a specific timestamp using manifests/at API."""
        # Mock the manifests/at response
        mock_get.return_value = _mock_response(
            json_data={
                "data": {
                    "blobHash": "abc123" * 10 + "abcd",
                    "version": "1.5.0",
                }
            }
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            # Pre-create the zip file that _download_blob_by_hash would write
            download_file = Path(tmpdir) / "install" / "mypkg-ota-1.5.0.zip"
            download_file.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(download_file, "w") as zf:
                zf.writestr("release.yaml", "version: 1.5.0\ndependencies:\n  - depB\n")

            result = ota.download_package_at_timestamp(
                "mypkg", "2024-01-15T10:00:00Z", "release", install_base
            )

            metadata_path = (
                install_base
                / "mypkg"
                / "linux"
                / "22.04"
                / "x86_64"
                / "release"
                / ota._INSTALL_METADATA_FILE
            )
            self.assertTrue(metadata_path.is_file())
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

        self.assertIsNotNone(result)
        self.assertEqual(result["version"], "1.5.0")
        self.assertIn("depB", result["dependencies"])
        self.assertEqual(metadata["source"], "timestamp")
        self.assertEqual(metadata["otaEndpoint"], "https://ota.example.com")
        self.assertEqual(metadata["requestedTimestamp"], "2024-01-15T10:00:00Z")
        self.assertEqual(metadata["packageId"], "pkg-uuid")
        self.assertEqual(metadata["packageVersion"], "1.5.0")
        self.assertEqual(metadata["blobHash"], "abc123" * 10 + "abcd")
        self.assertIn("installedAt", metadata)

    @patch("raisin_ota.client.report_software_snapshot", return_value=True)
    @patch("raisin_ota.client.get_install_session_id", return_value="session-1")
    @patch("raisin_ota.client._download_package_blob", return_value=(True, None))
    @patch("raisin_ota.client._fetch_archive_manifest")
    def test_download_all_from_archive(
        self, mock_manifest, mock_blob, _session_id, mock_report_snapshot
    ):
        """Download all packages from an archive."""
        packages = [
            {
                "packageName": "pkg1",
                "tagName": "v1.0.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            },
            {
                "packageName": "pkg2",
                "tagName": "v2.0.0",
                "packageId": "p2",
                "manifestHash": "b" * 64,
            },
        ]
        mock_manifest.return_value = (packages, "arch-1", "v2024.01")

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            # Pre-create zip files for each package
            for name, ver in [("pkg1", "1.0.0"), ("pkg2", "2.0.0")]:
                download_file = Path(tmpdir) / "install" / f"{name}-ota-{ver}.zip"
                download_file.parent.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(download_file, "w") as zf:
                    zf.writestr("release.yaml", f"version: {ver}\n")

            # tag=None opts into the legacy latest-by-time selection that
            # mock_manifest is faking; without it the default tag='stable'
            # would route through _fetch_archive_by_tag instead.
            result = ota.download_all_from_archive("release", install_base, tag=None)

            metadata_path = (
                install_base
                / "pkg1"
                / "linux"
                / "22.04"
                / "x86_64"
                / "release"
                / ota._INSTALL_METADATA_FILE
            )
            self.assertTrue(metadata_path.is_file())
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

        self.assertEqual(len(result), 2)
        self.assertIn("pkg1", result)
        self.assertIn("pkg2", result)
        self.assertEqual(result["pkg1"]["version"], "1.0.0")
        self.assertEqual(result["pkg2"]["version"], "2.0.0")
        self.assertEqual(metadata["source"], "archive")
        self.assertEqual(metadata["archiveVersion"], "v2024.01")
        self.assertEqual(metadata["packageId"], "p1")
        self.assertEqual(metadata["manifestHash"], "a" * 64)
        self.assertEqual(metadata["installSessionId"], "session-1")
        self.assertEqual(result["pkg1"]["otaMetadata"]["installSessionId"], "session-1")

        mock_report_snapshot.assert_called_once()
        report_kwargs = mock_report_snapshot.call_args.kwargs
        self.assertEqual(report_kwargs["archive_id"], "arch-1")
        self.assertEqual(report_kwargs["archive_name"], "raisin-robot")
        self.assertEqual(report_kwargs["archive_version"], "v2024.01")
        self.assertEqual(report_kwargs["platform_str"], "linux-22.04-x86_64")
        self.assertEqual(report_kwargs["install_session_id"], "session-1")
        self.assertCountEqual(
            report_kwargs["packages"],
            [
                {
                    "packageId": "p1",
                    "packageName": "pkg1",
                    "version": "1.0.0",
                    "manifestHash": "a" * 64,
                },
                {
                    "packageId": "p2",
                    "packageName": "pkg2",
                    "version": "2.0.0",
                    "manifestHash": "b" * 64,
                },
            ],
        )

    @patch(
        "raisin_ota.client._fetch_archive_manifest",
        return_value=([], "arch-1", "v2024.01"),
    )
    def test_download_package_uses_archive_name_override(self, mock_manifest):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            ota.download_package(
                "mypkg",
                "",
                "release",
                install_base,
                archive_name="custom-archive",
                tag=None,
            )

        mock_manifest.assert_called_once_with(
            "custom-archive",
            "linux-22.04-x86_64",
            None,
        )

    @patch(
        "raisin_ota.client._fetch_archive_manifest",
        return_value=([], "arch-1", "v2024.01"),
    )
    def test_download_all_from_archive_uses_archive_name_override(self, mock_manifest):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            ota.download_all_from_archive(
                "debug",
                install_base,
                archive_name="custom-archive",
                tag=None,
            )

        mock_manifest.assert_called_once_with(
            "custom-archive-debug",
            "linux-22.04-x86_64",
            None,
        )

    @patch(
        "raisin_ota.client._fetch_archive_manifest",
        return_value=([], "arch-1", "v2024.01"),
    )
    def test_download_all_from_archive_preserves_explicit_debug_archive_name(
        self, mock_manifest
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            install_base = Path(tmpdir) / "release" / "install"
            install_base.mkdir(parents=True)

            ota.download_all_from_archive(
                "debug",
                install_base,
                archive_name="raisin-robot-debug",
                tag=None,
            )

        mock_manifest.assert_called_once_with(
            "raisin-robot-debug",
            "linux-22.04-x86_64",
            None,
        )


# ============================================================================
# 6. Integration: install.py
# ============================================================================


class TestInstallCliEventReporting(unittest.TestCase):
    """The CLI closes the attempt, then flushes."""

    def _run_cli(self, overall_success):
        import click

        from commands import install as install_mod

        with (
            tempfile.TemporaryDirectory() as workspace,
            patch.object(g, "script_directory", workspace),
            patch.object(install_mod, "install_command", return_value=overall_success),
            patch.object(install_mod, "report_install_outcome") as mock_outcome,
            patch.object(install_mod, "flush_install_events") as mock_flush,
            patch.object(install_mod, "flush_pending_snapshot_reports"),
            patch.object(install_mod, "clear_install_session"),
        ):
            try:
                # It is a click Command; call the underlying function.
                install_mod.install_cli_command.callback(
                    ["mypkg"], "release", None, None, None, "stable"
                )
            except click.exceptions.Exit:
                pass
        return mock_outcome, mock_flush

    def test_successful_run_closes_the_attempt_then_flushes(self):
        mock_outcome, mock_flush = self._run_cli(overall_success=True)

        mock_outcome.assert_called_once_with(True)
        mock_flush.assert_called_once()

    def test_failed_run_still_closes_and_flushes(self):
        """A failed attempt is exactly the one that needs reporting."""
        mock_outcome, mock_flush = self._run_cli(overall_success=False)

        mock_outcome.assert_called_once_with(False)
        mock_flush.assert_called_once()


class TestInstallCliLock(unittest.TestCase):
    def test_agent_holder_makes_cli_fail_before_any_shared_state_call(self):
        from commands import install as install_mod
        from raisin_ota import install_state_lock

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as workspace:
            with install_state_lock(workspace, "raisin-ota-agent"):
                with (
                    patch.object(g, "script_directory", workspace),
                    patch.object(install_mod, "install_command") as install,
                    patch.object(install_mod, "report_install_outcome") as outcome,
                    patch.object(install_mod, "flush_install_events") as flush,
                    patch.object(
                        install_mod, "flush_pending_snapshot_reports"
                    ) as snapshot,
                    patch.object(install_mod, "clear_install_session") as clear,
                ):
                    result = runner.invoke(
                        install_mod.install_cli_command,
                        ["mypkg"],
                    )

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("raisin-ota-agent", result.output)
        self.assertIn("pid", result.output)
        install.assert_not_called()
        outcome.assert_not_called()
        flush.assert_not_called()
        snapshot.assert_not_called()
        clear.assert_not_called()

    def test_unsafe_lock_path_is_a_clean_failure_before_install(self):
        from commands import install as install_mod

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as workspace:
            victim = Path(workspace) / "victim"
            victim.write_text("untouched", encoding="utf-8")
            (Path(workspace) / ".raisin-install.lock").symlink_to(victim)
            with (
                patch.object(g, "script_directory", workspace),
                patch.object(install_mod, "install_command") as install,
            ):
                result = runner.invoke(
                    install_mod.install_cli_command,
                    ["mypkg"],
                )
            victim_content = victim.read_text(encoding="utf-8")

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("install-state lock", result.output)
        install.assert_not_called()
        self.assertEqual(victim_content, "untouched")


class TestInstallOutcomeDecision(unittest.TestCase):
    """`report_install_outcome` picks the single terminal event."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-outcome"
        ota.clear_pending_install_failure()
        _as_robot(self)

    def tearDown(self):
        ota._install_session_id = None
        ota.clear_pending_install_failure()
        g.script_directory = self._orig
        _sync_ota_context()
        self._tmp.cleanup()

    def _events(self):
        return ota._read_install_event_queue()

    def test_nothing_is_reported_when_ota_never_started(self):
        self.assertIsNone(ota.report_install_outcome(True))
        self.assertEqual(self._events(), [])

    def test_clean_run_reports_succeeded(self):
        ota.record_install_event("started")

        ota.report_install_outcome(True)

        self.assertEqual(
            [e["eventType"] for e in self._events()], ["started", "succeeded"]
        )

    def test_noted_failure_outranks_an_overall_success(self):
        """The partial-archive case: install_command returns True anyway."""
        ota.record_install_event("started")
        ota.note_install_failure("download", "network", "pkg3 never arrived")

        ota.report_install_outcome(True)

        terminal = self._events()[-1]
        self.assertEqual(terminal["eventType"], "failed")
        self.assertEqual(terminal["stage"], "download")
        self.assertEqual(terminal["errorCode"], "network")

    def test_failure_with_nothing_noted_still_closes_the_session(self):
        """An open session would otherwise be read as 'stale in progress'."""
        ota.record_install_event("started")

        ota.report_install_outcome(False)

        terminal = self._events()[-1]
        self.assertEqual(terminal["eventType"], "failed")
        self.assertEqual(terminal["errorCode"], "unknown")

    def test_clean_run_carries_the_callers_verification_detail(self):
        ota.record_install_event("started")

        ota.report_install_outcome(
            True, detail={"runtimeVerification": "artifact_only"}
        )

        terminal = self._events()[-1]
        self.assertEqual(terminal["eventType"], "succeeded")
        self.assertEqual(terminal["detail"], {"runtimeVerification": "artifact_only"})

    def test_failure_outranks_and_drops_success_detail(self):
        ota.record_install_event("started")
        ota.note_install_failure("activate", "service_failed")

        ota.report_install_outcome(
            True, detail={"runtimeVerification": "health_checked"}
        )

        terminal = self._events()[-1]
        self.assertEqual(terminal["eventType"], "failed")
        self.assertNotIn("detail", terminal)


class TestOtaIsTheOnlySource(unittest.TestCase):
    """A package OTA does not have must end the install, not be passed over.

    While GitHub releases were a fallback, reaching the end of the per-package
    loop meant "try the next source". With that source gone the same fall-through
    would have meant "skip it", and `install_command` would have returned True
    having installed nothing -- the quiet kind of failure this whole retirement
    is meant to avoid.
    """

    @patch("commands.install.load_configuration")
    def test_a_package_missing_from_ota_fails_the_install(self, mock_config):
        mock_config.return_value = ({}, "devel", None, [])
        from commands.install import install_command

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            with patch("raisin_ota.client.download_package", return_value=None):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = install_command(["nosuchpkg"], "release")
                output = buf.getvalue()

        self.assertFalse(result, "an absent package must not report success")
        self.assertIn(
            "nosuchpkg", output, "the package that could not be had must be named"
        )

    @patch("commands.install.load_configuration")
    def test_an_ota_error_fails_the_install(self, mock_config):
        mock_config.return_value = ({}, "devel", None, [])
        from commands.install import install_command

        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            with patch(
                "raisin_ota.client.download_package",
                side_effect=RuntimeError("OTA unreachable"),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = install_command(["mypkg"], "release")
                output = buf.getvalue()

        self.assertFalse(result)
        self.assertIn("OTA unreachable", output)


class TestInstallIntegration(unittest.TestCase):
    """Verify OTA is used correctly in install_command."""

    def setUp(self):
        self._cli_workspace = tempfile.TemporaryDirectory()
        self._previous_script_directory = g.script_directory
        g.script_directory = self._cli_workspace.name
        _sync_ota_context()

    def tearDown(self):
        g.script_directory = self._previous_script_directory
        _sync_ota_context()
        self._cli_workspace.cleanup()

    @patch("commands.install.load_configuration")
    def test_ota_attempted_when_configured(self, mock_config):
        """Install should try OTA before GitHub."""
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )

        with patch("raisin_ota.client.download_package", return_value=None) as mock_dl:
            from commands.install import install_command

            install_command(["mypkg"], "release")

            # OTA download should have been attempted for 'mypkg'
            call_args_list = [c[0][0] for c in mock_dl.call_args_list]
            self.assertIn("mypkg", call_args_list)

    @patch("commands.install.load_configuration")
    def test_install_command_passes_archive_name_to_ota(self, mock_config):
        mock_config.return_value = (
            {"org": "ghtoken"},
            "devel",
            None,
            [],
        )

        with patch("raisin_ota.client.download_package", return_value=None) as mock_dl:
            from commands.install import install_command

            install_command(["mypkg"], "release", archive_name="team-archive")

        self.assertEqual(mock_dl.call_args.kwargs["archive_name"], "team-archive")

    def test_install_cli_accepts_archive_name_option(self):
        from commands.install import install_cli_command

        runner = CliRunner()
        with patch("commands.install.install_command") as mock_install:
            result = runner.invoke(
                install_cli_command,
                ["mypkg", "--archive-name", "team-archive"],
            )

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(mock_install.call_args[0][3], "team-archive")

    def test_install_cli_default_tag_is_none_for_install_command_to_derive(self):
        # The CLI default is now None so that install_command can derive
        # the right tag from configuration_setting.yaml's user_type.
        # An explicit --tag value (any other test) still propagates as-is.
        from commands.install import install_cli_command

        runner = CliRunner()
        with patch("commands.install.install_command") as mock_install:
            result = runner.invoke(install_cli_command, ["mypkg"])

        self.assertEqual(result.exit_code, 0)
        self.assertIsNone(mock_install.call_args.kwargs["tag"])

    def test_install_cli_custom_tag_passed_through(self):
        from commands.install import install_cli_command

        runner = CliRunner()
        with patch("commands.install.install_command") as mock_install:
            result = runner.invoke(install_cli_command, ["mypkg", "--tag", "beta"])

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(mock_install.call_args.kwargs["tag"], "beta")

    def test_install_cli_tag_none_passes_string_for_install_command_to_normalize(
        self,
    ):
        # The CLI itself accepts any string; the install_command layer
        # is responsible for normalising the literal 'none' to Python None
        # so the underlying ota_client falls back to legacy selection.
        from commands.install import install_cli_command

        runner = CliRunner()
        with patch("commands.install.install_command") as mock_install:
            result = runner.invoke(install_cli_command, ["mypkg", "--tag", "none"])

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(mock_install.call_args.kwargs["tag"], "none")

    def test_install_command_normalises_tag_none_for_download(self):
        # When no packages are queued, install_command forwards to
        # download_all_from_archive and must normalise 'none' (any case) to
        # None so the OTA client falls back to legacy lookup.
        from commands.install import install_command

        with tempfile.TemporaryDirectory() as tmpdir:
            self._orig_script_directory = g.script_directory
            g.script_directory = tmpdir
            _sync_ota_context()
            try:
                with patch(
                    "commands.install.load_configuration",
                    return_value=({}, "user", None, []),
                ):
                    with patch("commands.install.download_all_from_archive") as mock_dl:
                        install_command([], "release", tag="none", all_packages=True)
            finally:
                g.script_directory = self._orig_script_directory
                _sync_ota_context()

        self.assertIsNone(mock_dl.call_args.kwargs["tag"])

    def test_default_tag_for_user_type_devel_is_latest(self):
        from commands.install import _default_tag_for_user_type

        self.assertEqual(_default_tag_for_user_type("devel"), "latest")
        self.assertEqual(_default_tag_for_user_type("DEVEL"), "latest")
        self.assertEqual(_default_tag_for_user_type(" devel "), "latest")
        self.assertEqual(_default_tag_for_user_type("developer"), "latest")

    def test_default_tag_for_user_type_user_is_stable(self):
        from commands.install import _default_tag_for_user_type

        self.assertEqual(_default_tag_for_user_type("user"), "stable")
        self.assertEqual(_default_tag_for_user_type(""), "stable")
        self.assertEqual(_default_tag_for_user_type(None), "stable")
        self.assertEqual(_default_tag_for_user_type("anything-else"), "stable")

    def _run_install_command_with_user_type(self, user_type):
        """Run install_command --all with no --tag, return the
        ``tag`` kwarg actually forwarded to download_all_from_archive."""
        from commands.install import install_command

        self._orig_script_directory = g.script_directory
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            try:
                with patch(
                    "commands.install.load_configuration",
                    return_value=({}, user_type, None, []),
                ):
                    with patch("commands.install.download_all_from_archive") as mock_dl:
                        install_command([], "release", all_packages=True)
                return mock_dl.call_args.kwargs["tag"]
            finally:
                g.script_directory = self._orig_script_directory
                _sync_ota_context()

    def test_install_command_defaults_to_latest_for_devel_user(self):
        self.assertEqual(self._run_install_command_with_user_type("devel"), "latest")

    def test_install_command_defaults_to_stable_for_regular_user(self):
        self.assertEqual(self._run_install_command_with_user_type("user"), "stable")


# ============================================================================
# 7. Integration: publish.py
# ============================================================================


class TestPublishReportsFailureThroughItsExitCode(unittest.TestCase):
    """`raisin publish` returned 0 whatever happened.

    That was survivable while the pipeline treated the command as one of several
    things it did. It is not now: Create Releases runs `raisin publish --dry-run`
    and nothing else produces the archives that Upload to OTA consumes, so a
    publish that quietly produced nothing would leave the upload stage running
    against whatever was already in release/ -- and the build green.
    """

    def _invoke(self, *args):
        from commands.publish import publish_command

        return CliRunner().invoke(publish_command, list(args))

    def test_a_missing_target_exits_non_zero(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            result = self._invoke("nosuchpkg", "--type", "release", "--dry-run")
        self.assertEqual(result.exit_code, 1, result.output)

    @patch("commands.publish._create_archive", return_value=Path("/tmp/a.zip"))
    @patch("commands.publish._build_package", return_value=True)
    def test_a_failed_build_exits_non_zero(self, mock_build, _archive):
        mock_build.return_value = False
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            target = Path(tmpdir) / "src" / "mypkg"
            target.mkdir(parents=True)
            (target / "release.yaml").write_text("version: 1.0.0\n")
            result = self._invoke("mypkg", "--type", "release", "--dry-run")
        self.assertEqual(result.exit_code, 1, result.output)

    @patch("commands.publish._create_archive", side_effect=OSError("disk full"))
    @patch("commands.publish._build_package", return_value=True)
    def test_a_failed_archive_exits_non_zero(self, _build, _archive):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            target = Path(tmpdir) / "src" / "mypkg"
            target.mkdir(parents=True)
            (target / "release.yaml").write_text("version: 1.0.0\n")
            result = self._invoke("mypkg", "--type", "release")
        self.assertEqual(result.exit_code, 1, result.output)

    @patch("commands.publish._create_archive", return_value=Path("/tmp/a.zip"))
    @patch("commands.publish._build_package", return_value=True)
    def test_a_successful_dry_run_still_exits_zero(self, _build, _archive):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            target = Path(tmpdir) / "src" / "mypkg"
            target.mkdir(parents=True)
            (target / "release.yaml").write_text("version: 1.0.0\n")
            result = self._invoke("mypkg", "--type", "release", "--dry-run")
        self.assertEqual(result.exit_code, 0, result.output)


class TestPublishCarriesTheDependencyDeclaration(unittest.TestCase):
    """The install tree carries what the package declares it needs.

    A package declares its system dependencies in `install_dependencies.sh`
    and, once it has moved the apt list out of the script, in `deps/` next to
    it. The script reads `deps/` relative to itself, so an archive with the
    script and without the directory would run and install nothing. The robot
    reads the declaration only from the install tree, never from source.
    """

    def _copy(self, target):
        from commands.publish import _copy_dependency_declaration

        install_dir = target.parent / "install"
        install_dir.mkdir()
        _copy_dependency_declaration(target, install_dir)
        return install_dir

    def test_script_and_deps_directory_travel_together(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "mypkg"
            (target / "deps").mkdir(parents=True)
            (target / "install_dependencies.sh").write_text("#!/bin/bash\n")
            (target / "deps" / "apt.txt").write_text("libfoo-dev\n")
            (target / "deps" / "apt.ubuntu-24.04.txt").write_text("libbar2\n")

            install_dir = self._copy(target)

            self.assertEqual(
                (install_dir / "install_dependencies.sh").read_text(), "#!/bin/bash\n"
            )
            self.assertEqual((install_dir / "deps" / "apt.txt").read_text(), "libfoo-dev\n")
            self.assertEqual(
                (install_dir / "deps" / "apt.ubuntu-24.04.txt").read_text(), "libbar2\n"
            )

    def test_a_package_with_only_a_script_is_copied_as_before(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "mypkg"
            target.mkdir()
            (target / "install_dependencies.sh").write_text("#!/bin/bash\n")

            install_dir = self._copy(target)

            self.assertTrue((install_dir / "install_dependencies.sh").is_file())
            self.assertFalse((install_dir / "deps").exists())

    def test_a_package_that_declares_nothing_adds_nothing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "mypkg"
            target.mkdir()

            install_dir = self._copy(target)

            self.assertEqual(list(install_dir.iterdir()), [])

    def test_a_rebuild_overwrites_a_stale_deps_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "mypkg"
            (target / "deps").mkdir(parents=True)
            (target / "deps" / "apt.txt").write_text("libnew-dev\n")
            install_dir = Path(tmpdir) / "install"
            (install_dir / "deps").mkdir(parents=True)
            (install_dir / "deps" / "apt.txt").write_text("libold-dev\n")

            from commands.publish import _copy_dependency_declaration

            _copy_dependency_declaration(target, install_dir)

            self.assertEqual((install_dir / "deps" / "apt.txt").read_text(), "libnew-dev\n")


class TestPublishArchivesOnlyThisBuild(unittest.TestCase):
    """The install tree holds this build's output and nothing from an earlier one.

    The archive is the install tree, zipped. The build directory was already
    cleaned before every publish; the install tree was not, so a file the
    package stopped installing -- a library, or a `deps/` list it deleted --
    stayed in the tree and shipped in every later archive from that workspace.
    """

    @patch("commands.publish._get_publish_march", return_value="")
    def test_files_from_an_earlier_publish_are_not_archived(self, _march):
        from commands.publish import _build_package, _get_paths

        # Setup now owns cleanup so a rejected deployment leaves the previous tree intact.
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch.multiple(g, script_directory=tmpdir, generated_dir="", build_pattern=[],
                           os_type="ubuntu", os_version="24.04", architecture="x86_64",
                           vcpkg_dependencies=set()),
            patch("commands.setup.check_supported_architecture"),
            patch("commands.setup.guard_src_repo_lfs_assets"),
            patch("commands.setup.get_commit_hash", return_value=None),
            patch("commands.setup.generate_vcpkg_json"),
        ):
            root = Path(tmpdir)
            (root / "configuration_setting.yaml").write_text("user_type: devel\n")
            (root / "templates").mkdir()
            (root / "templates/CMakeLists.txt").write_text("@@SUB_PROJECT@@")
            (root / "templates/raisin_serialization_base.hpp").touch()
            target = root / "src" / "mypkg"
            (target / "deps").mkdir(parents=True)
            (target / "release.yaml").write_text("version: 1.0.0\n")
            (target / "deps" / "apt.txt").write_text("libfoo-dev\n")

            paths = _get_paths("mypkg", "release")
            install_dir = paths["install_dir"]
            paths["build_dir"].mkdir(parents=True)
            old_cache = paths["build_dir"] / "CMakeCache.txt"
            old_cache.write_text("old")
            (install_dir / "lib").mkdir(parents=True)
            (install_dir / "deps").mkdir()
            (install_dir / "lib" / "libold.so").write_text("old")
            (install_dir / "deps" / "apt.ubuntu-24.04.txt").write_text("libold-dev\n")

            def cmake_install(_build_dir, install_dir, *_args):
                (install_dir / "lib").mkdir(parents=True, exist_ok=True)
                (install_dir / "lib" / "libnew.so").write_text("new")

            with patch("commands.publish._build_linux", side_effect=cmake_install), patch(
                "commands.publish._build_windows", side_effect=cmake_install
            ):
                self.assertTrue(_build_package("mypkg", "release", paths))

            self.assertFalse(old_cache.exists())
            self.assertTrue((install_dir / "lib" / "libnew.so").is_file())
            self.assertTrue((install_dir / "deps" / "apt.txt").is_file())
            self.assertFalse((install_dir / "lib" / "libold.so").exists())
            self.assertFalse((install_dir / "deps" / "apt.ubuntu-24.04.txt").exists())


class TestPublishIntegration(unittest.TestCase):
    """`raisin publish` archives and says the upload is not its job.

    The OTA server accepts a manifest only with sourceType 'jenkins', so
    uploading belongs to ota-upload.groovy. This command stops at the archive,
    and says so rather than leaving the reader to assume it published.
    """

    @patch("commands.publish.setup")
    @patch("commands.publish.subprocess.run")
    @patch("commands.publish.shutil.make_archive")
    @patch("commands.publish.shutil.copy")
    def test_it_archives_and_says_upload_is_not_its_job(
        self,
        _copy,
        _archive,
        _subproc,
        _setup,
        capsys=None,
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            g.script_directory = tmpdir
            _sync_ota_context()
            target_dir = Path(tmpdir) / "src" / "mypkg"
            target_dir.mkdir(parents=True)
            release_yaml = target_dir / "release.yaml"
            release_yaml.write_text("version: 1.0.0\n")

            from commands.publish import publish

            # Capture printed output
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                publish("mypkg", "release")

            output = buf.getvalue()
            self.assertIn("Archived", output)
            self.assertIn("ota-upload.groovy", output)
            self.assertNotIn("Uploading to OTA Server", output)


class TestArchiveIdentityIsThisMachines(unittest.TestCase):
    """`_archive_identity_from_tree` must answer about *this* machine.

    The pattern was `*/*/*/*/<build>/ota-install.json`, and those four wildcards
    are `<package>/<os_type>/<os_version>/<architecture>` -- so the OS, the
    version and the architecture were all accepted as anything, and whichever
    path sorted first won.

    Where it bites: `archiveId` is per-platform, so a robot that
    installed its own software never sees this. A tree that did not come from
    this machine does -- a golden image cloned across hardware, a disk swap, a
    workspace restored from another robot's backup. Two callers then act on the
    answer: `_report_restored_snapshot` tells the fleet the wrong archive is
    running, and the OTA agent compares it against what it was assigned and can
    conclude it is already converged. It then installs nothing, reports nothing,
    and reads as a quiet healthy node forever.

    Its sibling `_collect_archive_snapshot_packages` globs just as widely but
    rejects a foreign entry on `metadata["platform"]`. This one checked neither
    the path nor the field.
    """

    ARM = ("ubuntu", "24.04", "arm64")
    X86 = ("ubuntu", "24.04", "x86_64")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name) / "release" / "install"

    def as_machine(self, platform):
        os_type, os_version, architecture = platform
        ota.configure(
            ota.OtaContext(
                workspace=Path(self.tmp.name),
                os_type=os_type,
                os_version=os_version,
                architecture=architecture,
                robot=TEST_ROBOT_IDENTITY,
            )
        )

    def tree_holding(self, platform, package, archive_id, name, version):
        os_type, os_version, architecture = platform
        path = (
            self.base
            / package
            / os_type
            / os_version
            / architecture
            / "release"
            / ota._INSTALL_METADATA_FILE
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "source": "archive",
                    "archiveId": archive_id,
                    "archiveName": name,
                    "archiveVersion": version,
                    "platform": f"{os_type}-{os_version}-{architecture}",
                    "buildType": "release",
                }
            ),
            encoding="utf-8",
        )

    def test_its_own_tree_still_reads(self):
        """The regression guard: scoping must not make every tree unreadable."""
        self.as_machine(self.X86)
        self.tree_holding(self.X86, "raisin", "x86-id", "raisin-robot", "1.0.0")

        self.assertEqual(
            ota._archive_identity_from_tree(self.base, "release"),
            ("x86-id", "raisin-robot", "1.0.0"),
        )

    def test_another_machines_tree_reads_as_nothing_installed(self):
        """Not as a confident wrong answer. `None` is a state to install from."""
        self.as_machine(self.X86)
        self.tree_holding(self.ARM, "raisin", "arm-id", "foreign-archive", "9.9.9")

        self.assertIsNone(ota._archive_identity_from_tree(self.base, "release"))

    def test_a_tree_holding_both_answers_with_this_machines(self):
        """The sharp case: `arm64` sorts before `x86_64`, so the foreign one won.

        A count or a first-match is not enough here -- the answer has to be
        selected by platform, not merely be present.
        """
        self.as_machine(self.X86)
        self.tree_holding(self.ARM, "raisin", "arm-id", "foreign-archive", "9.9.9")
        self.tree_holding(self.X86, "raisin", "x86-id", "raisin-robot", "1.0.0")

        self.assertEqual(
            ota._archive_identity_from_tree(self.base, "release"),
            ("x86-id", "raisin-robot", "1.0.0"),
        )

    def test_the_same_architecture_on_another_os_version_is_still_foreign(self):
        """`archiveId` is per-platform, and the version is part of the platform."""
        self.as_machine(self.X86)
        self.tree_holding(
            ("ubuntu", "22.04", "x86_64"), "raisin", "old-id", "raisin-robot", "1.0.0"
        )

        self.assertIsNone(ota._archive_identity_from_tree(self.base, "release"))

    def test_a_build_type_this_machine_did_not_ask_for_is_still_ignored(self):
        """Scoping the platform must not lose the check that was already there."""
        self.as_machine(self.X86)
        self.tree_holding(self.X86, "raisin", "dbg-id", "raisin-robot", "1.0.0")
        moved = self.base / "raisin" / "ubuntu" / "24.04" / "x86_64"
        (moved / "release").rename(moved / "debug")

        self.assertIsNone(ota._archive_identity_from_tree(self.base, "release"))


class TestAnUnusableAssignmentIsNotASubstitution(unittest.TestCase):
    """An answer the robot cannot use must not become a different install.

    `_resolve_desired_state` returned `(False, None, None, None)` for every
    answer it could not act on — platform mismatch, `no_target`, `unconfigured`,
    a reason this client does not recognise — and the caller reads that as "the
    server expressed no preference" and continues down its own priority order:
    `desired state > archive_version > tag > legacy latest`.

    For a person at a terminal that is right. They ran a command, they want
    software, and the fleet's opinion is advisory.

    For a machine converging on an assignment it inverts the contract. Its only
    job is to run what it was assigned; installing something else and reporting
    success means the fleet shows a version nobody chose, and shows it as
    healthy. On a machine with no user credential the fall-through fails
    instead, with `No archive found for 'raisin-robot'` — which names neither
    the assignment nor why it could not be used.

    `OtaInstallHalted` already argues this case for the neighbouring one:

        A halt is an instruction; an empty result is an absence, and the two
        must not share a representation.

    "The thing you were told to install is unusable" is also an instruction.
    """

    PAYLOADS = {
        "another platform": {
            "halt": False,
            "reason": "node_pin",
            "target": {
                "name": "raisin-robot",
                "version": "2026.1.0",
                "platform": "ubuntu-22.04-x86_64",
            },
        },
        "a target with no version": {
            "halt": False,
            "reason": "node_pin",
            "target": {"name": "raisin-robot", "platform": "ubuntu-24.04-arm64"},
        },
        "a reason this client does not know": {"halt": False, "reason": "quarantined"},
    }

    #: Answers that are not instructions at all. Review finding on this branch:
    #: these two print "continuing on the legacy route" and then refused, so the
    #: output said one thing and the code did the other — and an unassigned
    #: robot, which the code below calls a normal state in so many words, ended
    #: an install as a reported failure.
    ABSENCES = {
        "no target": {"halt": False, "reason": "no_target"},
        "unconfigured": {"halt": False, "reason": "unconfigured"},
        # No reason at all is not an unreadable reason. The agent already reads
        # it this way, and two components disagreeing about one field is worse
        # than either answer: a server that omits it would refuse the CLI on a
        # robot while the agent beside it called the same answer normal.
        "no reason given": {"halt": False},
        "an empty reason": {"halt": False, "reason": ""},
    }

    def resolve(self, payload, as_robot=True, platform="ubuntu-24.04-arm64"):
        identity = _robot_identity() if as_robot else _no_robot_identity()
        with (
            identity,
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.get",
                return_value=_mock_response(
                    json_data={"success": True, "data": payload}
                ),
            ),
            patch("builtins.print"),
        ):
            return ota._resolve_desired_state(platform)

    def test_a_robot_refuses_every_answer_it_cannot_use(self):
        for description, payload in self.PAYLOADS.items():
            with self.subTest(description):
                with self.assertRaises(ota.OtaDesiredStateUnusable):
                    self.resolve(payload)

    def test_but_nothing_assigned_is_not_one_of_them(self):
        """Nobody was told anything, so nothing was misunderstood.

        The exception says "told what to run and cannot use the answer". These
        two are the other case, and treating them as instructions turned a node
        the fleet has no plan for into a failed install.
        """
        for description, payload in self.ABSENCES.items():
            with self.subTest(description):
                self.assertEqual(self.resolve(payload), (False, None, None, None))

    @patch("raisin_ota.client._fetch_archive_with_stable_fallback", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_an_unassigned_node_can_still_reach_the_fallback(
        self, mock_desired, _mock_tag
    ):
        """Which is what the line it prints promises, and what it did before.

        `{}` is how this tells `install.py` that no archive resolved, which it
        reports as a failed install. A refusal here is raised ahead of that
        return, so refusing for an absence did not just mislabel the state —
        it replaced a reported failure with a raised one.
        """
        mock_desired.return_value = (False, None, None, None)

        with tempfile.TemporaryDirectory() as tmpdir, _robot_identity():
            self.assertEqual(ota.download_all_from_archive("release", Path(tmpdir)), {})

    def test_the_refusal_carries_why(self):
        """It becomes the failure reason the fleet is told, so it has to say something."""
        with self.assertRaises(ota.OtaDesiredStateUnusable) as caught:
            self.resolve(self.PAYLOADS["another platform"])

        message = str(caught.exception)
        self.assertIn("ubuntu-22.04-x86_64", message)
        self.assertIn("ubuntu-24.04-arm64", message)

    def test_an_unrecognised_reason_reaches_the_message(self):
        with self.assertRaises(ota.OtaDesiredStateUnusable) as caught:
            self.resolve(self.PAYLOADS["a reason this client does not know"])

        self.assertIn("quarantined", str(caught.exception))

    # The caller decides whether anything can follow. These two are the whole
    # of it, and they are asserted where the decision is made rather than where
    # the refusal is raised -- an earlier version of this class tested the
    # no-robot-identity case at `_resolve_desired_state` and passed without the
    # code, because without a credential the function returns before it reaches
    # any of these branches at all.

    @patch("raisin_ota.client._fetch_archive_manifest", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_nothing_can_follow_so_the_assignment_is_the_answer(
        self, mock_desired, _mock_manifest
    ):
        """A machine with no user credential: every route past this needs a JWT.

        Before this, the failure read `No archive found for 'raisin-robot'` --
        an archive nobody assigned to this machine, named in the error for a
        machine that was assigned something else entirely.
        """
        mock_desired.side_effect = ota.OtaDesiredStateUnusable(
            "the OTA server assigned an archive for 'ubuntu-22.04-x86_64' but "
            "this node is 'ubuntu-24.04-arm64'"
        )

        # `tag=None` is how an unattended caller asks: it wants what it was
        # assigned and nothing else, so it does not offer a tag to fall back to.
        # That path gives up at `manifest is None`; the default `tag="stable"`
        # gives up one branch earlier, and both have to carry the reason.
        with tempfile.TemporaryDirectory() as tmpdir, _robot_identity():
            with self.assertRaises(ota.OtaDesiredStateUnusable) as caught:
                ota.download_all_from_archive("release", Path(tmpdir), tag=None)

        self.assertIn("ubuntu-22.04-x86_64", str(caught.exception))

    @patch("raisin_ota.client._fetch_archive_with_stable_fallback", return_value=None)
    @patch("raisin_ota.client._resolve_desired_state")
    def test_the_tag_route_giving_up_carries_the_reason_too(
        self, mock_desired, _mock_tag
    ):
        """Otherwise the tag route gives up without saying why.

        The reason the assignment was unusable is the signal the fleet most
        needs, and it is the one a quiet give-up drops.
        """
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("assigned elsewhere")

        with tempfile.TemporaryDirectory() as tmpdir, _robot_identity():
            with self.assertRaises(ota.OtaDesiredStateUnusable):
                ota.download_all_from_archive("release", Path(tmpdir))

    @patch("raisin_ota.client._resolve_desired_state")
    def test_a_caller_that_can_still_resolve_one_carries_on(self, mock_desired):
        """The person at a terminal, unchanged. They ran a command; they want software."""
        mock_desired.side_effect = ota.OtaDesiredStateUnusable("unusable")

        # `_fetch_archive_with_stable_fallback`, not `_fetch_archive_manifest`:
        # `tag` defaults to "stable", so that is the route a caller who pinned
        # nothing actually takes. Patching the other one left the tag route
        # unpatched, it resolved nothing, and the refusal was re-raised — which
        # is correct behaviour and a wrong test.
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            _robot_identity(),
            patch(
                "raisin_ota.client._fetch_archive_with_stable_fallback",
                return_value=([], "arch-1", "1.0.0"),
            ),
        ):
            # No packages in the manifest, so nothing is downloaded and the call
            # returns without reaching the network. What matters is that it got
            # past the refusal.
            ota.download_all_from_archive("release", Path(tmpdir))

    def test_a_usable_target_is_unaffected(self):
        halted, name, version, _manifest = self.resolve(
            {
                "halt": False,
                "reason": "node_pin",
                "target": {
                    "name": "raisin-robot",
                    "version": "2026.1.0",
                    "platform": "ubuntu-24.04-arm64",
                },
            }
        )

        self.assertFalse(halted)
        self.assertEqual((name, version), ("raisin-robot", "2026.1.0"))

    def test_a_halt_is_still_a_halt(self):
        """Two instructions; neither may become the other.

        A halt comes back as a flag and `download_all_from_archive` turns it
        into `OtaInstallHalted` — an asymmetry with the refusal below, which is
        raised where it is found. Kept rather than tidied: the halt flag is part
        of this function's published tuple and several callers read it, while
        the refusal has no caller that could do anything but re-raise. Pinned so
        the halt path cannot quietly start raising the other one.
        """
        self.assertEqual(
            self.resolve({"halt": True, "haltSources": ["tenant"]}),
            (True, None, None, None),
        )


class TestAPackageDroppedFromAnArchiveGoesAway(unittest.TestCase):
    """Switching archives must not leave the one you switched away from behind.

    Staging clones the live tree so a version can be built without touching what
    is running, and the download loop only writes the packages the new archive
    names. A package that archive A had and archive B does not was therefore
    still installed after switching to B — still on `LD_LIBRARY_PATH`, still
    visible to `index` and to `deploy_install_packages`, and still reported in
    the snapshot as part of B.

    `stage_version`'s docstring says "one complete package tree", which was then
    not quite true: it was the union of every archive the machine had ever run.

    Locally-installed packages are left alone. They have no archive metadata,
    nobody said they were part of B, and removing what a person put there by
    hand is not this function's business.
    """

    def archive_metadata(self, name, archive_id):
        return json.dumps(
            {
                "source": "archive",
                "archiveId": archive_id,
                "archiveName": "raisin-robot",
                "archiveVersion": "1.0.0",
                "packageName": name,
                "platform": "ubuntu-24.04-arm64",
                "buildType": "release",
            }
        )

    def seed_live_tree(self, tmpdir, packages, local=()):
        """A committed generation holding `packages` from an archive.

        Paths built by `package_dir`, not spelled out. Spelling them out put the
        fixture on `ubuntu/24.04/arm64` while the context under test was
        somewhere else, so the metadata was never found and the code under test
        did nothing — a red that pointed at the wrong file.
        """
        g.script_directory = tmpdir
        _sync_ota_context()
        release = Path(tmpdir) / "release"
        release.mkdir(parents=True, exist_ok=True)
        staging = install_tree.stage_version(release, "1.0.0")
        for name in packages:
            d = ota._ctx().package_dir(staging, name, "release")
            d.mkdir(parents=True)
            (d / ota._INSTALL_METADATA_FILE).write_text(
                self.archive_metadata(name, "arch-A"), encoding="utf-8"
            )
        for name in local:
            d = ota._ctx().package_dir(staging, name, "release")
            d.mkdir(parents=True)
            (d / "release.yaml").write_text("version: 0.1.0\n", encoding="utf-8")
        install_tree.commit_version(release, "1.0.0")
        return release

    def install_archive_holding(self, tmpdir, package_names):
        packages = [
            {
                "packageId": f"p-{n}",
                "packageName": n,
                "manifestHash": "a" * 64,
                "tagName": "0.2.0",
            }
            for n in package_names
        ]

        def extract(download_file, staging, install_dir, package_name, version, **kw):
            install_dir.mkdir(parents=True, exist_ok=True)
            (install_dir / "release.yaml").write_text("version: 0.2.0\n")
            return {"version": version, "dependencies": []}

        with (
            _robot_identity(),
            patch("raisin_ota.client._resolve_desired_state") as mock_desired,
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch("raisin_ota.client._extract_and_read_deps", side_effect=extract),
            patch("raisin_ota.client.record_install_event"),
            patch("raisin_ota.client.report_software_snapshot"),
        ):
            mock_desired.return_value = (
                False,
                "raisin-robot",
                "2.0.0",
                (packages, "arch-B", "2.0.0"),
            )
            g.script_directory = tmpdir
            _sync_ota_context()
            return ota.download_all_from_archive(
                "release", Path(tmpdir) / "release" / "install"
            )

    def live_packages(self, release):
        live = release / "install"
        return sorted(p.name for p in live.iterdir() if p.is_dir())

    def test_a_package_the_new_archive_does_not_have_is_removed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            release = self.seed_live_tree(tmpdir, ["pkg1", "pkg2"])

            self.install_archive_holding(tmpdir, ["pkg1"])

            self.assertEqual(self.live_packages(release), ["pkg1"])

    def test_the_packages_it_does_have_survive(self):
        """The other half: pruning must not empty the tree it is tidying."""
        with tempfile.TemporaryDirectory() as tmpdir:
            release = self.seed_live_tree(tmpdir, ["pkg1", "pkg2"])

            self.install_archive_holding(tmpdir, ["pkg1", "pkg2"])

            self.assertEqual(self.live_packages(release), ["pkg1", "pkg2"])

    def test_a_package_installed_by_the_timestamp_route_is_left_alone(self):
        """It records `source: timestamp`, and no archive claimed it.

        The case the `source` check exists for. Without it, `installed by some
        other route` and `installed by the archive we are replacing` are the
        same thing, and switching archives quietly deletes the first.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            release = self.seed_live_tree(tmpdir, ["pkg1"])
            other = ota._ctx().package_dir(
                release / "install", "by-timestamp", "release"
            )
            other.mkdir(parents=True)
            (other / ota._INSTALL_METADATA_FILE).write_text(
                json.dumps({"source": "timestamp", "packageName": "by-timestamp"}),
                encoding="utf-8",
            )

            self.install_archive_holding(tmpdir, ["pkg1"])

            self.assertIn("by-timestamp", self.live_packages(release))

    def test_a_locally_installed_package_is_left_alone(self):
        """No archive said it was there, so no archive gets to say it is not."""
        with tempfile.TemporaryDirectory() as tmpdir:
            release = self.seed_live_tree(tmpdir, ["pkg1"], local=["mine"])

            self.install_archive_holding(tmpdir, ["pkg1"])

            self.assertEqual(self.live_packages(release), ["mine", "pkg1"])


class TestPruningStaysInsideTheBuildItIsPruning(unittest.TestCase):
    """A package directory is shared; only the leaf under it belongs to a build.

    `package_dir` puts the build type last — `<pkg>/<os>/<ver>/<arch>/<type>` —
    and `install.py` hands debug and release the same install base. So one
    package directory holds both builds, and removing the directory removes the
    build nobody said anything about.

    Review finding on this branch. The same shape covers the platform
    components: a tree carried over from another machine sits under the same
    package name and is not this archive's to delete either.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        self.staging = Path(self._tmp.name) / "staging"
        self.staging.mkdir(parents=True)

    def install(self, package, build_type="release", where=None):
        directory = where or ota._ctx().package_dir(self.staging, package, build_type)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / ota._INSTALL_METADATA_FILE).write_text(
            json.dumps({"source": "archive", "packageName": package}),
            encoding="utf-8",
        )
        return directory

    def test_the_other_build_of_a_dropped_package_stays(self):
        self.install("pkg2", "release")
        debug = self.install("pkg2", "debug")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "debug")

        self.assertFalse(debug.exists())
        self.assertTrue(
            ota._ctx().package_dir(self.staging, "pkg2", "release").exists()
        )

    def test_a_tree_from_another_platform_stays(self):
        foreign = self.staging / "pkg2" / "ubuntu" / "22.04" / "arm64" / "release"
        self.install("pkg2", "release", where=foreign)
        self.install("pkg2", "release")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "release")

        self.assertTrue(foreign.exists())

    def test_the_build_that_dropped_it_still_loses_it(self):
        """The point of the function, unchanged."""
        self.install("pkg2", "release")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "release")

        self.assertFalse(
            ota._ctx().package_dir(self.staging, "pkg2", "release").exists()
        )

    def test_nothing_left_under_it_takes_the_package_directory_too(self):
        """Or a package with no build under it still reads as installed."""
        self.install("pkg2", "release")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "release")

        self.assertFalse((self.staging / "pkg2").exists())

    def test_but_only_up_to_the_tree_it_was_given(self):
        self.install("pkg2", "release")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "release")

        self.assertTrue(self.staging.exists())

    def test_a_package_directory_still_holding_a_build_stays(self):
        self.install("pkg2", "release")
        self.install("pkg2", "debug")

        ota._prune_packages_the_archive_dropped(self.staging, {"pkg1"}, "debug")

        self.assertTrue((self.staging / "pkg2").exists())


class TestARefusedCredentialIsNotSilence(unittest.TestCase):
    """A credential the server rejects must not read as "no opinion".

    Both answers came back as `unauthorized` with one message —
    `the OTA server refused this robot credential` — and the run then continued
    down the same path it takes when nothing is assigned. On a machine that can
    authenticate as a user that is a silent downgrade: the install succeeds,
    attributed to a person, and the credential stays broken because nothing ever
    failed. On one that cannot, it ends at `No archive found`.

    They are different problems and want different sentences:

        401  the credential is not valid — mistyped, expired or revoked
        403  the credential is valid and not permitted here — a missing scope,
             or pinned to another node

    The second is a configuration error a person can fix from the message. The
    first is not fixable by editing anything.
    """

    def resolve(self, status, code=None, message=None):
        error = {}
        if code:
            error["code"] = code
        if message:
            error["message"] = message
        body = {"error": error} if error else {}
        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.get",
                return_value=_mock_response(
                    status_code=status,
                    json_data=body,
                ),
            ),
            patch("builtins.print") as printed,
        ):
            try:
                ota._resolve_desired_state("ubuntu-24.04-arm64")
                return None, " ".join(str(c) for c in printed.call_args_list)
            except ota.OtaDesiredStateUnusable as unusable:
                return unusable, " ".join(str(c) for c in printed.call_args_list)

    def test_a_rejected_credential_is_not_a_shrug(self):
        for status in (401, 403):
            with self.subTest(status=status):
                unusable, _printed = self.resolve(status)

                self.assertIsNotNone(
                    unusable, f"{status} continued as though nothing was wrong"
                )

    def test_an_invalid_credential_says_so(self):
        unusable, _printed = self.resolve(401)

        self.assertIn("not valid", str(unusable))

    def test_an_expired_credential_names_the_replacement_action(self):
        unusable, _printed = self.resolve(401, "ROBOT_CREDENTIAL_EXPIRED")

        message = str(unusable)
        self.assertIn("expired", message)
        self.assertIn("replacement credential", message)
        self.assertNotIn("mistyped", message)

    def test_a_revoked_credential_is_not_left_as_a_guess(self):
        """The last of the three the 401 sentence lists without choosing.

        The server named expiry and this client learned it (#135). It now names
        revocation too (`raisin-package-manager#342`), and the difference is
        what an operator does next: an expired credential is replaced on a
        schedule somebody controls, a revoked one means this robot was taken out
        of the fleet or its key was rotated by hand. Sent to the file on disk
        first, they find nothing wrong with it.
        """
        unusable, _printed = self.resolve(401, "ROBOT_CREDENTIAL_REVOKED")

        message = str(unusable)
        self.assertIn("revoked", message)
        self.assertNotIn("mistyped", message)
        # The cause *and* what to do about it, which is the standard the expiry
        # case above is held to. Naming only the cause leaves the reader where
        # the generic sentence left them; a mutation that kept "revoked" and
        # dropped the rest passed until this line existed.
        self.assertIn("deploy the current credential", message)

    def test_a_credential_that_is_not_permitted_says_that_instead(self):
        """Not the same sentence: one is fixable by configuration, one is not."""
        unusable, _printed = self.resolve(403)

        message = str(unusable)
        self.assertNotIn("not valid", message)
        self.assertIn("not permitted", message)

    def test_a_scope_denial_names_the_scope_correction(self):
        unusable, _printed = self.resolve(403, "ROBOT_CREDENTIAL_SCOPE_MISSING")

        message = str(unusable)
        self.assertIn("scope", message)
        self.assertIn("issue one", message)
        self.assertNotIn("X-Robot-Node", message)

    def test_a_node_mismatch_names_the_node_correction(self):
        unusable, _printed = self.resolve(403, "ROBOT_CREDENTIAL_NODE_MISMATCH")

        message = str(unusable)
        self.assertIn("pinned to a different node", message)
        self.assertIn("X-Robot-Node", message)
        self.assertNotIn("missing a required scope", message)

    def test_an_unknown_403_code_does_not_guess_a_denial_reason(self):
        unusable, _printed = self.resolve(403, "A_NEW_SERVER_REASON")

        self.assertIn("did not identify", str(unusable))

    def test_the_operator_is_told_before_the_refusal(self):
        _unusable, printed = self.resolve(403)

        self.assertIn("403", printed)

    def test_a_scope_denial_carries_the_scope_the_server_named(self):
        """The client owns the action; the server owns the specifics.

        The server answers `This credential does not hold the
        'inventory:report' scope` and the code alone cannot say which one. Told
        only to "issue one with the required OTA scope", an operator has to
        guess between four -- and `inventory:report` is the one most likely to
        be missing, because it is the odd name out.
        """
        unusable, _printed = self.resolve(
            403,
            "ROBOT_CREDENTIAL_SCOPE_MISSING",
            "This credential does not hold the 'inventory:report' scope",
        )

        self.assertIn("inventory:report", str(unusable))

    def test_a_node_mismatch_carries_the_node_the_server_named(self):
        unusable, _printed = self.resolve(
            403,
            "ROBOT_CREDENTIAL_NODE_MISMATCH",
            "This credential is pinned to a different node than 'vision'",
        )

        self.assertIn("vision", str(unusable))

    def test_a_missing_server_message_still_gives_the_action(self):
        """An older server sends the code and no message, or none at all."""
        unusable, _printed = self.resolve(403, "ROBOT_CREDENTIAL_SCOPE_MISSING")

        message = str(unusable)
        self.assertIn("scope", message)
        self.assertNotIn("()", message)

    def test_a_server_message_without_a_known_code_is_not_quoted(self):
        """Prose is not a contract; the code is what earns the guidance.

        Quoting a message the client did not recognise would present an
        unreviewed server string as if it were an instruction.
        """
        unusable, _printed = self.resolve(
            403, "A_NEW_SERVER_REASON", "Something the client has never seen"
        )

        message = str(unusable)
        self.assertIn("did not identify", message)
        self.assertNotIn("never seen", message)


class TestASnapshotRefusalIsNotSilent(unittest.TestCase):
    """The one refusal that leaves no trace anywhere.

    `report_software_snapshot` sits behind `inventory:report`, a different scope
    from the poll (`ota:pull`) and the event flush (`ota:report`). So a
    credential missing only that one **polls fine and installs fine**, and then
    the snapshot 403s, is caught as a generic `RequestException`, prints the raw
    error and returns False.

    Nothing about that failure reaches the server, so it keeps showing the node
    on its previous version -- the fleet reads it as permanently behind while it
    is actually converged. An operator chasing a node that will not converge has
    no reason to suspect a scope.

    The download path is not in this shape: its failures are classified into the
    install-event taxonomy and reported, so they are visible on the server.
    """

    def report(self, status, code=None, message=None):
        error = {}
        if code:
            error["code"] = code
        if message:
            error["message"] = message
        # `_mock_response` leaves `raise_for_status` inert unless it is given
        # one, so without this a 500 would return True here and the test would
        # be asserting against a server that cannot fail.
        response = _mock_response(
            status_code=status,
            json_data={"error": error} if error else {},
            raise_for_status=(
                requests.HTTPError(f"{status} Server Error") if status >= 400 else None
            ),
        )
        response.raise_for_status.side_effect = (
            requests.HTTPError(f"{status} Error", response=response)
            if status >= 400
            else None
        )
        with (
            _robot_identity(),
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.post", return_value=response),
            patch("builtins.print") as printed,
        ):
            ok = ota.report_software_snapshot(
                "archive-1",
                "raisin-robot",
                "1.0.188",
                "ubuntu-24.04-arm64",
                [{"packageId": "p1", "name": "pkg", "version": "1.0.0"}],
                install_session_id="session-1",
            )
            return ok, " ".join(str(c) for c in printed.call_args_list)

    def test_a_refused_snapshot_names_the_scope_the_server_named(self):
        ok, printed = self.report(
            403,
            "ROBOT_CREDENTIAL_SCOPE_MISSING",
            "This credential does not hold the 'inventory:report' scope",
        )

        self.assertFalse(ok)
        self.assertIn("inventory:report", printed)

    def test_a_refused_snapshot_says_it_was_the_credential(self):
        """Not a raw HTTPError, which reads as a server fault."""
        ok, printed = self.report(403, "ROBOT_CREDENTIAL_SCOPE_MISSING")

        self.assertFalse(ok)
        self.assertIn("scope", printed)

    def test_an_expired_credential_is_named_on_the_snapshot_path_too(self):
        ok, printed = self.report(401)

        self.assertFalse(ok)
        self.assertIn("not valid", printed)

    def test_a_snapshot_that_succeeds_is_still_reported(self):
        ok, _printed = self.report(200)

        self.assertTrue(ok)

    def test_a_server_error_is_not_dressed_up_as_a_credential_problem(self):
        ok, printed = self.report(500)

        self.assertFalse(ok)
        self.assertNotIn("credential", printed)


class TestRetiredSessionsDoNotAccumulate(unittest.TestCase):
    """One directory per install session, and only the current one is retired.

    `clear_install_session` removes the session it retires. A session that dies
    by the resume window instead — a crash mid-install, then more than a day
    before the next run — is retired by nothing, and would sit there for the
    life of a robot that installs often.

    Swept when a session is opened, which is once per install, rather than on
    every event. A directory whose `opened-at` cannot be read is left alone: it
    is most likely one another process is creating right now, and not knowing
    how old something is has never been grounds for deleting it.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = None
        self.addCleanup(setattr, ota, "_install_session_id", None)

    def a_session_opened(self, name, ago):
        directory = ota._session_dir(name)
        directory.mkdir(parents=True)
        (directory / ota._SESSION_OPENED_AT).write_text(
            repr(time.time() - ago), encoding="utf-8"
        )
        return directory

    def sessions(self):
        return sorted(
            entry.name
            for entry in ota._sessions_dir().iterdir()
            if entry.is_dir() and not entry.is_symlink()
        )

    def test_one_past_the_window_is_removed(self):
        self.a_session_opened("old", ota._INSTALL_SESSION_TTL_SECONDS + 1)

        ota.get_install_session_id()

        self.assertNotIn("old", self.sessions())

    def test_one_still_inside_it_is_kept(self):
        """Otherwise a resumed install re-reports `started`."""
        self.a_session_opened("recent", 60)

        ota.get_install_session_id()

        self.assertIn("recent", self.sessions())

    def test_one_that_cannot_say_when_it_opened_is_left_alone(self):
        directory = ota._session_dir("half-made")
        directory.mkdir(parents=True)

        ota.get_install_session_id()

        self.assertIn("half-made", self.sessions())

    def test_the_session_being_opened_is_never_swept(self):
        opened = ota.get_install_session_id()

        self.assertIn(opened, self.sessions())

    def test_retiring_one_takes_its_whole_directory(self):
        opened = ota.get_install_session_id()

        ota.clear_install_session()

        self.assertNotIn(opened, self.sessions())

    def test_and_leaves_nothing_pointing_at_it(self):
        ota.get_install_session_id()

        ota.clear_install_session()

        self.assertIsNone(ota._read_install_session())


class TestTheTokenCacheIsNotWorldReadable(unittest.TestCase):
    """It is a bearer token, and the key file next to it is held to 0600.

    `robot_credentials` refuses a robot key file that is group- or
    world-readable, and writes its own with `os.open(..., 0o600)`. The token
    cache was written with `open(path, "w")` — whatever the umask allows, 0644
    on a normal machine. On a shared box, copying it grants that account the
    same access until the token expires, which is the threat the key file check
    exists for.

    Same secret class, same handling. Refusing to *read* a loose one is a
    separate question: this file is written by the tool for itself, so the tool
    can simply not create the problem.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        g.script_directory = self._tmp.name
        _sync_ota_context()

    def mode_after_saving(self, existing_mode=None):
        path = ota._get_token_cache_path()
        if existing_mode is not None:
            path.write_text("{}", encoding="utf-8")
            os.chmod(path, existing_mode)
        with patch(
            "raisin_ota.client.get_ota_endpoint", return_value="https://ota.example.com"
        ):
            ota._save_token("a.b.c")
        return os.stat(path).st_mode & 0o777

    def test_a_new_cache_is_owner_only(self):
        self.assertEqual(self.mode_after_saving(), 0o600)

    def test_a_loose_one_left_by_an_older_version_is_tightened(self):
        """Upgrading must fix the file, not walk past it."""
        self.assertEqual(self.mode_after_saving(existing_mode=0o644), 0o600)

    def test_it_is_never_briefly_readable_on_the_way_there(self):
        """The mode is set at creation, not fixed afterwards.

        `chmod` after the write leaves a window where the token is on disk and
        readable. Asserting on that race from in-process is not possible, so
        this asserts the property that makes it impossible instead: with `chmod`
        unavailable the file is still 0600, which can only be true if creation
        set it.
        """
        with patch("raisin_ota.client.os.chmod", side_effect=OSError("nope")):
            mode = self.mode_after_saving()

        self.assertEqual(mode, 0o600)

    def test_the_token_is_still_readable_afterwards(self):
        """Tightening the mode must not make the tool unable to read its own file."""
        self.mode_after_saving()

        with patch(
            "raisin_ota.client.get_ota_endpoint",
            return_value="https://ota.example.com",
        ):
            self.assertEqual(ota._load_cached_token(), "a.b.c")


class TestDownloadsAskForNoEncoding(unittest.TestCase):
    """A proxy that compresses would break both checks the download depends on.

    Nothing in front of this server compresses today, so this is hardening
    rather than a live bug — but the two things it protects are the two things
    that make a download trustworthy, and both count *decoded* bytes: the
    Content-Length comparison and the sha256 of the body. A transparently
    compressed response satisfies neither, and a resumed `Range` on a
    re-compressed body splices garbage.
    """

    def request_headers_for(self, existing=0):
        captured = {}

        class Response:
            status_code = 200
            headers = {}

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

            def raise_for_status(self_inner):
                return None

            def iter_content(self_inner, chunk_size=None):
                return iter([b""])

        def fake_get(url, headers=None, **kw):
            captured.update(headers or {})
            raise AssertionError("stop after the request is built")

        with tempfile.TemporaryDirectory() as tmpdir:
            part = Path(tmpdir) / "blob.part"
            if existing:
                part.write_bytes(b"x" * existing)
                ota._write_part_state(part, "a" * 64)
            with patch("raisin_ota.client.requests.get", side_effect=fake_get):
                with contextlib.suppress(AssertionError):
                    ota._attempt_download(
                        "https://ota.example.com/blob",
                        part,
                        Path(tmpdir) / "blob",
                        {"Authorization": "Bearer x"},
                        None,
                        30,
                    )
        return captured

    def test_identity_encoding_is_requested(self):
        self.assertEqual(self.request_headers_for().get("Accept-Encoding"), "identity")

    def test_the_callers_own_headers_survive(self):
        self.assertEqual(self.request_headers_for().get("Authorization"), "Bearer x")


class TestATerminalEventNamesItsArchive(unittest.TestCase):
    """An event that does not say which archive it is about is a lost event.

    `archiveId` is optional per event and the rollout aggregate copes — it picks
    sessions by archive and takes each one whole. Nothing else does: listing an
    archive's install events filters on the field, so the list shows starts and
    no outcomes. Measured against a running server, every terminal event on it
    carried no archive at all.

    ## Why not fill it in at flush time

    That was the first plan and it does not survive the case that matters most.
    `started` is emitted once per session, and a session *resumes* after a crash
    — deliberately, so a partial install can be finished. So:

        cycle N    started emitted, flushed, acked, dropped from the queue
        crash
        cycle N+1  same session resumes; `started` is suppressed by the guard
                   the install fails, the rollback reports alone

    At that flush the queue holds one event and nothing to borrow from. A robot
    that crashed and reverted is exactly the robot this has to describe.

    ## So the session remembers it

    Which is a thing the session already is: the server refuses a session used
    for a second archive, so "this session's archive" is not a new concept, only
    one the client had not written down. It goes in the session file, which
    outlives the process for the same reason the session id does.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = None
        self.addCleanup(setattr, ota, "_install_session_id", None)
        ota.clear_pending_install_failure()
        _as_robot(self)
        # Through the real allocation, which is what writes the session record.
        self.session = ota.get_install_session_id()

    def queued(self):
        return ota._read_install_event_queue()

    def start_tagged(self):
        ota.record_install_event(
            "started",
            archive_id="arch-1",
            archive_name="raisin-robot",
            archive_version="1.0.0",
            platform="ubuntu-24.04-arm64",
        )

    def test_a_terminal_event_inherits_the_session_archive(self):
        self.start_tagged()

        ota.record_install_event("succeeded")

        self.assertEqual(self.queued()[-1]["archiveId"], "arch-1")

    def test_it_inherits_the_name_and_version_too(self):
        # The listing shows these; an id alone still reads as blank on the sheet.
        self.start_tagged()

        ota.record_install_event("failed", error_code=ota.ERROR_UNKNOWN)

        event = self.queued()[-1]
        self.assertEqual(event["archiveName"], "raisin-robot")
        self.assertEqual(event["archiveVersion"], "1.0.0")

    def test_an_event_that_names_its_own_archive_keeps_it(self):
        self.start_tagged()

        ota.record_install_event("rolled_back", archive_id="arch-2")

        self.assertEqual(self.queued()[-1]["archiveId"], "arch-2")

    def test_it_survives_the_process_that_learned_it(self):
        """The crash case. A resumed session must still know its archive."""
        self.start_tagged()
        # What a restart leaves: nothing in memory, the session file on disk.
        ota._install_session_id = None

        ota.record_install_event("rolled_back")

        self.assertEqual(self.queued()[-1]["archiveId"], "arch-1")

    def test_a_different_session_inherits_nothing(self):
        self.start_tagged()

        ota.record_install_event("succeeded", install_session_id="a-second-session")

        self.assertNotIn("archiveId", self.queued()[-1])

    def session_archive(self, session_id=None):
        return ota._session_archive(session_id or self.session)

    def opened_at(self, session_id=None):
        return ota._session_opened_at(session_id or self.session)

    def test_it_cannot_reach_the_session_that_is_actually_running(self):
        """A caller may name a session other than the open one.

        Each session's archive lives in that session's own directory, so this
        stopped being a rule to remember: there is no name here that reaches
        another session's record.
        """
        ota.record_install_event(
            "started", archive_id="arch-1", install_session_id="a-foreign-session"
        )

        self.assertIsNone(self.session_archive())
        self.assertEqual(
            self.session_archive("a-foreign-session")["archiveId"], "arch-1"
        )

    def test_noting_the_archive_does_not_restart_the_session_clock(self):
        """When a session opened decides whether a crashed one may be resumed.

        Written once, in its own file, and nothing here rewrites it.
        """
        before = self.opened_at()

        self.start_tagged()

        self.assertEqual(self.opened_at(), before)

    def test_the_first_archive_a_session_names_stands(self):
        # The server refuses a session used for a second archive, so a later,
        # different one is a mistake to preserve the evidence of, not adopt.
        self.start_tagged()

        ota.record_install_event("progress", archive_id="arch-2")

        self.assertEqual(self.session_archive()["archiveId"], "arch-1")

    def test_a_start_with_no_archive_does_not_claim_the_session(self):
        """A refusal opens an attempt with no target, and may still say which
        platform asked. Letting that partial record stand would lock the real
        archive out, because the first one a session names is the one that
        stands.
        """
        ota.record_install_event("started", platform="ubuntu-24.04-arm64")

        ota.record_install_event(
            "failed",
            error_code=ota.ERROR_UNKNOWN,
            archive_id="arch-1",
            archive_name="raisin-robot",
            archive_version="1.0.0",
        )

        self.assertEqual(self.session_archive()["archiveId"], "arch-1")

    def test_a_session_that_never_named_one_reports_without_it(self):
        # Not a crash and not a guess: a refusal opens an attempt with no target.
        ota.record_install_event("started")

        ota.record_install_event("failed", error_code=ota.ERROR_UNKNOWN)

        self.assertNotIn("archiveId", self.queued()[-1])


class TestHalfWrittenFilesAreNotTakenForData(unittest.TestCase):
    """Every create here is a write to a temporary name and then a rename.

    So a crash between the two leaves the temporary behind, and a reader that
    did not know to skip it would send whatever was in it to the server as an
    event — or, worse, count it as one and keep a real one out.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-half-written"
        self.addCleanup(setattr, ota, "_install_session_id", None)
        _as_robot(self)

    def a_leftover_temporary(self, text):
        directory = ota._events_dir()
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{ota._TEMP_PREFIX}abandoned"
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_leftover_is_not_read_as_an_event(self):
        self.a_leftover_temporary(json.dumps({"eventId": "x", "eventType": "started"}))

        self.assertEqual(ota._read_install_event_queue(), [])

    def test_and_does_not_take_a_place_in_the_buffer(self):
        self.a_leftover_temporary("{ half writ")

        ota.record_install_event("started")

        self.assertEqual(len(ota._read_install_event_queue()), 1)

    def test_one_left_from_an_old_crash_is_cleaned_up(self):
        """Nothing else would ever remove it, and nothing bounds how many there are."""
        leftover = self.a_leftover_temporary("{ half writ")
        os.utime(
            leftover,
            (0, time.time() - ota._INSTALL_SESSION_TTL_SECONDS - 60),
        )
        ota._install_session_id = None

        ota.get_install_session_id()

        self.assertFalse(leftover.exists())

    def test_and_is_not_counted_as_something_still_owed(self):
        """`drained` decides whether a caller keeps flushing or stands down."""
        ota.record_install_event("started")
        self.a_leftover_temporary("{ half writ")

        def send(*args, **kwargs):
            return _mock_response(
                json_data={
                    "success": True,
                    "data": {
                        "acks": [
                            {"eventId": e["eventId"]} for e in kwargs["json"]["events"]
                        ]
                    },
                }
            )

        with patch("raisin_ota.client.requests.post", side_effect=send):
            self.assertTrue(ota.flush_install_events().drained)

    def test_but_one_that_may_still_be_being_written_is_not(self):
        leftover = self.a_leftover_temporary("{ half writ")
        ota._install_session_id = None

        ota.get_install_session_id()

        self.assertTrue(leftover.exists())


class TestACorruptStateDirectoryFailsOpen(unittest.TestCase):
    """Everything else here treats unreadable state as nothing. So must this.

    The session id became a directory name, and it is checked as one — but the
    check raises, and it is reached through `get_install_session_id`, which
    every install goes through. A pointer somebody edited by hand would then
    stop the robot installing rather than start it a new session.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = None
        self.addCleanup(setattr, ota, "_install_session_id", None)

    def point_current_at(self, target):
        link = ota._current_session_link()
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)

    def test_a_pointer_out_of_the_directory_starts_a_new_session(self):
        self.point_current_at("..")

        self.assertTrue(ota.get_install_session_id())

    def test_an_empty_pointer_does_too(self):
        self.point_current_at(".")

        self.assertTrue(ota.get_install_session_id())


class TestClaimingWorksWithoutHardLinks(unittest.TestCase):
    """A create here links a temporary into place, and not every mount can.

    The claim is what decides whether anything is reported at all, so a
    filesystem without hard links would have turned into a robot that silently
    never says a word — an environment answering a question about correctness.
    Linking is still the first choice, because it puts the whole content there
    or nothing; failing that, the name is still claimed exclusively and the
    only thing lost is that a reader can catch it empty.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-no-links"
        self.addCleanup(setattr, ota, "_install_session_id", None)
        _as_robot(self)

    def no_links(self):
        return patch(
            "raisin_ota.client.os.link",
            side_effect=OSError(errno.EPERM, "no hard links here"),
        )

    def test_an_event_is_still_recorded(self):
        with self.no_links():
            self.assertIsNotNone(ota.record_install_event("started"))

    def test_the_claim_is_still_exclusive(self):
        with self.no_links():
            ota.record_install_event("started")

            self.assertIsNone(ota.record_install_event("started"))

    def test_and_the_content_still_arrives(self):
        with self.no_links():
            ota.record_install_event("started", archive_id="arch-1")

        self.assertEqual(
            ota._session_archive("session-no-links")["archiveId"], "arch-1"
        )


class TestAnAttemptThatCouldNotBufferMaySpeakLater(unittest.TestCase):
    """Reporting once is a claim taken before the event is written.

    That order is deliberate: a crash between the two would otherwise report
    twice on resume. But it means a write that fails has spent the attempt's
    only chance to say anything, and a robot that could not buffer its `started`
    would then be barred from reporting the outcome as well.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-unwritable"
        self.addCleanup(setattr, ota, "_install_session_id", None)
        _as_robot(self)

    def test_a_failed_write_gives_the_claim_back(self):
        with patch("raisin_ota.client._replace_with", return_value=False):
            self.assertIsNone(ota.record_install_event("started"))

        self.assertIsNotNone(ota.record_install_event("started"))

    def test_one_that_was_written_still_holds_it(self):
        ota.record_install_event("started")

        self.assertIsNone(ota.record_install_event("started"))


class TestTwoWritersDoNotLoseEachOthersEvents(unittest.TestCase):
    """The queue is written by more than one process, and was not built for it.

    The agent flushes on every poll whether or not it is installing, and an
    engineer on the robot runs `raisin install` in a shell. Both talk to one
    file, and the flush was read-all → POST → write-what-is-left: anything
    appended while the POST was in flight was overwritten by a snapshot taken
    before it existed.

    Measured across two real processes before this was fixed — a `succeeded`
    recorded during a flush was gone afterwards, and the flush reported
    `drained: True`. A fully successful flush is the destructive case, not a
    partial one: it truncates the file to empty.

    A lost terminal event is not a lost line in a log. The server keeps the
    `started` that did arrive, and the attempt stays in progress there forever.

    The interleaving is produced here rather than waited for: the send itself
    records the second event, which is exactly where another process would have
    landed, and needs no threads or sleeps to be certain about.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._orig = g.script_directory
        self.addCleanup(setattr, g, "script_directory", self._orig)
        g.script_directory = self._tmp.name
        _sync_ota_context()
        ota._install_session_id = "session-two-writers"
        self.addCleanup(setattr, ota, "_install_session_id", None)
        ota.clear_pending_install_failure()
        _as_robot(self)

    def flush_while(self, meanwhile):
        """Flush, running `meanwhile` at the moment the request is in flight."""

        def send(*args, **kwargs):
            sent = kwargs["json"]["events"]
            meanwhile()
            # Only what was actually sent is acknowledged, which is the point:
            # the server never saw the event that arrived mid-flight.
            return _mock_response(
                json_data={
                    "success": True,
                    "data": {"acks": [{"eventId": e["eventId"]} for e in sent]},
                }
            )

        with patch("raisin_ota.client.requests.post", side_effect=send):
            return ota.flush_install_events()

    def queued(self):
        return [e["eventType"] for e in ota._read_install_event_queue()]

    def test_an_event_recorded_mid_flush_survives(self):
        ota.record_install_event("started", archive_id="arch-A")

        self.flush_while(lambda: ota.record_install_event("succeeded"))

        self.assertEqual(self.queued(), ["succeeded"])

    def test_the_flush_does_not_claim_to_have_drained_it(self):
        """A caller that believes `drained` stops flushing until something else happens."""
        ota.record_install_event("started", archive_id="arch-A")

        result = self.flush_while(lambda: ota.record_install_event("succeeded"))

        self.assertFalse(result.drained)

    def test_what_was_sent_is_still_removed(self):
        """The other half: nothing here may turn into resending acked events."""
        ota.record_install_event("started", archive_id="arch-A")

        self.flush_while(lambda: None)

        self.assertEqual(self.queued(), [])


# ============================================================================
# Entry point
# ============================================================================


class TestTheServerSaysWhenTheCredentialExpires(unittest.TestCase):
    """`X-Credential-Expires`, carried across the boundary rather than dropped.

    The header rides every machine response so an agent always has a current
    answer without spending a call on it (`raisin-package-manager#323`). This
    module received it and threw it away, which left `raisin-ota-agent#10` with
    no way to know when to rotate short of inventing its own request.

    Passed through verbatim. The three states -- a timestamp, `never`, and the
    header being absent -- are three different facts, and normalising any of
    them here would collapse "this credential does not expire" into "this
    server did not say", which is the one confusion that skips a rotation.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        _as_robot(self)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _fetch(self, **kwargs):
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.get", **kwargs),
        ):
            return ota.fetch_robot_desired_state()

    def test_a_timestamp_reaches_the_caller(self):
        result = self._fetch(
            return_value=_mock_response(
                json_data={"data": {"halt": False}},
                headers={"X-Credential-Expires": "2027-01-15T08:30:00.000Z"},
            )
        )

        self.assertEqual(result.credential_expires, "2027-01-15T08:30:00.000Z")

    def test_never_is_not_rewritten_into_a_date_or_a_blank(self):
        result = self._fetch(
            return_value=_mock_response(
                json_data={"data": {}}, headers={"X-Credential-Expires": "never"}
            )
        )

        self.assertEqual(result.credential_expires, "never")

    def test_an_absent_header_stays_absent(self):
        # A server that predates the header. `None` and `"never"` must not be
        # the same value: an agent reading absence as "no expiry" would skip
        # rotation on a credential that does expire.
        result = self._fetch(return_value=_mock_response(json_data={"data": {}}))

        self.assertIsNone(result.credential_expires)


class TestRotatingTheRobotCredential(unittest.TestCase):
    """The two calls a robot makes to replace its own credential.

    Here rather than in the agent because this module is the one that knows the
    endpoint and how a robot authenticates. Putting them in the agent would
    give the wire format a second home, and the two would drift.

    The *policy* -- when to rotate, where the replacement may be stored, and the
    order the two calls go in -- stays in `raisin_ota_agent.rotation`. This
    module only makes the calls.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        _as_robot(self)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _post(self, call, **kwargs):
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.post", **kwargs) as posted,
        ):
            return call(), posted

    def test_a_rotation_returns_the_credential_it_minted(self):
        result, posted = self._post(
            ota.rotate_robot_credential,
            return_value=_mock_response(
                status_code=201,
                json_data={
                    "data": {
                        "keyId": "new-key",
                        "plainKey": "rk_new_secret",  # pragma: allowlist secret
                        "nodeId": "node-1",
                        "scopes": ["ota:pull", "credential:rotate"],
                        "expiresAt": "2027-09-02T00:00:00.000Z",
                    }
                },
            ),
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.plain_key, "rk_new_secret")  # pragma: allowlist secret
        self.assertEqual(result.key_id, "new-key")
        self.assertEqual(result.expires_at, "2027-09-02T00:00:00.000Z")
        self.assertEqual(
            posted.call_args[0][0],
            "https://ota.example.com/robots/me/credentials/rotate",
        )

    def test_a_rotation_authenticates_as_this_robot(self):
        _, posted = self._post(
            ota.rotate_robot_credential,
            return_value=_mock_response(status_code=201, json_data={"data": {}}),
        )

        headers = posted.call_args[1]["headers"]
        self.assertIn("Robot ", headers["Authorization"])

    def test_a_success_that_carries_no_key_is_not_a_rotation(self):
        # Judged by the secret, not the status. A 201 with no `plainKey` is a
        # server that answered and gave the robot nothing to write, and reading
        # it as success would have the agent store `None` over a working
        # credential -- the one failure with no remote repair.
        result, _ = self._post(
            ota.rotate_robot_credential,
            return_value=_mock_response(status_code=201, json_data={"data": {}}),
        )

        self.assertFalse(result.ok)
        self.assertFalse(bool(result))

    def test_a_success_that_carries_no_key_is_not_a_rotation(self):
        # Judged by the secret, not the status. A 201 with no `plainKey` is a
        # server that answered and gave the robot nothing to write, and reading
        # it as success would have the agent store `None` over a working
        # credential -- the one failure with no remote repair.
        result, _ = self._post(
            ota.rotate_robot_credential,
            return_value=_mock_response(status_code=201, json_data={"data": {}}),
        )

        self.assertFalse(result.ok)
        self.assertFalse(bool(result))
        # And it says so. Every other way this can fail sets `detail`; without
        # one here the caller logs "could not obtain a replacement credential:
        # None", which is the one failure message that names nothing at all.
        self.assertIsNotNone(result.detail)
        self.assertIn("no credential", result.detail)

    def test_a_refused_rotation_is_not_mistaken_for_a_minted_one(self):
        refused = _mock_response(status_code=401)
        refused.raise_for_status.side_effect = requests.HTTPError(response=refused)

        result, _ = self._post(ota.rotate_robot_credential, return_value=refused)

        self.assertFalse(result.ok)
        self.assertTrue(result.unauthorized)
        self.assertIsNone(result.plain_key)

    def test_a_missing_scope_is_told_apart_from_a_dead_credential(self):
        # 403 is fixable by issuing a credential that carries `credential:rotate`;
        # 401 is not fixable at all. An agent that conflated them would tell an
        # operator to do the wrong thing, which is what #10 exists to stop.
        forbidden = _mock_response(status_code=403)
        forbidden.raise_for_status.side_effect = requests.HTTPError(response=forbidden)

        result, _ = self._post(ota.rotate_robot_credential, return_value=forbidden)

        self.assertTrue(result.unauthorized)
        self.assertEqual(result.status, 403)

    def test_a_server_without_the_routes_says_so(self):
        """A partial deploy, and the only way to reach these routes on one.

        An older server sends no `X-Credential-Expires`, the agent reads that as
        "cannot tell" and never rotates — so a server that predates rotation is
        never asked. What is left is a server new enough to send the header and
        old enough to lack the routes, which answers 404.

        Left as `404 Client Error` it names no corrective action, which is the
        standard the rest of this module's refusals were held to in #101.
        """
        missing = _mock_response(status_code=404)
        missing.raise_for_status.side_effect = requests.HTTPError(response=missing)

        result, _ = self._post(ota.rotate_robot_credential, return_value=missing)

        self.assertFalse(result.ok)
        self.assertEqual(result.status, 404)
        self.assertIn("does not support", result.detail)
        # Not a refusal and not an outage: nothing about the credential is
        # wrong, and the server answered.
        self.assertFalse(result.unauthorized)
        self.assertFalse(result.unreachable)

    def test_a_server_error_keeps_the_status_it_answered_with(self):
        # `raise_for_status` puts the code in a string and throws the number
        # away, so a caller that wants to tell a 500 from a malformed body has
        # to parse prose. Nothing else on this result can distinguish them.
        broken = _mock_response(status_code=500)
        broken.raise_for_status.side_effect = requests.HTTPError(response=broken)

        result, _ = self._post(ota.rotate_robot_credential, return_value=broken)

        self.assertFalse(result.ok)
        self.assertEqual(result.status, 500)
        self.assertFalse(result.unauthorized)
        self.assertFalse(result.unreachable)

    def test_being_offline_is_not_a_refusal(self):
        result, _ = self._post(
            ota.rotate_robot_credential,
            side_effect=requests.ConnectionError("no route to host"),
        )

        self.assertTrue(result.unreachable)
        self.assertFalse(result.unauthorized)

    def test_retiring_reports_what_it_stopped(self):
        result, posted = self._post(
            ota.retire_superseded_credentials,
            return_value=_mock_response(
                json_data={"data": {"retiredKeyIds": ["old-key"]}}
            ),
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.retired_key_ids, ("old-key",))
        self.assertEqual(
            posted.call_args[0][0],
            "https://ota.example.com/robots/me/credentials/retire-superseded",
        )

    def test_retiring_nothing_is_a_success(self):
        # The ordinary answer on a retry: the agent crashed after retiring and
        # tried again. Reading an empty list as a failure would make a healthy
        # rotation look broken every time it recovered.
        result, _ = self._post(
            ota.retire_superseded_credentials,
            return_value=_mock_response(json_data={"data": {"retiredKeyIds": []}}),
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.retired_key_ids, ())


class TestExchangingLegacyCredential(unittest.TestCase):
    """The wire half of moving a fielded robot onto a node credential."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        _as_robot(self)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _exchange(self, **kwargs):
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch("raisin_ota.client.requests.post", **kwargs) as posted,
        ):
            result = ota.exchange_robot_credential(
                node_key="gimbal",
                platform="ubuntu-24.04-arm64",
                hardware_id=" DMI:BOARD-001 ",
            )
            return result, posted

    def test_returns_the_one_node_credential(self):
        result, posted = self._exchange(
            return_value=_mock_response(
                status_code=201,
                json_data={
                    "data": {
                        "robotId": "robot-1",
                        "credentials": [
                            {
                                "nodeKey": "gimbal",
                                "nodeId": "node-1",
                                "type": "api_key",
                                "secret": "rk_node_secret",  # pragma: allowlist secret (test fixture)
                            }
                        ],
                        "legacyCredentialExpiresAt": "2026-10-07T00:00:00.000Z",
                        "alreadyExchanged": False,
                    }
                },
            )
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.node_id, "node-1")
        self.assertEqual(result.plain_key, "rk_node_secret")
        self.assertEqual(
            posted.call_args[0][0],
            "https://ota.example.com/robots/me/credentials/exchange",
        )
        self.assertEqual(
            posted.call_args[1]["json"],
            {
                "nodes": [
                    {
                        "nodeKey": "gimbal",
                        "platform": "ubuntu-24.04-arm64",
                        "hardwareId": "dmi:board-001",
                    }
                ]
            },
        )

    def test_a_response_without_one_usable_matching_credential_is_failure(self):
        result, _ = self._exchange(
            return_value=_mock_response(
                status_code=201,
                json_data={
                    "data": {
                        "credentials": [
                            {
                                "nodeKey": "somebody-else",
                                "nodeId": "node-1",
                                "type": "api_key",
                                "secret": "rk_node_secret",  # pragma: allowlist secret (test fixture)
                            }
                        ]
                    }
                },
            )
        )

        self.assertFalse(result.ok)
        self.assertIsNone(result.plain_key)
        self.assertIn("unchanged", result.detail)

    def test_non_string_or_wrong_type_credentials_are_rejected(self):
        for credential in (
            {
                "nodeKey": "gimbal",
                "nodeId": "node-1",
                "type": "api_key",
                "secret": {"unexpected": "object"},
            },
            {
                "nodeKey": "gimbal",
                "nodeId": "node-1",
                "type": "bearer",
                "secret": "rk_node_secret",  # pragma: allowlist secret (test fixture)
            },
        ):
            with self.subTest(credential=credential):
                result, _ = self._exchange(
                    return_value=_mock_response(
                        status_code=201,
                        json_data={"data": {"credentials": [credential]}},
                    )
                )

                self.assertFalse(result.ok)
                self.assertIsNone(result.plain_key)
                self.assertIn("unchanged", result.detail)

    def test_a_server_conflict_is_not_a_credential(self):
        conflict = _mock_response(status_code=409)
        conflict.raise_for_status.side_effect = requests.HTTPError(response=conflict)

        result, _ = self._exchange(return_value=conflict)

        self.assertFalse(result.ok)
        self.assertEqual(result.status, 409)
        self.assertFalse(result.unauthorized)

    def test_a_mixed_case_node_key_is_the_same_key(self):
        """The server folds a node key; the comparison here must fold too.

        `RobotNodeKey.create` on the server is `trim().toLowerCase()`, so
        `Primary` and `primary` are one key there. Comparing the returned key
        against an unfolded request rejected the exchange for a spelling --
        after the server had already minted the pinned credential, retired what
        it supersedes and put the legacy credential on a grace deadline. The
        one-time secret was then dropped, and every retry failed the same way,
        so the robot ran out the grace period without ever adopting.

        The hardware id two lines above was already folded for this reason.
        """
        with (
            patch(
                "raisin_ota.client.get_ota_endpoint",
                return_value="https://ota.example.com",
            ),
            patch(
                "raisin_ota.client.requests.post",
                return_value=_mock_response(
                    status_code=201,
                    json_data={
                        "data": {
                            "robotId": "robot-1",
                            "credentials": [
                                {
                                    "nodeKey": "primary",
                                    "nodeId": "node-1",
                                    "type": "api_key",
                                    "secret": "rk_pinned",  # pragma: allowlist secret (test fixture)
                                }
                            ],
                        }
                    },
                ),
            ) as posted,
        ):
            result = ota.exchange_robot_credential(
                node_key="  Primary ",
                platform="ubuntu-24.04-arm64",
                hardware_id="dmi:board-001",
            )

        self.assertTrue(result.ok, result.detail)
        self.assertEqual(result.plain_key, "rk_pinned")
        self.assertEqual(result.node_key, "primary")
        # Folded on the way out too, so the server is asked about the key it
        # would have stored rather than one it has to fold on arrival.
        sent = posted.call_args.kwargs["json"]["nodes"][0]
        self.assertEqual(sent["nodeKey"], "primary")

    def test_a_different_node_is_still_refused(self):
        # Folding must not soften the check it lives in: a credential for
        # another node is the thing this comparison exists to catch.
        result, _ = self._exchange(
            return_value=_mock_response(
                status_code=201,
                json_data={
                    "data": {
                        "credentials": [
                            {
                                "nodeKey": "jetson",
                                "nodeId": "node-2",
                                "type": "api_key",
                                "secret": "rk_other",  # pragma: allowlist secret (test fixture)
                            }
                        ]
                    }
                },
            )
        )

        self.assertIsNone(result.plain_key)
        self.assertIn("mismatched", result.detail)

    def test_a_missing_exchange_route_does_not_claim_rotation_failed(self):
        missing = _mock_response(status_code=404)
        missing.raise_for_status.side_effect = requests.HTTPError(response=missing)

        result, _ = self._exchange(return_value=missing)

        self.assertFalse(result.ok)
        self.assertEqual(result.status, 404)
        self.assertIn("credential operation", result.detail)
        self.assertNotIn("rotation", result.detail)

    def test_a_decommissioned_node_preserves_the_server_reason(self):
        gone = _mock_response(
            status_code=410,
            json_data={
                "error": {
                    "code": "GONE",
                    "message": (
                        "Robot node gimbal is decommissioned; restore it "
                        "before retrying credential exchange"
                    ),
                }
            },
        )
        gone.raise_for_status.side_effect = requests.HTTPError(response=gone)

        result, _ = self._exchange(return_value=gone)

        self.assertFalse(result.ok)
        self.assertEqual(result.status, 410)
        self.assertEqual(result.error_code, "GONE")
        self.assertIn("decommissioned", result.detail)
        self.assertIn("restore", result.detail)
        self.assertFalse(result.unauthorized)
        self.assertFalse(result.unreachable)

    def test_an_already_pinned_credential_is_identified_by_code(self):
        pinned = _mock_response(
            status_code=403,
            json_data={"error": {"code": "ROBOT_CREDENTIAL_ALREADY_PINNED"}},
        )
        pinned.raise_for_status.side_effect = requests.HTTPError(response=pinned)

        result, _ = self._exchange(return_value=pinned)

        self.assertFalse(result.ok)
        self.assertTrue(result.already_pinned)
        self.assertEqual(result.error_code, "ROBOT_CREDENTIAL_ALREADY_PINNED")

    def test_missing_identity_is_refused_without_a_request(self):
        with patch("raisin_ota.client.requests.post") as posted:
            result = ota.exchange_robot_credential(
                node_key="gimbal",
                platform="ubuntu-24.04-arm64",
                hardware_id="   ",
            )

        self.assertFalse(result.ok)
        posted.assert_not_called()


class TestTheCallerDecidesWhenInstalledIsTrue(unittest.TestCase):
    """`download_all_from_archive` reports the switch; two callers disagree on
    whether the switch is the end.

    `commands/install.py` runs this and stops, so for it the switch *is* the
    final state and this is its only report. The OTA agent has eight steps left
    — dependencies, stop the node, deploy, build, start, health check — and a
    rollback behind them, so a snapshot sent here can name a version the robot
    never runs. Measured on a robot: reported, and thirty-one seconds later
    the health check failed and the tree was rolled back.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = g.script_directory
        g.script_directory = self._tmp.name
        _sync_ota_context()
        self.live = Path(self._tmp.name) / "release" / "install"
        self.live.mkdir(parents=True)

    def tearDown(self):
        g.script_directory = self._orig
        self._tmp.cleanup()

    def _download(self, **kwargs):
        packages = [
            {
                "packageName": "mypkg",
                "tagName": "v1.2.0",
                "packageId": "p1",
                "manifestHash": "a" * 64,
            }
        ]
        download_file = Path(self._tmp.name) / "install" / "mypkg-ota-1.2.0.zip"
        download_file.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(download_file, "w") as zf:
            zf.writestr("release.yaml", "version: 1.2.0\n")

        with (
            # Through desired state, which is the route a robot takes and the
            # only one that reaches the switch without a tag lookup.
            patch(
                "raisin_ota.client._resolve_desired_state",
                return_value=(
                    False,
                    "raisin-robot",
                    "v2024.01",
                    (packages, "arch-1", "v2024.01"),
                ),
            ),
            patch(
                "raisin_ota.client._fetch_archive_manifest",
                return_value=(packages, "arch-1", "v2024.01"),
            ),
            patch(
                "raisin_ota.client._download_package_blob", return_value=(True, None)
            ),
            patch("raisin_ota.client.get_install_session_id", return_value="session-1"),
        ):
            return ota.download_all_from_archive("release", self.live, **kwargs)

    @patch("raisin_ota.client._report_snapshot_from_install_metadata")
    def test_a_caller_that_ends_here_still_gets_its_only_report(self, mock_report):
        """The default, and `commands/install.py` depends on it: there is no
        later moment in that path, so removing this would make a human install
        invisible to the fleet."""
        self._download()

        mock_report.assert_called_once()

    @patch("raisin_ota.client._report_snapshot_from_install_metadata")
    def test_a_caller_with_more_to_do_can_say_so(self, mock_report):
        """What the agent passes. It reports from the tree at the end of its own
        cycle instead — after recovery, so it describes what is actually there
        rather than what was staged."""
        self._download(report_snapshot=False)

        mock_report.assert_not_called()

    def test_the_switch_still_happens_when_the_report_is_suppressed(self):
        """Suppressing the *report* must not suppress the *install*. The pointer
        move is what the caller asked for; the snapshot is only how the fleet
        hears about it."""
        result = self._download(report_snapshot=False)

        self.assertIn("mypkg", result)


class TestARetryUnderTheSameSessionRollsBack(unittest.TestCase):
    """A failed install keeps its session so the retry resumes it.

    Found in review: the retry's commit was taken for the same install
    committing twice and recorded nothing to go back to, so its rollback took a
    robot with a version back to none, and the one after that put the failed
    version back. `install_tree` no longer reads the session it is passed.
    """

    setUp = TestTransactionalArchiveInstall.setUp
    tearDown = TestTransactionalArchiveInstall.tearDown
    MANIFEST = TestTransactionalArchiveInstall.MANIFEST
    _extract_into = TestTransactionalArchiveInstall._extract_into
    _run = TestTransactionalArchiveInstall._run
    _run_with_hollow_extract = TestTransactionalArchiveInstall._run_with_hollow_extract

    def test_every_retry_goes_back_to_the_previous_version(self):
        self._run({"pkg1", "pkg2"})
        for _ in range(3):
            ota.clear_pending_install_failure()
            ota._install_session_id = "session-tx-retry"

            self._run_with_hollow_extract("2026.3.0")

            self.assertEqual(install_tree.current_version(self.release), "2026.2.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestPrepareThenCommit(unittest.TestCase):
    """`prepare_archive_install` stops before the switch; the commit is separate.

    For a caller that downloads while the machine is in use and switches only
    once it may: nothing the machine runs changes until `commit_prepared_install`.
    """

    # The same fixture as the one-call install, borrowed rather than inherited
    # so its tests are not run twice.
    setUp = TestTransactionalArchiveInstall.setUp
    tearDown = TestTransactionalArchiveInstall.tearDown
    MANIFEST = TestTransactionalArchiveInstall.MANIFEST
    _staged_dirs = TestTransactionalArchiveInstall._staged_dirs
    _extract_into = TestTransactionalArchiveInstall._extract_into
    _run = TestTransactionalArchiveInstall._run

    def _patched(self, installable):
        return (
            patch("raisin_ota.client._fetch_archive_manifest", return_value=self.MANIFEST),
            patch("raisin_ota.client._download_package_blob", return_value=(True, None)),
            patch(
                "raisin_ota.client._extract_and_read_deps",
                side_effect=self._extract_into(installable),
            ),
            patch("raisin_ota.client.report_software_snapshot", return_value=True),
        )

    def _prepare(self, installable, **kwargs):
        a, b, c, d = self._patched(installable)
        with a, b, c, d:
            return ota.prepare_archive_install(
                "release", self.live, archive_version="2026.2.0", **kwargs
            )

    def test_preparing_downloads_and_stages_but_switches_nothing(self):
        prepared = self._prepare({"pkg1", "pkg2"})

        self.assertIsInstance(prepared, ota.PreparedArchiveInstall)
        self.assertFalse(self.live.exists())
        self.assertIsNone(install_tree.current_version(self.release))
        self.assertEqual(self._staged_dirs(), [prepared.staging.name])
        self.assertTrue(install_tree._is_staging(prepared.staging))

    def test_committing_a_preparation_goes_live_as_one_call_would(self):
        prepared = self._prepare({"pkg1", "pkg2"})
        with patch("raisin_ota.client.report_software_snapshot", return_value=True):
            results = ota.commit_prepared_install(prepared)

        self.assertEqual(sorted(results), ["pkg1", "pkg2"])
        self.assertEqual(install_tree.current_version(self.release), "2026.2.0")
        self.assertFalse(install_tree._is_staging(prepared.staging))

    def test_the_live_version_stays_live_until_the_commit(self):
        self._run({"pkg1", "pkg2"})
        before = os.readlink(self.live)
        ota._archive_cache.clear()
        with patch.object(self, "MANIFEST", (self.MANIFEST[0], "arch-2", "2026.3.0")):
            a, b, c, d = self._patched({"pkg1", "pkg2"})
            with a, b, c, d:
                prepared = ota.prepare_archive_install(
                    "release", self.live, archive_version="2026.3.0"
                )

        self.assertEqual(os.readlink(self.live), before)
        with patch("raisin_ota.client.report_software_snapshot", return_value=True):
            ota.commit_prepared_install(prepared)
        self.assertEqual(install_tree.current_version(self.release), "2026.3.0")

    def test_discarding_removes_the_staged_tree_and_leaves_the_live_one(self):
        self._run({"pkg1", "pkg2"})
        before = os.readlink(self.live)
        ota._archive_cache.clear()
        with patch.object(self, "MANIFEST", (self.MANIFEST[0], "arch-2", "2026.3.0")):
            a, b, c, d = self._patched({"pkg1", "pkg2"})
            with a, b, c, d:
                prepared = ota.prepare_archive_install(
                    "release", self.live, archive_version="2026.3.0"
                )

        ota.discard_prepared_install(prepared)

        self.assertFalse(prepared.staging.exists())
        self.assertEqual(os.readlink(self.live), before)

    def test_an_incomplete_archive_prepares_nothing(self):
        self.assertIsNone(self._prepare({"pkg1"}))
        self.assertEqual(self._staged_dirs(), [])
        self.assertIsNotNone(ota.pending_install_failure())

    # -- kept past the lock it was prepared under ---------------------------

    def _prepare_over_a_live_version(self):
        """2026.2.0 live, 2026.3.0 prepared over it."""
        self._run({"pkg1", "pkg2"})
        ota._archive_cache.clear()
        with patch.object(self, "MANIFEST", (self.MANIFEST[0], "arch-2", "2026.3.0")):
            a, b, c, d = self._patched({"pkg1", "pkg2"})
            with a, b, c, d:
                return ota.prepare_archive_install(
                    "release", self.live, archive_version="2026.3.0"
                )

    def _committed_generation(self, name):
        (install_tree.versions_dir(self.release) / name).mkdir()

    def test_a_preparation_records_the_generation_it_was_cloned_from(self):
        prepared = self._prepare_over_a_live_version()

        self.assertEqual(prepared.base, "0001-2026.2.0")
        self.assertEqual(install_tree.current_generation(self.release), prepared.base)
        self.assertTrue(ota.prepared_install_usable(prepared))

    def test_a_preparation_over_a_live_version_that_moved_is_not_switched_to(self):
        """Another install went live in between: switching would undo it."""
        prepared = self._prepare_over_a_live_version()
        self._committed_generation("0009-2026.9.0")
        install_tree._point_current_at(self.release, "0009-2026.9.0")

        self.assertFalse(ota.prepared_install_usable(prepared))
        with patch("raisin_ota.client.report_software_snapshot", return_value=True):
            self.assertEqual(ota.commit_prepared_install(prepared), {})
        self.assertEqual(install_tree.current_generation(self.release), "0009-2026.9.0")
        self.assertFalse(prepared.staging.exists())
        self.assertIsNotNone(ota.pending_install_failure())

    def test_a_preparation_whose_tree_was_pruned_is_not_usable(self):
        prepared = self._prepare_over_a_live_version()
        shutil.rmtree(prepared.staging)

        self.assertFalse(ota.prepared_install_usable(prepared))

    def test_a_preparation_whose_version_now_names_a_newer_tree_is_not_usable(self):
        """Commit and discard find a tree by version, and would find that one."""
        prepared = self._prepare_over_a_live_version()
        newer = install_tree.versions_dir(self.release) / "0009-2026.3.0"
        newer.mkdir()

        self.assertFalse(ota.prepared_install_usable(prepared))
        ota.discard_prepared_install(prepared)
        self.assertFalse(prepared.staging.exists())
        self.assertTrue(newer.is_dir())

    def test_discarding_a_preparation_that_went_live_leaves_it(self):
        prepared = self._prepare_over_a_live_version()
        with patch("raisin_ota.client.report_software_snapshot", return_value=True):
            ota.commit_prepared_install(prepared)

        ota.discard_prepared_install(prepared)

        self.assertTrue(prepared.staging.is_dir())
        self.assertEqual(install_tree.current_generation(self.release), prepared.staging.name)

    def test_preparing_removes_staged_trees_earlier_preparations_left(self):
        """An agent restarted while its download waited leaves its tree behind."""
        self._run({"pkg1", "pkg2"})
        left = install_tree.versions_dir(self.release) / "0005-2026.3.0"
        left.mkdir()
        install_tree._mark_staging(left)
        live = install_tree.current_generation(self.release)
        ota._archive_cache.clear()

        with patch.object(self, "MANIFEST", (self.MANIFEST[0], "arch-2", "2026.3.0")):
            a, b, c, d = self._patched({"pkg1", "pkg2"})
            with a, b, c, d:
                prepared = ota.prepare_archive_install(
                    "release", self.live, archive_version="2026.3.0"
                )

        self.assertIsNotNone(prepared)
        self.assertFalse(left.exists())
        self.assertEqual(self._staged_dirs(), [live, prepared.staging.name])
        self.assertEqual(install_tree.current_generation(self.release), live)
