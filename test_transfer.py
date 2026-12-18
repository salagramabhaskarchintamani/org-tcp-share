"""Automated integration test script for organizational TCP file and text sharing.

Starts server.py in the background on a free localhost port and verifies:
1. Invalid token rejection and valid client authentication.
2. Text message delivery and explicit ACK response.
3. Binary file upload, directory listing, download, and exact SHA-256 checksum match.
4. Path-traversal filename sanitization and error handling.
5. Timestamped audit logging in transfer_audit.log.
6. Clean server shutdown and temporary file cleanup.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from client import OrgClient, OrgClientError
from protocol import compute_sha256_file

PROJECT_DIR = Path(__file__).resolve().parent
SERVER_SCRIPT = PROJECT_DIR / "server.py"


def find_free_port(host: str = "127.0.0.1") -> int:
    """Bind to port 0 to obtain an available ephemeral TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class TestOrgTCPIntegration(unittest.TestCase):
    """End-to-end integration tests running server.py as a background process."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="org_tcp_test_")
        self.base_dir = Path(self._tmp_dir.name)
        self.storage_dir = self.base_dir / "shared_files"
        self.download_dir = self.base_dir / "downloads"
        self.source_dir = self.base_dir / "source"
        self.source_dir.mkdir(parents=True, exist_ok=True)
        self.audit_log = self.base_dir / "transfer_audit.log"

        self.host = "127.0.0.1"
        self.port = find_free_port(self.host)
        self.token = "test-org-token-2026"
        self._proc: subprocess.Popen[str] | None = None

        self._start_server()

    def tearDown(self) -> None:
        try:
            self._stop_server()
        finally:
            self._tmp_dir.cleanup()

    def _start_server(self) -> None:
        cmd = [
            sys.executable,
            str(SERVER_SCRIPT),
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--token",
            self.token,
            "--storage-dir",
            str(self.storage_dir),
            "--audit-log",
            str(self.audit_log),
        ]
        creationflags = (
            subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        )
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=creationflags,
        )

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                output = self._proc.stdout.read() if self._proc.stdout else ""
                raise RuntimeError(
                    f"server.py exited prematurely with code {self._proc.returncode}:\n{output}"
                )
            if self.audit_log.is_file():
                content = self.audit_log.read_text(encoding="utf-8")
                if "SERVER_START" in content:
                    return
            time.sleep(0.05)

        raise TimeoutError("Timed out waiting for server.py to start listening")

    def _stop_server(self) -> int | None:
        if self._proc is None:
            return None
        proc = self._proc
        self._proc = None

        if proc.poll() is None:
            if os.name == "nt":
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

        if proc.stdout is not None:
            proc.stdout.close()
        return proc.returncode

    def test_full_transfer_workflow_and_audit_log(self) -> None:
        # 1. Invalid token rejection
        bad_client = OrgClient(
            host=self.host,
            port=self.port,
            org_token="wrong-token",
            username="eve",
            department="external",
        )
        with self.assertRaises(OrgClientError):
            bad_client.connect()

        # 2. Valid client authentication + session operations
        src_bin = self.source_dir / "firmware_payload.bin"
        src_bin.write_bytes(os.urandom(200 * 1024 + 137))
        original_sha256 = compute_sha256_file(src_bin)

        with OrgClient(
            host=self.host,
            port=self.port,
            org_token=self.token,
            username="alice",
            department="platform",
        ) as client:
            # 3. Send text message and verify ACK
            text_ack = client.send_text("Q4 deployment artifacts uploaded")
            self.assertEqual(text_ack["status"], "ACK")
            self.assertEqual(text_ack["action"], "TEXT")

            # 4. Upload generated binary file, list files, download it back, verify SHA-256
            upload_ack = client.upload_file(src_bin)
            self.assertEqual(upload_ack["status"], "ACK")
            self.assertEqual(upload_ack["sha256"], original_sha256)

            files = client.list_files()
            self.assertIn("firmware_payload.bin", [f["name"] for f in files])

            downloaded_path = client.download_file("firmware_payload.bin", self.download_dir)
            self.assertTrue(downloaded_path.is_file())
            downloaded_sha256 = compute_sha256_file(downloaded_path)
            self.assertEqual(downloaded_sha256, original_sha256)

            # No leftover temp files in storage or download directories
            self.assertFalse(any(p.name.startswith(".tmp_") for p in self.storage_dir.iterdir()))
            self.assertFalse(any(p.name.startswith(".tmp_") for p in self.download_dir.iterdir()))

            # Path traversal attempt is sanitized via os.path.basename()
            traversal_ack = client.upload_file(src_bin, remote_filename="../../escape_attempt.bin")
            self.assertEqual(traversal_ack["filename"], "escape_attempt.bin")
            self.assertTrue((self.storage_dir / "escape_attempt.bin").is_file())
            self.assertFalse((self.base_dir / "escape_attempt.bin").exists())

            # Missing file download returns explicit ERROR
            with self.assertRaises(OrgClientError):
                client.download_file("nonexistent.bin", self.download_dir)

            quit_ack = client.quit()
            self.assertEqual(quit_ack["status"], "ACK")
            self.assertEqual(quit_ack["action"], "QUIT")

        # 5. Cleanly shut down server.py and verify transfer_audit.log recorded the session
        exit_code = self._stop_server()
        self.assertEqual(exit_code, 0)

        log_text = self.audit_log.read_text(encoding="utf-8")
        for expected in (
            "SERVER_START",
            "AUTH_FAILED",
            "user=eve",
            "CONNECT",
            "user=alice",
            "dept=platform",
            "TEXT",
            "Q4 deployment artifacts uploaded",
            "UPLOAD",
            "LIST",
            "DOWNLOAD",
            f"sha256={original_sha256}",
            "DISCONNECT",
            "SERVER_STOP",
        ):
            self.assertIn(expected, log_text)


if __name__ == "__main__":
    runner = unittest.TextTestRunner(verbosity=2)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestOrgTCPIntegration)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
