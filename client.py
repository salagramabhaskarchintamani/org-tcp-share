"""Interactive CLI client for organizational TCP file and text sharing."""

from __future__ import annotations

import argparse
import os
import shlex
import socket
from pathlib import Path
from typing import Any

from protocol import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    compute_sha256_file,
    recv_json_frame,
    sanitize_filename,
    send_json_frame,
    stream_file_to_socket,
    stream_socket_to_temp_file,
)


class OrgClientError(RuntimeError):
    """Raised when the server returns an ERROR frame or protocol error occurs."""


class OrgClient:
    """TCP client for authenticating and exchanging text/files with OrgServer."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        org_token: str = "org-secret-token",
        username: str = "alice",
        department: str = "engineering",
    ) -> None:
        self.host = host
        self.port = port
        self.org_token = org_token
        self.username = username
        self.department = department
        self._sock: socket.socket | None = None

    def __enter__(self) -> "OrgClient":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def connect(self) -> dict[str, Any]:
        """Connect to the server and perform organization token authentication."""
        if self._sock is not None:
            raise OrgClientError("Client is already connected")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.host, self.port))
        self._sock = sock

        send_json_frame(
            sock,
            {
                "action": "AUTH",
                "token": self.org_token,
                "username": self.username,
                "department": self.department,
            },
        )
        resp = recv_json_frame(sock)
        if resp.get("status") != "ACK":
            self.close()
            raise OrgClientError(resp.get("message", "Authentication failed"))
        return resp

    def close(self) -> None:
        """Close the underlying TCP socket."""
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _require_socket(self) -> socket.socket:
        if self._sock is None:
            raise OrgClientError("Not connected to server")
        return self._sock

    def send_text(self, message: str) -> dict[str, Any]:
        """Send a text message to the organization server."""
        sock = self._require_socket()
        send_json_frame(sock, {"action": "TEXT", "message": message})
        resp = recv_json_frame(sock)
        if resp.get("status") != "ACK":
            raise OrgClientError(resp.get("message", "TEXT failed"))
        return resp

    def upload_file(
        self, local_path: str | os.PathLike[str], remote_filename: str | None = None
    ) -> dict[str, Any]:
        """Upload a file with 64 KB chunk streaming and SHA-256 verification."""
        sock = self._require_socket()
        path = Path(local_path)
        if not path.is_file():
            raise FileNotFoundError(f"Local file not found: {path}")

        target_name = remote_filename if remote_filename is not None else path.name
        file_size = path.stat().st_size
        file_sha256 = compute_sha256_file(path)

        send_json_frame(
            sock,
            {
                "action": "UPLOAD",
                "filename": target_name,
                "size": file_size,
                "sha256": file_sha256,
            },
        )
        stream_file_to_socket(sock, path, file_size)
        resp = recv_json_frame(sock)
        if resp.get("status") != "ACK":
            raise OrgClientError(resp.get("message", "UPLOAD failed"))
        return resp

    def list_files(self) -> list[dict[str, Any]]:
        """List files available on the server."""
        sock = self._require_socket()
        send_json_frame(sock, {"action": "LIST"})
        resp = recv_json_frame(sock)
        if resp.get("status") != "ACK":
            raise OrgClientError(resp.get("message", "LIST failed"))
        return list(resp.get("files", []))

    def download_file(
        self, remote_filename: str, dest_dir: str | os.PathLike[str] = "."
    ) -> Path:
        """Download a file, verify SHA-256, and atomically rename into `dest_dir`."""
        sock = self._require_socket()
        safe_name = sanitize_filename(remote_filename)
        send_json_frame(sock, {"action": "DOWNLOAD", "filename": safe_name})
        resp = recv_json_frame(sock)
        if resp.get("status") != "ACK":
            raise OrgClientError(resp.get("message", "DOWNLOAD failed"))

        expected_size = int(resp["size"])
        expected_sha256 = str(resp["sha256"])
        resolved_name = str(resp.get("filename", safe_name))

        return stream_socket_to_temp_file(
            sock=sock,
            expected_size=expected_size,
            dest_dir=dest_dir,
            expected_sha256=expected_sha256,
            final_filename=resolved_name,
        )

    def quit(self) -> dict[str, Any]:
        """Send QUIT command and close the connection."""
        sock = self._require_socket()
        try:
            send_json_frame(sock, {"action": "QUIT"})
            resp = recv_json_frame(sock)
        finally:
            self.close()
        return resp


def print_help() -> None:
    print(
        "Commands:\n"
        "  send <message>            Send a text message\n"
        "  upload <local_path>       Upload a file\n"
        "  list                      List shared files on server\n"
        "  download <name> [dir]     Download a file (default dir: --download-dir)\n"
        "  quit                      Disconnect and exit\n"
        "  help                      Show this help message"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Organizational TCP File & Text Share Client")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Server host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server port (default: 9090)")
    parser.add_argument("--token", default="org-secret-token", help="Shared organization token")
    parser.add_argument("--username", required=False, help="Username for audit tagging")
    parser.add_argument("--department", required=False, help="Department for audit tagging")
    parser.add_argument("--download-dir", default="downloads", help="Default download directory")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    username = args.username or input("Username: ").strip()
    department = args.department or input("Department: ").strip()

    client = OrgClient(
        host=args.host,
        port=args.port,
        org_token=args.token,
        username=username,
        department=department,
    )

    try:
        ack = client.connect()
        print(f"[CONNECTED] {ack.get('message', '')}")
    except Exception as exc:
        print(f"[ERROR] Failed to connect/authenticate: {exc}")
        return

    print_help()
    try:
        while True:
            try:
                raw = input(f"{username}@{department}> ").strip()
            except EOFError:
                raw = "quit"

            if not raw:
                continue

            if raw.lower().startswith(("send ", "msg ")):
                _, _, text = raw.partition(" ")
                try:
                    resp = client.send_text(text)
                    print(f"[ACK] {resp.get('message', '')}")
                except Exception as exc:
                    print(f"[ERROR] {exc}")
                continue

            try:
                parts = shlex.split(raw)
            except ValueError as exc:
                print(f"[ERROR] Invalid command syntax: {exc}")
                continue

            cmd = parts[0].lower()
            if cmd in {"quit", "exit"}:
                resp = client.quit()
                print(f"[ACK] {resp.get('message', 'Disconnected')}")
                break
            elif cmd == "help":
                print_help()
            elif cmd in {"list", "ls"}:
                try:
                    files = client.list_files()
                    if not files:
                        print("(no shared files)")
                    else:
                        for item in files:
                            print(f"  {item['name']}  ({item['size']} bytes, {item['modified']})")
                except Exception as exc:
                    print(f"[ERROR] {exc}")
            elif cmd == "upload":
                if len(parts) < 2:
                    print("Usage: upload <local_path>")
                    continue
                try:
                    resp = client.upload_file(parts[1])
                    print(f"[ACK] {resp.get('message', '')} | sha256={resp.get('sha256', '')}")
                except Exception as exc:
                    print(f"[ERROR] {exc}")
            elif cmd == "download":
                if len(parts) < 2:
                    print("Usage: download <filename> [dest_dir]")
                    continue
                dest = parts[2] if len(parts) >= 3 else args.download_dir
                try:
                    saved = client.download_file(parts[1], dest)
                    print(f"[ACK] Downloaded and verified: {saved}")
                except Exception as exc:
                    print(f"[ERROR] {exc}")
            else:
                print(f"Unknown command: {cmd}. Type 'help' for commands.")
    except KeyboardInterrupt:
        print("\nDisconnecting...")
        try:
            client.quit()
        except Exception:
            client.close()


if __name__ == "__main__":
    main()
