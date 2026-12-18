"""Multi-threaded TCP server for organizational file and text sharing."""

from __future__ import annotations

import argparse
import hmac
import signal
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from protocol import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    compute_sha256_file,
    make_ack,
    make_error,
    recv_json_frame,
    sanitize_filename,
    send_json_frame,
    stream_file_to_socket,
    stream_socket_to_temp_file,
)


class AuditLogger:
    """Thread-safe audit logger writing timestamped events to transfer_audit.log."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(
        self,
        event: str,
        addr: tuple[str, int] | str,
        username: str = "-",
        department: str = "-",
        details: str = "",
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        peer = f"{addr[0]}:{addr[1]}" if isinstance(addr, tuple) else str(addr)
        line = (
            f"{timestamp} | {event:<12} | peer={peer} | "
            f"user={username} | dept={department} | {details}\n"
        )
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()


class OrgServer:
    """Multi-threaded TCP server with token auth, SHA-256 verification, and audit logging."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        org_token: str = "org-secret-token",
        storage_dir: str | Path = "shared_files",
        audit_log_path: str | Path = "transfer_audit.log",
    ) -> None:
        self.host = host
        self.requested_port = port
        self.org_token = org_token
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLogger(audit_log_path)

        self._server_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()
        self.port: int = port

    def start(self, background: bool = False) -> None:
        """Bind, listen, and begin accepting client connections."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.requested_port))
        sock.listen(64)
        sock.settimeout(0.5)
        self._server_sock = sock
        self.port = sock.getsockname()[1]

        self.audit.log("SERVER_START", (self.host, self.port), details=f"storage={self.storage_dir}")

        if background:
            self._accept_thread = threading.Thread(
                target=self._accept_loop, name="OrgServerAccept", daemon=True
            )
            self._accept_thread.start()
        else:
            self._accept_loop()

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                client_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            thread = threading.Thread(
                target=self._handle_client,
                args=(client_sock, addr),
                daemon=True,
            )
            with self._threads_lock:
                self._client_threads = [t for t in self._client_threads if t.is_alive()]
                self._client_threads.append(thread)
            thread.start()

    def stop(self) -> None:
        """Stop accepting new connections and close the server socket."""
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        with self._threads_lock:
            threads = list(self._client_threads)
        for t in threads:
            if t.is_alive():
                t.join(timeout=2.0)
        self.audit.log("SERVER_STOP", (self.host, self.port), details="shutdown complete")

    def _authenticate(
        self, sock: socket.socket, addr: tuple[str, int]
    ) -> tuple[str, str] | None:
        """Authenticate initial AUTH frame. Returns (username, department) or None."""
        frame = recv_json_frame(sock)
        action = str(frame.get("action", "")).upper()
        if action != "AUTH":
            send_json_frame(sock, make_error("AUTH", "First frame must be AUTH"))
            self.audit.log("AUTH_FAILED", addr, details=f"unexpected_action={action}")
            return None

        token = str(frame.get("token", ""))
        username = str(frame.get("username", "")).strip()
        department = str(frame.get("department", "")).strip()

        if not hmac.compare_digest(token, self.org_token):
            send_json_frame(sock, make_error("AUTH", "Invalid organization token"))
            self.audit.log("AUTH_FAILED", addr, username or "-", department or "-", "invalid token")
            return None

        if not username or not department:
            send_json_frame(sock, make_error("AUTH", "Username and department are required"))
            self.audit.log("AUTH_FAILED", addr, username or "-", department or "-", "missing identity")
            return None

        self.audit.log("CONNECT", addr, username, department, "authenticated")
        send_json_frame(
            sock,
            make_ack(
                "AUTH",
                f"Welcome {username} ({department})",
                username=username,
                department=department,
            ),
        )
        return username, department

    def _handle_client(self, sock: socket.socket, addr: tuple[str, int]) -> None:
        username = "-"
        department = "-"
        try:
            sock.settimeout(30.0)
            identity = self._authenticate(sock, addr)
            if identity is None:
                return
            username, department = identity
            sock.settimeout(None)

            while not self._stop_event.is_set():
                try:
                    frame = recv_json_frame(sock)
                except ConnectionError:
                    self.audit.log("DISCONNECT", addr, username, department, "client closed connection")
                    break

                action = str(frame.get("action", "")).upper()
                if action == "TEXT":
                    self._handle_text(sock, addr, username, department, frame)
                elif action == "UPLOAD":
                    self._handle_upload(sock, addr, username, department, frame)
                elif action == "LIST":
                    self._handle_list(sock, addr, username, department)
                elif action == "DOWNLOAD":
                    self._handle_download(sock, addr, username, department, frame)
                elif action == "QUIT":
                    self.audit.log("DISCONNECT", addr, username, department, "requested QUIT")
                    send_json_frame(sock, make_ack("QUIT", "Goodbye"))
                    break
                else:
                    send_json_frame(sock, make_error(action or "UNKNOWN", f"Unsupported action: {action}"))
        except Exception as exc:
            self.audit.log("ERROR", addr, username, department, f"session error: {exc}")
            try:
                send_json_frame(sock, make_error("SESSION", str(exc)))
            except OSError:
                pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _handle_text(
        self,
        sock: socket.socket,
        addr: tuple[str, int],
        username: str,
        department: str,
        frame: dict[str, Any],
    ) -> None:
        message = str(frame.get("message", ""))
        if not message.strip():
            send_json_frame(sock, make_error("TEXT", "Message cannot be empty"))
            return
        self.audit.log("TEXT", addr, username, department, f"message={message!r}")
        send_json_frame(sock, make_ack("TEXT", "Message received", length=len(message)))

    def _handle_upload(
        self,
        sock: socket.socket,
        addr: tuple[str, int],
        username: str,
        department: str,
        frame: dict[str, Any],
    ) -> None:
        raw_name = str(frame.get("filename", ""))
        expected_sha256 = str(frame.get("sha256", "")).strip()
        size_val = frame.get("size")

        try:
            safe_name = sanitize_filename(raw_name)
        except ValueError as exc:
            send_json_frame(sock, make_error("UPLOAD", str(exc)))
            return

        if not isinstance(size_val, int) or size_val < 0:
            send_json_frame(sock, make_error("UPLOAD", "Invalid file size"))
            return
        if len(expected_sha256) != 64:
            send_json_frame(sock, make_error("UPLOAD", "Invalid SHA-256 digest"))
            return

        try:
            final_path = stream_socket_to_temp_file(
                sock=sock,
                expected_size=size_val,
                dest_dir=self.storage_dir,
                expected_sha256=expected_sha256,
                final_filename=safe_name,
            )
        except ValueError as exc:
            self.audit.log("UPLOAD_FAIL", addr, username, department, f"file={safe_name} error={exc}")
            send_json_frame(sock, make_error("UPLOAD", str(exc)))
            return

        self.audit.log(
            "UPLOAD",
            addr,
            username,
            department,
            f"file={final_path.name} size={size_val} sha256={expected_sha256}",
        )
        send_json_frame(
            sock,
            make_ack(
                "UPLOAD",
                f"Uploaded {final_path.name} ({size_val} bytes)",
                filename=final_path.name,
                size=size_val,
                sha256=expected_sha256,
            ),
        )

    def _handle_list(
        self,
        sock: socket.socket,
        addr: tuple[str, int],
        username: str,
        department: str,
    ) -> None:
        files: list[dict[str, Any]] = []
        for entry in sorted(self.storage_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_file() and not entry.name.startswith(".tmp_"):
                stat = entry.stat()
                files.append(
                    {
                        "name": entry.name,
                        "size": stat.st_size,
                        "modified": datetime.fromtimestamp(
                            stat.st_mtime, tz=timezone.utc
                        ).isoformat(timespec="seconds"),
                    }
                )
        self.audit.log("LIST", addr, username, department, f"count={len(files)}")
        send_json_frame(sock, make_ack("LIST", f"{len(files)} file(s) available", files=files))

    def _handle_download(
        self,
        sock: socket.socket,
        addr: tuple[str, int],
        username: str,
        department: str,
        frame: dict[str, Any],
    ) -> None:
        raw_name = str(frame.get("filename", ""))
        try:
            safe_name = sanitize_filename(raw_name)
        except ValueError as exc:
            send_json_frame(sock, make_error("DOWNLOAD", str(exc)))
            return

        target_path = self.storage_dir / safe_name
        if not target_path.is_file():
            self.audit.log("DOWNLOAD_404", addr, username, department, f"file={safe_name}")
            send_json_frame(sock, make_error("DOWNLOAD", f"File not found: {safe_name}"))
            return

        file_size = target_path.stat().st_size
        file_sha256 = compute_sha256_file(target_path)
        send_json_frame(
            sock,
            make_ack(
                "DOWNLOAD",
                f"Sending {safe_name}",
                filename=safe_name,
                size=file_size,
                sha256=file_sha256,
            ),
        )
        stream_file_to_socket(sock, target_path, file_size)
        self.audit.log(
            "DOWNLOAD",
            addr,
            username,
            department,
            f"file={safe_name} size={file_size} sha256={file_sha256}",
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Organizational TCP File & Text Share Server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: 9090)")
    parser.add_argument("--token", default="org-secret-token", help="Shared organization token")
    parser.add_argument("--storage-dir", default="shared_files", help="Directory for shared files")
    parser.add_argument("--audit-log", default="transfer_audit.log", help="Audit log file path")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    server = OrgServer(
        host=args.host,
        port=args.port,
        org_token=args.token,
        storage_dir=args.storage_dir,
        audit_log_path=args.audit_log,
    )
    print(f"Starting OrgServer on {args.host}:{args.port} (storage: {args.storage_dir})", flush=True)

    def _request_stop(_signum: int, _frame: Any) -> None:
        server._stop_event.set()
        if server._server_sock is not None:
            try:
                server._server_sock.close()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _request_stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _request_stop)

    try:
        server.start(background=False)
    except KeyboardInterrupt:
        print("\nShutting down server...", flush=True)
    finally:
        server.stop()


if __name__ == "__main__":
    main()
