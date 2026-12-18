"""Shared TCP framing, streaming, checksum, and filename sanitization helpers."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import tempfile
from pathlib import Path
from typing import Any

CHUNK_SIZE = 65536  # 64 KB raw payload streaming chunk size
HEADER_LENGTH_FORMAT = "!I"  # 4-byte big-endian unsigned integer
HEADER_LENGTH_SIZE = 4
MAX_HEADER_SIZE = 1024 * 1024  # 1 MB safety limit for JSON headers

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9090


def recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """Read exactly `num_bytes` from `sock`, preventing partial reads/sticky packets."""
    if num_bytes < 0:
        raise ValueError(f"num_bytes must be non-negative, got {num_bytes}")
    if num_bytes == 0:
        return b""

    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError(
                f"Socket closed with {remaining} of {num_bytes} bytes remaining"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_json_frame(sock: socket.socket, payload: dict[str, Any]) -> None:
    """Serialize `payload` as UTF-8 JSON with a 4-byte big-endian length prefix."""
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_HEADER_SIZE:
        raise ValueError(f"JSON header exceeds max size ({len(encoded)} > {MAX_HEADER_SIZE})")
    header = struct.pack(HEADER_LENGTH_FORMAT, len(encoded))
    sock.sendall(header + encoded)


def recv_json_frame(sock: socket.socket) -> dict[str, Any]:
    """Receive a 4-byte big-endian length-prefixed UTF-8 JSON frame."""
    length_bytes = recv_exact(sock, HEADER_LENGTH_SIZE)
    (length,) = struct.unpack(HEADER_LENGTH_FORMAT, length_bytes)
    if length == 0 or length > MAX_HEADER_SIZE:
        raise ValueError(f"Invalid JSON header length: {length}")
    raw_json = recv_exact(sock, length)
    data = json.loads(raw_json.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object in frame header")
    return data


def compute_sha256_file(file_path: str | os.PathLike[str]) -> str:
    """Compute the SHA-256 hex digest of a file in 64 KB chunks."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    """Compute the SHA-256 hex digest of an in-memory bytes buffer."""
    return hashlib.sha256(data).hexdigest()


def sanitize_filename(filename: str) -> str:
    """Strip directory components to prevent path traversal attacks."""
    normalized = filename.replace("\\", "/").strip()
    base = os.path.basename(normalized)
    if not base or base in {".", ".."}:
        raise ValueError(f"Invalid filename: {filename!r}")
    return base


def stream_file_to_socket(
    sock: socket.socket,
    file_path: str | os.PathLike[str],
    file_size: int,
) -> str:
    """Stream `file_size` bytes from `file_path` in 64 KB chunks and return SHA-256."""
    hasher = hashlib.sha256()
    sent = 0
    with open(file_path, "rb") as f:
        while sent < file_size:
            to_read = min(CHUNK_SIZE, file_size - sent)
            chunk = f.read(to_read)
            if not chunk:
                raise IOError(
                    f"Unexpected EOF reading {file_path} at {sent}/{file_size} bytes"
                )
            sock.sendall(chunk)
            hasher.update(chunk)
            sent += len(chunk)
    return hasher.hexdigest()


def stream_socket_to_temp_file(
    sock: socket.socket,
    expected_size: int,
    dest_dir: str | os.PathLike[str],
    expected_sha256: str,
    final_filename: str,
) -> Path:
    """Stream `expected_size` bytes to a temp file, verify SHA-256, and atomically rename."""
    if expected_size < 0:
        raise ValueError(f"Invalid file size: {expected_size}")

    safe_name = sanitize_filename(final_filename)
    dest_path = Path(dest_dir)
    dest_path.mkdir(parents=True, exist_ok=True)
    final_path = dest_path / safe_name

    hasher = hashlib.sha256()
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest_path,
            prefix=".tmp_",
            suffix=".part",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            remaining = expected_size
            while remaining > 0:
                chunk = recv_exact(sock, min(CHUNK_SIZE, remaining))
                tmp_file.write(chunk)
                hasher.update(chunk)
                remaining -= len(chunk)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        actual_sha256 = hasher.hexdigest()
        if actual_sha256.lower() != expected_sha256.lower():
            raise ValueError(
                f"SHA-256 mismatch for {safe_name}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )

        os.replace(tmp_path, final_path)
        tmp_path = None
        return final_path
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def make_ack(action: str, message: str = "", **extra: Any) -> dict[str, Any]:
    """Build a standard ACK response frame."""
    frame: dict[str, Any] = {"status": "ACK", "action": action, "message": message}
    frame.update(extra)
    return frame


def make_error(action: str, message: str, **extra: Any) -> dict[str, Any]:
    """Build a standard ERROR response frame."""
    frame: dict[str, Any] = {"status": "ERROR", "action": action, "message": message}
    frame.update(extra)
    return frame
