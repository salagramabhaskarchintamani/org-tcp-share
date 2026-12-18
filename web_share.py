"""Mobile-friendly standard-library HTTP server for local hotspot file & text sharing."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import tempfile
import threading
import urllib.parse
from collections import deque
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
SHARED_DIR = BASE_DIR / "shared_files"
AUDIT_LOG_PATH = BASE_DIR / "transfer_audit.log"

CHUNK_SIZE = 65536  # 64 KB streaming chunks
MAX_MESSAGES = 50
MAX_TEXT_LENGTH = 16384


class AuditLogger:
    """Thread-safe audit logger compatible with transfer_audit.log UTC format."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(
        self,
        event: str,
        peer: str,
        details: str = "",
        username: str = "web",
        department: str = "hotspot",
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        line = (
            f"{timestamp} | {event:<12} | peer={peer} | "
            f"user={username} | dept={department} | {details}"
        )
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
            print(line, flush=True)


class ShareState:
    """Thread-safe shared state for recent messages and seen client peers."""

    def __init__(self, shared_dir: Path, audit: AuditLogger) -> None:
        self.shared_dir = shared_dir
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        self.audit = audit
        self.messages: deque[dict[str, str]] = deque(maxlen=MAX_MESSAGES)
        self._msg_lock = threading.Lock()
        self._seen_peers: set[str] = set()
        self._peers_lock = threading.Lock()
        self._file_lock = threading.Lock()

    def record_connect_if_new(self, client_ip: str, peer: str) -> None:
        with self._peers_lock:
            if client_ip in self._seen_peers:
                return
            self._seen_peers.add(client_ip)
        self.audit.log("CONNECT", peer, "http web ui connected")

    def add_message(self, text: str, client_ip: str, peer: str) -> dict[str, str]:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        entry = {
            "timestamp": timestamp,
            "ip": client_ip,
            "text": text,
        }
        with self._msg_lock:
            self.messages.append(entry)
        self.audit.log("TEXT", peer, f"message={text!r}")
        return entry

    def get_messages(self) -> list[dict[str, str]]:
        with self._msg_lock:
            return list(reversed(self.messages))

    def list_files(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        root = self.shared_dir.resolve()
        for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_file() and not entry.name.startswith(".tmp_"):
                stat = entry.stat()
                items.append(
                    {
                        "name": entry.name,
                        "size": stat.st_size,
                        "size_human": format_size(stat.st_size),
                    }
                )
        return items


def format_size(num_bytes: int) -> str:
    """Format byte count as a compact human-readable string."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def sanitize_and_resolve(shared_dir: Path, raw_name: str, unique: bool) -> Path:
    """Sanitize filename with os.path.basename and verify resolved path stays inside shared_dir."""
    normalized = raw_name.replace("\\", "/").strip()
    base = os.path.basename(normalized)
    if not base or base in {".", ".."} or base.startswith(".tmp_"):
        raise ValueError(f"Invalid filename: {raw_name!r}")

    root = shared_dir.resolve()
    candidate = (root / base).resolve()
    if candidate.parent != root:
        raise ValueError("Path traversal detected")

    if not unique:
        return candidate

    stem = Path(base).stem
    suffix = Path(base).suffix
    counter = 1
    while candidate.exists():
        alt_name = f"{stem}_{counter}{suffix}"
        candidate = (root / alt_name).resolve()
        if candidate.parent != root:
            raise ValueError("Path traversal detected")
        counter += 1
    return candidate


def parse_content_disposition_filename(header_val: str) -> str | None:
    """Extract filename from a multipart Content-Disposition header."""
    m_ext = re.search(r"filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;\r\n]+)", header_val)
    if m_ext:
        return urllib.parse.unquote(m_ext.group(1).strip().strip('"'))
    m_std = re.search(r'filename\s*=\s*"([^"]*)"', header_val)
    if m_std:
        return m_std.group(1)
    m_unquoted = re.search(r"filename\s*=\s*([^;\r\n]+)", header_val)
    if m_unquoted:
        return m_unquoted.group(1).strip()
    return None


def extract_boundary(content_type: str) -> bytes | None:
    """Extract multipart boundary bytes from a Content-Type header."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, flags=re.IGNORECASE)
    if not m:
        return None
    boundary = m.group(1) or m.group(2)
    return boundary.encode("latin-1")


class WebShareHandler(BaseHTTPRequestHandler):
    """HTTP request handler for text messages, file listing, uploads, and downloads."""

    protocol_version = "HTTP/1.1"
    server_version = "OrgHotspotWebShare/1.0"

    @property
    def share_state(self) -> ShareState:
        return self.server.share_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP access logs; transfer_audit.log handles audit output.
        return

    def _peer_str(self) -> str:
        return f"{self.client_address[0]}:{self.client_address[1]}"

    def _wants_json(self) -> bool:
        accept = self.headers.get("Accept", "")
        x_req = self.headers.get("X-Requested-With", "")
        return "application/json" in accept or x_req.lower() == "fetch"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html_body: str) -> None:
        body = html_body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _redirect_home(self, flash: str = "") -> None:
        location = "/"
        if flash:
            location = "/?msg=" + urllib.parse.quote(flash)
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.share_state.record_connect_if_new(self.client_address[0], self._peer_str())
            query = urllib.parse.parse_qs(parsed.query)
            flash = query.get("msg", [""])[0]
            self._send_html(HTTPStatus.OK, self._render_page(flash))
            return

        if path == "/api/messages":
            self._send_json(HTTPStatus.OK, {"messages": self.share_state.get_messages()})
            return

        if path == "/api/files":
            self._send_json(HTTPStatus.OK, {"files": self.share_state.list_files()})
            return

        if path.startswith("/download/"):
            raw_name = urllib.parse.unquote(path[len("/download/"):])
            self._handle_download(raw_name)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"status": "ERROR", "message": "Not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        self.share_state.record_connect_if_new(self.client_address[0], self._peer_str())

        if path in {"/message", "/text"}:
            self._handle_message_post()
            return

        if path == "/upload" or path.startswith("/upload/"):
            self._handle_upload_post(path)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"status": "ERROR", "message": "Not found"})

    def _handle_message_post(self) -> None:
        length_hdr = self.headers.get("Content-Length")
        if length_hdr is None:
            self._send_json(HTTPStatus.LENGTH_REQUIRED, {"status": "ERROR", "message": "Missing Content-Length"})
            return
        try:
            length = int(length_hdr)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "Invalid Content-Length"})
            return
        if length <= 0 or length > MAX_TEXT_LENGTH * 4:
            self.close_connection = True
            self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "Invalid message payload size"})
            return

        raw_body = self.rfile.read(length)
        content_type = self.headers.get("Content-Type", "").lower()
        text = ""
        if "application/json" in content_type:
            try:
                data = json.loads(raw_body.decode("utf-8"))
                text = str(data.get("message", "")).strip()
            except (UnicodeDecodeError, json.JSONDecodeError):
                text = ""
        elif "application/x-www-form-urlencoded" in content_type:
            form = urllib.parse.parse_qs(raw_body.decode("utf-8", errors="replace"))
            text = form.get("message", [""])[0].strip()
        else:
            text = raw_body.decode("utf-8", errors="replace").strip()

        if not text:
            if self._wants_json():
                self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "Message cannot be empty"})
            else:
                self._redirect_home("Message cannot be empty")
            return

        if len(text) > MAX_TEXT_LENGTH:
            text = text[:MAX_TEXT_LENGTH]

        entry = self.share_state.add_message(text, self.client_address[0], self._peer_str())
        if self._wants_json():
            self._send_json(HTTPStatus.OK, {"status": "ACK", "action": "TEXT", "entry": entry})
        else:
            self._redirect_home("Message sent")

    def _handle_upload_post(self, path: str) -> None:
        length_hdr = self.headers.get("Content-Length")
        if length_hdr is None:
            self._send_json(HTTPStatus.LENGTH_REQUIRED, {"status": "ERROR", "message": "Missing Content-Length"})
            return
        try:
            content_length = int(length_hdr)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "Invalid Content-Length"})
            return
        if content_length < 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "Negative Content-Length"})
            return

        content_type = self.headers.get("Content-Type", "")
        try:
            if "multipart/form-data" in content_type.lower():
                saved = self._stream_multipart_upload(content_type, content_length)
            else:
                raw_name = ""
                if path.startswith("/upload/"):
                    raw_name = urllib.parse.unquote(path[len("/upload/"):])
                if not raw_name:
                    raw_name = self.headers.get("X-Filename", "")
                saved = [self._stream_raw_upload(raw_name, content_length)]
        except ValueError as exc:
            self.close_connection = True
            if self._wants_json():
                self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": str(exc)})
            else:
                self._redirect_home(f"Upload failed: {exc}")
            return
        except Exception as exc:
            self.close_connection = True
            if self._wants_json():
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"status": "ERROR", "message": str(exc)})
            else:
                self._redirect_home(f"Upload error: {exc}")
            return

        if not saved:
            if self._wants_json():
                self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": "No file uploaded"})
            else:
                self._redirect_home("No file selected")
            return

        if self._wants_json():
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ACK",
                    "action": "UPLOAD",
                    "files": saved,
                    "filename": saved[0]["filename"],
                    "size": saved[0]["size"],
                    "sha256": saved[0]["sha256"],
                },
            )
        else:
            names = ", ".join(item["filename"] for item in saved)
            self._redirect_home(f"Uploaded: {names}")

    def _finalize_temp_file(self, tmp_path: Path, raw_filename: str, size: int, sha256_hex: str) -> dict[str, Any]:
        with self.share_state._file_lock:
            final_path = sanitize_and_resolve(self.share_state.shared_dir, raw_filename, unique=True)
            os.replace(tmp_path, final_path)

        self.share_state.audit.log(
            "UPLOAD",
            self._peer_str(),
            f"file={final_path.name} size={size} sha256={sha256_hex}",
        )
        return {"filename": final_path.name, "size": size, "sha256": sha256_hex}

    def _stream_raw_upload(self, raw_filename: str, content_length: int) -> dict[str, Any]:
        # Validate filename before writing anything to disk
        sanitize_and_resolve(self.share_state.shared_dir, raw_filename, unique=False)

        hasher = hashlib.sha256()
        tmp_path: Path | None = None
        written = 0
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.share_state.shared_dir,
                prefix=".tmp_",
                suffix=".part",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                remaining = content_length
                while remaining > 0:
                    chunk = self.rfile.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ConnectionError("Client disconnected during upload")
                    tmp_file.write(chunk)
                    hasher.update(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            result = self._finalize_temp_file(tmp_path, raw_filename, written, hasher.hexdigest())
            tmp_path = None
            return result
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _stream_multipart_upload(self, content_type: str, content_length: int) -> list[dict[str, Any]]:
        boundary = extract_boundary(content_type)
        if not boundary:
            raise ValueError("Missing multipart boundary")

        remaining = content_length

        def read_more(max_bytes: int) -> bytes:
            nonlocal remaining
            if remaining <= 0:
                return b""
            data = self.rfile.read(min(max_bytes, remaining))
            if not data:
                raise ConnectionError("Unexpected EOF in multipart upload")
            remaining -= len(data)
            return data

        buf = bytearray()
        first_marker = b"--" + boundary
        while len(buf) < len(first_marker) + 2 and remaining > 0:
            buf.extend(read_more(CHUNK_SIZE))

        idx = buf.find(first_marker)
        if idx == -1:
            raise ValueError("Malformed multipart payload: missing initial boundary")
        del buf[: idx + len(first_marker)]

        if buf.startswith(b"--"):
            return []
        if buf.startswith(b"\r\n"):
            del buf[:2]
        elif buf.startswith(b"\n"):
            del buf[:1]

        delim = b"\r\n--" + boundary
        keep_tail = len(delim) + 2
        saved_files: list[dict[str, Any]] = []

        while True:
            while b"\r\n\r\n" not in buf:
                chunk = read_more(CHUNK_SIZE)
                if not chunk:
                    raise ValueError("Malformed multipart part headers")
                buf.extend(chunk)

            hdr_end = buf.index(b"\r\n\r\n")
            raw_headers = bytes(buf[:hdr_end]).decode("utf-8", errors="replace")
            del buf[: hdr_end + 4]

            part_filename: str | None = None
            for line in raw_headers.split("\r\n"):
                if line.lower().startswith("content-disposition:"):
                    part_filename = parse_content_disposition_filename(line)
                    break

            is_file_part = bool(part_filename and part_filename.strip())
            if is_file_part and part_filename is not None:
                sanitize_and_resolve(self.share_state.shared_dir, part_filename, unique=False)

            hasher = hashlib.sha256()
            written = 0
            tmp_path: Path | None = None
            tmp_file = None
            try:
                if is_file_part:
                    tmp_file = tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=self.share_state.shared_dir,
                        prefix=".tmp_",
                        suffix=".part",
                        delete=False,
                    )
                    tmp_path = Path(tmp_file.name)

                while True:
                    found = buf.find(delim)
                    if found != -1:
                        tail_chunk = bytes(buf[:found])
                        if tmp_file is not None and tail_chunk:
                            tmp_file.write(tail_chunk)
                            hasher.update(tail_chunk)
                            written += len(tail_chunk)
                        del buf[: found + len(delim)]
                        break

                    if len(buf) > keep_tail:
                        flush_len = len(buf) - keep_tail
                        out_chunk = bytes(buf[:flush_len])
                        if tmp_file is not None and out_chunk:
                            tmp_file.write(out_chunk)
                            hasher.update(out_chunk)
                            written += len(out_chunk)
                        del buf[:flush_len]

                    more = read_more(CHUNK_SIZE)
                    if not more:
                        raise ValueError("Unexpected EOF before closing multipart boundary")
                    buf.extend(more)

                if tmp_file is not None:
                    tmp_file.flush()
                    os.fsync(tmp_file.fileno())
                    tmp_file.close()
                    tmp_file = None
                    assert tmp_path is not None and part_filename is not None
                    saved_files.append(
                        self._finalize_temp_file(tmp_path, part_filename, written, hasher.hexdigest())
                    )
                    tmp_path = None
            finally:
                if tmp_file is not None:
                    try:
                        tmp_file.close()
                    except OSError:
                        pass
                if tmp_path is not None and tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

            while len(buf) < 2 and remaining > 0:
                buf.extend(read_more(CHUNK_SIZE))

            if buf.startswith(b"--"):
                while remaining > 0:
                    if not read_more(CHUNK_SIZE):
                        break
                break
            if buf.startswith(b"\r\n"):
                del buf[:2]
            elif buf.startswith(b"\n"):
                del buf[:1]

        return saved_files

    def _handle_download(self, raw_name: str) -> None:
        try:
            target = sanitize_and_resolve(self.share_state.shared_dir, raw_name, unique=False)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"status": "ERROR", "message": str(exc)})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"status": "ERROR", "message": "File not found"})
            return

        file_size = target.stat().st_size
        ascii_name = target.name.encode("ascii", errors="replace").decode("ascii").replace('"', "_")
        utf8_name = urllib.parse.quote(target.name)

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(file_size))
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}',
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        hasher = hashlib.sha256()
        with open(target, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                self.wfile.write(chunk)
                hasher.update(chunk)

        self.share_state.audit.log(
            "DOWNLOAD",
            self._peer_str(),
            f"file={target.name} size={file_size} sha256={hasher.hexdigest()}",
        )

    def _render_page(self, flash: str = "") -> str:
        messages = self.share_state.get_messages()
        files = self.share_state.list_files()

        if messages:
            msg_items = "\n".join(
                f'<div class="msg-item">'
                f'<div class="msg-meta">{html.escape(m["timestamp"])} &middot; {html.escape(m["ip"])}</div>'
                f'<div class="msg-body">{html.escape(m["text"])}</div>'
                f"</div>"
                for m in messages
            )
        else:
            msg_items = '<p class="muted">No messages yet.</p>'

        if files:
            file_items = "\n".join(
                f'<div class="file-row">'
                f'<div class="file-info">'
                f'<div class="file-name">{html.escape(f["name"])}</div>'
                f'<div class="file-size">{html.escape(f["size_human"])} ({f["size"]} bytes)</div>'
                f"</div>"
                f'<a class="btn btn-secondary" href="/download/{urllib.parse.quote(f["name"])}">Download</a>'
                f"</div>"
                for f in files
            )
        else:
            file_items = '<p class="muted">No shared files yet.</p>'

        flash_html = (
            f'<div class="flash">{html.escape(flash)}</div>' if flash else ""
        )

        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
  <title>Hotspot File &amp; Text Share</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 16px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }}
    .container {{ max-width: 680px; margin: 0 auto; }}
    h1 {{ font-size: 1.35rem; margin: 0 0 4px; }}
    .subtitle {{ color: var(--muted); font-size: 0.9rem; margin: 0 0 16px; }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      margin-bottom: 16px;
    }}
    .card-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
      gap: 8px;
    }}
    h2 {{ font-size: 1.05rem; margin: 0; }}
    .flash {{
      background: #1d4ed8;
      color: #fff;
      padding: 10px 14px;
      border-radius: 10px;
      margin-bottom: 14px;
      font-size: 0.95rem;
    }}
    textarea, input[type="file"] {{
      width: 100%;
      font-size: 16px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #0f172a;
      color: var(--text);
      padding: 10px 12px;
      margin-bottom: 10px;
    }}
    textarea {{ min-height: 84px; resize: vertical; }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      padding: 10px 16px;
      border: none;
      border-radius: 10px;
      background: var(--accent);
      color: #fff;
      font-size: 16px;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
    }}
    .btn:active, .btn:hover {{ background: var(--accent-hover); }}
    .btn-full {{ width: 100%; }}
    .btn-secondary {{ background: #334155; font-size: 14px; min-height: 40px; padding: 8px 14px; }}
    .btn-secondary:hover {{ background: #475569; }}
    .msg-item {{
      border-top: 1px solid var(--border);
      padding: 10px 0;
    }}
    .msg-item:first-child {{ border-top: none; padding-top: 0; }}
    .msg-meta {{ font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }}
    .msg-body {{ white-space: pre-wrap; word-break: break-word; font-size: 0.98rem; }}
    .file-row {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      border-top: 1px solid var(--border);
      padding: 10px 0;
    }}
    .file-row:first-child {{ border-top: none; padding-top: 0; }}
    .file-info {{ min-width: 0; flex: 1; }}
    .file-name {{ font-weight: 600; word-break: break-all; }}
    .file-size {{ font-size: 0.82rem; color: var(--muted); }}
    .muted {{ color: var(--muted); margin: 4px 0; }}
    .progress {{ font-size: 0.9rem; color: #93c5fd; margin-top: 8px; display: none; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Hotspot File &amp; Text Share</h1>
    <p class="subtitle">Trusted local hotspot transfer &middot; 64 KB chunked SHA-256 verified</p>
    {flash_html}

    <div class="card">
      <div class="card-header">
        <h2>Upload File (iPhone / Desktop)</h2>
      </div>
      <form id="uploadForm" action="/upload" method="post" enctype="multipart/form-data">
        <input id="fileInput" type="file" name="file" required>
        <button class="btn btn-full" type="submit">Upload File</button>
        <div id="uploadProgress" class="progress"></div>
      </form>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Shared Files ({len(files)})</h2>
        <a class="btn btn-secondary" href="/">Refresh</a>
      </div>
      {file_items}
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Send Text Message</h2>
      </div>
      <form action="/message" method="post">
        <textarea name="message" placeholder="Type a note, link, or snippet..." required></textarea>
        <button class="btn btn-full" type="submit">Send Message</button>
      </form>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Recent Messages (Last {MAX_MESSAGES})</h2>
        <a class="btn btn-secondary" href="/">Refresh</a>
      </div>
      {msg_items}
    </div>
  </div>

  <script>
    (function() {{
      var form = document.getElementById("uploadForm");
      var input = document.getElementById("fileInput");
      var statusEl = document.getElementById("uploadProgress");
      if (!form || !input || !window.XMLHttpRequest) return;

      form.addEventListener("submit", function(ev) {{
        if (!input.files || input.files.length === 0) return;
        ev.preventDefault();
        var file = input.files[0];
        var xhr = new XMLHttpRequest();
        xhr.open("POST", "/upload/" + encodeURIComponent(file.name), true);
        xhr.setRequestHeader("Accept", "application/json");
        xhr.setRequestHeader("X-Requested-With", "fetch");
        statusEl.style.display = "block";
        statusEl.textContent = "Uploading " + file.name + "...";

        xhr.upload.onprogress = function(e) {{
          if (e.lengthComputable) {{
            var pct = Math.round((e.loaded / e.total) * 100);
            statusEl.textContent = "Uploading " + file.name + ": " + pct + "%";
          }}
        }};

        xhr.onload = function() {{
          try {{
            var res = JSON.parse(xhr.responseText);
            if (xhr.status >= 200 && xhr.status < 300 && res.status === "ACK") {{
              window.location.href = "/?msg=" + encodeURIComponent("Uploaded: " + res.filename);
              return;
            }}
            statusEl.textContent = "Upload failed: " + (res.message || xhr.status);
          }} catch (err) {{
            window.location.reload();
          }}
        }};

        xhr.onerror = function() {{
          statusEl.textContent = "Network error during upload.";
        }};

        xhr.send(file);
      }});
    }})();
  </script>
</body>
</html>
"""


class WebShareServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying shared ShareState."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], share_state: ShareState) -> None:
        self.share_state = share_state
        super().__init__(server_address, WebShareHandler)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Mobile-friendly local hotspot HTTP file & text share")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=9090, help="Bind port (default: 9090)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    audit = AuditLogger(AUDIT_LOG_PATH)
    state = ShareState(SHARED_DIR, audit)
    server = WebShareServer((args.host, args.port), state)

    print(f"Starting WebShareServer on http://{args.host}:{args.port}", flush=True)
    print(f"Shared directory : {SHARED_DIR}", flush=True)
    print(f"Audit log file   : {AUDIT_LOG_PATH}", flush=True)
    print(
        "SECURITY NOTE    : Plain HTTP has NO login/authentication and is meant ONLY for your trusted local hotspot.",
        flush=True,
    )
    audit.log("SERVER_START", f"{args.host}:{args.port}", details=f"web_share storage={SHARED_DIR.name}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down WebShareServer...", flush=True)
    finally:
        server.server_close()
        audit.log("SERVER_STOP", f"{args.host}:{args.port}", details="web_share shutdown complete")


if __name__ == "__main__":
    main()
