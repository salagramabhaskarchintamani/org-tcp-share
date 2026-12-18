# LAN File & Text Share (TCP CLI + Mobile Web UI)

A zero-dependency Python (standard library only) LAN file and text sharing tool. It provides both an authenticated, multi-threaded custom TCP server/CLI client and a mobile-friendly HTTP web interface tailored for iPhone Safari over a local network or Windows Mobile Hotspot.

## Features & Architecture

### 1. Custom TCP Protocol (`protocol.py`, `server.py`, `client.py`)
- **Length-Prefixed JSON + Chunked Binary Framing**: Every control message uses a 4-byte big-endian (`!I`) length prefix followed by a UTF-8 JSON header (capped at 1 MB). Binary file payloads stream immediately after the header in 64 KB (`65536`-byte) chunks.
- **Partial-Read Protection**: `recv_exact()` loops until the exact byte count is received, preventing TCP partial reads and sticky-packet framing errors.
- **SHA-256 Integrity & Atomic Writes**: Uploads and downloads compute SHA-256 hashes on the fly, write incoming payloads to temporary `.tmp_*.part` files, flush/fsync to disk, verify the checksum, and atomically rename via `os.replace()`.
- **Authentication & Audit Logging**: Clients authenticate on connect using a shared organization token (`hmac.compare_digest`), `username`, and `department`. Every `SERVER_START`, `CONNECT`, `AUTH_FAILED`, `TEXT`, `UPLOAD`, `LIST`, `DOWNLOAD`, `DISCONNECT`, and `SERVER_STOP` event is logged with UTC ISO-8601 timestamps to `transfer_audit.log`.
- **Multi-Client Concurrency & Safety**: `OrgServer` spawns a daemon thread per client and sanitizes filenames with `os.path.basename()` to prevent path traversal. Every operation returns an explicit `ACK` or `ERROR` JSON frame.

### 2. Mobile Web UI (`web_share.py`)
- **Zero-Dependency HTTP Server**: Built on Python's `ThreadingHTTPServer`, resolving `shared_files/` and `transfer_audit.log` relative to `Path(__file__).parent` so it works from any working directory.
- **iPhone Safari Friendly**: Responsive single-page UI with 16 px inputs (preventing Safari auto-zoom), large tap targets, a native iOS file picker (`<input type="file">`), and live upload progress via `XMLHttpRequest`.
- **Dual Upload Modes**: Supports both raw streaming body uploads (`POST /upload/<filename>`) and `multipart/form-data` (`POST /upload`) in 64 KB chunks while computing SHA-256 digests on the fly.
- **Safe Storage & Collision Handling**: Sanitizes filenames with `os.path.basename()` plus a resolved-path parent check (`candidate.parent == shared_dir.resolve()`). Duplicate filenames receive an incrementing suffix (`_1`, `_2`, ...) instead of silently overwriting existing files.
- **Text Sharing & File Downloads**: Keeps the last 50 text messages in memory (`collections.deque`) with UTC timestamps and sender IP addresses (`GET /`, `GET /api/messages`, `POST /message` or `POST /text`), lists shared files (`GET /api/files`), and serves downloads (`GET /download/<filename>`) with `Content-Disposition: attachment` headers.
- **Compatible Audit Log**: Appends `SERVER_START`, `CONNECT`, `TEXT`, `UPLOAD`, `DOWNLOAD`, and `SERVER_STOP` entries to `transfer_audit.log` in the same pipe-delimited UTC format and prints each event to the console with `flush=True`.

## Project Structure

```text
org-tcp-share/
├── .gitignore
├── LICENSE
├── README.md
├── client.py             # Interactive TCP CLI client (OrgClient)
├── protocol.py           # Shared 4-byte framing, recv_exact(), 64 KB streaming, SHA-256 helpers
├── server.py             # Multi-threaded TCP server (OrgServer)
├── shared_files/
│   └── .gitkeep          # Placeholder keeping shared_files/ tracked while ignoring contents
├── test_transfer.py      # Automated integration test suite for the TCP server and client
└── web_share.py          # Mobile-friendly HTTP server for iPhone Safari / LAN browsers
```

## Quick Start

> **Prerequisite:** Python 3.10+ (tested on Python 3.14; uses standard library modules only—no `pip install` required).

### Option A: Mobile Web UI (iPhone Safari over Windows Mobile Hotspot)

1. Enable **Mobile Hotspot** on your Windows PC and connect your iPhone to that hotspot Wi-Fi network.
2. Start the web server from the project folder:
   ```powershell
   python web_share.py --host 0.0.0.0 --port 9090
   ```
   Optional flags:
   - `--host` (default: `0.0.0.0`)
   - `--port` (default: `9090`)
3. Find your Windows PC's hotspot IPv4 address with `ipconfig` (look under the Mobile Hotspot adapter, typically `192.168.137.1`).
4. Open Safari on your iPhone and navigate to:
   ```text
   http://192.168.137.1:9090/
   ```
   From there you can upload photos/files from iOS Files, download shared files, and send or refresh text messages.

### Option B: Custom TCP CLI (`server.py` + `client.py`)

1. **Start the TCP server** on the host machine:
   ```powershell
   python server.py --host 0.0.0.0 --port 9090 --token org-secret-token --storage-dir shared_files --audit-log transfer_audit.log
   ```
   Server flags:
   - `--host` (default: `127.0.0.1`)
   - `--port` (default: `9090`)
   - `--token` (default: `org-secret-token`)
   - `--storage-dir` (default: `shared_files`)
   - `--audit-log` (default: `transfer_audit.log`)

2. **Connect from a client** (same machine or another machine on the LAN):
   ```powershell
   python client.py --host 127.0.0.1 --port 9090 --token org-secret-token --username alice --department engineering --download-dir downloads
   ```
   Client flags:
   - `--host` (default: `127.0.0.1`)
   - `--port` (default: `9090`)
   - `--token` (default: `org-secret-token`)
   - `--username` (prompted interactively if omitted)
   - `--department` (prompted interactively if omitted)
   - `--download-dir` (default: `downloads`)

3. **Interactive CLI commands**:
   - `send <message>` (or `msg <message>`) — Send a text message to the server
   - `upload <local_path>` — Upload a file with 64 KB chunk streaming and SHA-256 verification
   - `list` (or `ls`) — List files currently available in `shared_files/`
   - `download <filename> [dest_dir]` — Download a file and verify its SHA-256 checksum
   - `quit` (or `exit`) — Disconnect cleanly
   - `help` — Show available commands

### Opening TCP Port 9090 in Windows Defender Firewall

If another device on your LAN or hotspot cannot reach port `9090`, allow inbound TCP traffic on port `9090`:

**PowerShell (Run as Administrator):**
```powershell
New-NetFirewallRule -DisplayName "Org TCP Server 9090" -Direction Inbound -Protocol TCP -LocalPort 9090 -Action Allow -Profile Private,Public -Enabled True
```

**Windows Firewall GUI steps:**
1. Open **Windows Defender Firewall with Advanced Security** (`wf.msc`).
2. Select **Inbound Rules** in the left pane and click **New Rule...** in the right pane.
3. Choose **Port** -> **Next**, select **TCP**, enter **Specific local ports:** `9090` -> **Next**.
4. Select **Allow the connection** -> **Next**.
5. Check **Private** and **Public** (and **Domain** if applicable) -> **Next**.
6. Name the rule (e.g., `Org TCP Server 9090`) and click **Finish**.

## Running Tests

Run the automated integration test suite (starts `server.py` as a background subprocess on an ephemeral localhost port, verifies token rejection, valid authentication, text messages, 200 KB+ binary upload/list/download SHA-256 parity, path traversal sanitization, audit logging, and clean shutdown):

```powershell
python test_transfer.py
```

## Security Notice

- **No TLS / Encryption**: Both the custom TCP protocol (`server.py`/`client.py`) and the HTTP server (`web_share.py`) transmit data in plaintext over the network.
- **No Web Login**: `web_share.py` has **no authentication or login** and relies solely on network-level trust.
- Use this tool **only on trusted local networks or your own private mobile hotspot**—never expose port `9090` directly to the public internet.
