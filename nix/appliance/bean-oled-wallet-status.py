#!/usr/bin/env python3
"""SSD1306 OLED status summary for the bean-daedalus appliance.

Queries ``GET /api/bridge/oled-status`` from bean-wallet over the Unix
domain socket ``/run/bean-wallet/http.sock`` (zero listening TCP ports,
zero dependencies beyond the Python 3 standard library) and formats the
aggregate-only response as the 4-line SSD1306 summary::

    BEAN SYNCED E:524
    BLK 11245678  1.3G
    https://bean.local WEB:1
    49C 1.2GHz WAL:OK

Privacy contract (PLAN.md Section 5): the endpoint returns aggregate,
non-sensitive telemetry only — never wallet names, addresses, or balances.
This module enforces that on the display side too: it reads an allowlist
of aggregate keys, ignores every other key in the payload, sanitizes the
display host, and only ever surfaces alerts from a fixed allowlist.

Expected endpoint JSON (all fields optional; missing fields degrade to
placeholders rather than raising)::

    {
      "synced": bool, "syncPercent": number|null, "epoch": int|null,
      "blockHeight": int|null, "nodeRssHuman": str|null, "rssBytes": int|null,
      "host": str, "webSessions": int,
      "cpuTempC": number|null, "cpuFreqGHz": number|null,
      "walletOk": bool, "alert": "LOW DISK"|"TX PEND"|null
    }

Usage:
    bean-oled-wallet-status.py [--socket PATH] [--host HOST] [--timeout S]
    bean-oled-wallet-status.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import sys
import tempfile
import threading
import unittest

__all__ = [
    "DEFAULT_SOCKET",
    "DEFAULT_HOST",
    "OLED_STATUS_PATH",
    "OledStatusError",
    "fetch_oled_status",
    "format_oled_lines",
    "fallback_lines",
    "main",
]

DEFAULT_SOCKET = "/run/bean-wallet/http.sock"
DEFAULT_HOST = "bean.local"
OLED_STATUS_PATH = "/api/bridge/oled-status"

# Alerts the OLED may ever display; anything else in the payload is dropped.
_ALLOWED_ALERTS = {"LOW DISK", "TX PEND"}

_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class OledStatusError(RuntimeError):
    """Raised when the oled-status endpoint cannot be read or parsed."""


def _get(status: dict, *keys: str):
    """Return the first present key's value (accepts camelCase/snake_case)."""
    for key in keys:
        if key in status and status[key] is not None:
            return status[key]
    return None


def _as_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _sanitize_host(value, fallback: str) -> str:
    """Strip scheme/path and reject anything that is not a bare hostname."""
    if not isinstance(value, str):
        return fallback
    host = value.strip()
    for scheme in ("https://", "http://"):
        if host.startswith(scheme):
            host = host[len(scheme):]
            break
    host = host.split("/")[0].split(":")[0].strip()
    return host if _HOST_RE.match(host) else fallback


def _format_rss(status: dict) -> str:
    human = _get(status, "nodeRssHuman", "node_rss_human", "rssHuman")
    if isinstance(human, str) and human.strip():
        return human.strip().split()[0]
    rss_bytes = _as_int(_get(status, "rssBytes", "rss_bytes", "nodeRssBytes"))
    if rss_bytes is None:
        return "-"
    if rss_bytes >= 1024**3:
        return f"{rss_bytes / 1024**3:.1f}G"
    if rss_bytes >= 1024**2:
        return f"{int(round(rss_bytes / 1024**2))}M"
    return f"{rss_bytes}B"


def format_oled_lines(status: dict, default_host: str = DEFAULT_HOST) -> list[str]:
    """Format an aggregate oled-status payload as exactly 4 OLED lines.

    Only allowlisted aggregate keys are read; wallet names, addresses,
    balances, or any other payload keys can never reach the display.
    """
    if not isinstance(status, dict):
        raise OledStatusError("oled-status payload is not a JSON object")

    epoch = _as_int(_get(status, "epoch"))
    epoch_part = f"E:{epoch}" if epoch is not None else "E:-"
    if status.get("synced") is True:
        line1 = f"BEAN SYNCED {epoch_part}"
    else:
        percent = _as_float(_get(status, "syncPercent", "sync_percent", "percent"))
        line1 = f"BEAN {percent:.1f}% {epoch_part}" if percent is not None else f"BEAN SYNC {epoch_part}"

    height = _as_int(_get(status, "blockHeight", "block_height", "height"))
    height_part = str(height) if height is not None else "-"
    line2 = f"BLK {height_part}  {_format_rss(status)}"

    host = _sanitize_host(_get(status, "host", "hostname"), default_host)
    sessions = _as_int(_get(status, "webSessions", "web_sessions", "sessions"))
    line3 = f"https://{host} WEB:{sessions if sessions is not None else 0}"

    temp = _as_float(_get(status, "cpuTempC", "cpu_temp_c", "tempC"))
    freq = _as_float(_get(status, "cpuFreqGHz", "cpu_freq_ghz", "freqGHz"))
    temp_part = f"{int(round(temp))}C" if temp is not None else "--C"
    freq_part = f"{freq:.1f}GHz" if freq is not None else "-.-GHz"
    alert = status.get("alert")
    if isinstance(alert, str) and alert.strip().upper() in _ALLOWED_ALERTS:
        tail = alert.strip().upper()
    else:
        tail = "WAL:OK" if status.get("walletOk", status.get("wallet_ok", True)) else "WAL:DOWN"
    line4 = f"{temp_part} {freq_part} {tail}"

    return [line1, line2, line3, line4]


def fallback_lines(default_host: str = DEFAULT_HOST) -> list[str]:
    """Static 4-line display used when the endpoint cannot be reached."""
    return [
        "BEAN ERR",
        "BLK -  -",
        f"https://{_sanitize_host(default_host, DEFAULT_HOST)} WEB:0",
        "--C -.-GHz WAL:DOWN",
    ]


def fetch_oled_status(
    socket_path: str = DEFAULT_SOCKET,
    host: str = DEFAULT_HOST,
    timeout: float = 5.0,
) -> dict:
    """GET /api/bridge/oled-status over a Unix domain socket.

    Sends an HTTP/1.1 request with ``Connection: close`` (so the response
    body runs to EOF) and parses the JSON body. Raises OledStatusError on
    any transport, HTTP, or parse failure.
    """
    request = (
        f"GET {OLED_STATUS_PATH} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(socket_path)
            sock.sendall(request)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
    except OSError as exc:
        raise OledStatusError(f"cannot reach {socket_path}: {exc}") from exc

    raw = b"".join(chunks)
    header_end = raw.find(b"\r\n\r\n")
    if header_end < 0:
        raise OledStatusError("malformed HTTP response (no header terminator)")
    status_line = raw[:header_end].split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
    parts = status_line.split()
    if len(parts) < 2 or parts[1] != "200":
        raise OledStatusError(f"oled-status returned HTTP {parts[1] if len(parts) > 1 else '?'}")

    body = raw[header_end + 4:]
    # De-chunk if the server used chunked transfer coding despite our request.
    if b"transfer-encoding: chunked" in raw[:header_end].lower():
        decoded = bytearray()
        rest = body
        while True:
            nl = rest.find(b"\r\n")
            if nl < 0:
                break
            try:
                size = int(rest[:nl].split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            decoded += rest[nl + 2:nl + 2 + size]
            rest = rest[nl + 2 + size + 2:]
        body = bytes(decoded)

    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise OledStatusError(f"invalid JSON from oled-status: {exc}") from exc
    if not isinstance(payload, dict):
        raise OledStatusError("oled-status payload is not a JSON object")
    return payload


def _serve_once(socket_path: str, body: bytes, status: str = "200 OK") -> threading.Thread:
    """Test helper: serve one canned HTTP response on a Unix socket."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    server.listen(1)

    def run() -> None:
        with server:
            conn, _ = server.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(
                    f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


class FormatOledLinesTest(unittest.TestCase):
    def test_canonical_synced_payload_matches_spec_example(self) -> None:
        lines = format_oled_lines({
            "synced": True, "epoch": 524, "blockHeight": 11245678,
            "nodeRssHuman": "1.3G", "host": "bean.local", "webSessions": 1,
            "cpuTempC": 49, "cpuFreqGHz": 1.2, "walletOk": True,
        })
        self.assertEqual(lines, [
            "BEAN SYNCED E:524",
            "BLK 11245678  1.3G",
            "https://bean.local WEB:1",
            "49C 1.2GHz WAL:OK",
        ])

    def test_syncing_payload_shows_percent(self) -> None:
        lines = format_oled_lines({"synced": False, "syncPercent": 98.4, "epoch": 524})
        self.assertEqual(lines[0], "BEAN 98.4% E:524")

    def test_missing_fields_degrade_to_placeholders(self) -> None:
        lines = format_oled_lines({"walletOk": False})
        self.assertEqual(lines, [
            "BEAN SYNC E:-",
            "BLK -  -",
            "https://bean.local WEB:0",
            "--C -.-GHz WAL:DOWN",
        ])

    def test_sensitive_keys_never_reach_display(self) -> None:
        lines = format_oled_lines({
            "synced": True, "epoch": 524,
            "walletName": "Alice Main", "address": "addr1q9secret",
            "balance": "999999", "mnemonic": "abandon abandon",
            "host": "https://bean.local/some/path",
        })
        rendered = "\n".join(lines)
        for secret in ("Alice Main", "addr1q9secret", "999999", "abandon"):
            self.assertNotIn(secret, rendered)
        self.assertEqual(lines[2], "https://bean.local WEB:0")

    def test_alert_allowlist(self) -> None:
        lines = format_oled_lines({"cpuTempC": 49, "cpuFreqGHz": 1.2, "alert": "LOW DISK"})
        self.assertEqual(lines[3], "49C 1.2GHz LOW DISK")
        lines = format_oled_lines({
            "cpuTempC": 49, "cpuFreqGHz": 1.2, "walletOk": True,
            "alert": "addr1q9secret RUN ME",
        })
        self.assertEqual(lines[3], "49C 1.2GHz WAL:OK")

    def test_non_dict_payload_raises(self) -> None:
        with self.assertRaises(OledStatusError):
            format_oled_lines(["not", "a", "dict"])  # type: ignore[arg-type]


class FetchOledStatusTest(unittest.TestCase):
    def test_unix_socket_roundtrip(self) -> None:
        payload = {"synced": True, "epoch": 524, "webSessions": 2}
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/http.sock"
            thread = _serve_once(path, json.dumps(payload).encode())
            self.assertEqual(fetch_oled_status(path, timeout=5.0), payload)
            thread.join(timeout=5.0)

    def test_http_error_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/http.sock"
            thread = _serve_once(path, b"{}", status="500 Internal Server Error")
            with self.assertRaises(OledStatusError):
                fetch_oled_status(path, timeout=5.0)
            thread.join(timeout=5.0)

    def test_missing_socket_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OledStatusError):
                fetch_oled_status(f"{tmp}/nope.sock", timeout=1.0)


def _run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--socket", default=DEFAULT_SOCKET,
                        help=f"bean-wallet Unix socket (default: {DEFAULT_SOCKET})")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"Host header / display host (default: {DEFAULT_HOST})")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="socket timeout in seconds (default: 5.0)")
    parser.add_argument("--self-test", action="store_true",
                        help="run the embedded unit tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    try:
        lines = format_oled_lines(
            fetch_oled_status(args.socket, host=args.host, timeout=args.timeout),
            default_host=args.host,
        )
    except OledStatusError as exc:
        print(f"bean-oled-wallet-status: {exc}", file=sys.stderr)
        lines = fallback_lines(args.host)
        print("\n".join(lines))
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
