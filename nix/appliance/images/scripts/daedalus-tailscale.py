#!/usr/bin/env python3
"""Zero-SSH Tailscale onboarding for the bean-daedalus appliance.

Two onboarding paths, one helper (standard library only):

Path A -- boot-partition drop-file (pre-boot, physical access):
  ``--bootstrap-dropfile /boot/firmware/daedalus-tailscale.env``
  Strictly validates the ``KEY=VALUE`` file (<= 2048 bytes, allowed
  keys only: TS_AUTHKEY, TS_HOSTNAME, TS_TAGS, TS_LOGIN_SERVER),
  runs ``tailscale up --authkey=<key> --hostname=<host> --ssh=false``
  via an argv list (never a shell), immediately shreds the drop file
  after a successful ``tailscale up``, provisions the Let's Encrypt
  certificate with ``tailscale cert``, and writes the public,
  secret-free status JSON. On invalid format the file is left
  untouched with a clear non-secret warning (the operator can fix it
  and reboot); on ``tailscale up`` failure it is also left untouched
  so a later boot can retry.

Path B -- interactive browser pairing (Daemon API drives this):
  ``--start-login``       begin the OAuth login flow, capture the
                          ``https://login.tailscale.com/a/...``
                          approval URL into the status JSON.
  ``--connect-authkey``  read the authkey strictly from stdin (never
                          CLI argv, so ``ps`` cannot see it), pass it
                          to the tailscale child via the TS_AUTHKEY
                          environment variable (never child argv),
                          then provision the certificate.
  ``--status``           refresh status JSON from live daemon state.
  ``--disconnect``       ``tailscale logout`` + status JSON.
  ``--renew-cert``       re-provision the certificate (weekly timer).

The authkey is never printed, logged, or written to the status file.
Status JSON shape (public, zero secrets):
  { connected, hostname, fqdn, tailscaleIp, certReady, authUrl,
    updatedAt }
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
from datetime import datetime, timezone

__all__ = [
    "MAX_FILE_BYTES", "DEFAULT_HOSTNAME", "DEFAULT_STATUS_FILE",
    "DEFAULT_CERT_FILE", "DEFAULT_KEY_FILE", "ALLOWED_KEYS",
    "AUTHKEY_RE", "HOSTNAME_RE", "TAG_RE", "AUTH_URL_RE",
    "TailscaleOnboardingError",
    "validate_authkey", "validate_hostname", "validate_tags",
    "validate_login_server", "parse_dropfile_bytes", "parse_dropfile_file",
    "extract_auth_url", "build_up_args", "parse_tailscale_status_json",
    "get_live_status", "provision_cert", "write_status", "read_status",
    "connect_with_authkey", "start_login", "disconnect", "renew_cert",
    "refresh_status",
    "bootstrap_dropfile", "main",
]

MAX_FILE_BYTES = 2048
DEFAULT_HOSTNAME = "daedalus-bean"
DEFAULT_STATUS_FILE = "/run/daedalus-tailscale/status.json"
DEFAULT_CERT_FILE = "/var/lib/caddy/tailscale.crt"
DEFAULT_KEY_FILE = "/var/lib/caddy/tailscale.key"
ALLOWED_KEYS = ("TS_AUTHKEY", "TS_HOSTNAME", "TS_TAGS", "TS_LOGIN_SERVER")

AUTHKEY_RE = re.compile(r"^tskey-auth-[A-Za-z0-9_-]{16,256}$")
HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?$")
TAG_RE = re.compile(r"^tag:[a-z0-9-]+$")
AUTH_URL_RE = re.compile(
    r"https://login\.tailscale\.com/a/[A-Za-z0-9][A-Za-z0-9/_-]*")
_FALLBACK_AUTH_URL_RE = re.compile(
    r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9/_-]*[Aa][A-Za-z0-9/_-]*")

# Anything that could break out of a value into a shell / other tool.
_FORBIDDEN_CHARS = set(";|&$`\"'()<>\\{}[]!#~*? \t\r\n")


class TailscaleOnboardingError(ValueError):
    """Raised when onboarding input fails strict validation.

    Messages are deliberately generic: they never echo the offending
    value, so an authkey can never leak into logs via an exception.
    """


def _reject_forbidden(value: str, what: str) -> None:
    if any(c in _FORBIDDEN_CHARS for c in value):
        raise TailscaleOnboardingError(f"{what} contains forbidden characters")


def validate_authkey(value: str) -> str:
    if not isinstance(value, str) or not AUTHKEY_RE.match(value):
        raise TailscaleOnboardingError("invalid TS_AUTHKEY format")
    return value


def validate_hostname(value: str) -> str:
    if not isinstance(value, str) or not HOSTNAME_RE.match(value):
        raise TailscaleOnboardingError("invalid TS_HOSTNAME format")
    return value


def validate_tags(value: str) -> list[str]:
    """Validate a comma-separated TS_TAGS value; return the tag list."""
    if value is None or value == "":
        return []
    _reject_forbidden(value, "TS_TAGS")
    tags = value.split(",")
    if any(not TAG_RE.match(t) for t in tags):
        raise TailscaleOnboardingError("invalid TS_TAGS format")
    return tags


def validate_login_server(value: str) -> str:
    """Validate an optional https:// login server (Headscale)."""
    if not isinstance(value, str) or not value:
        raise TailscaleOnboardingError("invalid TS_LOGIN_SERVER format")
    _reject_forbidden(value, "TS_LOGIN_SERVER")
    try:
        parsed = urllib.parse.urlparse(value)
    except ValueError as exc:
        raise TailscaleOnboardingError("invalid TS_LOGIN_SERVER format") from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise TailscaleOnboardingError("TS_LOGIN_SERVER must be an https:// URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise TailscaleOnboardingError("invalid TS_LOGIN_SERVER format")
    # Hostname must look like a DNS name (no underscores / shell syntax).
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$", parsed.hostname) \
            and not re.match(r"^[A-Za-z0-9]$", parsed.hostname):
        raise TailscaleOnboardingError("invalid TS_LOGIN_SERVER host")
    if ".." in parsed.hostname or parsed.hostname.startswith("-"):
        raise TailscaleOnboardingError("invalid TS_LOGIN_SERVER host")
    return value.rstrip("/")


def parse_dropfile_bytes(data: bytes) -> dict:
    """Parse + strictly validate drop-file bytes; return normalized dict."""
    if len(data) == 0:
        raise TailscaleOnboardingError("drop-file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise TailscaleOnboardingError(
            f"drop-file too large: {len(data)} > {MAX_FILE_BYTES} bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise TailscaleOnboardingError("drop-file is not ASCII") from exc
    for ch in text:
        if ord(ch) < 0x20 and ch not in ("\n", "\t", "\r"):
            raise TailscaleOnboardingError("control characters are not allowed")

    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "" or line.startswith("#"):
            continue
        if "=" not in line:
            raise TailscaleOnboardingError("drop-file line is not KEY=VALUE")
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key not in ALLOWED_KEYS:
            raise TailscaleOnboardingError("drop-file contains an unknown key")
        if key in values:
            raise TailscaleOnboardingError("drop-file contains a duplicate key")
        if value == "" and key != "TS_TAGS":
            raise TailscaleOnboardingError("drop-file value must not be empty")
        _reject_forbidden(value, key)
        values[key] = value

    if "TS_AUTHKEY" not in values:
        raise TailscaleOnboardingError("drop-file is missing TS_AUTHKEY")
    config: dict = {"authkey": validate_authkey(values["TS_AUTHKEY"])}
    config["hostname"] = (
        validate_hostname(values["TS_HOSTNAME"])
        if "TS_HOSTNAME" in values else DEFAULT_HOSTNAME)
    config["tags"] = validate_tags(values.get("TS_TAGS", ""))
    config["login_server"] = (
        validate_login_server(values["TS_LOGIN_SERVER"])
        if "TS_LOGIN_SERVER" in values else None)
    return config


def parse_dropfile_file(path: str) -> dict:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError as exc:
        raise TailscaleOnboardingError(f"no drop-file at {path}") from exc
    except OSError as exc:
        raise TailscaleOnboardingError(f"cannot read drop-file {path}") from exc
    return parse_dropfile_bytes(data)


def _shred(path: str) -> None:
    size = os.path.getsize(path)
    with open(path, "r+b") as fh:
        fh.write(b"\x00" * size)
        fh.flush()
        os.fsync(fh.fileno())
    os.unlink(path)


def extract_auth_url(text: str | None) -> str | None:
    """Extract the Tailscale OAuth approval URL from CLI output."""
    if not text:
        return None
    match = AUTH_URL_RE.search(text)
    if match:
        return match.group(0)
    match = _FALLBACK_AUTH_URL_RE.search(text)
    return match.group(0) if match else None


def build_up_args(config: dict, tailscale_bin: str = "tailscale",
                  authkey: str | None = None) -> list[str]:
    """Build the ``tailscale up`` argv (never a shell string).

    ``authkey`` is only included when explicitly given (drop-file
    path, per spec). The stdin path omits it from argv entirely and
    passes it via the TS_AUTHKEY environment variable instead.
    """
    args = [tailscale_bin, "up",
            f"--hostname={config.get('hostname', DEFAULT_HOSTNAME)}",
            "--ssh=false"]
    if config.get("login_server"):
        args.append(f"--login-server={config['login_server']}")
    if config.get("tags"):
        args.append(f"--advertise-tags={','.join(config['tags'])}")
    if authkey is not None:
        validate_authkey(authkey)
        args.append(f"--authkey={authkey}")
    return args


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cert_ready(cert_file: str, key_file: str) -> bool:
    try:
        return (os.path.isfile(cert_file) and os.path.getsize(cert_file) > 0
                and os.path.isfile(key_file) and os.path.getsize(key_file) > 0)
    except OSError:
        return False


def _empty_status(auth_url: str | None = None) -> dict:
    return {
        "connected": False, "hostname": None, "fqdn": None,
        "tailscaleIp": None, "certReady": False,
        "authUrl": auth_url, "updatedAt": _now_iso(),
    }


def parse_tailscale_status_json(text: str | None, cert_file: str = DEFAULT_CERT_FILE,
                                key_file: str = DEFAULT_KEY_FILE,
                                hostname_fallback: str | None = None) -> dict:
    """Map ``tailscale status --json`` output to the public status shape."""
    status = _empty_status()
    if hostname_fallback:
        status["hostname"] = hostname_fallback
    if not text:
        return status
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return status
    if not isinstance(data, dict):
        return status
    auth_url = data.get("AuthURL") or None
    self_node = data.get("Self")
    if not isinstance(self_node, dict):
        self_node = {}
    if isinstance(self_node.get("AuthURL"), str):
        auth_url = self_node["AuthURL"]
    if data.get("BackendState") != "Running" or not self_node:
        status["authUrl"] = auth_url
        return status
    ips = self_node.get("TailscaleIPs") or []
    dns_name = self_node.get("DNSName") or ""
    status.update({
        "connected": True,
        "hostname": self_node.get("HostName") or hostname_fallback,
        "fqdn": dns_name.rstrip(".") or None,
        "tailscaleIp": ips[0] if ips else None,
        "certReady": _cert_ready(cert_file, key_file),
        "authUrl": auth_url,
    })
    return status


def write_status(status: dict, path: str = DEFAULT_STATUS_FILE) -> dict:
    """Atomically write the public (secret-free) status JSON."""
    clean = {
        "connected": bool(status.get("connected")),
        "hostname": status.get("hostname"),
        "fqdn": status.get("fqdn"),
        "tailscaleIp": status.get("tailscaleIp"),
        "certReady": bool(status.get("certReady")),
        "authUrl": status.get("authUrl"),
        "updatedAt": status.get("updatedAt") or _now_iso(),
    }
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii") as fh:
        fh.write(json.dumps(clean, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)
    return clean


def read_status(path: str = DEFAULT_STATUS_FILE) -> dict | None:
    try:
        with open(path, encoding="ascii") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _run(runner, args: list[str], **kwargs):
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    kwargs.setdefault("check", False)
    return runner(args, **kwargs)


def get_live_status(runner=None, tailscale_bin: str = "tailscale",
                    cert_file: str = DEFAULT_CERT_FILE,
                    key_file: str = DEFAULT_KEY_FILE,
                    hostname_fallback: str | None = None) -> dict:
    runner = runner or subprocess.run
    try:
        result = _run(runner, [tailscale_bin, "status", "--json"])
    except OSError:
        return parse_tailscale_status_json(None, cert_file, key_file,
                                           hostname_fallback)
    if getattr(result, "returncode", 1) != 0:
        return parse_tailscale_status_json(None, cert_file, key_file,
                                           hostname_fallback)
    return parse_tailscale_status_json(getattr(result, "stdout", None),
                                       cert_file, key_file, hostname_fallback)


def provision_cert(fqdn: str | None, runner=None, tailscale_bin: str = "tailscale",
                   cert_file: str = DEFAULT_CERT_FILE,
                   key_file: str = DEFAULT_KEY_FILE) -> bool:
    """Run ``tailscale cert`` for fqdn; True iff cert+key now exist."""
    if not fqdn:
        return False
    runner = runner or subprocess.run
    directory = os.path.dirname(cert_file)
    if directory:
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError:
            pass
    try:
        result = _run(runner, [tailscale_bin, "cert",
                               "--cert-file", cert_file,
                               "--key-file", key_file, fqdn.rstrip(".")])
    except OSError:
        return _cert_ready(cert_file, key_file)
    if getattr(result, "returncode", 1) != 0:
        print("daedalus-tailscale: tailscale cert failed", file=sys.stderr)
        return _cert_ready(cert_file, key_file)
    return _cert_ready(cert_file, key_file)


def _finish_connected(config: dict, runner, tailscale_bin: str,
                      cert_file: str, key_file: str,
                      status_file: str) -> dict:
    """After a successful ``up``: read live state, provision cert, write."""
    status = get_live_status(runner, tailscale_bin, cert_file, key_file,
                             hostname_fallback=config.get("hostname"))
    if status.get("connected") and status.get("fqdn"):
        status["certReady"] = provision_cert(
            status["fqdn"], runner, tailscale_bin, cert_file, key_file)
    elif status.get("connected"):
        status["certReady"] = _cert_ready(cert_file, key_file)
    status["authUrl"] = None
    return write_status(status, status_file)


def bootstrap_dropfile(dropfile_path: str, runner=None, tailscale_bin: str = "tailscale",
                       cert_file: str = DEFAULT_CERT_FILE,
                       key_file: str = DEFAULT_KEY_FILE,
                       status_file: str = DEFAULT_STATUS_FILE) -> int:
    """Path A: validate drop-file, connect, shred it, cert + status."""
    runner = runner or subprocess.run
    if not os.path.exists(dropfile_path):
        print(f"daedalus-tailscale: no drop-file at {dropfile_path}; "
              "Tailscale stays unconfigured", file=sys.stderr)
        return 2
    try:
        config = parse_dropfile_file(dropfile_path)
    except TailscaleOnboardingError as exc:
        print(f"daedalus-tailscale: REJECTED {dropfile_path}: {exc}; "
              "file left untouched", file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    authkey = config.pop("authkey")
    args = build_up_args(config, tailscale_bin, authkey=authkey)
    try:
        result = _run(runner, args)
    except OSError:
        print("daedalus-tailscale: tailscale up could not be started; "
              "drop-file left untouched", file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    if getattr(result, "returncode", 1) != 0:
        print("daedalus-tailscale: tailscale up failed; "
              "drop-file left untouched for retry", file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    # Consumed successfully: shred immediately, before cert/status work.
    _shred(dropfile_path)
    _finish_connected(config, runner, tailscale_bin, cert_file, key_file,
                      status_file)
    print("daedalus-tailscale: drop-file consumed and shredded; "
          "Tailscale onboarding complete")
    return 0


def _normalize_config(hostname: str | None = None, tags: str | list[str] | None = None,
                      login_server: str | None = None) -> dict:
    config: dict = {"hostname": validate_hostname(hostname or DEFAULT_HOSTNAME)}
    if tags is None:
        config["tags"] = []
    elif isinstance(tags, str):
        config["tags"] = validate_tags(tags)
    else:
        joined = ",".join(tags)
        config["tags"] = validate_tags(joined) if joined else []
    config["login_server"] = (
        validate_login_server(login_server) if login_server else None)
    return config


def connect_with_authkey(authkey: str, config: dict | None = None, runner=None,
                         tailscale_bin: str = "tailscale",
                         cert_file: str = DEFAULT_CERT_FILE,
                         key_file: str = DEFAULT_KEY_FILE,
                         status_file: str = DEFAULT_STATUS_FILE) -> int:
    """Path B (authkey): key comes from stdin, reaches the child via env.

    The key is never placed in this process's argv (there is no such
    flag) and never in the ``tailscale up`` argv either; it is passed
    through the TS_AUTHKEY environment variable, which ``tailscale
    up`` honors when no --authkey flag is given.
    """
    runner = runner or subprocess.run
    config = config or {"hostname": DEFAULT_HOSTNAME, "tags": [],
                        "login_server": None}
    try:
        validate_authkey(authkey)
        config = _normalize_config(config.get("hostname"), config.get("tags"),
                                   config.get("login_server"))
    except TailscaleOnboardingError as exc:
        print(f"daedalus-tailscale: REJECTED authkey input: {exc}",
              file=sys.stderr)
        return 1
    args = build_up_args(config, tailscale_bin, authkey=None)
    env = dict(os.environ)
    env["TS_AUTHKEY"] = authkey
    try:
        result = _run(runner, args, env=env)
    except OSError:
        print("daedalus-tailscale: tailscale up could not be started",
              file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    if getattr(result, "returncode", 1) != 0:
        print("daedalus-tailscale: tailscale up failed", file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    _finish_connected(config, runner, tailscale_bin, cert_file, key_file,
                      status_file)
    print("daedalus-tailscale: connected via authkey")
    return 0


def start_login(config: dict | None = None, runner=None,
                tailscale_bin: str = "tailscale",
                cert_file: str = DEFAULT_CERT_FILE,
                key_file: str = DEFAULT_KEY_FILE,
                status_file: str = DEFAULT_STATUS_FILE,
                timeout_s: float = 15) -> int:
    """Path B (login): start OAuth flow, capture approval URL to status.

    ``tailscale up`` without an authkey prints the approval URL and
    then blocks waiting for it. Run it bounded by ``timeout_s``: the
    daemon keeps the login attempt alive after the CLI exits, so the
    captured URL stays valid for browser/OLED display + QR encoding.
    """
    runner = runner or subprocess.run
    config = config or {"hostname": DEFAULT_HOSTNAME, "tags": [],
                        "login_server": None}
    try:
        config = _normalize_config(config.get("hostname"), config.get("tags"),
                                   config.get("login_server"))
    except TailscaleOnboardingError as exc:
        print(f"daedalus-tailscale: REJECTED login config: {exc}",
              file=sys.stderr)
        return 1
    args = build_up_args(config, tailscale_bin, authkey=None)
    output = ""
    try:
        result = _run(runner, args, timeout=timeout_s)
        output = (getattr(result, "stdout", "") or "") + \
            (getattr(result, "stderr", "") or "")
        if getattr(result, "returncode", 1) == 0 \
                and not extract_auth_url(output):
            # Already logged in (no URL needed): publish live status.
            status = _finish_connected(config, runner, tailscale_bin,
                                       cert_file, key_file, status_file)
            if status.get("connected"):
                print("daedalus-tailscale: already connected")
                return 0
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        output = out + err
    except OSError:
        print("daedalus-tailscale: tailscale up could not be started",
              file=sys.stderr)
        write_status(_empty_status(), status_file)
        return 1
    auth_url = extract_auth_url(output)
    status = _empty_status(auth_url=auth_url)
    status["hostname"] = config.get("hostname", DEFAULT_HOSTNAME)
    write_status(status, status_file)
    if auth_url:
        print("daedalus-tailscale: login started; approval URL written "
              "to status file")
        return 0
    print("daedalus-tailscale: login started but no approval URL was "
          "captured", file=sys.stderr)
    return 1


def disconnect(runner=None, tailscale_bin: str = "tailscale",
               cert_file: str = DEFAULT_CERT_FILE,
               key_file: str = DEFAULT_KEY_FILE,
               status_file: str = DEFAULT_STATUS_FILE) -> int:
    runner = runner or subprocess.run
    try:
        result = _run(runner, [tailscale_bin, "logout"])
    except OSError:
        print("daedalus-tailscale: tailscale logout could not be started",
              file=sys.stderr)
        return 1
    ok = getattr(result, "returncode", 1) == 0
    status = get_live_status(runner, tailscale_bin, cert_file, key_file)
    if ok:
        status["connected"] = False
        status["authUrl"] = None
    write_status(status, status_file)
    if not ok:
        print("daedalus-tailscale: tailscale logout failed", file=sys.stderr)
        return 1
    print("daedalus-tailscale: disconnected")
    return 0


def renew_cert(runner=None, tailscale_bin: str = "tailscale",
               cert_file: str = DEFAULT_CERT_FILE,
               key_file: str = DEFAULT_KEY_FILE,
               status_file: str = DEFAULT_STATUS_FILE) -> int:
    runner = runner or subprocess.run
    status = get_live_status(runner, tailscale_bin, cert_file, key_file)
    if status.get("connected") and status.get("fqdn"):
        status["certReady"] = provision_cert(
            status["fqdn"], runner, tailscale_bin, cert_file, key_file)
        write_status(status, status_file)
        return 0 if status["certReady"] else 1
    write_status(status, status_file)
    print("daedalus-tailscale: not connected; no certificate to renew",
          file=sys.stderr)
    return 1


def refresh_status(runner=None, tailscale_bin: str = "tailscale",
                   cert_file: str = DEFAULT_CERT_FILE,
                   key_file: str = DEFAULT_KEY_FILE,
                   status_file: str = DEFAULT_STATUS_FILE) -> int:
    runner = runner or subprocess.run
    status = get_live_status(runner, tailscale_bin, cert_file, key_file)
    # Preserve a pending login URL across polls until approval lands.
    if not status.get("connected") and not status.get("authUrl"):
        existing = read_status(status_file)
        if existing and existing.get("authUrl"):
            status["authUrl"] = existing["authUrl"]
            if not status.get("hostname"):
                status["hostname"] = existing.get("hostname")
    write_status(status, status_file)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--bootstrap-dropfile", metavar="PATH",
                       help="consume + shred a KEY=VALUE drop-file, then connect")
    modes.add_argument("--start-login", action="store_true",
                       help="start browser-pairing login; capture approval URL")
    modes.add_argument("--connect-authkey", action="store_true",
                       help="connect using an authkey read strictly from stdin")
    modes.add_argument("--status", action="store_true",
                       help="refresh status JSON from live daemon state")
    modes.add_argument("--disconnect", action="store_true",
                       help="tailscale logout + status JSON")
    modes.add_argument("--renew-cert", action="store_true",
                       help="re-provision the tailscale cert (weekly timer)")
    parser.add_argument("--hostname", default=DEFAULT_HOSTNAME,
                        help="node hostname (default: %(default)s)")
    parser.add_argument("--tags", default=None,
                        help="comma-separated tag:... list (non-secret)")
    parser.add_argument("--login-server", default=None,
                        help="optional https:// Headscale login server")
    parser.add_argument("--status-file", default=DEFAULT_STATUS_FILE)
    parser.add_argument("--cert-file", default=DEFAULT_CERT_FILE)
    parser.add_argument("--key-file", default=DEFAULT_KEY_FILE)
    parser.add_argument("--tailscale-bin", default="tailscale")
    parser.add_argument("--login-timeout", type=float, default=15,
                        help="seconds to wait for the login approval URL")
    args = parser.parse_args(argv)

    common = dict(tailscale_bin=args.tailscale_bin, cert_file=args.cert_file,
                  key_file=args.key_file, status_file=args.status_file)
    try:
        if args.bootstrap_dropfile:
            return bootstrap_dropfile(args.bootstrap_dropfile, **common)
        if args.status:
            return refresh_status(**common)
        if args.disconnect:
            return disconnect(**common)
        if args.renew_cert:
            return renew_cert(**common)
        config = _normalize_config(args.hostname, args.tags, args.login_server)
    except TailscaleOnboardingError as exc:
        print(f"daedalus-tailscale: REJECTED: {exc}", file=sys.stderr)
        return 1
    if args.start_login:
        return start_login(config, timeout_s=args.login_timeout, **common)
    if args.connect_authkey:
        # Strictly stdin: never argv, so `ps` on this process is clean.
        authkey = sys.stdin.read().strip()
        return connect_with_authkey(authkey, config, **common)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
