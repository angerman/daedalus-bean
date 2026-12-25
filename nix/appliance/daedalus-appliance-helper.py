#!/usr/bin/env python3
"""Root Unix-socket appliance helper + unprivileged client wrappers.

bean-wallet.service runs with NoNewPrivileges=true and (in sovereign
mode) PrivateNetwork=true, so it can never gain privileges itself and
must never run the privileged tailscale/OTA python helpers directly.
Instead bean-wallet execs a pinned *client* wrapper
(``daedalus-tailscale`` / ``daedalus-ota`` in the system profile); the
client forwards one allowlisted request as a single JSON line over
/run/daedalus-appliance/helper.sock (AF_UNIX only, mode 0660
root:bean-wallet, peer-uid checked) to this root daemon, which execs
the pinned direct helpers with Nix-baked arguments only:

  tailscale.start-login | tailscale.connect-authkey (stdin only)
  tailscale.disconnect  | tailscale.status
  ota.apply (daemon adds --apply --confirm; client args are dropped
             except the flag itself, so no manifest/pubkey/version can
             be smuggled in) | ota.status (reads the status file)

Zero shell, zero argv-carried secrets: the authkey travels socket ->
daemon memory -> child stdin, never argv, logs, or status files.
Requests carrying unexpected keys are rejected fail-closed.
"""

from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import re
import socket
import struct
import subprocess
import sys
import urllib.parse

__all__ = [
    "HelperError", "ClientUsageError", "MAX_LINE_BYTES", "MAX_OUTPUT_BYTES",
    "TAILSCALE_ACTIONS", "plan_request", "client_request",
    "parse_peercred", "handle_request", "serve", "client_main", "main",
]

MAX_LINE_BYTES = 65536
MAX_OUTPUT_BYTES = 65536
EXEC_TIMEOUT_SECONDS = 180

TAILSCALE_ACTIONS = {
    "tailscale.start-login": "--start-login",
    "tailscale.connect-authkey": "--connect-authkey",
    "tailscale.disconnect": "--disconnect",
    "tailscale.status": "--status",
}

HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?$")
TAG_RE = re.compile(r"^tag:[a-z0-9-]+$")
FORBIDDEN_RE = re.compile(r"""[;|&$`"'()<>\\{}\[\]!#~*?\s]""")


def _validate_hostname(value) -> str:
    if not isinstance(value, str) or not HOSTNAME_RE.match(value):
        raise HelperError("invalid hostname format")
    return value


def _validate_tags(value) -> str:
    if not isinstance(value, str) or not value or FORBIDDEN_RE.search(value):
        raise HelperError("invalid tags format")
    for tag in value.split(","):
        if not TAG_RE.match(tag):
            raise HelperError("invalid tags format")
    return value


def _validate_login_server(value) -> str:
    if not isinstance(value, str) or not value or FORBIDDEN_RE.search(value):
        raise HelperError("invalid login server format")
    parsed = urllib.parse.urlparse(value)
    host = parsed.hostname or ""
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or ".." in host
        or host.startswith("-")
        or not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$", host)
    ):
        raise HelperError("invalid login server format")
    return value


class HelperError(ValueError):
    """Generic, secret-free rejection (never echoes request values)."""


class ClientUsageError(ValueError):
    """Client wrapper called with an unsupported argument shape."""


def _check_keys(req: dict, allowed: set) -> None:
    if not isinstance(req, dict) or set(req) - allowed:
        raise HelperError("request carries unexpected fields")


def plan_request(req: dict, cfg: dict) -> dict:
    """Map a validated request to a pinned argv execution (pure)."""
    if not isinstance(req, dict):
        raise HelperError("request must be a JSON object")
    action = req.get("action")
    if action in TAILSCALE_ACTIONS:
        if action == "tailscale.connect-authkey":
            allowed = {"action", "authkey", "hostname", "tags", "loginServer"}
        elif action == "tailscale.start-login":
            allowed = {"action", "hostname", "tags", "loginServer"}
        else:
            allowed = {"action"}
        _check_keys(req, allowed)
        binary = cfg.get("tailscale_bin") or ""
        if not binary:
            raise HelperError("tailscale helper is not configured")
        argv = [binary, TAILSCALE_ACTIONS[action]]
        if req.get("hostname") is not None:
            argv.extend(["--hostname", _validate_hostname(req["hostname"])])
        if req.get("tags") is not None:
            argv.extend(["--tags", _validate_tags(req["tags"])])
        if req.get("loginServer") is not None:
            argv.extend(["--login-server", _validate_login_server(req["loginServer"])])
        plan = {"kind": "argv", "argv": argv, "stdin": None}
        if action == "tailscale.connect-authkey":
            authkey = req.get("authkey")
            if not isinstance(authkey, str) or not authkey or len(authkey) > 4096:
                raise HelperError("authkey payload missing or oversized")
            plan["stdin"] = authkey + "\n"
        return plan
    if action == "ota.apply":
        _check_keys(req, {"action"})
        binary = cfg.get("ota_bin") or ""
        if not binary:
            raise HelperError("ota helper is not configured")
        # --confirm is added by the daemon only: reaching this action
        # means bean-wallet already enforced operator confirmation.
        return {"kind": "argv", "argv": [binary, "--apply", "--confirm"], "stdin": None}
    if action == "ota.status":
        _check_keys(req, {"action"})
        return {"kind": "read-ota-status",
                "path": cfg.get("ota_status_file") or "/run/daedalus-ota/status.json",
                "stdin": None}
    raise HelperError("unknown action")


def client_request(kind: str, argv: list, stdin_bytes: bytes) -> dict:
    """Translate a pinned client-wrapper CLI into a helper request (pure)."""
    if kind == "tailscale":
        flags = {v: k for k, v in TAILSCALE_ACTIONS.items()}
        if not argv or argv[0] not in flags:
            raise ClientUsageError(
                "usage: daedalus-tailscale --start-login|--connect-authkey|--disconnect|--status")
        action = flags[argv[0]]
        req = {"action": action}
        if action in ("tailscale.start-login", "tailscale.connect-authkey"):
            opt_map = {"--hostname": "hostname", "--tags": "tags", "--login-server": "loginServer"}
            i = 1
            while i < len(argv):
                flag = argv[i]
                if flag not in opt_map or i + 1 >= len(argv) or opt_map[flag] in req:
                    raise ClientUsageError(
                        "usage: daedalus-tailscale --start-login|--connect-authkey [--hostname H] [--tags T] [--login-server URL]")
                req[opt_map[flag]] = argv[i + 1]
                i += 2
        elif len(argv) != 1:
            raise ClientUsageError(
                "usage: daedalus-tailscale --start-login|--connect-authkey|--disconnect|--status")
        if action != "tailscale.connect-authkey":
            return req
        try:
            authkey = stdin_bytes.decode("ascii").strip()
        except (UnicodeDecodeError, ValueError):
            raise ClientUsageError("authkey on stdin is not valid text") from None
        if not authkey or len(authkey) > 4096:
            raise ClientUsageError("authkey on stdin is missing or oversized")
        req["authkey"] = authkey
        return req
    if kind == "ota":
        if argv in (["--status"], ["--check"]):
            return {"action": "ota.status"}
        has_apply = False
        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok == "--apply":
                has_apply = True
                i += 1
            elif tok == "--confirm":
                i += 1
            elif tok == "--status-file" and i + 1 < len(argv):
                # Accepted for CLI parity with bean-wallet; path is intentionally
                # dropped so the root daemon uses only its Nix-baked status file.
                i += 2
            else:
                raise ClientUsageError("usage: daedalus-ota --apply|--status")
        if has_apply:
            return {"action": "ota.apply"}
        raise ClientUsageError("usage: daedalus-ota --apply|--status")
    raise ClientUsageError("unknown client kind")


def parse_peercred(data: bytes) -> int:
    """uid from a Linux SO_PEERCRED ucred ({pid,uid,gid}) blob."""
    _pid, uid, _gid = struct.unpack("iII", data[:12])
    return uid


def _peer_uid(conn: socket.socket):
    try:
        data = conn.getsockopt(socket.SOL_SOCKET, 17, 12)  # SO_PEERCRED
    except OSError:
        return None
    return parse_peercred(data) if len(data) >= 12 else None


def _run(plan: dict, cfg: dict) -> dict:
    if plan["kind"] == "read-ota-status":
        try:
            with open(plan["path"], encoding="utf-8") as fh:
                out = fh.read(MAX_OUTPUT_BYTES)
            return {"ok": True, "exitCode": 0, "stdout": out, "stderr": ""}
        except OSError:
            return {"ok": False, "exitCode": 1, "stdout": "",
                    "stderr": "daedalus-appliance-helper: ota status unavailable"}
    try:
        result = subprocess.run(plan["argv"], input=plan["stdin"],
                                capture_output=True, text=True, check=False,
                                timeout=EXEC_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "exitCode": 1, "stdout": "",
                "stderr": "daedalus-appliance-helper: pinned helper failed to run"}
    out, err = result.stdout[:MAX_OUTPUT_BYTES], result.stderr[:MAX_OUTPUT_BYTES]
    if result.returncode == 0 and plan["argv"] and cfg.get("tailscale_finalize_bin"):
        # Only tailscale actions provision the cert; finalize is pinned
        # (chgrp/chmod 0640 + Caddy reload), identity checked by argv[0].
        if plan["argv"][1:2] and plan["argv"][0] == cfg.get("tailscale_bin"):
            try:
                subprocess.run([cfg["tailscale_finalize_bin"]], capture_output=True,
                               text=True, check=False, timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
    return {"ok": result.returncode == 0, "exitCode": result.returncode,
            "stdout": out, "stderr": err}


def handle_request(req, cfg: dict) -> dict:
    try:
        return _run(plan_request(req, cfg), cfg)
    except HelperError as exc:
        return {"ok": False, "exitCode": 2, "stdout": "",
                "stderr": f"daedalus-appliance-helper: rejected: {exc}"}


def _read_line(conn: socket.socket) -> bytes:
    buf = b""
    while b"\n" not in buf and len(buf) <= MAX_LINE_BYTES:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def serve(socket_path: str, cfg: dict, allowed_uids: set, group_name: str) -> int:
    directory = os.path.dirname(socket_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass
    old_umask = os.umask(0o117)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(socket_path)
    finally:
        os.umask(old_umask)
    try:
        gid = grp.getgrnam(group_name).gr_gid
        os.chown(socket_path, -1, gid)
    except (KeyError, OSError):
        pass
    os.chmod(socket_path, 0o660)
    server.listen(16)
    while True:
        conn, _ = server.accept()
        with conn:
            uid = _peer_uid(conn)
            if uid is not None and allowed_uids and uid not in allowed_uids:
                resp = {"ok": False, "exitCode": 2, "stdout": "",
                        "stderr": "daedalus-appliance-helper: peer not authorized"}
            else:
                try:
                    req = json.loads(_read_line(conn).decode("utf-8"))
                    resp = handle_request(req, cfg)
                except (ValueError, UnicodeDecodeError):
                    resp = {"ok": False, "exitCode": 2, "stdout": "",
                            "stderr": "daedalus-appliance-helper: malformed request"}
            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))


def client_main(kind: str, socket_path: str, argv: list) -> int:
    stdin_bytes = sys.stdin.buffer.read(8192) if (
        kind == "tailscale" and "--connect-authkey" in argv) else b""
    try:
        req = client_request(kind, argv, stdin_bytes)
    except ClientUsageError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(EXEC_TIMEOUT_SECONDS + 30)
            sock.connect(socket_path)
            sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
            data = b""
            while b"\n" not in data and len(data) <= MAX_LINE_BYTES + MAX_OUTPUT_BYTES:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        resp = json.loads(data.decode("utf-8"))
    except (OSError, ValueError):
        print("daedalus-appliance-helper: helper unavailable", file=sys.stderr)
        return 1
    if resp.get("stdout"):
        sys.stdout.write(resp["stdout"])
    if resp.get("stderr"):
        sys.stderr.write(resp["stderr"] if resp["stderr"].endswith("\n") else resp["stderr"] + "\n")
    return int(resp.get("exitCode", 1))


def main(argv=None, stdin_bytes: bytes = b"") -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    p_daemon = sub.add_parser("daemon")
    p_daemon.add_argument("--socket", required=True)
    p_daemon.add_argument("--tailscale-bin", default="")
    p_daemon.add_argument("--ota-bin", default="")
    p_daemon.add_argument("--ota-status-file", default="/run/daedalus-ota/status.json")
    p_daemon.add_argument("--tailscale-finalize-bin", default="")
    p_daemon.add_argument("--group", default="bean-wallet")
    p_daemon.add_argument("--allowed-users", default="root,bean-wallet")
    p_client = sub.add_parser("client")
    p_client.add_argument("--kind", required=True, choices=["tailscale", "ota"])
    p_client.add_argument("--socket", required=True)
    p_client.add_argument("args", nargs="*")
    args = parser.parse_args(argv)
    if args.mode == "client":
        return client_main(args.kind, args.socket, args.args)
    cfg = {"tailscale_bin": args.tailscale_bin, "ota_bin": args.ota_bin,
           "ota_status_file": args.ota_status_file,
           "tailscale_finalize_bin": args.tailscale_finalize_bin}
    allowed = set()
    for name in args.allowed_users.split(","):
        name = name.strip()
        if not name:
            continue
        try:
            allowed.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            continue
    return serve(args.socket, cfg, allowed, args.group)


if __name__ == "__main__":
    raise SystemExit(main())
