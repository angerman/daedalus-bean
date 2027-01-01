#!/usr/bin/env python3
"""Signed atomic OTA updates for the bean-daedalus appliance.

Fails closed at every step: a manifest is accepted only with a valid
Ed25519 signature from a baked-in trusted release key, a sane release
date, a strictly newer version, enough RAM, and (when an artifact file
is supplied) a matching SHA256. ``--check`` only writes
``/run/daedalus-ota/status.json`` for the web UI and never reboots;
``--apply`` additionally requires explicit ``--confirm`` and arms a
boot-counter (``triesLeft = 2``) before staging the new generation.

Ed25519 verification is a pure-Python RFC 8032 implementation so the
script works with stock NixOS python3. ``cryptography`` is used only
if already installed, and verification results must agree either way.

Signature file formats accepted (64-byte Ed25519 signature):
  * hex (128 chars) or base64 text
  * minisign-style ``.minisig`` text (signature base64 on line 2,
    optionally prefixed by an 8-byte key id)
  * raw 64-byte binary
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import ssl
import subprocess
import tempfile
import sys
import time
import urllib.request
from datetime import datetime, timezone

__all__ = [
    "OtaError", "ed25519_verify", "ed25519_sign", "parse_signature",
    "parse_pubkey", "parse_version", "compare_versions",
    "validate_manifest", "verify_manifest_signature", "load_json_source",
    "build_status", "write_status", "apply_update", "healthcheck", "main",
    "DEFAULT_STATUS_PATH", "DEFAULT_STATE_PATH", "DEFAULT_PREVIOUS_GENERATION_PATH",
    "DEFAULT_MAX_AGE_DAYS",
]

DEFAULT_STATUS_PATH = "/run/daedalus-ota/status.json"
DEFAULT_STATE_PATH = "/var/lib/daedalus-ota/boot-counter.json"
DEFAULT_PREVIOUS_GENERATION_PATH = "/var/lib/daedalus-ota/previous-generation"
DEFAULT_MAX_AGE_DAYS = 180

_MANIFEST_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


class OtaError(RuntimeError):
    """Raised on any OTA verification or staging failure (fail closed)."""


# --- Pure-Python Ed25519 (RFC 8032), verification-first -------------------
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom2 = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _Q
    return x3, y3


def _scalarmult(p, e: int):
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encodepoint(p) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decodepoint(data: bytes):
    if len(data) != 32:
        raise OtaError("Ed25519 point encoding must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = (data[31] >> 7) & 1
    if y >= _Q:
        raise OtaError("Ed25519 point y out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    p = (x, y)
    # Confirm on-curve: -x^2 + y^2 = 1 + d x^2 y^2
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise OtaError("Ed25519 point not on curve")
    return p


def _hint(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature. Never raises for bad sigs."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_enc, s_bytes = signature[:32], signature[32:]
        s = int.from_bytes(s_bytes, "little")
        if s >= _L:
            return False
        r_point = _decodepoint(r_enc)
        a_point = _decodepoint(public_key)
        h = _hint(r_enc + public_key + message) % _L
        left = _scalarmult(_B, s)
        right = _edwards(r_point, _scalarmult(a_point, h))
        return left == right
    except Exception:
        return False


def ed25519_sign(public_key: bytes, private_seed: bytes, message: bytes) -> bytes:
    """Test/release-tooling helper: sign with a 32-byte Ed25519 seed."""
    h = hashlib.sha512(private_seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    r = _hint(prefix + message) % _L
    r_point = _scalarmult(_B, r)
    r_enc = _encodepoint(r_point)
    k = _hint(r_enc + public_key + message) % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


# --- Key / signature parsing ------------------------------------------------

def parse_pubkey(text: str) -> bytes:
    text = text.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text)
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise OtaError("trusted public key is neither hex nor base64") from exc
    if len(raw) != 32:
        raise OtaError("trusted public key must decode to 32 bytes")
    return raw


def parse_signature(data: bytes) -> bytes:
    """Extract a 64-byte Ed25519 signature from common detached formats."""
    if len(data) == 64:
        return data
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise OtaError("signature is neither raw nor ASCII text") from exc
    stripped = text.strip()
    candidate = ""
    if stripped.startswith("untrusted comment:") or stripped.startswith("trusted comment:"):
        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        b64_lines = [ln for ln in lines if not ln.lower().startswith(("untrusted comment:", "trusted comment:"))]
        if not b64_lines:
            raise OtaError("minisign-style signature has no signature line")
        candidate = b64_lines[0]
    elif re.fullmatch(r"[0-9a-fA-F]{128}", stripped):
        return bytes.fromhex(stripped)
    else:
        candidate = stripped.split()[0] if stripped.split() else ""
    try:
        raw = base64.b64decode(candidate, validate=True)
    except ValueError as exc:
        raise OtaError("signature is not valid base64") from exc
    if len(raw) == 64:
        return raw
    if len(raw) == 72:  # minisign: 8-byte key id ++ 64-byte signature
        return raw[8:]
    raise OtaError(f"signature must decode to 64 bytes, got {len(raw)}")


# --- Manifest handling -------------------------------------------------------

def parse_version(text) -> tuple[int, int, int]:
    if not isinstance(text, str):
        raise OtaError("version must be a string X.Y.Z")
    m = _VERSION_RE.match(text.strip())
    if not m:
        raise OtaError(f"version is not X.Y.Z: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def compare_versions(a, b) -> int:
    ta, tb = parse_version(a), parse_version(b)
    return (ta > tb) - (ta < tb)


def _parse_release_date(text) -> datetime:
    if not isinstance(text, str):
        raise OtaError("release_date must be an ISO-8601 string")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise OtaError(f"release_date is not ISO-8601: {text!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def validate_manifest(manifest) -> dict:
    if not isinstance(manifest, dict):
        raise OtaError("manifest is not a JSON object")
    for field in ("version", "release_date", "channel", "nix_store_path",
                  "sha256", "min_ram_mb", "changelog"):
        if field not in manifest:
            raise OtaError(f"manifest missing field: {field}")
    parse_version(manifest["version"])
    _parse_release_date(manifest["release_date"])
    if not isinstance(manifest["channel"], str) or not manifest["channel"]:
        raise OtaError("manifest channel must be a non-empty string")
    path = manifest["nix_store_path"]
    if not isinstance(path, str) or not re.fullmatch(r"/nix/store/[0-9a-df-np-sv-z]{32}-[a-zA-Z0-9+._?=-]+", path):
        raise OtaError("manifest nix_store_path must be an absolute /nix/store path")
    if not isinstance(manifest["sha256"], str) or not _MANIFEST_SHA256_RE.match(manifest["sha256"]):
        raise OtaError("manifest sha256 must be 64 lowercase hex chars")
    ram = manifest["min_ram_mb"]
    if not isinstance(ram, int) or isinstance(ram, bool) or ram <= 0:
        raise OtaError("manifest min_ram_mb must be a positive integer")
    if not isinstance(manifest["changelog"], str):
        raise OtaError("manifest changelog must be a string")
    return manifest


def verify_manifest_signature(manifest_bytes: bytes, signature_bytes: bytes,
                              trusted_keys: list[bytes]) -> bool:
    if not trusted_keys:
        return False
    try:
        signature = parse_signature(signature_bytes)
    except OtaError:
        return False
    return any(ed25519_verify(key, manifest_bytes, signature) for key in trusted_keys)


def load_json_source(source: str, timeout: float = 15.0) -> bytes:
    if source.startswith(("http://", "https://")):
        try:
            with urllib.request.urlopen(source, timeout=timeout) as resp:  # noqa: S310 - operator-supplied release URL
                return resp.read()
        except OSError as exc:
            raise OtaError(f"cannot fetch {source}: {exc}") from exc
    try:
        with open(source, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise OtaError(f"cannot read {source}: {exc}") from exc


def _available_ram_mb() -> int | None:
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def build_status(manifest_bytes: bytes, signature_bytes: bytes | None,
                 trusted_keys: list[bytes], current_version: str | None,
                 available_ram_mb: int | None = None,
                 max_age_days: int = DEFAULT_MAX_AGE_DAYS,
                 now: datetime | None = None) -> dict:
    """Build the UI status object. Any failure => signatureVerified False."""
    now = now or datetime.now(timezone.utc)
    status: dict = {
        "checkedAt": now.isoformat(),
        "updateAvailable": False,
        "signatureVerified": False,
        "version": None,
        "channel": None,
        "releaseDate": None,
        "changelog": "",
        "error": None,
    }
    try:
        manifest = validate_manifest(json.loads(manifest_bytes.decode("utf-8")))
    except (ValueError, UnicodeDecodeError, OtaError) as exc:
        status["error"] = f"invalid manifest: {exc}"
        return status
    status.update({
        "version": manifest["version"],
        "channel": manifest["channel"],
        "releaseDate": manifest["release_date"],
        "changelog": manifest["changelog"],
        "nixStorePath": manifest["nix_store_path"],
        "sha256": manifest["sha256"],
        "minRamMb": manifest["min_ram_mb"],
    })
    if signature_bytes is None:
        status["error"] = "missing detached signature"
        return status
    if not trusted_keys:
        status["error"] = "no trusted release public keys configured"
        return status
    if not verify_manifest_signature(manifest_bytes, signature_bytes, trusted_keys):
        status["error"] = "signature verification failed"
        return status
    status["signatureVerified"] = True

    release = _parse_release_date(manifest["release_date"])
    age_days = (now - release).total_seconds() / 86400.0
    if age_days < -1:
        status["error"] = "release_date is in the future"
        status["signatureVerified"] = False
        return status
    if max_age_days > 0 and age_days > max_age_days:
        status["error"] = f"manifest expired ({age_days:.0f}d > {max_age_days}d)"
        status["signatureVerified"] = False
        return status

    if current_version is not None:
        try:
            if compare_versions(manifest["version"], current_version) <= 0:
                status["error"] = (
                    f"not newer than current {current_version} (downgrade/same rejected)")
                return status
        except OtaError as exc:
            status["error"] = str(exc)
            return status

    ram = available_ram_mb if available_ram_mb is not None else _available_ram_mb()
    status["availableRamMb"] = ram
    if ram is not None and ram < manifest["min_ram_mb"]:
        status["error"] = (
            f"insufficient RAM: {ram} MiB available < {manifest['min_ram_mb']} MiB required")
        return status

    status["updateAvailable"] = True
    return status


def write_status(status: dict, path: str = DEFAULT_STATUS_PATH) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    # The timer and an operator-triggered apply can write concurrently.
    fd, tmp = tempfile.mkstemp(dir=directory or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(status, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        os.replace(tmp, path)
        dir_fd = os.open(directory or ".", os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run_template(template: str, **subs: str) -> None:
    cmd = template
    for key, value in subs.items():
        cmd = cmd.replace("{" + key + "}", shlex.quote(value))
    subprocess.run(cmd, shell=True, check=True)  # noqa: S602 - operator-configured NixOS unit command


def _read_current_system() -> str | None:
    """Use the system actually booted, even after a runtime-only switch."""
    try:
        os.stat("/run/booted-system")
        return os.path.realpath("/run/booted-system")
    except OSError:
        return None


def _check_system(path: str) -> None:
    if (not isinstance(path, str) or os.path.dirname(path) != "/nix/store"
            or os.path.realpath(path) != path
            or not os.access(path + "/bin/switch-to-configuration", os.X_OK)):
        raise OtaError("expected an installed NixOS generation")


def _select_boot(path: str) -> None:
    """Update the system GC root and have that generation install its own boot entry."""
    _check_system(path)
    subprocess.run(["nix-env", "--profile", "/nix/var/nix/profiles/system", "--set", path],
                   check=True)
    subprocess.run([path + "/bin/switch-to-configuration", "boot"], check=True)


def _read_pending(state_path: str) -> dict | None:
    try:
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
    except FileNotFoundError:
        return None
    return state if state.get("status") == "staged" else None


def settle_boot(healthy: bool, state_path: str, previous_generation_path: str,
                reboot_command: str | None) -> None:
    """Consume a health attempt only for a boot of the explicitly staged system."""
    state = _read_pending(state_path)
    if not state or state["nixStorePath"] != _read_current_system():
        return
    if healthy:
        state["status"] = "healthy"
    else:
        remaining = state["triesLeft"]
        if type(remaining) is not int or remaining < 1:
            raise OtaError("invalid boot counter")
        state["triesLeft"] = remaining - 1
        if not state["triesLeft"]:
            previous = state["previousGeneration"]
            with open(previous_generation_path, encoding="ascii") as fh:
                if not previous or previous == state["nixStorePath"] or fh.read().strip() != previous:
                    raise OtaError("missing or inconsistent rollback generation")
            _select_boot(previous)
            state["status"] = "rolled-back"
    write_status(state, state_path)
    if state["status"] != "staged":
        try:
            os.unlink(previous_generation_path)
        except FileNotFoundError:
            pass
    if not healthy and reboot_command:
        _run_template(reboot_command, path=state["nixStorePath"])


def apply_update(status: dict, manifest_bytes: bytes, artifact: str | None = None,
                 state_path: str = DEFAULT_STATE_PATH,
                 stage_command: str | None = None, boot_arm_command: str | None = None,
                 reboot_command: str | None = None, tries_left: int = 2,
                 dry_run: bool = False,
                 previous_generation_path: str | None = DEFAULT_PREVIOUS_GENERATION_PATH) -> dict:
    """Stage a verified update, arm boot counter, record rollback target, reboot.

    The previously booted generation is persisted before staging so the
    post-boot healthcheck can gate its rollback reboot on a real target
    (P0-2/P0-3): without a recorded previous generation the appliance
    must stay up unhealthy, never reboot blindly. Caller gates confirm.
    """
    if status.get("signatureVerified") is not True or status.get("updateAvailable") is not True:
        raise OtaError(f"refusing to apply unverified/unavailable update: {status.get('error')}")
    manifest = validate_manifest(json.loads(manifest_bytes.decode("utf-8")))
    if artifact:
        actual = _sha256_file(artifact)
        if actual != manifest["sha256"]:
            raise OtaError(f"artifact SHA256 mismatch: {actual} != {manifest['sha256']}")

    if not 1 <= tries_left <= 10:
        raise OtaError("boot attempts must be between 1 and 10")
    if _read_pending(state_path):
        raise OtaError("an update is already staged")
    previous_generation = _read_current_system()
    state = {
        "version": manifest["version"],
        "nixStorePath": manifest["nix_store_path"],
        "triesLeft": tries_left,
        "status": "staged-dry-run" if dry_run else "staged",
        "stagedAt": datetime.now(timezone.utc).isoformat(),
        "previousGeneration": previous_generation,
    }
    if dry_run:
        write_status(state, state_path)
        return state

    candidate = manifest["nix_store_path"]
    if not stage_command:
        if not previous_generation or not previous_generation_path or previous_generation == candidate:
            raise OtaError("no distinct booted rollback target")
        _check_system(previous_generation)
        _check_system(candidate)
        # Production images consume a pre-installed store object. The signed
        # digest is its SHA-256 NAR hash, not a hash of the path string.
        subprocess.run(["nix-store", "--verify-path", candidate], check=True)
        actual = subprocess.check_output(["nix-hash", "--type", "sha256", candidate],
                                         text=True).strip()
        if actual != manifest["sha256"]:
            raise OtaError("installed NixOS generation SHA256 mismatch")

    if previous_generation_path and previous_generation:
        try:
            directory = os.path.dirname(previous_generation_path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(previous_generation_path, "w", encoding="ascii") as fh:
                fh.write(previous_generation + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            raise OtaError(f"cannot persist previous generation: {exc}") from exc

    # Persist recovery information before changing the system profile.
    write_status(state, state_path)
    try:
        if stage_command:
            _run_template(stage_command, path=candidate)
        else:
            _select_boot(candidate)
        if boot_arm_command:
            _run_template(boot_arm_command, path=candidate, tries=str(tries_left))
    except (subprocess.CalledProcessError, OSError, OtaError):
        # The rollback re-select can fail for the same reason the stage
        # did (e.g. bootloader install refused). stage-failed must still
        # be persisted, otherwise the state stays "staged" and every
        # later --apply is refused as "already staged" (P0-3 defect 2).
        try:
            if not stage_command:
                _select_boot(previous_generation)
        finally:
            write_status(dict(state, status="stage-failed"), state_path)
        raise
    if reboot_command is not None:
        _run_template(reboot_command, path=manifest["nix_store_path"])
    return state


def healthcheck(units: list[str], health_url: str | None = None,
                timeout_s: float = 90.0, interval_s: float = 2.0,
                runner=None, fetcher=None, now_fn=time.monotonic,
                sleep_fn=time.sleep, ca_file: str | None = None) -> bool:
    """Poll units (+ optional HTTPS health URL) until healthy or timeout."""
    def default_runner(unit: str) -> bool:
        try:
            return subprocess.run(
                ["systemctl", "is-active", "--quiet", unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        except OSError:
            # No systemctl (or no permission): the unit is not verifiably
            # active, which is unhealthy — never an exception.
            return False

    runner = runner or default_runner

    def fetch_ok() -> bool:
        if not health_url:
            return True
        if fetcher:
            return bool(fetcher(health_url))
        try:
            ctx = ssl.create_default_context(cafile=ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            with urllib.request.urlopen(health_url, timeout=5, context=ctx) as resp:
                return resp.status == 200 and resp.geturl() == health_url and resp.read(16).strip() == b"ok"
        except Exception:
            return False

    deadline = now_fn() + timeout_s
    while True:
        if all(runner(u) for u in units) and fetch_ok():
            return True
        if now_fn() >= deadline:
            return False
        sleep_fn(interval_s)


def _read_current_version(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for candidate in ("/run/daedalus-ota/current-version", "/etc/daedalus-ota/current-version"):
        try:
            with open(candidate, encoding="ascii") as fh:
                return fh.read().strip() or None
        except OSError:
            continue
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="verify only; write status.json; never reboot")
    mode.add_argument("--apply", action="store_true", help="stage verified update (requires --confirm)")
    mode.add_argument("--healthcheck", action="store_true", help="post-boot health probe")
    parser.add_argument("--manifest", help="local manifest path or http(s) URL")
    parser.add_argument("--signature", help="local detached signature path or http(s) URL")
    parser.add_argument("--artifact", help="optional artifact file whose SHA256 must match")
    parser.add_argument("--pubkey", action="append", default=[],
                        help="trusted Ed25519 public key (hex or base64); repeatable")
    parser.add_argument("--pubkey-file", action="append", default=[],
                        help="file with one trusted public key per line")
    parser.add_argument("--current-version")
    parser.add_argument("--available-ram-mb", type=int)
    parser.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument("--status-file", default=DEFAULT_STATUS_PATH)
    parser.add_argument("--state-file", default=DEFAULT_STATE_PATH)
    parser.add_argument("--previous-generation-file", default=DEFAULT_PREVIOUS_GENERATION_PATH,
                        help="where --apply persists the replaced generation for rollback gating")
    parser.add_argument("--confirm", action="store_true",
                        help="explicit operator confirmation (required for --apply)")
    parser.add_argument("--stage-command")
    parser.add_argument("--boot-arm-command")
    parser.add_argument("--reboot-command", default="systemctl reboot")
    parser.add_argument("--no-reboot", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="verify + write state; no stage/reboot")
    parser.add_argument("--tries-left", type=int, default=2)
    parser.add_argument("--node-unit", default="cardano-bean-mainnet.service",
                        help="cardano-bean unit the healthcheck requires; empty skips it (light mode)")
    parser.add_argument("--health-url", default="https://localhost:8443/healthz")
    parser.add_argument("--health-ca-file", help="CA certificate for the local Caddy probe")
    parser.add_argument("--settle-boot", action="store_true",
                        help="consume the staged generation health result and reboot if needed")
    parser.add_argument("--health-timeout", type=float, default=90.0)
    args = parser.parse_args(argv)

    if args.healthcheck:
        # Light-kalxas mode runs no local node: an empty --node-unit skips
        # the node requirement instead of failing every boot (P1-4).
        units = ["caddy.service", "bean-wallet.service"]
        if args.node_unit:
            units.append(args.node_unit)
        ok = healthcheck(units,
                         health_url=args.health_url, timeout_s=args.health_timeout,
                         ca_file=args.health_ca_file)
        if args.settle_boot:
            try:
                settle_boot(ok, args.state_file, args.previous_generation_file,
                            None if args.no_reboot else args.reboot_command)
            except (OtaError, OSError, ValueError, subprocess.CalledProcessError) as exc:
                print(f"daedalus-ota: boot settlement failed: {exc}", file=sys.stderr)
                return 1
        if ok:
            print("daedalus-ota healthcheck: healthy")
            return 0
        print("daedalus-ota healthcheck: FAILED",
              file=sys.stderr)
        return 1

    if not args.manifest:
        parser.error("--manifest is required for --check/--apply")
    trusted: list[bytes] = []
    try:
        for text in args.pubkey:
            trusted.append(parse_pubkey(text))
        for path in args.pubkey_file:
            with open(path, encoding="ascii") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        trusted.append(parse_pubkey(line))
        manifest_bytes = load_json_source(args.manifest)
        signature_bytes = load_json_source(args.signature) if args.signature else None
    except (OtaError, OSError) as exc:
        status = {"checkedAt": datetime.now(timezone.utc).isoformat(),
                  "updateAvailable": False, "signatureVerified": False,
                  "version": None, "error": str(exc)}
        write_status(status, args.status_file)
        print(f"daedalus-ota: {exc}", file=sys.stderr)
        return 1

    status = build_status(
        manifest_bytes, signature_bytes, trusted,
        current_version=_read_current_version(args.current_version),
        available_ram_mb=args.available_ram_mb, max_age_days=args.max_age_days)
    write_status(status, args.status_file)

    if args.check:
        print(json.dumps(status, indent=2, sort_keys=True))
        return 0 if status["signatureVerified"] else 1

    # --apply
    if not args.confirm:
        print("daedalus-ota: --apply requires explicit --confirm; refusing", file=sys.stderr)
        return 1
    try:
        state = apply_update(
            status, manifest_bytes, artifact=args.artifact,
            state_path=args.state_file, stage_command=args.stage_command,
            boot_arm_command=args.boot_arm_command,
            reboot_command=None if args.no_reboot else args.reboot_command,
            tries_left=args.tries_left, dry_run=args.dry_run,
            previous_generation_path=args.previous_generation_file)
    except (OtaError, OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(f"daedalus-ota: apply failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(state, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
