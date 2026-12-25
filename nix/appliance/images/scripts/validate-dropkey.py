#!/usr/bin/env python3
"""Validate a drop-key SSH public key file for the zero-SSH appliance.

The appliance boots with SSH disabled and port 22 closed. An operator
with physical access drops a public-key file at
``/boot/firmware/daedalus-ssh.pub``; this validator decides whether
sshd may ever start:

  * valid  -> install to ``/run/daedalus-ssh/authorized_keys`` (0600),
    shred the drop file unless a sibling ``.keep`` marker exists, exit 0
  * absent -> exit 2, nothing written
  * invalid -> exit 1, drop file left untouched, nothing written

Strict rules (fail closed on anything else): file <= 4096 bytes,
non-empty, 1..5 key lines, each line exactly
``<type> <base64> [comment]`` with type in
{ssh-ed25519, sk-ssh-ed25519@openssh.com, ssh-rsa}. Any authorized_keys
options prefix (``command=``, ``environment=``, ...), shell
metacharacters, control characters, private-key headers, or
certificate keys are rejected. The SSH wire encoding inside the base64
blob is decoded and cross-checked (ed25519: exactly 32-byte key;
rsa: exponent >= 3 odd, modulus >= 2048 bits).

Standard library only, so it runs in stock NixOS python3.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import struct
import sys

__all__ = [
    "MAX_FILE_BYTES", "MAX_KEYS", "ALLOWED_TYPES",
    "DropKeyError", "validate_pubkey_bytes", "validate_pubkey_file",
    "apply_dropkey", "main",
]

MAX_FILE_BYTES = 4096
MAX_KEYS = 5
ALLOWED_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-rsa")

# Anything that could break out of an authorized_keys line or a shell.
_FORBIDDEN_CHARS = set(";|&$`\\\"'()<>[]{}!#~*?,\n\r")
_COMMENT_RE = re.compile(r"^[A-Za-z0-9@._:+=/-]+$")


class DropKeyError(ValueError):
    """Raised when a drop-key file is missing or fails validation."""


def _read_wire_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise DropKeyError("truncated SSH wire encoding")
    (length,) = struct.unpack(">I", blob[offset:offset + 4])
    start, end = offset + 4, offset + 4 + length
    if end > len(blob):
        raise DropKeyError("SSH wire string overruns key blob")
    return blob[start:end], end


def _check_ed25519(blob: bytes, offset: int, expected: bytes) -> None:
    key, end = _read_wire_string(blob, offset)
    if len(key) != 32:
        raise DropKeyError(f"{expected.decode()} key must be 32 bytes, got {len(key)}")
    if expected == b"sk-ssh-ed25519@openssh.com":
        _app, end = _read_wire_string(blob, end)  # device application string
    if end != len(blob):
        raise DropKeyError("trailing bytes after key in SSH wire blob")


def _check_rsa(blob: bytes, offset: int) -> None:
    e_bytes, offset = _read_wire_string(blob, offset)
    n_bytes, offset = _read_wire_string(blob, offset)
    if offset != len(blob):
        raise DropKeyError("trailing bytes after key in SSH wire blob")
    e = int.from_bytes(e_bytes, "big")
    if e < 3 or e % 2 == 0:
        raise DropKeyError("RSA exponent must be odd and >= 3")
    bits = int.from_bytes(n_bytes, "big").bit_length()
    if bits < 2048:
        raise DropKeyError(f"RSA modulus too small: {bits} bits (< 2048)")


def validate_pubkey_bytes(data: bytes) -> list[str]:
    """Validate raw drop-file bytes; return the accepted key lines."""
    if len(data) == 0:
        raise DropKeyError("drop-key file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise DropKeyError(f"drop-key file too large: {len(data)} > {MAX_FILE_BYTES} bytes")
    if b"BEGIN" in data and b"PRIVATE KEY" in data:
        raise DropKeyError("private key material is not a public key drop file")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DropKeyError("drop-key file is not ASCII") from exc
    if "\r" in text:
        raise DropKeyError("CR characters are not allowed")
    for ch in text:
        if ord(ch) < 0x20 and ch not in ("\n", "\t"):
            raise DropKeyError("control characters are not allowed")

    lines = [line for line in text.split("\n") if line.strip() != ""]
    if not lines:
        raise DropKeyError("drop-key file contains no keys")
    if len(lines) > MAX_KEYS:
        raise DropKeyError(f"too many keys: {len(lines)} > {MAX_KEYS}")

    accepted: list[str] = []
    for line in lines:
        if any(c in _FORBIDDEN_CHARS for c in line):
            raise DropKeyError(f"forbidden character in key line: {line[:40]!r}")
        parts = line.split()
        if len(parts) not in (2, 3):
            raise DropKeyError(
                "key line must be '<type> <base64> [comment]'; "
                "authorized_keys options prefixes are rejected")
        key_type, b64 = parts[0], parts[1]
        if key_type not in ALLOWED_TYPES:
            raise DropKeyError(f"key type not allowed: {key_type!r}")
        if len(parts) == 3 and not _COMMENT_RE.match(parts[2]):
            raise DropKeyError("invalid key comment")
        try:
            blob = base64.b64decode(b64, validate=True)
        except ValueError as exc:
            raise DropKeyError("key blob is not valid base64") from exc
        inner, offset = _read_wire_string(blob, 0)
        if inner != key_type.encode():
            raise DropKeyError("SSH wire type does not match outer key type")
        if key_type == "ssh-rsa":
            if len(b64) < 300:
                raise DropKeyError("ssh-rsa base64 blob implausibly short for >= 2048-bit key")
            _check_rsa(blob, offset)
        else:
            _check_ed25519(blob, offset, inner)
        accepted.append(line.strip())
    return accepted


def validate_pubkey_file(path: str) -> list[str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError as exc:
        raise DropKeyError(f"no drop-key file at {path}") from exc
    except OSError as exc:
        raise DropKeyError(f"cannot read drop-key file {path}: {exc}") from exc
    return validate_pubkey_bytes(data)


def _shred(path: str) -> None:
    size = os.path.getsize(path)
    with open(path, "r+b") as fh:
        fh.write(b"\x00" * size)
        fh.flush()
        os.fsync(fh.fileno())
    os.unlink(path)


def apply_dropkey(pubkey_path: str, dest_path: str, keep: bool = False) -> list[str]:
    """Validate, install 0600 authorized_keys, shred source unless keep.

    On any validation failure nothing is written and the source file is
    left untouched (the operator can fix or remove it and reboot).
    """
    lines = validate_pubkey_file(pubkey_path)
    dest_dir = os.path.dirname(dest_path)
    if dest_dir:
        os.makedirs(dest_dir, exist_ok=True)
    tmp = dest_path + ".tmp"
    with open(tmp, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest_path)
    os.chmod(dest_path, 0o600)
    if not keep:
        _shred(pubkey_path)
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pubkey-file", default="/boot/firmware/daedalus-ssh.pub")
    parser.add_argument("--keep-marker", default="/boot/firmware/daedalus-ssh.keep")
    parser.add_argument("--dest", default="/run/daedalus-ssh/authorized_keys")
    parser.add_argument("--apply", action="store_true",
                        help="install authorized_keys and shred the drop file")
    parser.add_argument("--validate-only", action="store_true",
                        help="validate only; write nothing (default without --apply)")
    args = parser.parse_args(argv)

    if not os.path.exists(args.pubkey_file):
        print(f"daedalus-dropkey: no drop-key at {args.pubkey_file}; sshd stays disabled",
              file=sys.stderr)
        return 2
    try:
        if args.apply:
            keep = os.path.exists(args.keep_marker)
            lines = apply_dropkey(args.pubkey_file, args.dest, keep=keep)
            print(f"daedalus-dropkey: installed {len(lines)} key(s) to {args.dest}"
                  f"{' (kept source: keep marker present)' if keep else ' (source shredded)'}")
        else:
            lines = validate_pubkey_file(args.pubkey_file)
            print(f"daedalus-dropkey: {args.pubkey_file} valid ({len(lines)} key(s))")
    except DropKeyError as exc:
        print(f"daedalus-dropkey: REJECTED {args.pubkey_file}: {exc}; sshd stays disabled",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
