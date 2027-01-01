"""Unit tests for validate-dropkey.py and daedalus-ota.py.

Run: python3 -m unittest nix/appliance/images/scripts/test_appliance_scripts.py
(also runnable directly: python3 nix/appliance/images/scripts/test_appliance_scripts.py)
Standard library only.
"""

import base64
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dropkey = load_module("validate_dropkey", "validate-dropkey.py")
ota = load_module("daedalus_ota", "daedalus-ota.py")


def wire(*parts: bytes) -> bytes:
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def ed25519_line(key: bytes = bytes(range(32)), comment="operator@bean") -> str:
    blob = wire(b"ssh-ed25519", key)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


def sk_line(key: bytes = bytes(range(32))) -> str:
    blob = wire(b"sk-ssh-ed25519@openssh.com", key, b"ssh:")
    return f"sk-ssh-ed25519@openssh.com {base64.b64encode(blob).decode()}"


def rsa_line(bits: int = 2048, e: int = 65537) -> str:
    n = (1 << (bits - 1)) | 0xC0FFEE
    blob = wire(b"ssh-rsa", e.to_bytes((e.bit_length() + 7) // 8, "big"),
                n.to_bytes((bits + 7) // 8, "big"))
    return f"ssh-rsa {base64.b64encode(blob).decode()} rsa@bean"


class ValidateDropkeyTest(unittest.TestCase):
    def test_accepts_ed25519_sk_and_rsa(self):
        self.assertEqual(len(dropkey.validate_pubkey_bytes(ed25519_line().encode())), 1)
        self.assertEqual(len(dropkey.validate_pubkey_bytes(sk_line().encode())), 1)
        self.assertEqual(len(dropkey.validate_pubkey_bytes(rsa_line().encode())), 1)

    def test_accepts_multiple_keys_up_to_five(self):
        data = ("\n".join(ed25519_line() for _ in range(5))).encode()
        self.assertEqual(len(dropkey.validate_pubkey_bytes(data)), 5)

    def test_rejects_more_than_five_keys(self):
        data = ("\n".join(ed25519_line() for _ in range(6))).encode()
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(data)

    def test_rejects_authorized_keys_options(self):
        for prefix in ('command="id"', "environment=\"A=1\"", "permitopen=\"x:22\"",
                       "no-touch-required", "verify-required"):
            line = f"{prefix} {ed25519_line()}"
            with self.assertRaises(dropkey.DropKeyError, msg=prefix):
                dropkey.validate_pubkey_bytes(line.encode())

    def test_rejects_private_key(self):
        data = b"-----BEGIN OPENSSH PRIVATE KEY-----\nbGlnaHQ=\n-----END OPENSSH PRIVATE KEY-----\n"
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(data)

    def test_rejects_oversize_and_empty_and_garbage(self):
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(b"A" * 4097)
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(b"")
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(b"not a key at all")
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(b"ssh-ed25519 !!!notbase64!!!")
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(b"ssh-ed25519-cert-v01@openssh.com AAAA")

    def test_rejects_small_rsa_and_bad_ed25519_length(self):
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(rsa_line(bits=1024).encode())
        blob = wire(b"ssh-ed25519", b"short")
        line = f"ssh-ed25519 {base64.b64encode(blob).decode()}"
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(line.encode())

    def test_rejects_shell_metacharacters(self):
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(f"{ed25519_line()}; rm -rf /".encode())
        with self.assertRaises(dropkey.DropKeyError):
            dropkey.validate_pubkey_bytes(f"{ed25519_line()} $(id)".encode())

    def test_apply_installs_0600_and_shreds_unless_keep(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "daedalus-ssh.pub"
            dest = Path(tmp) / "run" / "authorized_keys"
            src.write_text(ed25519_line() + "\n")
            lines = dropkey.apply_dropkey(str(src), str(dest), keep=False)
            self.assertEqual(len(lines), 1)
            self.assertEqual(oct(dest.stat().st_mode & 0o777), "0o600")
            self.assertFalse(src.exists(), "source must be shredded/removed")

            src.write_text(ed25519_line() + "\n")
            dropkey.apply_dropkey(str(src), str(dest), keep=True)
            self.assertTrue(src.exists(), "keep marker must preserve source")

    def test_apply_invalid_leaves_source_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "daedalus-ssh.pub"
            dest = Path(tmp) / "authorized_keys"
            bad = 'command="id" ' + ed25519_line() + "\n"
            src.write_text(bad)
            with self.assertRaises(dropkey.DropKeyError):
                dropkey.apply_dropkey(str(src), str(dest))
            self.assertEqual(src.read_text(), bad)
            self.assertFalse(dest.exists())

    def test_main_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "k.pub"
            dest = Path(tmp) / "ak"
            self.assertEqual(dropkey.main(["--pubkey-file", str(src), "--dest", str(dest)]), 2)
            src.write_text("garbage\n")
            self.assertEqual(dropkey.main(["--pubkey-file", str(src), "--dest", str(dest)]), 1)
            src.write_text(ed25519_line() + "\n")
            self.assertEqual(dropkey.main(
                ["--pubkey-file", str(src), "--dest", str(dest), "--apply",
                 "--keep-marker", str(Path(tmp) / "keep")]), 0)
            self.assertTrue(dest.exists())


SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
WRONG_PUB = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
NOW = datetime(2026, 1, 15, tzinfo=timezone.utc)


def make_manifest(version="1.2.0", release_date="2026-01-01T00:00:00Z", **over):
    manifest = {
        "version": version,
        "release_date": release_date,
        "channel": "stable",
        "nix_store_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-daedalus-system",
        "sha256": hashlib.sha256(b"artifact").hexdigest(),
        "min_ram_mb": 2048,
        "changelog": "security fixes",
    }
    manifest.update(over)
    return manifest


def signed(manifest: dict):
    raw = json.dumps(manifest, sort_keys=True).encode()
    return raw, ota.ed25519_sign(PUB, SEED, raw)


class OtaVerifyTest(unittest.TestCase):
    def test_accepts_valid_signature(self):
        raw, sig = signed(make_manifest())
        self.assertTrue(ota.verify_manifest_signature(raw, sig.hex().encode(), [PUB]))
        self.assertTrue(ota.verify_manifest_signature(raw, base64.b64encode(sig), [PUB]))
        # minisig-style: comment line + base64(8-byte keyid ++ sig)
        mini = (b"untrusted comment: signature from daedalus release key\n"
                + base64.b64encode(b"\x00" * 8 + sig) + b"\n")
        self.assertTrue(ota.verify_manifest_signature(raw, mini, [PUB]))

    def test_rejects_tampered_manifest(self):
        raw, sig = signed(make_manifest())
        tampered = raw.replace(b"1.2.0", b"9.9.9")
        self.assertFalse(ota.verify_manifest_signature(tampered, sig, [PUB]))

    def test_rejects_wrong_key_and_missing_signature(self):
        raw, sig = signed(make_manifest())
        self.assertFalse(ota.verify_manifest_signature(raw, sig, [WRONG_PUB]))
        self.assertFalse(ota.verify_manifest_signature(raw, b"garbage", [PUB]))
        self.assertFalse(ota.verify_manifest_signature(raw, sig, []))

    def test_status_verified_newer_version(self):
        raw, sig = signed(make_manifest())
        status = ota.build_status(raw, sig, [PUB], current_version="1.1.0",
                                  available_ram_mb=8192, now=NOW)
        self.assertTrue(status["signatureVerified"])
        self.assertTrue(status["updateAvailable"])
        self.assertEqual(status["version"], "1.2.0")
        self.assertIsNone(status["error"])

    def test_status_rejects_downgrade_and_same_version(self):
        raw, sig = signed(make_manifest(version="1.0.0"))
        for current in ("1.1.0", "1.0.0"):
            status = ota.build_status(raw, sig, [PUB], current_version=current,
                                      available_ram_mb=8192, now=NOW)
            self.assertTrue(status["signatureVerified"], status)
            self.assertFalse(status["updateAvailable"], status)
            self.assertIn("not newer", status["error"])

    def test_status_rejects_expired_and_future(self):
        raw, sig = signed(make_manifest(release_date="2025-01-01T00:00:00Z"))
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, max_age_days=180, now=NOW)
        self.assertFalse(status["updateAvailable"])
        self.assertFalse(status["signatureVerified"])
        self.assertIn("expired", status["error"])

        raw, sig = signed(make_manifest(release_date="2027-01-01T00:00:00Z"))
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        self.assertFalse(status["updateAvailable"])
        self.assertIn("future", status["error"])

    def test_status_rejects_bad_signature_and_low_ram(self):
        raw, sig = signed(make_manifest())
        status = ota.build_status(raw, sig, [WRONG_PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        self.assertFalse(status["signatureVerified"])
        self.assertFalse(status["updateAvailable"])

        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=1024, now=NOW)
        self.assertFalse(status["updateAvailable"])
        self.assertIn("RAM", status["error"])

    def test_status_written_cleanly(self):
        raw, sig = signed(make_manifest())
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "status.json")
            ota.write_status(status, path)
            loaded = json.loads(Path(path).read_text())
            self.assertEqual(loaded["version"], "1.2.0")
            self.assertTrue(loaded["updateAvailable"])

    def test_apply_requires_verified_and_checks_sha256(self):
        raw, sig = signed(make_manifest())
        good_status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                       available_ram_mb=8192, now=NOW)
        bad_status = dict(good_status, updateAvailable=False)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ota.OtaError):
                ota.apply_update(bad_status, raw, state_path=f"{tmp}/s.json", dry_run=True)
            artifact = Path(tmp) / "img.bin"
            artifact.write_bytes(b"artifact")
            state = ota.apply_update(good_status, raw, artifact=str(artifact),
                                     state_path=f"{tmp}/s.json", dry_run=True)
            self.assertEqual(state["triesLeft"], 2)
            artifact.write_bytes(b"tampered")
            with self.assertRaises(ota.OtaError):
                ota.apply_update(good_status, raw, artifact=str(artifact),
                                 state_path=f"{tmp}/s.json", dry_run=True)

    def test_apply_stages_boot_generation_and_records_previous(self):
        raw, sig = signed(make_manifest())
        good_status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                       available_ram_mb=8192, now=NOW)
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.txt"
            prev_file = Path(tmp) / "previous-generation"
            real_reader = ota._read_current_system
            ota._read_current_system = lambda: "/nix/store/fake-prev-system"
            try:
                state = ota.apply_update(
                    good_status, raw,
                    state_path=str(Path(tmp) / "s.json"),
                    stage_command=f"printf '%s' '{{path}}' > {staged}",
                    boot_arm_command="true",
                    reboot_command=None,
                    previous_generation_path=str(prev_file))
            finally:
                ota._read_current_system = real_reader
            # The custom stage command receives the manifest store path.
            self.assertEqual(staged.read_text(), json.loads(raw.decode())["nix_store_path"])
            # Rollback bookkeeping: replaced generation persisted twice.
            self.assertEqual(state["previousGeneration"], "/nix/store/fake-prev-system")
            self.assertEqual(prev_file.read_text().strip(), "/nix/store/fake-prev-system")

    def test_installed_generation_selects_candidate_and_rolls_back_after_last_attempt(self):
        manifest = make_manifest()
        raw, sig = signed(manifest)
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        candidate = manifest["nix_store_path"]
        previous = "/nix/store/" + "b" * 32 + "-nixos-previous"
        profile = "/nix/var/nix/profiles/system"
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(ota, "_read_current_system", return_value=previous) as booted, \
                patch.object(ota, "_check_system"), \
                patch.object(ota.subprocess, "check_output", return_value=manifest["sha256"]) as digest, \
                patch.object(ota.subprocess, "run") as run:
            state, prev = f"{tmp}/state", f"{tmp}/previous"
            ota.apply_update(status, raw, state_path=state, previous_generation_path=prev)
            digest.assert_called_once_with(["nix-hash", "--type", "sha256", candidate], text=True)
            self.assertEqual(run.call_args_list, [
                call(["nix-store", "--verify-path", candidate], check=True),
                call(["nix-env", "--profile", profile, "--set", candidate], check=True),
                call([candidate + "/bin/switch-to-configuration", "boot"], check=True),
            ])
            run.reset_mock()
            with self.assertRaises(ota.OtaError):
                ota.apply_update(status, raw, state_path=state, previous_generation_path=prev)
            # Unrelated boots never consume staged attempts.
            ota.settle_boot(False, state, prev, "systemctl reboot")
            run.assert_not_called()
            booted.return_value = candidate
            ota.settle_boot(False, state, prev, "systemctl reboot")
            self.assertEqual(json.loads(Path(state).read_text())["triesLeft"], 1)
            run.assert_called_once_with("systemctl reboot", shell=True, check=True)
            run.reset_mock()
            ota.settle_boot(False, state, prev, "systemctl reboot")
            self.assertEqual(run.call_args_list, [
                call(["nix-env", "--profile", profile, "--set", previous], check=True),
                call([previous + "/bin/switch-to-configuration", "boot"], check=True),
                call("systemctl reboot", shell=True, check=True),
            ])
            self.assertEqual(json.loads(Path(state).read_text())["status"], "rolled-back")
            self.assertFalse(Path(prev).exists())
            run.reset_mock()
            ota.settle_boot(False, state, prev, "systemctl reboot")
            run.assert_not_called()

    def test_failed_stage_persists_stage_failed_even_when_rollback_select_fails(self):
        """P0-3 defect 2: a failing switch-to-configuration must never leave 'staged'."""
        manifest = make_manifest()
        raw, sig = signed(manifest)
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        previous = "/nix/store/" + "b" * 32 + "-nixos-previous"

        def failing_run(cmd, **kw):
            if cmd[-1] == "boot":  # both candidate and rollback re-select fail
                raise ota.subprocess.CalledProcessError(1, cmd)

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(ota, "_read_current_system", return_value=previous), \
                patch.object(ota, "_check_system"), \
                patch.object(ota.subprocess, "check_output", return_value=manifest["sha256"]), \
                patch.object(ota.subprocess, "run", side_effect=failing_run):
            state, prev = f"{tmp}/state", f"{tmp}/previous"
            with self.assertRaises(ota.subprocess.CalledProcessError):
                ota.apply_update(status, raw, state_path=state, previous_generation_path=prev)
            self.assertEqual(json.loads(Path(state).read_text())["status"], "stage-failed")
            # Not wedged: the next apply is not refused as "already staged".
            with self.assertRaises(ota.subprocess.CalledProcessError):
                ota.apply_update(status, raw, state_path=state, previous_generation_path=prev)

    def test_healthy_generation_disarms_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(ota, "_read_current_system", return_value="candidate"), \
                patch.object(ota.subprocess, "run") as run:
            state, prev = f"{tmp}/state", f"{tmp}/previous"
            Path(prev).write_text("older")
            ota.write_status({"status": "staged", "nixStorePath": "candidate", "triesLeft": 1,
                              "previousGeneration": "older"}, state)
            ota.settle_boot(True, state, prev, "systemctl reboot")
            self.assertFalse(Path(prev).exists())
            self.assertEqual(json.loads(Path(state).read_text())["status"], "healthy")
            ota.settle_boot(False, state, prev, "systemctl reboot")
            run.assert_not_called()

    def test_installed_generation_hash_mismatch_does_not_select_boot(self):
        raw, sig = signed(make_manifest())
        status = ota.build_status(raw, sig, [PUB], current_version="1.0.0",
                                  available_ram_mb=8192, now=NOW)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(ota, "_read_current_system", return_value="previous"), \
                patch.object(ota, "_check_system"), \
                patch.object(ota.subprocess, "check_output", return_value="0" * 64), \
                patch.object(ota.subprocess, "run") as run:
            with self.assertRaisesRegex(ota.OtaError, "SHA256 mismatch"):
                ota.apply_update(status, raw, state_path=f"{tmp}/state",
                                 previous_generation_path=f"{tmp}/previous")
            run.assert_called_once_with(["nix-store", "--verify-path", make_manifest()["nix_store_path"]],
                                        check=True)
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_apply_cli_healthcheck_skips_empty_node_unit(self):
        seen = {}
        real_healthcheck = ota.healthcheck

        def fake(units, **kw):
            seen["units"] = list(units)
            return True

        ota.healthcheck = fake
        try:
            rc = ota.main(["--healthcheck", "--node-unit=", "--health-timeout", "0"])
        finally:
            ota.healthcheck = real_healthcheck
        self.assertEqual(rc, 0)
        self.assertEqual(seen["units"], ["caddy.service", "bean-wallet.service"])

    def test_healthcheck_runner_failure_is_unhealthy_not_crash(self):
        # A missing systemctl (or no permission) makes the default runner
        # report inactive — never raise — so the check fails closed.
        ok = ota.healthcheck(["missing.service"], health_url="http://127.0.0.1:9/",
                             timeout_s=0, interval_s=0,
                             sleep_fn=lambda _s: None)
        self.assertFalse(ok)

    def test_apply_cli_requires_confirm_and_check_never_reboots(self):
        raw, sig = signed(make_manifest())
        with tempfile.TemporaryDirectory() as tmp:
            mpath = Path(tmp) / "manifest.json"
            spath = Path(tmp) / "manifest.json.minisig"
            status_path = Path(tmp) / "status.json"
            mpath.write_bytes(raw)
            spath.write_bytes(sig.hex().encode())
            common = ["--manifest", str(mpath), "--signature", str(spath),
                      "--max-age-days", "3650",
                      "--pubkey", PUB.hex(), "--current-version", "1.0.0",
                      "--available-ram-mb", "8192", "--status-file", str(status_path),
                      "--state-file", str(Path(tmp) / "state.json")]
            # --check with a reboot command that would create a marker file:
            marker = Path(tmp) / "rebooted"
            rc = ota.main(["--check", *common,
                           "--reboot-command", f"touch {marker}"])
            self.assertEqual(rc, 0)
            self.assertFalse(marker.exists(), "--check must never reboot")
            # --apply without --confirm refuses and stages nothing
            rc = ota.main(["--apply", *common])
            self.assertEqual(rc, 1)
            self.assertFalse((Path(tmp) / "state.json").exists())
            # --apply with confirm + dry-run stages state, still no reboot
            rc = ota.main(["--apply", "--confirm", "--dry-run", *common,
                           "--reboot-command", f"touch {marker}"])
            self.assertEqual(rc, 0)
            self.assertTrue((Path(tmp) / "state.json").exists())
            self.assertFalse(marker.exists())

    def test_healthcheck_polls_until_healthy(self):
        calls = {"n": 0}

        def runner(_unit):
            calls["n"] += 1
            return calls["n"] > 2

        ok = ota.healthcheck(["a.service"], health_url=None, timeout_s=10,
                             interval_s=0, runner=runner, sleep_fn=lambda _s: None)
        self.assertTrue(ok)

    def test_healthcheck_times_out(self):
        ok = ota.healthcheck(["a.service"], health_url=None, timeout_s=0,
                             interval_s=0, runner=lambda _u: False,
                             sleep_fn=lambda _s: None)
        self.assertFalse(ok)

    def test_manifest_validation_rejects_bad_fields(self):
        for over in ({"sha256": "xyz"}, {"nix_store_path": "/tmp/evil"},
                     {"min_ram_mb": 0}, {"version": "1.2"}):
            raw, sig = signed(make_manifest(**over))
            status = ota.build_status(raw, sig, [PUB], current_version="0.1.0",
                                      available_ram_mb=8192, now=NOW)
            self.assertFalse(status["updateAvailable"], (over, status))


if __name__ == "__main__":
    unittest.main(verbosity=2)
