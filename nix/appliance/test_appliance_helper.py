"""Unit tests for daedalus-appliance-helper.py (pure planning/client logic).

Run: python3 -m unittest nix.appliance.test_appliance_helper
  or: python3 -m unittest discover -s nix/appliance -p 'test_appliance_helper.py'
"""
import importlib.util
import os
import struct
import unittest

_PATH = os.path.join(os.path.dirname(__file__), "daedalus-appliance-helper.py")
_spec = importlib.util.spec_from_file_location("appliance_helper", _PATH)
helper = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helper)

CFG = {"tailscale_bin": "/pinned/daedalus-tailscale",
       "ota_bin": "/pinned/daedalus-ota-direct",
       "ota_status_file": "/run/daedalus-ota/status.json",
       "tailscale_finalize_bin": "/pinned/finalize"}


class PlanRequestTest(unittest.TestCase):
    def test_tailscale_argv_pinned(self):
        plan = helper.plan_request({"action": "tailscale.start-login"}, CFG)
        self.assertEqual(plan["argv"], ["/pinned/daedalus-tailscale", "--start-login"])
        self.assertIsNone(plan["stdin"])

    def test_connect_authkey_goes_to_stdin_never_argv(self):
        plan = helper.plan_request(
            {"action": "tailscale.connect-authkey", "authkey": "tskey-auth-x",
             "hostname": "daedalus-pi", "tags": "tag:appliance",
             "loginServer": "https://headscale.example.org"}, CFG)
        self.assertEqual(
            plan["argv"],
            ["/pinned/daedalus-tailscale", "--connect-authkey",
             "--hostname", "daedalus-pi", "--tags", "tag:appliance",
             "--login-server", "https://headscale.example.org"])
        self.assertEqual(plan["stdin"], "tskey-auth-x\n")
        self.assertNotIn("tskey-auth-x", " ".join(plan["argv"]))

    def test_tailscale_rejects_malformed_options_without_echo(self):
        for req in (
            {"action": "tailscale.start-login", "hostname": "bad;id"},
            {"action": "tailscale.start-login", "tags": "notatag"},
            {"action": "tailscale.start-login", "loginServer": "http://insecure.local"},
            {"action": "tailscale.disconnect", "hostname": "daedalus"},
        ):
            resp = helper.handle_request(req, CFG)
            self.assertEqual(resp["exitCode"], 2)
            self.assertNotIn("bad;id", resp["stderr"])
            self.assertNotIn("insecure.local", resp["stderr"])

    def test_ota_apply_adds_confirm_server_side(self):
        plan = helper.plan_request({"action": "ota.apply"}, CFG)
        self.assertEqual(plan["argv"], ["/pinned/daedalus-ota-direct", "--apply", "--confirm"])

    def test_unexpected_fields_rejected_fail_closed(self):
        for req in ({"action": "ota.apply", "manifest": "https://evil/x"},
                    {"action": "tailscale.status", "tailscale_bin": "/evil"},
                    {"action": "tailscale.start-login", "authkey": "x"},
                    {"action": "shell", "cmd": "id"},
                    {"action": "tailscale.connect-authkey"}):
            with self.assertRaises(helper.HelperError):
                helper.plan_request(req, CFG)

    def test_unconfigured_binaries_fail_closed(self):
        with self.assertRaises(helper.HelperError):
            helper.plan_request({"action": "ota.apply"}, {**CFG, "ota_bin": ""})
        resp = helper.handle_request({"action": "tailscale.disconnect"},
                                     {**CFG, "tailscale_bin": ""})
        self.assertEqual(resp["exitCode"], 2)
        self.assertFalse(resp["ok"])

    def test_rejection_never_echoes_secret(self):
        resp = helper.handle_request(
            {"action": "tailscale.connect-authkey", "authkey": "tskey-auth-secret",
             "extra": 1}, CFG)
        self.assertNotIn("tskey-auth-secret", resp["stderr"])


class ClientRequestTest(unittest.TestCase):
    def test_tailscale_flags(self):
        self.assertEqual(helper.client_request("tailscale", ["--status"], b""),
                         {"action": "tailscale.status"})
        self.assertEqual(
            helper.client_request(
                "tailscale",
                ["--connect-authkey", "--hostname", "pi4", "--login-server", "https://hs.example.org"],
                b"tskey-auth-k\n"),
            {"action": "tailscale.connect-authkey", "authkey": "tskey-auth-k",
             "hostname": "pi4", "loginServer": "https://hs.example.org"})

    def test_tailscale_rejects_extra_or_unknown_args(self):
        for argv in ([], ["--status", "--disconnect"], ["--bootstrap-dropfile", "/x"],
                     ["--connect-authkey", "tskey-auth-on-argv"],
                     ["--disconnect", "--hostname", "pi4"]):
            with self.assertRaises(helper.ClientUsageError):
                helper.client_request("tailscale", argv, b"")

    def test_ota_client_drops_client_supplied_args(self):
        self.assertEqual(helper.client_request("ota", ["--apply"], b""),
                         {"action": "ota.apply"})
        self.assertEqual(
            helper.client_request("ota", ["--apply", "--confirm", "--status-file", "/run/daedalus-ota/status.json"], b""),
            {"action": "ota.apply"})
        for argv in (["--apply", "--manifest", "https://evil"], ["--check", "--pubkey", "x"], []):
            with self.assertRaises(helper.ClientUsageError):
                helper.client_request("ota", argv, b"")


class PeercredTest(unittest.TestCase):
    def test_parse_peercred_uid(self):
        blob = struct.pack("iII", 1234, 999, 888)
        self.assertEqual(helper.parse_peercred(blob), 999)


def _repo_root() -> str:
    """Walk up from this file to the repository root (the dir holding PLAN.md)."""
    here = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(here, "PLAN.md")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            raise unittest.SkipTest("repository root not found")
        here = parent


class RepoHygieneTest(unittest.TestCase):
    """Regression guards for rejected patterns (audit 4 appendix B / P1-5).

    The deliberately insecure RED-PATH helper must never exist in this
    tree; test collection must never be shadowed by a module-level
    ``def test():``; and no check may assert a canonical cardano-bean
    unit disabled while the wallet declares it wanted.
    """

    def test_no_module_level_test_shadows(self):
        root = _repo_root()
        offenders = []
        for dirpath, dirnames, filenames in os.walk(os.path.join(root, "nix")):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                if not (name.startswith("test_") and name.endswith(".py")):
                    continue
                with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                    for line in fh:
                        if line.startswith("def test("):
                            offenders.append(os.path.join(dirpath, name))
                            break
        self.assertEqual(offenders, [])

    def test_no_red_path_references(self):
        # Needles are assembled so this file itself does not contain them.
        needles = ["daedalus-" + "red-path", "daedalus_" + "red_" + "path"]
        root = _repo_root()
        offenders = []
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "dist", "result"}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for name in filenames:
                if name == "CHANGELOG.md":
                    continue
                if not name.endswith((".py", ".nix", ".md", ".ts", ".js", ".mjs", ".json")):
                    continue
                path = os.path.join(dirpath, name)
                try:
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
                if any(n in text for n in needles):
                    offenders.append(path)
        self.assertEqual(offenders, [])

    def test_no_blanket_cardano_bean_disable(self):
        root = _repo_root()
        offenders = []
        for name in ("check-nixos-module.nix", "check-multi-network.nix", "check-images.nix"):
            for base in ("nix/appliance", "nix/appliance/images"):
                path = os.path.join(root, base, name)
                if not os.path.exists(path):
                    continue
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                if "cardano-bean" in text and "enable = false" in text:
                    offenders.append(path)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
