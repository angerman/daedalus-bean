"""Unit tests for daedalus-tailscale.py (zero-SSH Tailscale onboarding).

Run: python3 -m unittest nix/appliance/images/scripts/test_tailscale_onboarding.py
Standard library only. A fake `tailscale` runner stands in for the CLI.
"""

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ts = load_module("daedalus_tailscale", "daedalus-tailscale.py")

VALID_KEY = "tskey-auth-" + "Ab3_" * 8  # 32 chars after the prefix
CONNECTED_JSON = json.dumps({
    "BackendState": "Running",
    "Self": {
        "HostName": "daedalus-bean",
        "DNSName": "daedalus-bean.tail1234.ts.net.",
        "TailscaleIPs": ["100.64.1.2"],
    },
})
DISCONNECTED_JSON = json.dumps({"BackendState": "NeedsLogin", "Self": {}})


class FakeRunner:
    """Records argv/env calls; simulates up/status/cert/logout."""

    def __init__(self, up_rc=0, logout_rc=0, cert_dir=None, login_output=None):
        self.calls = []
        self.up_rc = up_rc
        self.logout_rc = logout_rc
        self.cert_dir = cert_dir
        self.login_output = login_output
        self.logged_out = False

    def __call__(self, args, **kwargs):
        self.calls.append((list(args), dict(kwargs)))
        cmd = args[1] if len(args) > 1 else ""
        if cmd == "up":
            out = self.login_output or ""
            return SimpleNamespace(returncode=self.up_rc, stdout=out, stderr="")
        if cmd == "status":
            body = DISCONNECTED_JSON if self.logged_out else CONNECTED_JSON
            return SimpleNamespace(returncode=0, stdout=body, stderr="")
        if cmd == "cert":
            if self.cert_dir:
                cert = Path(self.cert_dir)
                cert.mkdir(parents=True, exist_ok=True)
                (cert / "tailscale.crt").write_text("cert")
                (cert / "tailscale.key").write_text("key")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd == "logout":
            self.logged_out = True
            return SimpleNamespace(returncode=self.logout_rc, stdout="", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    def find(self, cmd):
        return [(a, k) for a, k in self.calls if len(a) > 1 and a[1] == cmd]


def dropfile_text(**over):
    values = {"TS_AUTHKEY": VALID_KEY}
    values.update(over)
    return "".join(f"{k}={v}\n" for k, v in values.items())


class ParseDropfileTest(unittest.TestCase):
    def test_minimal_defaults_hostname(self):
        cfg = ts.parse_dropfile_bytes(dropfile_text().encode())
        self.assertEqual(cfg["authkey"], VALID_KEY)
        self.assertEqual(cfg["hostname"], "daedalus-bean")
        self.assertEqual(cfg["tags"], [])
        self.assertIsNone(cfg["login_server"])

    def test_full_valid(self):
        cfg = ts.parse_dropfile_bytes(dropfile_text(
            TS_HOSTNAME="bean-node-1",
            TS_TAGS="tag:daedalus,tag:server",
            TS_LOGIN_SERVER="https://headscale.example.com",
        ).encode())
        self.assertEqual(cfg["hostname"], "bean-node-1")
        self.assertEqual(cfg["tags"], ["tag:daedalus", "tag:server"])
        self.assertEqual(cfg["login_server"], "https://headscale.example.com")

    def test_rejects_oversize_empty_and_missing_authkey(self):
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.parse_dropfile_bytes(b"A" * 2049)
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.parse_dropfile_bytes(b"")
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.parse_dropfile_bytes(b"TS_HOSTNAME=bean\n")

    def test_rejects_unknown_duplicate_and_garbage_lines(self):
        for text in (
            dropfile_text(EVIL="x"),
            dropfile_text() + f"TS_AUTHKEY={VALID_KEY}\n",
            dropfile_text() + "not a kv line\n",
            dropfile_text() + "=orphan\n",
        ):
            with self.assertRaises(ts.TailscaleOnboardingError, msg=text[:40]):
                ts.parse_dropfile_bytes(text.encode())

    def test_rejects_bad_authkeys_and_shell_metacharacters(self):
        bad_keys = [
            "tskey-auth-short",
            "tskey-client-" + "A" * 20,
            VALID_KEY + ";rm -rf /",
            VALID_KEY + "$(id)",
            VALID_KEY + "`id`",
            VALID_KEY + "|cat",
            VALID_KEY + " with space",
        ]
        for bad in bad_keys:
            with self.assertRaises(ts.TailscaleOnboardingError, msg=bad):
                ts.parse_dropfile_bytes(dropfile_text(TS_AUTHKEY=bad).encode())
            # Error text must never echo the secret-ish value.
            try:
                ts.validate_authkey(bad)
            except ts.TailscaleOnboardingError as exc:
                self.assertNotIn(bad, str(exc))

    def test_authkey_bounds(self):
        self.assertEqual(ts.validate_authkey("tskey-auth-" + "a" * 16),
                         "tskey-auth-" + "a" * 16)
        self.assertEqual(ts.validate_authkey("tskey-auth-" + "Z9-_" * 64),
                         "tskey-auth-" + "Z9-_" * 64)
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.validate_authkey("tskey-auth-" + "a" * 15)
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.validate_authkey("tskey-auth-" + "a" * 257)
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.validate_authkey(" " + VALID_KEY)

    def test_hostname_validation(self):
        for ok in ("a", "ab", "daedalus-bean", "a" * 63, "node-9"):
            self.assertEqual(ts.validate_hostname(ok), ok)
        # Note: the spec regex ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?$ is
        # applied literally (it permits a trailing hyphen).
        for bad in ("", "-bean", "Bean", "bean_node", "a" * 64,
                    "bean;", "bean$(id)", "bean node"):
            with self.assertRaises(ts.TailscaleOnboardingError, msg=bad):
                ts.validate_hostname(bad)

    def test_tags_validation(self):
        self.assertEqual(ts.validate_tags(""), [])
        self.assertEqual(ts.validate_tags("tag:a-b,tag:x1"),
                         ["tag:a-b", "tag:x1"])
        for bad in ("daedalus", "tag:", "tag:UPPER", "tag:a;rm",
                    "tag:a,,tag:b", "tag:a tag:b"):
            with self.assertRaises(ts.TailscaleOnboardingError, msg=bad):
                ts.validate_tags(bad)

    def test_login_server_validation(self):
        self.assertEqual(
            ts.validate_login_server("https://headscale.example.com/"),
            "https://headscale.example.com")
        self.assertEqual(
            ts.validate_login_server("https://hs.tailnet.ts.net:8443"),
            "https://hs.tailnet.ts.net:8443")
        for bad in ("http://headscale.example.com", "headscale.example.com",
                    "https://", "https://exa mple.com",
                    "https://example.com;rm -rf", "https://user@example.com",
                    "https://exam_ple.com", "ftp://example.com"):
            with self.assertRaises(ts.TailscaleOnboardingError, msg=bad):
                ts.validate_login_server(bad)

    def test_parse_file_missing(self):
        with self.assertRaises(ts.TailscaleOnboardingError):
            ts.parse_dropfile_file("/nonexistent/daedalus-tailscale.env")


class BootstrapTest(unittest.TestCase):
    def _paths(self, tmp):
        return (Path(tmp) / "daedalus-tailscale.env",
                str(Path(tmp) / "run" / "status.json"),
                str(Path(tmp) / "caddy"))

    def test_success_shreds_connects_certs_and_writes_clean_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            drop, status_file, cert_dir = self._paths(tmp)
            drop.write_text(dropfile_text(TS_HOSTNAME="bean-node"))
            runner = FakeRunner(cert_dir=cert_dir)
            rc = ts.bootstrap_dropfile(
                str(drop), runner=runner, status_file=status_file,
                cert_file=f"{cert_dir}/tailscale.crt",
                key_file=f"{cert_dir}/tailscale.key")
            self.assertEqual(rc, 0)
            self.assertFalse(drop.exists(), "drop-file must be shredded")
            ups = runner.find("up")
            self.assertEqual(len(ups), 1)
            argv = ups[0][0]
            self.assertIn(f"--authkey={VALID_KEY}", argv)
            self.assertIn("--hostname=bean-node", argv)
            self.assertIn("--ssh=false", argv)
            certs = runner.find("cert")
            self.assertEqual(len(certs), 1)
            self.assertIn("daedalus-bean.tail1234.ts.net", certs[0][0])
            status = json.loads(Path(status_file).read_text())
            self.assertTrue(status["connected"])
            self.assertEqual(status["fqdn"], "daedalus-bean.tail1234.ts.net")
            self.assertEqual(status["tailscaleIp"], "100.64.1.2")
            self.assertTrue(status["certReady"])
            self.assertNotIn(VALID_KEY, Path(status_file).read_text())

    def test_invalid_format_leaves_file_and_never_calls_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            drop, status_file, cert_dir = self._paths(tmp)
            bad = dropfile_text(TS_AUTHKEY="tskey-auth-bad;rm")
            drop.write_text(bad)
            runner = FakeRunner(cert_dir=cert_dir)
            rc = ts.bootstrap_dropfile(
                str(drop), runner=runner, status_file=status_file,
                cert_file=f"{cert_dir}/tailscale.crt",
                key_file=f"{cert_dir}/tailscale.key")
            self.assertEqual(rc, 1)
            self.assertEqual(drop.read_text(), bad)
            self.assertEqual(runner.find("up"), [])

    def test_up_failure_leaves_file_for_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            drop, status_file, cert_dir = self._paths(tmp)
            drop.write_text(dropfile_text())
            runner = FakeRunner(up_rc=1, cert_dir=cert_dir)
            rc = ts.bootstrap_dropfile(
                str(drop), runner=runner, status_file=status_file,
                cert_file=f"{cert_dir}/tailscale.crt",
                key_file=f"{cert_dir}/tailscale.key")
            self.assertEqual(rc, 1)
            self.assertTrue(drop.exists())
            status = json.loads(Path(status_file).read_text())
            self.assertFalse(status["connected"])

    def test_absent_dropfile_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = ts.bootstrap_dropfile(
                f"{tmp}/nope.env", runner=FakeRunner(),
                status_file=f"{tmp}/status.json")
            self.assertEqual(rc, 2)


class InteractiveModesTest(unittest.TestCase):
    def _common(self, tmp, runner):
        cert_dir = str(Path(tmp) / "caddy")
        runner.cert_dir = cert_dir
        return dict(runner=runner, status_file=f"{tmp}/status.json",
                    cert_file=f"{cert_dir}/tailscale.crt",
                    key_file=f"{cert_dir}/tailscale.key")

    def test_start_login_extracts_auth_url_into_status(self):
        url = "https://login.tailscale.com/a/abc123XYZ_-"
        runner = FakeRunner(
            login_output=f"To authenticate, visit:\n\n{url}\n")
        with tempfile.TemporaryDirectory() as tmp:
            rc = ts.start_login(**self._common(tmp, runner))
            self.assertEqual(rc, 0)
            status = json.loads(Path(f"{tmp}/status.json").read_text())
            self.assertEqual(status["authUrl"], url)
            self.assertFalse(status["connected"])
            argv = runner.find("up")[0][0]
            self.assertIn("--ssh=false", argv)
            self.assertFalse(any(VALID_KEY in a for a in argv))

    def test_extract_auth_url_variants(self):
        self.assertEqual(
            ts.extract_auth_url("visit https://login.tailscale.com/a/x1y2 now"),
            "https://login.tailscale.com/a/x1y2")
        self.assertIsNone(ts.extract_auth_url("no url here"))
        self.assertIsNone(ts.extract_auth_url(None))
        self.assertIsNone(ts.extract_auth_url(""))

    def test_connect_authkey_stdin_never_in_argv(self):
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            common = self._common(tmp, runner)
            main_argv = ["--connect-authkey",
                         "--status-file", common["status_file"],
                         "--cert-file", common["cert_file"],
                         "--key-file", common["key_file"]]
            self.assertFalse(any(VALID_KEY in a for a in main_argv))
            # Patch the subprocess entry point: main() reads the key
            # from stdin and must never place it in any argv.
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(VALID_KEY + "\n")), \
                    mock.patch.object(ts.subprocess, "run", runner):
                rc = ts.main(main_argv)
            self.assertEqual(rc, 0)
            ups = runner.find("up")
            self.assertEqual(len(ups), 1)
            argv, kwargs = ups[0]
            self.assertFalse(any(VALID_KEY in a for a in argv),
                             "authkey must never appear in child argv")
            self.assertEqual(kwargs.get("env", {}).get("TS_AUTHKEY"), VALID_KEY)
            status = json.loads(Path(common["status_file"]).read_text())
            self.assertTrue(status["connected"])
            self.assertNotIn(VALID_KEY,
                             Path(common["status_file"]).read_text())

    def test_connect_authkey_rejects_invalid_without_up(self):
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            rc = ts.connect_with_authkey("not-a-key", **self._common(tmp, runner))
            self.assertEqual(rc, 1)
            self.assertEqual(runner.find("up"), [])

    def test_main_has_no_authkey_flag(self):
        # The key must be unrepresentable in argv: argparse exits (2).
        with self.assertRaises(SystemExit):
            ts.main(["--connect-authkey", "--authkey", VALID_KEY])
        with self.assertRaises(SystemExit):
            ts.main(["--connect-authkey", f"--authkey={VALID_KEY}"])

    def test_disconnect_logs_out_and_writes_disconnected_status(self):
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            common = self._common(tmp, runner)
            rc = ts.disconnect(**common)
            self.assertEqual(rc, 0)
            self.assertEqual(len(runner.find("logout")), 1)
            status = json.loads(Path(common["status_file"]).read_text())
            self.assertFalse(status["connected"])
            self.assertIsNone(status["authUrl"])

    def test_status_parsing_connected_disconnected_garbage(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = f"{tmp}/tailscale.crt"
            key = f"{tmp}/tailscale.key"
            Path(cert).write_text("c")
            Path(key).write_text("k")
            s = ts.parse_tailscale_status_json(CONNECTED_JSON, cert, key)
            self.assertTrue(s["connected"])
            self.assertEqual(s["fqdn"], "daedalus-bean.tail1234.ts.net")
            self.assertTrue(s["certReady"])
            d = ts.parse_tailscale_status_json(DISCONNECTED_JSON, cert, key)
            self.assertFalse(d["connected"])
            g = ts.parse_tailscale_status_json("not json", cert, key,
                                               hostname_fallback="bean")
            self.assertFalse(g["connected"])
            self.assertEqual(g["hostname"], "bean")
            self.assertEqual(
                set(g), {"connected", "hostname", "fqdn", "tailscaleIp",
                         "certReady", "authUrl", "updatedAt"})

    def test_refresh_status_preserves_pending_auth_url(self):
        runner = FakeRunner()
        runner.logged_out = True
        with tempfile.TemporaryDirectory() as tmp:
            common = self._common(tmp, runner)
            ts.write_status(ts._empty_status(
                auth_url="https://login.tailscale.com/a/keepme"),
                common["status_file"])
            rc = ts.refresh_status(**common)
            self.assertEqual(rc, 0)
            status = json.loads(Path(common["status_file"]).read_text())
            self.assertEqual(status["authUrl"],
                             "https://login.tailscale.com/a/keepme")

    def test_build_up_args_never_shell(self):
        cfg = {"hostname": "bean", "tags": ["tag:a"], "login_server": None}
        args = ts.build_up_args(cfg, authkey=VALID_KEY)
        self.assertIsInstance(args, list)
        self.assertEqual(args[1], "up")
        self.assertIn("--advertise-tags=tag:a", args)
        joined = " ".join(args)
        self.assertNotIn(";", joined.replace(f"--authkey={VALID_KEY}", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
