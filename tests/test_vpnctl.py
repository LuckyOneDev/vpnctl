#!/usr/bin/env python3
"""Unit tests for vpnctl's pure logic. No network, no root, no Xray needed.

Run:  python3 -m unittest discover -s tests -v
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "vpnctl")


def load_tool(entry_cfg: str, env_file: str):
    """Import vpnctl with paths pointed at temp files (constants are read at import)."""
    os.environ["VPN_ENTRY_CFG"] = entry_cfg
    os.environ["VPN_ENV_FILE"] = env_file
    os.environ["VPN_PUBLIC_KEY"] = "TEST_PUBLIC_KEY"
    spec = importlib.util.spec_from_loader("vpnctl", loader=None, origin=TOOL)
    mod = importlib.util.module_from_spec(spec)
    with open(TOOL, encoding="utf-8") as fh:
        source = fh.read()
    exec(compile(source, TOOL, "exec"), mod.__dict__)  # noqa: S102 - loading a script, not untrusted code
    return mod


def sample_cfg() -> dict:
    return {
        "inbounds": [{
            "port": 443, "protocol": "vless",
            "settings": {"clients": [{"id": "11111111-2222-3333-4444-555555555555",
                                      "email": "lucky-pc"}]},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "realitySettings": {"shortIds": ["abcd1234"]},
                "xhttpSettings": {"host": "ru.better-dice.com",
                                  "path": "/a7f3d91c4e2b58f06d135a9c"},
            },
        }],
        "outbounds": [
            {"tag": "exit", "protocol": "vless",
             "settings": {"vnext": [{"address": "176.117.79.144", "port": 24443}]},
             "streamSettings": {"realitySettings": {"serverName": "nl.better-dice.com"}}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blackhole", "protocol": "blackhole"},
        ],
    }


class VpnctlCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg_path = os.path.join(self.tmp, "config.json")
        self.env_path = os.path.join(self.tmp, "vpnctl.env")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(sample_cfg(), fh)
        with open(self.env_path, "w", encoding="utf-8") as fh:
            fh.write("# comment\nNTFY_TOPIC=vpn-test\nTG_CHAT=42\n")
        self.v = load_tool(self.cfg_path, self.env_path)

    # --- config helpers ----------------------------------------------------
    def test_inbound_selects_port_443(self):
        self.assertEqual(self.v.inbound(sample_cfg())["protocol"], "vless")

    def test_inbound_missing_raises(self):
        with self.assertRaises(SystemExit):
            self.v.inbound({"inbounds": [{"port": 8080}]})

    def test_exit_outbound_is_first(self):
        self.assertEqual(self.v.exit_outbound(sample_cfg())["tag"], "exit")

    def test_save_load_roundtrip(self):
        cfg = sample_cfg()
        cfg["inbounds"][0]["settings"]["clients"].append({"id": "x", "email": "new"})
        self.v.save(self.cfg_path, cfg)
        with open(self.cfg_path, encoding="utf-8") as fh:
            saved = json.load(fh)
        self.assertEqual(saved["inbounds"][0]["settings"]["clients"][-1]["email"], "new")

    # --- link generation ---------------------------------------------------
    def test_vless_link_contains_all_parameters(self):
        link = self.v.vless_link(sample_cfg(), "lucky-pc")
        for needle in ("vless://", "11111111-2222-3333-4444-555555555555",
                       "ru.better-dice.com:443", "security=reality", "sid=abcd1234",
                       "pbk=TEST_PUBLIC_KEY", "fp=firefox",
                       "path=%2Fa7f3d91c4e2b58f06d135a9c", "mode=auto", "#lucky-pc"):
            self.assertIn(needle, link)

    def test_vless_link_unknown_client_raises(self):
        with self.assertRaises(SystemExit):
            self.v.vless_link(sample_cfg(), "nobody")

    # --- self-update helper ------------------------------------------------
    def test_parse_version_finds_version_line(self):
        src = '#!/usr/bin/env python3\n"""doc"""\nVERSION = "1.2.3"\nX = 1\n'
        self.assertEqual(self.v.parse_version(src), "1.2.3")

    def test_parse_version_returns_empty_when_absent(self):
        self.assertEqual(self.v.parse_version("print('hello')\n"), "")

    # --- env parsing -------------------------------------------------------
    def test_read_env_parses_and_ignores_comments(self):
        env = self.v.read_env()
        self.assertEqual(env["NTFY_TOPIC"], "vpn-test")
        self.assertEqual(env["TG_CHAT"], "42")
        self.assertNotIn("# comment", env)


if __name__ == "__main__":
    unittest.main(verbosity=2)
