#!/usr/bin/env python3
"""Unit tests for vpnctl_provision's pure builders.

No root, no network, no Xray: everything here is string/dict generation plus the
hop-token codec. Run:  python3 -m unittest discover -s tests -v
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.path.join(os.path.dirname(HERE), "vpnctl_provision.py")


def load_provision():
    spec = importlib.util.spec_from_file_location("vpnctl_provision", MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# What ends up inside the token (the field names the entry consumes).
HOP = {"name": "entry", "exit_ip": "176.117.79.144", "hop_port": 24443,
       "sni": "nl.example.com", "pbk": "PUB", "sid": "abc123", "uuid": "uuid-1"}
# The same values as hop_token() arguments.
HOP_ARGS = {"name": "entry", "exit_ip": "176.117.79.144", "hop_port": 24443,
            "sni": "nl.example.com", "public_key": "PUB", "short_id": "abc123",
            "client_id": "uuid-1"}


class HopTokenTests(unittest.TestCase):
    def setUp(self):
        self.p = load_provision()

    def test_roundtrip_preserves_every_field(self):
        token = self.p.hop_token(**HOP_ARGS)
        parsed = self.p.parse_hop_token(token)
        for key, value in HOP.items():
            self.assertEqual(parsed[key], value)
        self.assertEqual(parsed["v"], 1)

    def test_token_is_one_line_and_url_safe(self):
        token = self.p.hop_token(**HOP_ARGS)
        self.assertNotIn("\n", token)
        self.assertTrue(all(c.isalnum() or c in "-_" for c in token))

    def test_garbage_is_rejected(self):
        with self.assertRaises(ValueError):
            self.p.parse_hop_token("not-a-token")

    def test_missing_field_is_rejected(self):
        import base64
        import json
        raw = base64.urlsafe_b64encode(json.dumps({"v": 1, "exit_ip": "1.2.3.4"}).encode())
        with self.assertRaises(ValueError):
            self.p.parse_hop_token(raw.decode().rstrip("="))

    def test_future_version_is_rejected(self):
        import base64
        import json
        full = dict(HOP, v=2)
        raw = base64.urlsafe_b64encode(json.dumps(full).encode()).decode().rstrip("=")
        with self.assertRaises(ValueError):
            self.p.parse_hop_token(raw)


class EntryConfigTests(unittest.TestCase):
    def setUp(self):
        self.p = load_provision()
        self.cfg = self.p.entry_xray_config(
            domain="ru.example.com", private_key="PRIV", short_id="sid1",
            path="/deadbeef", clients=[{"id": "c1", "email": "lucky"}], hop=HOP)

    def test_inbound_is_self_steal(self):
        inbound = self.cfg["inbounds"][0]
        reality = inbound["streamSettings"]["realitySettings"]
        self.assertEqual(inbound["port"], 443)
        self.assertEqual(reality["target"], "127.0.0.1:8443")
        self.assertEqual(reality["serverNames"], ["ru.example.com"])
        self.assertEqual(reality["privateKey"], "PRIV")
        self.assertEqual(inbound["streamSettings"]["network"], "xhttp")

    def test_outbound_points_at_the_exit(self):
        ob = self.cfg["outbounds"][0]
        self.assertEqual(ob["tag"], "exit")
        self.assertEqual(ob["settings"]["vnext"][0]["address"], HOP["exit_ip"])
        self.assertEqual(ob["settings"]["vnext"][0]["port"], HOP["hop_port"])
        self.assertEqual(ob["streamSettings"]["realitySettings"]["publicKey"], HOP["pbk"])

    def test_there_is_a_blackhole_and_no_freedom_default(self):
        tags = [o["tag"] for o in self.cfg["outbounds"]]
        self.assertIn("blackhole", tags)
        self.assertIn("direct", tags)
        # the catch-all rule must go to the exit, never to direct
        self.assertEqual(self.cfg["routing"]["rules"][-1]["outboundTag"], "exit")

    def test_blocklist_rule_comes_before_ru_direct(self):
        rules = self.cfg["routing"]["rules"]
        self.assertEqual(rules[0]["ip"], ["geoip:ru-blocked"])
        self.assertEqual(rules[0]["outboundTag"], "exit")
        self.assertEqual(rules[1]["domain"], ["geosite:category-ru"])
        self.assertEqual(rules[1]["outboundTag"], "direct")

    def test_sniffing_is_on_and_route_only(self):
        sn = self.cfg["inbounds"][0]["sniffing"]
        self.assertTrue(sn["enabled"])
        self.assertTrue(sn["routeOnly"])


class ExitConfigTests(unittest.TestCase):
    def setUp(self):
        self.p = load_provision()
        self.cfg = self.p.exit_xray_config("nl.example.com", "PRIV", "sid1",
                                          [{"id": "u1", "email": "entry"}], 24443)

    def test_single_inbound_on_the_hop_port(self):
        self.assertEqual(len(self.cfg["inbounds"]), 1)
        self.assertEqual(self.cfg["inbounds"][0]["port"], 24443)
        self.assertEqual(
            self.cfg["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"],
            ["nl.example.com"])

    def test_only_freedom_outbound(self):
        self.assertEqual([o["tag"] for o in self.cfg["outbounds"]], ["direct"])


class NginxAndFirewallTests(unittest.TestCase):
    def setUp(self):
        self.p = load_provision()

    def test_entry_vhost_has_both_listeners_and_root(self):
        v = self.p.nginx_entry_vhost("ru.example.com", "/etc/letsencrypt/live/ru.example.com",
                                     "/var/www/vpnctl-ru.example.com")
        self.assertIn("listen 127.0.0.1:8443 ssl", v)
        self.assertIn("server_name ru.example.com;", v)
        self.assertIn("root /var/www/vpnctl-ru.example.com;", v)
        self.assertIn("/etc/letsencrypt/live/ru.example.com/fullchain.pem", v)
        self.assertIn("acme-challenge", v)

    def test_firewall_restricts_hop_port_when_entry_ip_known(self):
        conf = self.p.nftables_conf("89.125.121.254", 24443)
        self.assertIn("ip saddr 89.125.121.254 tcp dport 24443 accept", conf)
        self.assertIn("policy drop", conf)
        self.assertIn("tcp dport { 22, 80, 443 } accept", conf)

    def test_entry_firewall_has_no_hop_port(self):
        # the entry never accepts the hop port; only the exit does, and only
        # from the entry's address
        conf = self.p.nftables_conf(None, 24443)
        self.assertNotIn("24443", conf)
        self.assertNotIn("ip saddr", conf)

    def test_unit_points_at_the_config(self):
        unit = self.p.xray_unit("/opt/gw/config.json")
        self.assertIn("ExecStart=/usr/local/bin/xray run -c /opt/gw/config.json", unit)
        self.assertIn("XRAY_LOCATION_ASSET=", unit)


if __name__ == "__main__":
    unittest.main(verbosity=2)
