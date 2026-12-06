#!/usr/bin/env python3
"""Provisioning for the two-node Xray chain: `vpnctl init`, `vpnctl hop`, `vpnctl admin`.

This module is deliberately separate from the core CLI. It is imported lazily, so a
problem here can never break `status`, `watch`, `link` or the systemd timers.

Two rules shape everything below:

1. Nothing destructive. Files are created under names this tool owns (`vpnctl-*`),
   the firewall is installed only when the node has none, and every existing file
   is backed up before being replaced.
2. Dry-run by default. `--apply` is required to write anything; without it each
   step prints what it would do.

Pure builders (configs, vhosts, tokens) are at the top and are unit-tested in
tests/test_provision.py. The step runners below them are thin: build, write,
validate, restart, verify.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

VERSION = "0.3.0"

# --- defaults (override per command) -----------------------------------------
PROBE_PORT = 18099          # loopback HTTP proxy used for full-chain checks
ENTRY_INBOUND_PORT = 443    # clients connect here
HOP_PORT = 24443            # entry -> exit
TARGET_PORT = 8443          # nginx on 127.0.0.1 that REALITY steals from
HOP_SITE_DIR = "/var/www/vpnctl-hop"
ACME_WEBROOT = "/var/www/html"
TEMP_CERT_DIR = "/etc/ssl/vpnctl-temp"   # placeholder cert before Let's Encrypt
NGINX_AVAIL = "/etc/nginx/sites-available"
NGINX_ENABLED = "/etc/nginx/sites-enabled"
XRAY_BIN = "/usr/local/bin/xray"
XRAY_ASSET = "/usr/local/share/xray"
BACKUP_DIR = "/var/backups/vpnctl"
SYSCTL_FILE = "/etc/sysctl.d/99-vpnctl.conf"
GEO_URL = ("https://github.com/runetfreedom/russia-blocked-geoip/"
           "releases/latest/download/geoip.dat")
GEOSITE_URL = ("https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"
               "geosite.dat")
XRAY_RELEASE_ZIP = "https://github.com/XTLS/Xray-core/releases/download/{tag}/Xray-linux-64.zip"
XRAY_LATEST_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"

# A neutral page. It says nothing personal and claims nothing; it exists so the
# REALITY target is a real HTTPS site with a real certificate.
DECOY_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Service status</title>
<style>
 body{font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;
      color:#1b1f23;background:#fafbfc}
 main{max-width:44rem;margin:12vh auto;padding:0 1.25rem}
 h1{font-size:1.35rem;margin:0 0 .35rem}
 p{color:#57606a;margin:.4rem 0}
 code{background:#eff2f5;padding:.15rem .35rem;border-radius:.25rem;font-size:.9em}
 footer{margin-top:2.5rem;font-size:.85rem;color:#8c959f}
</style>
</head>
<body>
<main>
  <h1>Service status</h1>
  <p>This endpoint is up. Maintenance windows are published by the operator.</p>
  <p>Automated checks may request <code>/robots.txt</code> or <code>/healthz</code>.</p>
  <footer>Last build: 2026-12-05</footer>
</main>
</body>
</html>
"""

DECOY_ROBOTS = "User-agent: *\nDisallow: /\n"


# --- pure builders (unit-tested, no side effects) ----------------------------
def hop_token(name: str, exit_ip: str, hop_port: int, sni: str, public_key: str,
              short_id: str, client_id: str) -> str:
    """Opaque one-line credential the entry pastes into `init`/`hop apply`.

    It is a *projection of state*: nothing here is a secret the exit cannot
    re-derive, so `vpnctl hop show` can print it again at any time.
    """
    payload = {
        "v": 1, "name": name, "exit_ip": exit_ip, "hop_port": hop_port,
        "sni": sni, "pbk": public_key, "sid": short_id, "uuid": client_id,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse_hop_token(token: str) -> dict:
    """Inverse of hop_token(). Raises ValueError on anything unexpected."""
    pad = "=" * (-len(token) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(token + pad))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"not a hop token: {exc}") from exc
    required = {"v", "exit_ip", "hop_port", "sni", "pbk", "sid", "uuid"}
    missing = required - set(payload)
    if missing:
        raise ValueError(f"hop token missing fields: {sorted(missing)}")
    if payload["v"] != 1:
        raise ValueError(f"unsupported hop token version {payload['v']}")
    return payload


def entry_probe_config(domain: str, client_id: str) -> dict:
    """Loopback HTTP proxy that tests the whole chain from inside the entry."""
    return {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": PROBE_PORT, "protocol": "http"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": ENTRY_INBOUND_PORT,
                                    "users": [{"id": client_id, "encryption": "none"}]}]},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "realitySettings": {"serverName": domain, "fingerprint": "firefox",
                                    "publicKey": "__PBK__", "shortId": "__SID__"},
                "xhttpSettings": {"path": "__PATH__", "host": domain, "mode": "auto"},
            },
        }],
    }


def exit_probe_config(entry_ip: str, domain: str, client_id: str) -> dict:
    """Same idea on the exit: dials the entry's public address."""
    cfg = entry_probe_config(domain, client_id)
    cfg["outbounds"][0]["settings"]["vnext"][0]["address"] = entry_ip
    return cfg


def entry_xray_config(domain: str, private_key: str, short_id: str, path: str,
                      clients: list[dict], hop: dict) -> dict:
    """Client-facing node: REALITY+XHTTP self-steal in, routed out to the exit."""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "listen": "0.0.0.0", "port": ENTRY_INBOUND_PORT,
            "protocol": "vless",
            "settings": {"clients": clients, "decryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "realitySettings": {"target": f"127.0.0.1:{TARGET_PORT}", "xver": 0,
                                    "serverNames": [domain], "privateKey": private_key,
                                    "shortIds": [short_id]},
                "xhttpSettings": {"path": path, "host": domain, "mode": "auto",
                                  "xPaddingBytes": "100-1000"},
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"],
                         "routeOnly": True},
        }],
        "outbounds": [
            {"tag": "exit", "protocol": "vless",
             "settings": {"vnext": [{"address": hop["exit_ip"], "port": hop["hop_port"],
                                     "users": [{"id": hop["uuid"], "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": {"serverName": hop["sni"],
                                                    "fingerprint": "firefox",
                                                    "publicKey": hop["pbk"],
                                                    "shortId": hop["sid"]}}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blackhole", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPOnDemand",
            "rules": [
                # blocked in RU but hosted in RU -> must leave via the exit
                {"type": "field", "inboundTag": ["in"], "ip": ["geoip:ru-blocked"],
                 "outboundTag": "exit"},
                # RU destinations leave from the RU address: no foreign IP is exposed
                {"type": "field", "inboundTag": ["in"], "domain": ["geosite:category-ru"],
                 "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["in"],
                 "ip": ["geoip:ru", "geoip:private"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["in"], "network": "tcp,udp",
                 "outboundTag": "exit"},
            ],
        },
    }


def exit_xray_config(sni: str, private_key: str, short_id: str, clients: list[dict],
                     hop_port: int = HOP_PORT) -> dict:
    """Gateway node: one REALITY inbound, everything leaves via freedom."""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "hop", "listen": "0.0.0.0", "port": hop_port, "protocol": "vless",
            "settings": {"clients": clients, "decryption": "none"},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {"target": f"127.0.0.1:{TARGET_PORT}", "xver": 0,
                                    "serverNames": [sni], "privateKey": private_key,
                                    "shortIds": [short_id]},
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }


def nginx_entry_vhost(domain: str, cert_dir: str, www_dir: str) -> str:
    """Two roles: ACME/redirect on :80, the REALITY target on 127.0.0.1:8443."""
    return f"""# managed by vpnctl - do not edit by hand
server {{
    listen 80; listen [::]:80;
    server_name {domain};

    location /.well-known/acme-challenge/ {{ root {ACME_WEBROOT}; }}
    location / {{ return 301 https://$host$request_uri; }}
}}
server {{
    listen 127.0.0.1:{TARGET_PORT} ssl http2;
    server_name {domain};

    ssl_certificate     {cert_dir}/fullchain.pem;
    ssl_certificate_key {cert_dir}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers off;
    ssl_session_tickets off;
    server_tokens off;

    root {www_dir};
    index index.html;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;

    location = /healthz {{ return 200 "ok\\n"; }}
    location = /404.html {{ internal; }}
    location / {{ try_files $uri $uri.html $uri/ =404; }}
}}
"""


def nginx_hop_vhost(sni: str, cert_dir: str, www_dir: str) -> str:
    """Exit side: ACME on :80 and the REALITY target for the hop on :8443."""
    return nginx_entry_vhost(sni, cert_dir, www_dir)


def nftables_conf(entry_ip: str | None, hop_port: int = HOP_PORT) -> str:
    """Full ruleset for a node that has no firewall yet.

    Entry: 22/80/443 only.  Exit: 22/80/443 plus the hop port, restricted to the
    entry's address - the hop must never be reachable by scanners.
    """
    # The hop port exists only on the exit, and only for the entry's address.
    # The entry has no business accepting it at all.
    hop_rule = (f"\t\tip saddr {entry_ip} tcp dport {hop_port} accept\n"
                if entry_ip else "")
    return f"""#!/usr/sbin/nft -f
# managed by vpnctl - default deny, only what the chain needs
flush ruleset
table inet vpnctl {{
\tchain input {{
\t\ttype filter hook input priority filter; policy drop;
\t\tiif lo accept
\t\tct state established,related accept
\t\tct state invalid drop
\t\tip protocol icmp accept
\t\tip6 nexthdr ipv6-icmp accept
\t\ttcp dport {{ 22, 80, 443 }} accept
{hop_rule}\t}}
\tchain forward {{ type filter hook forward priority filter; policy drop; }}
\tchain output {{ type filter hook output priority filter; policy accept; }}
}}
"""


SYSCTL_CONF = """# managed by vpnctl - throughput tuning for long-haul TLS tunnels
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_fastopen=3
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_slow_start_after_idle=0
"""

UNIT_TEMPLATE = """[Unit]
Description={desc}
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
{env}ExecStart={exec_start}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"""


def xray_unit(config_path: str, asset_dir: str = XRAY_ASSET,
              desc: str = "Xray (vpnctl)") -> str:
    return UNIT_TEMPLATE.format(desc=desc, exec_start=f"{XRAY_BIN} run -c {config_path}",
                                env=f"Environment=XRAY_LOCATION_ASSET={asset_dir}\n")


# --- small side-effecting helpers -------------------------------------------
def say(msg: str = "") -> None:
    print(msg, flush=True)


def run(cmd: list[str], timeout: int = 300, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)


def ok(proc: subprocess.CompletedProcess) -> bool:
    return proc.returncode == 0


class Abort(Exception):
    """A step decided the run cannot continue safely."""


def backup(path: str) -> str | None:
    if not os.path.exists(path):
        return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    dst = os.path.join(BACKUP_DIR, os.path.basename(path) + "." + time.strftime("%Y%m%d-%H%M%S"))
    shutil.copy2(path, dst)
    return dst


def write(path: str, content: str, mode: int = 0o644, apply: bool = False) -> None:
    """Atomic write with a backup of whatever was there."""
    if not apply:
        say(f"    would write {path} ({len(content)} bytes)")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    backup(path)
    tmp = path + ".vpnctl-new"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    say(f"    wrote {path}")


def xray_test(config_path: str) -> bool:
    proc = run([XRAY_BIN, "-test", "-c", config_path])
    good = "Configuration OK" in (proc.stdout + proc.stderr)
    if not good:
        say(f"    xray -test failed: {(proc.stdout + proc.stderr).strip().splitlines()[-1:]}")
    return good


def public_ip() -> str:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=10) as fh:
                return fh.read().decode().strip()
        except Exception:  # noqa: BLE001
            continue
    return ""


def resolve(host: str) -> str:
    proc = run(["getent", "hosts", host])
    for line in proc.stdout.splitlines():
        for token in line.split():
            if token.count(".") == 3 and not token.startswith("127."):
                return token
    return ""


def nginx_reload(apply: bool) -> bool:
    if not apply:
        say("    would test and reload nginx")
        return True
    test = run(["nginx", "-t"])
    if not ok(test):
        say(f"    nginx -t failed: {test.stderr.strip()}")
        return False
    return ok(run(["systemctl", "reload", "nginx"]))


def systemd_unit(name: str, content: str, apply: bool, enable: bool = True) -> None:
    for path in (f"/etc/systemd/system/{name}.service", f"/etc/systemd/system/{name}.timer"):
        if os.path.exists(path):
            backup(path)
    write(f"/etc/systemd/system/{name}.service", content,
          apply=apply)
    if not apply:
        return
    run(["systemctl", "daemon-reload"])
    if enable:
        run(["systemctl", "enable", name])


def init_guard(force: bool, *paths: str) -> None:
    """Refuse to overwrite a working installation unless --force."""
    existing = [p for p in paths if os.path.exists(p)]
    if existing and not force:
        raise Abort("already initialised: " + ", ".join(existing) +
                    "\n  re-run with --force only if you really want to replace it")


# --- entry ------------------------------------------------------------------
def init_entry(args) -> int:
    domain = args.domain
    apply = args.apply
    say(f"entry init: domain={domain} hop={args.hop_token[:24]}… apply={apply}")

    hop = parse_hop_token(args.hop_token)
    say(f"  hop: exit={hop['exit_ip']}:{hop['hop_port']} sni={hop['sni']} name={hop.get('name')}")

    init_guard(args.force, "/usr/local/etc/xray/config.json")

    me = public_ip()
    resolved = resolve(domain)
    say(f"  this host: {me or 'unknown'}   {domain} resolves to: {resolved or 'nothing'}")
    if resolved != me:
        raise Abort(f"{domain} does not point at this host yet.\n"
                    f"  point the A record at {me} and re-run (Let's Encrypt needs it).")

    say("  [1/9] packages")
    ensure_packages(["nginx", "certbot", "curl", "unzip", "nftables", "qrencode"], apply)
    say("  [2/9] xray binary")
    ensure_xray(apply)
    say("  [3/9] geo data (ru-blocked blocklist + ru categories)")
    ensure_geo_data(apply)

    say("  [4/9] decoy site")
    www = f"/var/www/vpnctl-{domain}"
    write(f"{www}/index.html", DECOY_HTML, apply=apply)
    write(f"{www}/robots.txt", DECOY_ROBOTS, apply=apply)

    say("  [5/9] nginx vhost (http only until the certificate exists)")
    if apply and os.path.islink("/etc/nginx/sites-enabled/default"):
        os.unlink("/etc/nginx/sites-enabled/default")   # stock page would leak on :80
    vhost_path = f"{NGINX_AVAIL}/vpnctl-{domain}.conf"
    cert_dir = f"/etc/letsencrypt/live/{domain}"
    write(vhost_path, nginx_entry_vhost(domain, TEMP_CERT_DIR, www), apply=apply)
    if apply:
        os.makedirs(NGINX_ENABLED, exist_ok=True)
        link = f"{NGINX_ENABLED}/vpnctl-{domain}.conf"
        if not os.path.islink(link):
            os.symlink(vhost_path, link)
        ensure_temp_cert(TEMP_CERT_DIR, domain)   # nginx must start before LE runs
    nginx_reload(apply)

    say("  [6/9] certificate")
    ensure_cert(domain, args.email, apply)
    if apply:
        # now swap the vhost onto the real certificate
        write(vhost_path, nginx_entry_vhost(domain, cert_dir, www), apply=apply)
        nginx_reload(apply)

    say("  [7/9] keys")
    private_key, public_key = x25519(apply)
    short_id = os.urandom(4).hex()
    path = "/" + os.urandom(12).hex()
    probe_id = str(__import__("uuid").uuid4())
    say(f"    public key : {public_key}")
    say(f"    short id   : {short_id}")
    say(f"    xhttp path : {path}")

    say("  [8/9] xray config")
    clients = [{"id": probe_id, "email": "probe"}]
    cfg = entry_xray_config(domain, private_key, short_id, path, clients, hop)
    cfg_path = "/usr/local/etc/xray/config.json"
    write(cfg_path, json.dumps(cfg, indent=2) + "\n", apply=apply)
    if apply and not xray_test(cfg_path):
        raise Abort("generated config rejected by xray; nothing was restarted")
    probe = entry_probe_config(domain, probe_id)
    probe["outbounds"][0]["streamSettings"]["realitySettings"].update(
        {"publicKey": public_key, "shortId": short_id})
    probe["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"] = path
    write("/opt/probe/config.json", json.dumps(probe, indent=2) + "\n", apply=apply)
    systemd_unit("xray", xray_unit(cfg_path, desc="Xray entry (vpnctl)"), apply)
    systemd_unit("xray-probe", xray_unit("/opt/probe/config.json",
                                         desc="Xray probe (vpnctl)"), apply)
    if apply:
        run(["systemctl", "restart", "xray"])
        run(["systemctl", "enable", "--now", "xray-probe"])

    say("  [9/9] firewall, sysctls, timers")
    ensure_firewall(None, apply)
    write(SYSCTL_FILE, SYSCTL_CONF, apply=apply)
    if apply:
        run(["sysctl", "-q", "-p", SYSCTL_FILE])

    say("")
    say("entry is up. Next:")
    say(f"  vpnctl link add <name> --apply    # create a client, prints its link")
    say(f"  vpnctl status                     # verify: chain egress must be {hop['exit_ip']}")
    if apply:
        env_path = "/etc/vpnctl.env"
        existing = ""
        if os.path.exists(env_path):
            existing = open(env_path, encoding="utf-8").read()
        if "VPN_PUBLIC_KEY=" not in existing:
            with open(env_path, "a", encoding="utf-8") as fh:
                fh.write(f"VPN_PUBLIC_KEY={public_key}\n")
            os.chmod(env_path, 0o600)
        say(f"  saved VPN_PUBLIC_KEY to {env_path} (needed to print links)")
    return 0


# --- exit -------------------------------------------------------------------
def init_exit(args) -> int:
    sni = args.sni
    apply = args.apply
    entry_ip = args.entry_ip
    say(f"exit init: sni={sni} entry={entry_ip} hop_port={args.hop_port} apply={apply}")

    init_guard(args.force, "/opt/gw/config.json")

    me = public_ip()
    resolved = resolve(sni)
    say(f"  this host: {me or 'unknown'}   {sni} resolves to: {resolved or 'nothing'}")
    if resolved != me:
        raise Abort(f"{sni} does not point at this host yet.\n"
                    f"  point the A record at {me} and re-run (Let's Encrypt needs it).")

    say("  [1/8] packages")
    ensure_packages(["nginx", "certbot", "curl", "unzip", "nftables"], apply)
    say("  [2/8] xray binary")
    ensure_xray(apply)
    say("  [3/8] decoy site for the REALITY target")
    write(f"{HOP_SITE_DIR}/index.html", DECOY_HTML, apply=apply)
    write(f"{HOP_SITE_DIR}/robots.txt", DECOY_ROBOTS, apply=apply)

    say("  [4/8] nginx vhost")
    cert_dir = f"/etc/letsencrypt/live/{sni}"
    vhost = f"{NGINX_AVAIL}/vpnctl-hop.conf"
    write(vhost, nginx_hop_vhost(sni, TEMP_CERT_DIR, HOP_SITE_DIR), apply=apply)
    if apply:
        os.makedirs(NGINX_ENABLED, exist_ok=True)
        link = f"{NGINX_ENABLED}/vpnctl-hop.conf"
        if not os.path.islink(link):
            os.symlink(vhost, link)
        ensure_temp_cert(TEMP_CERT_DIR, sni)
    nginx_reload(apply)

    say("  [5/8] certificate")
    ensure_cert(sni, args.email, apply)
    if apply:
        write(vhost, nginx_hop_vhost(sni, cert_dir, HOP_SITE_DIR), apply=apply)
        nginx_reload(apply)

    say("  [6/8] hop credentials")
    private_key, public_key = x25519(apply)
    short_id = os.urandom(4).hex()
    entry_name = args.entry_name or "entry"
    client_id = str(__import__("uuid").uuid4())
    cfg = exit_xray_config(sni, private_key, short_id,
                           [{"id": client_id, "email": entry_name}], args.hop_port)
    cfg_path = "/opt/gw/config.json"
    write(cfg_path, json.dumps(cfg, indent=2) + "\n", apply=apply)
    if apply and not xray_test(cfg_path):
        raise Abort("generated config rejected by xray; nothing was restarted")

    say("  [7/8] service")
    systemd_unit("xray-gw", xray_unit(cfg_path, desc="Xray gateway (vpnctl)"), apply)
    if apply:
        run(["systemctl", "restart", "xray-gw"])

    say("  [8/8] firewall (hop port from the entry only) and sysctls")
    ensure_firewall(entry_ip, apply, hop_port=args.hop_port)
    write(SYSCTL_FILE, SYSCTL_CONF, apply=apply)
    if apply:
        run(["sysctl", "-q", "-p", SYSCTL_FILE])

    token = hop_token(entry_name, me, args.hop_port, sni, public_key, short_id, client_id)
    say("")
    say("exit is up. Paste this line on the entry node:")
    say("")
    say(f"  vpnctl init --role entry --domain <ENTRY_DOMAIN> --hop-token {token} --apply")
    say("")
    say("  (same token later: vpnctl hop show --name %s)" % entry_name)
    return 0


# --- provisioning steps -----------------------------------------------------
BINARY_FOR = {"nftables": "nft", "certbot": "certbot", "nginx": "nginx",
              "unzip": "unzip", "curl": "curl", "qrencode": "qrencode"}


def ensure_packages(names: list[str], apply: bool) -> None:
    missing = [n for n in names if not shutil.which(BINARY_FOR.get(n, n))]
    if not missing:
        say("    all present")
        return
    say(f"    would install: {' '.join(missing)}")
    if not apply:
        return
    run(["apt-get", "update", "-qq"])
    proc = run(["apt-get", "install", "-y", "-qq", *missing])
    if not ok(proc):
        raise Abort(f"package install failed: {proc.stderr.strip()[:300]}")


def ensure_xray(apply: bool) -> None:
    if shutil.which("xray") or os.path.exists(XRAY_BIN):
        ver = run([XRAY_BIN, "version"]).stdout.splitlines()[:1]
        say(f"    present: {' '.join(ver) if ver else 'unknown version'}")
        return
    say("    would download the official release from github.com/XTLS/Xray-core")
    if not apply:
        return
    try:
        with urllib.request.urlopen(XRAY_LATEST_API, timeout=30) as fh:
            tag = json.load(fh)["tag_name"]
        work = "/tmp/vpnctl-xray"
        os.makedirs(work, exist_ok=True)
        zip_path = os.path.join(work, "xray.zip")
        urllib.request.urlretrieve(XRAY_RELEASE_ZIP.format(tag=tag), zip_path)
        run(["unzip", "-oq", zip_path, "-d", work])
        shutil.copy2(os.path.join(work, "xray"), XRAY_BIN)
        os.chmod(XRAY_BIN, 0o755)
        say(f"    installed {tag}")
    except Exception as exc:  # noqa: BLE001
        raise Abort(f"could not install xray: {exc}") from exc


def ensure_geo_data(apply: bool) -> None:
    os.makedirs(XRAY_ASSET, exist_ok=True)
    for name, url in (("geoip.dat", GEO_URL), ("geosite.dat", GEOSITE_URL)):
        target = os.path.join(XRAY_ASSET, name)
        if os.path.exists(target) and os.path.getsize(target) > 1_000_000:
            say(f"    {name}: present")
            continue
        say(f"    downloading {name}" if apply else f"    would download {name}")
        if not apply:
            continue
        try:
            urllib.request.urlretrieve(url, target)
        except Exception as exc:  # noqa: BLE001
            raise Abort(f"could not download {name}: {exc}") from exc


def ensure_temp_cert(cert_dir: str, name: str) -> None:
    """nginx cannot load an ssl vhost without files; use a throwaway self-signed."""
    if os.path.exists(f"{cert_dir}/fullchain.pem"):
        return
    os.makedirs(cert_dir, exist_ok=True)
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", f"/CN={name}",
         "-keyout", f"{cert_dir}/privkey.pem", "-out", f"{cert_dir}/fullchain.pem"])


def ensure_cert(name: str, email: str, apply: bool) -> None:
    live = f"/etc/letsencrypt/live/{name}/fullchain.pem"
    if os.path.exists(live) and os.path.getsize(live) > 1000:
        say(f"    certificate present for {name}")
        return
    say(f"    would request a Let's Encrypt certificate for {name} (webroot {ACME_WEBROOT})")
    if not apply:
        return
    cmd = ["certbot", "certonly", "--webroot", "-w", ACME_WEBROOT, "-d", name,
           "--non-interactive", "--agree-tos",
           "--email", email] if email else \
          ["certbot", "certonly", "--webroot", "-w", ACME_WEBROOT, "-d", name,
           "--non-interactive", "--agree-tos", "--register-unsafely-without-email"]
    proc = run(cmd)
    if not ok(proc):
        raise Abort("certbot failed (is port 80 reachable and DNS correct?): "
                    + proc.stderr.strip()[:300])


def x25519(apply: bool) -> tuple[str, str]:
    if not apply:
        py = "x" * 43
        return py, "y" * 43
    proc = run([XRAY_BIN, "x25519"])
    priv = pub = ""
    for line in proc.stdout.splitlines():
        low = line.lower()
        if "private" in low:
            priv = line.split(":", 1)[1].strip()
        elif "public" in low or "password" in low:
            pub = line.split(":", 1)[1].strip()
    if not priv or not pub:
        raise Abort("could not parse `xray x25519` output")
    return priv, pub


def firewall_present() -> bool:
    """True only when real filtering exists - an empty template file is not it."""
    if os.path.exists("/etc/nftables.conf"):
        with open("/etc/nftables.conf", encoding="utf-8", errors="ignore") as fh:
            if "policy drop" in fh.read():
                return True
    proc = run(["nft", "list", "ruleset"], timeout=30)
    return "policy drop" in proc.stdout


def ensure_firewall(entry_ip: str | None, apply: bool, hop_port: int = HOP_PORT) -> None:
    if firewall_present():
        say("    a firewall is already configured - leaving it alone.")
        say("    add these rules yourself if the chain needs them:")
        say(f"      nft add rule inet <table> input ct state established,related accept")
        say(f"      nft add rule inet <table> input tcp dport {{ 22, 80, 443 }} accept")
        if entry_ip:
            say(f"      nft add rule inet <table> input ip saddr {entry_ip} "
                f"tcp dport {hop_port} accept")
        return
    say("    no firewall found - installing a default-deny ruleset (nftables)")
    write("/etc/nftables.conf", nftables_conf(entry_ip, hop_port), mode=0o755, apply=apply)
    if apply:
        proc = run(["nft", "-f", "/etc/nftables.conf"])
        if not ok(proc):
            raise Abort(f"nftables failed: {proc.stderr.strip()[:300]}")
        run(["systemctl", "enable", "nftables"])


# --- hop: multi-entry credentials -------------------------------------------
EXIT_CFG = "/opt/gw/config.json"


def _load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _save_json(path: str, data: dict, apply: bool) -> bool:
    """Write with backup + `xray -test` guard; restart only if the test passes."""
    blob = json.dumps(data, indent=2) + "\n"
    if not apply:
        say(f"    would update {path}")
        return True
    backup(path)
    tmp = path + ".vpnctl-new"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(blob)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    if not xray_test(path):
        say("    rejected by xray - restoring")
        backups = sorted(f for f in os.listdir(BACKUP_DIR) if f.startswith(os.path.basename(path)))
        if backups:
            shutil.copy2(os.path.join(BACKUP_DIR, backups[-1]), path)
        return False
    return True


def _exit_state() -> dict:
    """Everything the token needs, read from the live exit config."""
    cfg = _load_json(EXIT_CFG)
    inbound = cfg["inbounds"][0]
    rs = inbound["streamSettings"]["realitySettings"]
    private_key = rs["privateKey"]
    pub = run([XRAY_BIN, "x25519", "-i", private_key]).stdout
    public_key = ""
    for line in pub.splitlines():
        low = line.lower()
        if "public" in low or "password" in low:
            public_key = line.split(":", 1)[1].strip()
    if not public_key:
        # older builds print "Password (PublicKey): ..." without -i support
        out = run([XRAY_BIN, "x25519"]).stdout
        for line in out.splitlines():
            if "public" in line.lower() or "password" in line.lower():
                public_key = line.split(":", 1)[1].strip()
    clients = inbound["settings"]["clients"]
    for index, client in enumerate(clients):
        # older configs have no email; give stable names so tokens stay printable
        if not client.get("email"):
            client["email"] = "entry" if index == 0 else f"entry{index + 1}"
    return {
        "port": inbound["port"], "sni": rs["serverNames"][0],
        "private_key": private_key, "public_key": public_key,
        "short_id": rs["shortIds"][0],
        "clients": clients,
    }


def hop_show(args) -> int:
    st = _exit_state()
    name = args.name or (st["clients"][0].get("email") if st["clients"] else "entry")
    client = next((c for c in st["clients"] if c.get("email") == name), None)
    if client is None:
        say(f"no entry named {name}; known: "
            + ", ".join(c.get('email', '?') for c in st["clients"]))
        return 1
    token = hop_token(name, public_ip(), st["port"], st["sni"],
                      st["public_key"], st["short_id"], client["id"])
    say(token)
    return 0


def hop_list(args) -> int:
    st = _exit_state()
    say(f"exit: {public_ip()}:{st['port']}  sni={st['sni']}  shortId={st['short_id']}")
    for c in st["clients"]:
        say(f"  {c.get('email', '?'):20s} {c['id']}")
    return 0



def nft_input_table() -> str:
    """Name of the inet table that owns the input chain on this host.

    Fresh nodes get `inet vpnctl` (created by init). Nodes that already had a
    firewall keep theirs, usually `inet filter` - rules must go there or they
    silently do nothing.
    """
    proc = run(["nft", "list", "tables"], timeout=20)
    tables = proc.stdout
    if "inet vpnctl" in tables:
        return "vpnctl"
    if "inet filter" in tables:
        return "filter"
    for line in tables.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "table" and parts[1] == "inet":
            return parts[2]
    return "filter"

def hop_add_entry(args) -> int:
    """Issue credentials for one more entry node and (optionally) allow its IP."""
    st = _exit_state()
    if any(c.get("email") == args.name for c in st["clients"]):
        say(f"entry {args.name} already exists - use `vpnctl hop show --name {args.name}`")
        return 1
    client_id = str(__import__("uuid").uuid4())
    say(f"add entry {args.name} ({client_id})")
    cfg = _load_json(EXIT_CFG)
    cfg["inbounds"][0]["settings"]["clients"].append({"id": client_id, "email": args.name})
    if not _save_json(EXIT_CFG, cfg, args.apply):
        return 1
    if args.apply:
        run(["systemctl", "restart", "xray-gw"])
        time.sleep(2)
    token = hop_token(args.name, public_ip(), st["port"], st["sni"],
                      st["public_key"], st["short_id"], client_id)
    if args.ip:
        table = nft_input_table()
        say(f"open the hop port for {args.ip} (table inet {table}):")
        say(f"  nft add rule inet {table} input ip saddr {args.ip} "
            f"tcp dport {st['port']} accept")
        if args.apply:
            proc = run(["nft", "add", "rule", "inet", table, "input", "ip", "saddr",
                        args.ip, "tcp", "dport", str(st["port"]), "accept"])
            if not ok(proc):
                say(f"    rule NOT added: {proc.stderr.strip()[:200]}")
                say("    add it by hand and persist it, otherwise the new entry stays blocked")
    say("")
    say(f"  vpnctl init --role entry --domain <DOMAIN> --hop-token {token} --apply")
    return 0


def hop_revoke(args) -> int:
    cfg = _load_json(EXIT_CFG)
    clients = cfg["inbounds"][0]["settings"]["clients"]
    keep = [c for c in clients if c.get("email") != args.name]
    if len(keep) == len(clients):
        say(f"no entry named {args.name}")
        return 1
    if len(keep) == 0:
        say("refusing to remove the last entry")
        return 1
    cfg["inbounds"][0]["settings"]["clients"] = keep
    if not _save_json(EXIT_CFG, cfg, args.apply):
        return 1
    say(f"revoked {args.name} ({len(keep)} left)")
    if args.apply:
        run(["systemctl", "restart", "xray-gw"])
    return 0


def hop_apply(args) -> int:
    """On an entry: replace outbound[0] with the credentials from a token."""
    hop = parse_hop_token(args.token)
    cfg_path = "/usr/local/etc/xray/config.json"
    cfg = _load_json(cfg_path)
    ob = cfg["outbounds"][0]
    ob["settings"]["vnext"][0].update({"address": hop["exit_ip"], "port": hop["hop_port"],
                                       "users": [{"id": hop["uuid"], "encryption": "none"}]})
    rs = ob["streamSettings"]["realitySettings"]
    rs.update({"serverName": hop["sni"], "publicKey": hop["pbk"], "shortId": hop["sid"],
               "fingerprint": "firefox"})
    say(f"exit -> {hop['exit_ip']}:{hop['hop_port']} sni={hop['sni']} name={hop.get('name')}")
    if not _save_json(cfg_path, cfg, args.apply):
        return 1
    if not args.apply:
        say("dry-run; re-run with --apply")
        return 0
    run(["systemctl", "restart", "xray"])
    time.sleep(3)
    egress = run(["curl", "-s", "-m", "25", "-x", f"http://127.0.0.1:{PROBE_PORT}",
                  "https://api.ipify.org"]).stdout.strip()
    say(f"chain egress: {egress or 'none'} (expect {hop['exit_ip']})")
    return 0 if egress == hop["exit_ip"] else 2
