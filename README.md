# vpnctl — two-node Xray chain (RU entry → foreign exit)

A small, documented operator tool for a censorship-resistant proxy chain built on
stock [Xray-core](https://xtls.github.io/en/config/). No panel, no vendor, no
unreadable shell glue: one Python file, stdlib only, with tests.

## Why this topology

Russian apps report the public IP they see to their own servers; RKN then
blackholes that IP. A single server (entry == exit) therefore burns every few
weeks no matter how good the TLS camouflage is. The fix is to split the two roles:

```
        clients (Reality + XHTTP, self-steal on ru.better-dice.com)
                            |
                            v
   ENTRY  89.125.121.254  (RU, stable, clients connect here, never an egress)
        |-- geoip:ru-blocked        -> EXIT   (resources blocked in RU but hosted in RU)
        |-- geosite:category-ru     -> direct (RU sites exit from the RU IP)
        |-- geoip:ru                -> direct
        `-- everything else         -> EXIT   (176.117.79.144)
                                             |
                                             v
                                    freedom -> internet
                                    public IP seen by apps = EXIT
```

* The **entry** IP is what clients dial, and it never appears as anyone's public
  IP, so it is not the address that gets reported.
* The **exit** IP is burned on purpose; when it dies you run `rotate-exit` and
  clients keep working unchanged.
* The hop between the two nodes never crosses the Russian border in reverse
  (RU→NL only on port 24443, opened solely to the entry's IP), so it needs no
  elaboration beyond REALITY.

Sources behind these rules: [Habr, «Методичка по построению VPN, осень 2026»](https://habr.com/ru/articles/1103460/)
(the "exit ≠ entry" rule, balancer/blackhole semantics) and
[Habr, «Не дайте РКН заблокировать ваш VPS»](https://habr.com/ru/articles/1084862/)
(active probing, why a panel on the entry IP is a red flag).

## ## Repo layout

```
vpnctl                     the tool: one file, stdlib only, heavily commented
tests/test_vpnctl.py       unit tests for pure logic (no network, no root)
systemd/                   units/timers that call vpnctl
deploy.sh                  install onto the entry and exit node
```

## Install

```bash
./deploy.sh                      # pushes vpnctl + units to both nodes
./deploy.sh --entry-only         # only the RU node
```

The deploy script copies `vpnctl` to `/usr/local/bin/vpnctl`, installs the units,
enables the timers and runs `vpnctl status` on both nodes.

Notification settings live in `/etc/vpnctl.env` (installed once, never
overwritten by the deploy script):

```
TG_TOKEN=...          # Telegram bot token (blocked from RU, sent via the chain)
TG_CHAT=...           # your chat id
NTFY_TOPIC=...        # ntfy.sh topic - reachable from RU, works when the chain is dead
```

## Provisioning a node (`init`)

Both nodes can be built from scratch, in this order:

```bash
# on the EXIT node - prints a hop token
vpnctl init --role exit --sni nl.better-dice.com --entry-ip <ENTRY_IP> --apply

# on the ENTRY node - paste the token
vpnctl init --role entry --domain ru.better-dice.com --hop-token '<TOKEN>' --apply
```

`init` writes: xray binary + `geoip.dat`/`geosite.dat`, a neutral decoy page
(built into the program - nothing is downloaded), the nginx vhost, the Let's
Encrypt certificate, the xray config, the service unit, the probe client used by
the watchdog, sysctls (BBR), and - only if the node has no firewall yet - a
default-deny nftables ruleset. On the exit the hop port is opened to the entry's
address only.

Safety properties: dry-run by default (`--apply` to write); refuses to overwrite
an existing installation without `--force`; aborts if the hostname does not yet
point at the node (certificates need DNS first); every replaced file is copied to
`/var/backups/vpnctl/`; nothing is deleted, no SSH settings are touched, no
`apt upgrade`, no reboot.

Multiple entries are supported: each one gets its own hop credentials.

```bash
# on the exit
vpnctl hop list                          # entries and their IDs
vpnctl hop show --name <entry>            # (re)print that entry's token
vpnctl hop add-entry <name> --ip <IP> --apply
vpnctl hop revoke <name> --apply

# on an entry, without a full re-init
vpnctl hop apply '<TOKEN>' --apply
```

## Interactive menu

`vpnctl admin` - a numbered, role-aware menu that dispatches back into the same
subcommands (clients and routing on the entry, entries and hop tokens on the
exit). No second implementation, no curses, works over any SSH session.

## Commands

Every mutating command is **dry-run by default**; add `--apply` to commit.
Each one backs up the config to `/var/backups/vpnctl/`, runs `xray -test`,
restarts, verifies the live chain and rolls back on any failure.

```bash
vpnctl status                     # one-screen health summary
vpnctl link list                  # clients + UUIDs
vpnctl link show lucky-pc         # ready-made vless:// link
vpnctl link qr lucky-pc           # QR for a phone
vpnctl link add masha             # new client (prints its link)
vpnctl link del masha
vpnctl rotate-exit 203.0.113.10   # point the chain at a new exit node
vpnctl geo update                 # refresh geoip.dat (geoip:ru-blocked)
vpnctl core check                 # is a newer Xray-core out? (notifies)
vpnctl core apply                 # update exit first, then entry, with rollback
vpnctl watch                      # one health iteration (used by the timer)
```

`vpnctl link show` builds the link from the live config, so `path`, `sid` and
`sni` can never drift from the server. The Reality **public** key is not stored
server-side; export it before generating links:

```bash
export VPN_PUBLIC_KEY=...    # from `xray x25519` when the inbound was created
```

## Timers

| Unit | What it does | Schedule |
|---|---|---|
| `vpn-watchdog.timer` | `vpnctl watch` — site + full-chain check, alerts on state change | every 2 min |
| `geoupdate.timer` | `vpnctl geo update --apply` — refresh the blocklist dat | daily 04:37 ±30 min |
| `xray-check.timer` | `vpnctl core check` — notify when a newer core exists | daily 05:13 ±20 min |

To apply core updates automatically instead of just being told, change
`xray-check.service` to `ExecStart=/usr/local/bin/vpnctl core apply`.
That is deliberately not the default: the two ends must stay on the same
version, and an unattended jump can break the chain at 3 a.m.

## Manual recovery (if vpnctl is lost or broken)

Nothing here is magic — this is exactly what the tool does:

```bash
# health
curl -sk https://127.0.0.1:8443/ -H 'Host: ru.better-dice.com' \
     --resolve ru.better-dice.com:8443:127.0.0.1 -o /dev/null -w '%{http_code}\n'
curl -s -x http://127.0.0.1:18099 https://api.ipify.org     # expect 176.117.79.144

# config check + restart
xray -test -c /usr/local/etc/xray/config.json && systemctl restart xray

# roll back a bad edit
cp /var/backups/vpnctl/config.json.<stamp> /usr/local/etc/xray/config.json
systemctl restart xray

# change the exit node by hand (this is what rotate-exit rewrites)
#   outbounds[0].settings.vnext[0].address / .port
#   outbounds[0].streamSettings.realitySettings.serverName
# then: xray -test … && systemctl restart xray

# refresh the blocklist dat by hand
curl -L -o /usr/local/share/xray/geoip.dat \
  https://github.com/runetfreedom/russia-blocked-geoip/releases/latest/download/geoip.dat
systemctl restart xray
```

On the exit node the service is `xray-gw` with config `/opt/gw/config.json`
(port 24443, egress must equal `176.117.79.144`).

## Design rules (do not break these)

1. **The entry address must never be an egress.** If every exit is down, traffic
   must die (`blackhole`), never fall back to `freedom`.
2. **No panel on the entry IP.** A control panel is the first thing a scanner
   fingerprints; manage users with `vpnctl link`.
3. **Same Xray version on both ends** — XHTTP is version-sensitive.
4. **Self-steal only.** `serverNames` must match a certificate the same host
   serves; never borrow another site's SNI.
5. **Vary intervals.** Padding/lifetime values are ranges on purpose: fixed
   timing is a fingerprint.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Pure logic only (config editing, link generation, env parsing) — safe to run
anywhere, no root, no network, no Xray.

## License

MIT — see [LICENSE](LICENSE).
