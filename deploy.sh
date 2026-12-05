#!/usr/bin/env bash
# deploy.sh - install vpnctl and its systemd units on the entry (and exit) node.
#
#   ./deploy.sh                 # both nodes
#   ./deploy.sh --entry-only    # only the RU entry
#
# Assumes root SSH access with a key (no password). Override with env vars:
#   ENTRY_HOST=89.125.121.254  EXIT_HOST=176.117.79.144  SSH_KEY=~/.ssh/zerovtt_pi
#   SSH_JUMP=root@176.117.79.144   # route to the entry through the exit, if direct
#                                  # access to the entry is filtered (optional)
set -euo pipefail
cd "$(dirname "$0")"

ENTRY_HOST="${ENTRY_HOST:-89.125.121.254}"
EXIT_HOST="${EXIT_HOST:-176.117.79.144}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/zerovtt_pi}"
SSH_JUMP="${SSH_JUMP:-}"
ENTRY_ONLY=0
[ "${1:-}" = "--entry-only" ] && ENTRY_ONLY=1

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=12 -o StrictHostKeyChecking=accept-new)
# Jump host applies only to nodes that are not reachable directly (the entry,
# when the operator path to it is filtered). Never jump to the jump host itself.
# ProxyCommand is used instead of -J so the same key authenticates both hops.
ssh_run() {
    local host="$1"; shift
    local jump=()
    if [ -n "$SSH_JUMP" ] && [ "$host" != "$EXIT_HOST" ]; then
        jump=(-o "ProxyCommand=ssh -i $SSH_KEY -o BatchMode=yes -W %h:%p $SSH_JUMP")
    fi
    ssh -i "$SSH_KEY" "${SSH_OPTS[@]}" "${jump[@]}" "root@$host" "$@"
}
scp_to() {
    local src="$1" host="$2" dst="$3"
    local jump=()
    if [ -n "$SSH_JUMP" ] && [ "$host" != "$EXIT_HOST" ]; then
        jump=(-o "ProxyCommand=ssh -i $SSH_KEY -o BatchMode=yes -W %h:%p $SSH_JUMP")
    fi
    scp -i "$SSH_KEY" "${SSH_OPTS[@]}" "${jump[@]}" "$src" "root@$host:$dst"
}

install_node() {
    local host="$1" role="$2"
    echo "==> $role ($host)"
    scp_to vpnctl "$host" /usr/local/bin/vpnctl
    scp_to vpnctl_provision.py "$host" /usr/local/bin/vpnctl_provision.py
    scp_to systemd/vpn-watchdog.service "$host" /etc/systemd/system/
    scp_to systemd/vpn-watchdog.timer   "$host" /etc/systemd/system/
    scp_to systemd/geoupdate.service    "$host" /etc/systemd/system/
    scp_to systemd/geoupdate.timer      "$host" /etc/systemd/system/
    scp_to systemd/xray-check.service   "$host" /etc/systemd/system/
    scp_to systemd/xray-check.timer     "$host" /etc/systemd/system/
    ssh_run "$host" '
        set -e
        chmod 755 /usr/local/bin/vpnctl
        chmod 644 /usr/local/bin/vpnctl_provision.py
        mkdir -p /var/backups/vpnctl /var/lib/vpnctl
        # keep existing notification settings; create the file only if missing
        if [ ! -f /etc/vpnctl.env ] && [ -f /etc/vpn-watchdog.env ]; then
            cp /etc/vpn-watchdog.env /etc/vpnctl.env
        fi
        [ -f /etc/vpnctl.env ] || { printf "TG_TOKEN=\nTG_CHAT=\nNTFY_TOPIC=\n" > /etc/vpnctl.env; }
        chmod 600 /etc/vpnctl.env
        systemctl daemon-reload
        systemctl enable --now vpn-watchdog.timer geoupdate.timer xray-check.timer >/dev/null 2>&1 || true
        # the exit node has no geo/entry config: disable timers that only make sense on the entry
        if [ ! -f /usr/local/etc/xray/config.json ]; then
            systemctl disable --now geoupdate.timer xray-check.timer >/dev/null 2>&1 || true
        fi
        echo "    vpnctl: $(vpnctl --version)"
        vpnctl status | sed "s/^/    /"
    '
}

if [ "$ENTRY_ONLY" -eq 0 ]; then
    install_node "$EXIT_HOST" exit
fi
install_node "$ENTRY_HOST" entry

echo
echo "Done. Next:"
echo "  ssh root@$ENTRY_HOST 'vpnctl status'          # health"
echo "  ssh root@$ENTRY_HOST 'vpnctl link show <name>' # links"
echo "  edit /etc/vpnctl.env on both nodes for alerts"
