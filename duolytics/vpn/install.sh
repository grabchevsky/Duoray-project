#!/bin/bash
set -euo pipefail
umask 077
: "${DUO_VPN_HOST:?Set DUO_VPN_HOST to the public IPv4 address of this server}"
DUO_VPN_HOST="$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Address(sys.argv[1]))' "$DUO_VPN_HOST")"
export DUO_VPN_HOST
install -d -m 700 /etc/duovpn-control
read -rsp 'DuoVPN provisioning key: ' KEY; echo
[[ "$KEY" =~ ^[a-f0-9]{48}$ ]] || exit 1
printf '%s\n' "$KEY" > /etc/duovpn-sync.secret
unset KEY
SOURCE="$(dirname -- "$0")/sync.py"
if [[ -f "$SOURCE" ]]; then
    if [[ ! "$SOURCE" -ef /etc/duovpn-control/sync.py ]]; then
        install -m 600 -- "$SOURCE" /etc/duovpn-control/sync.py
    fi
else
    curl -fsS --proto '=https' https://vpn.duolytics.space/?asset=sync.py -o /etc/duovpn-control/sync.py
fi
printf '%s  %s\n' '173b61db132a8cba3cf3615f53dc9e14cba926eb60852ba91b3a721d789bf664' /etc/duovpn-control/sync.py | sha256sum -c -
python3 -m py_compile /etc/duovpn-control/sync.py
python3 /etc/duovpn-control/sync.py
cat >/etc/systemd/system/duovpn-sync.service <<UNIT
[Unit]
Description=DuoVPN account provisioning
After=network-online.target xray.service
Wants=network-online.target
[Service]
Type=oneshot
Environment=DUO_VPN_HOST=$DUO_VPN_HOST
ExecStart=/usr/bin/python3 /etc/duovpn-control/sync.py
UMask=0077
UNIT
cat >/etc/systemd/system/duovpn-sync.timer <<'UNIT'
[Unit]
Description=Refresh DuoVPN access each minute
[Timer]
OnBootSec=45sec
OnUnitActiveSec=60sec
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now duovpn-sync.timer
systemctl status duovpn-sync.timer --no-pager
