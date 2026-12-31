#!/bin/bash
set -eu
ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fqx -- "${DUO_VPN_HOST:?Set the VPN server IPv4 address}" || exit 1
systemctl is-active --quiet xray
systemctl is-active --quiet duovpn-sync.timer
test -f /etc/duovpn-control/sync.py
d=/etc/systemd/system/duovpn-sync.timer.d
f=$d/90-duo-key-activation.conf
if [ -e "$f" ]; then echo "Existing interval override; no changes made"; exit 2; fi
install -d -m 755 "$d"
cat > "$f" <<'EOF'
[Timer]
OnCalendar=
OnBootSec=
OnStartupSec=
OnUnitActiveSec=
OnUnitInactiveSec=
OnActiveSec=1s
OnUnitInactiveSec=5s
AccuracySec=1s
EOF
chmod 644 "$f"
rollback(){ rm -f "$f"; systemctl daemon-reload; systemctl restart duovpn-sync.timer; }
if ! systemctl daemon-reload || ! systemctl restart duovpn-sync.timer || ! systemctl is-active --quiet duovpn-sync.timer; then rollback; exit 3; fi
sleep 9
systemctl is-active --quiet xray || { rollback; exit 4; }
if [ "$(systemctl show -p Result --value duovpn-sync.service)" != success ]; then rollback; exit 5; fi
systemctl show duovpn-sync.timer -p TimersMonotonic -p AccuracyUSec
echo "DuoVPN fast activation timer verified."
