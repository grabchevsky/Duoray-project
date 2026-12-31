#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
test "$(hostname -s)" = "${DUO_VPN_HOSTNAME:?Set the expected short hostname}"
exec >/dev/tty1 2>&1
printf '\033[H\033[2JDUOVPN: native firewall check\n'
systemctl is-active --quiet xray
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  echo 'Existing active UFW firewall preserved'; ufw status; exit 0
fi
# Do not alter unrelated rulesets or block existing publicly exposed services.
if ! python3 - <<'PY'
import subprocess
for kind,allowed in [('tcp',{'22','443'}),('udp',{'68','546'})]:
    a=subprocess.check_output(['ss','-H','-ln'+('t' if kind=='tcp' else 'u')],text=True)
    for line in a.splitlines():
        p=line.split()
        host,port=p[3].rsplit(':',1)
        if host.startswith('127.') or host in ('[::1]','::1'): continue
        if port not in allowed: raise SystemExit(1)
PY
then echo 'Additional public listener detected; firewall unchanged'; exit 0; fi
if command -v nft >/dev/null; then
  nftbin="$(command -v nft)"
  tables="$("$nftbin" list tables)"
  if [ -n "$tables" ]; then
    echo 'Existing nftables rules retained:'
    "$nftbin" list tables
    exit 0
  fi
  if command -v iptables >/dev/null && iptables -S | grep -Eq '^-[AN] '; then
    echo 'Existing IPv4 firewall rules; no changes'; exit 0
  fi
  if command -v ip6tables >/dev/null && ip6tables -S | grep -Eq '^-[AN] '; then
    echo 'Existing IPv6 firewall rules; no changes'; exit 0
  fi
  cat >/etc/duovpn-firewall.nft <<'EOF'
table inet duovpn_guard {
  chain input {
    type filter hook input priority 10; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip protocol icmp accept
    meta l4proto ipv6-icmp accept
    tcp dport {22,443} accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
  }
}
EOF
  chmod 600 /etc/duovpn-firewall.nft
  "$nftbin" -c -f /etc/duovpn-firewall.nft
  cat >/etc/systemd/system/duovpn-firewall.service <<EOF
[Unit]
Description=DUOVPN input firewall
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nftbin -f /etc/duovpn-firewall.nft
ExecStop=$nftbin delete table inet duovpn_guard
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  if ! systemctl enable --now duovpn-firewall; then
    "$nftbin" delete table inet duovpn_guard 2>/dev/null || true
    systemctl disable duovpn-firewall || true
    echo 'Firewall could not be activated; old state retained'; exit 1
  fi
  "$nftbin" list table inet duovpn_guard
elif command -v iptables >/dev/null && command -v ip6tables >/dev/null; then
  if iptables -S | grep -Eq '^-[AN] ' || ip6tables -S | grep -Eq '^-[AN] ' || ! iptables -S INPUT | grep -Fxq -- '-P INPUT ACCEPT' || ! ip6tables -S INPUT | grep -Fxq -- '-P INPUT ACCEPT'; then
    echo 'Existing firewall rules detected; no changes'; exit 0
  fi
  cat >/usr/local/sbin/duovpn-firewall <<'EOF'
#!/bin/bash
set -euo pipefail
for cmd in iptables ip6tables; do
  if [ "$1" = stop ]; then
    "$cmd" -w -D INPUT -j DUOVPN_INPUT 2>/dev/null || true
    "$cmd" -w -F DUOVPN_INPUT 2>/dev/null || true
    "$cmd" -w -X DUOVPN_INPUT 2>/dev/null || true
  else
    "$cmd" -w -N DUOVPN_INPUT
    "$cmd" -w -A DUOVPN_INPUT -i lo -j RETURN
    "$cmd" -w -A DUOVPN_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    "$cmd" -w -A DUOVPN_INPUT -p tcp -m multiport --dports 22,443 -j RETURN
    if [ "$cmd" = iptables ]; then
      "$cmd" -w -A DUOVPN_INPUT -p icmp -j RETURN
      "$cmd" -w -A DUOVPN_INPUT -p udp --sport 67 --dport 68 -j RETURN
    else
      "$cmd" -w -A DUOVPN_INPUT -p ipv6-icmp -j RETURN
      "$cmd" -w -A DUOVPN_INPUT -p udp --sport 547 --dport 546 -j RETURN
    fi
    "$cmd" -w -A DUOVPN_INPUT -j DROP
    "$cmd" -w -I INPUT 1 -j DUOVPN_INPUT
  fi
done
EOF
  chmod 700 /usr/local/sbin/duovpn-firewall
  cat >/etc/systemd/system/duovpn-firewall.service <<'EOF'
[Unit]
Description=DUOVPN input firewall
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/duovpn-firewall start
ExecStop=/usr/local/sbin/duovpn-firewall stop
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  if ! systemctl enable --now duovpn-firewall; then
    /usr/local/sbin/duovpn-firewall stop
    systemctl disable duovpn-firewall || true
    echo 'Firewall could not be activated; old state retained'; exit 1
  fi
  iptables -S DUOVPN_INPUT
  ip6tables -S DUOVPN_INPUT
else
  echo 'Neither nftables nor iptables available; firewall unchanged'
  exit 0
fi
if ! curl -sS --noproxy '*' --max-time 20 --resolve yandex.com:443:127.0.0.1 -o /dev/null https://yandex.com/; then
  systemctl disable --now duovpn-firewall
  echo 'VPN check failed; new firewall rolled back'; exit 1
fi
systemctl is-active duovpn-firewall
systemctl is-enabled duovpn-firewall
systemctl is-active xray
echo 'DUOVPN FIREWALL: ACTIVE; TCP 22 and 443 allowed for IPv4/IPv6; no firewall logging'
