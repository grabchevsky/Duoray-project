#!/bin/bash
set -euo pipefail
test "$(hostname -s)" = "${DUO_VPN_HOSTNAME:?Set the expected short hostname}"
systemctl is-active --quiet xray
systemctl is-enabled --quiet xray
printf '\033[H\033[2JDUOVPN verification (no VPN credentials shown)\n' > /dev/tty1
python3 - <<'PY' > /dev/tty1
import json,urllib.parse
s=json.load(open('/usr/local/etc/xray/config.json'))
l=s['log']
assert l['access']==l['error']==l['loglevel']=='none' and l['dnsLog'] is False
u=urllib.parse.urlsplit(open('/root/duovpn-test.txt').read().strip())
q=urllib.parse.parse_qs(u.query)
pub=q['pbk'][0]
print('PUBLIC KEY HEX:',pub.encode().hex())
print('PUBLIC KEY:',pub)
print('Access, error and DNS logging: disabled')
print('Sniffing:',s['inbounds'][0]['sniffing']['enabled'])
print('REALITY:',s['inbounds'][0]['streamSettings']['realitySettings']['target'])
PY
systemctl show xray -p StandardOutput -p StandardError -p ActiveState -p UnitFileState > /dev/tty1
lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS > /dev/tty1
