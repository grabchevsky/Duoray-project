#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
test "$(hostname -s)" = "${DUO_VPN_HOSTNAME:?Set the expected short hostname}"
exec >/dev/tty1 2>&1
printf '\033[H\033[2JDUOVPN: final host privacy/security audit\n'
cfg=/usr/local/etc/xray/config.json
x=/usr/local/bin/xray
systemctl is-active --quiet xray
test "$(systemctl show xray -p User --value)" = duovpn-xray
python3 - <<'PY'
import json
s=json.load(open('/usr/local/etc/xray/config.json'))
assert s['log']['access']==s['log']['error']==s['log']['loglevel']=='none'
assert s['log']['dnsLog'] is False
assert s['inbounds'][0]['sniffing']['enabled'] is False
assert all(x.startswith('https+local://') for x in s['dns']['servers'])
assert all(o['streamSettings']['sockopt']['domainStrategy']=='ForceIP' for o in s['outbounds'] if o['protocol']=='freedom')
print('DOH endpoints:', ', '.join(s['dns']['servers']))
print('Traffic, DNS and error logs: OFF; sniffing: OFF; forced encrypted DNS: configured')
PY
systemctl show xray -p ActiveState -p User -p Group -p NoNewPrivileges -p ProtectSystem -p PrivateDevices -p StandardOutput -p StandardError
stat -c 'Xray config: %a %U:%G' "$cfg"
stat -c 'VLESS client key: %a %U:%G' /root/duovpn-test.txt
printf 'Root filesystem: '; findmnt -no SOURCE,FSTYPE /
printf 'Swap devices: '; swapon --noheadings --show=NAME | tr '\n' ' '; echo
printf 'Open listening sockets:\n'; ss -H -ltnu
printf 'SSH auth settings before changes:\n'
if command -v sshd >/dev/null && systemctl is-active --quiet ssh; then
  sshd -T | grep -E '^(port|passwordauthentication|permitrootlogin|maxauthtries|pubkeyauthentication) '
  f=/etc/ssh/sshd_config.d/00-duovpn-hardening.conf
  if [ ! -e "$f" ]; then
    cat > "$f" <<'EOF'
MaxAuthTries 4
LoginGraceTime 40
PermitEmptyPasswords no
X11Forwarding no
EOF
    chmod 644 "$f"
    if sshd -t && systemctl reload ssh; then
      echo 'SSH safe limits enabled; password/key access unchanged'
    else
      rm -f "$f"; sshd -t && systemctl reload ssh
      echo 'SSH changes rolled back'
    fi
  fi
  printf 'Effective SSH limits: '; sshd -T | grep -E '^(maxauthtries|logingracetime|permitemptypasswords|x11forwarding) ' | tr '\n' ';'; echo
fi
printf 'Root authorized SSH keys: '; if [ -f /root/.ssh/authorized_keys ]; then grep -cE '^ssh-|^ecdsa-' /root/.ssh/authorized_keys || true; else echo 0; fi
if ! dpkg -s unattended-upgrades 2>/dev/null | grep -Fxq 'Status: install ok installed'; then
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=15 -o Acquire::Retries=1 -o Acquire::http::Timeout=20 install -y --no-install-recommends unattended-upgrades >/dev/null 2>&1 || true
fi
if dpkg -s unattended-upgrades 2>/dev/null | grep -Fxq 'Status: install ok installed'; then
  cat >/etc/apt/apt.conf.d/99-duovpn-security <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
EOF
  systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
  echo 'Ubuntu automatic security updates: ENABLED (no auto reboot)'
else
  echo 'Unable to enable unattended upgrades: package unavailable'
fi
# Firewall: only change an inactive, empty ruleset with no unexpected public listeners.
if ! command -v ufw >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=15 -o Acquire::Retries=1 -o Acquire::http::Timeout=20 install -y --no-install-recommends ufw >/dev/null 2>&1 || true
fi
opened_firewall=0
if command -v ufw >/dev/null; then
  if ufw status | grep -q '^Status: active'; then
    echo 'Existing active firewall retained'
  elif {
    ! ufw show added | grep -Eq '^ufw (allow|deny|reject|limit|route)';
  } && {
    ! iptables -S | grep -Eq '^-[AN] ';
  } && {
    ! ip6tables -S | grep -Eq '^-[AN] ';
  } && python3 - <<'PY'
import subprocess
ok=True
for kind,allowed in [('tcp',{'22','443'}),('udp',{'68','546'})]:
    a=subprocess.check_output(['ss','-H','-ln'+('t' if kind=='tcp' else 'u')],text=True)
    for line in a.splitlines():
        p=line.split()
        host,port=p[3].rsplit(':',1)
        if host.startswith('127.') or host in ('[::1]','::1'): continue
        if port not in allowed: ok=False
raise SystemExit(0 if ok else 1)
PY
  then
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow 22/tcp comment 'SSH' >/dev/null
    ufw allow 443/tcp comment 'DUOVPN' >/dev/null
    ufw --force enable >/dev/null
    opened_firewall=1
    echo 'Firewall: ENABLED; inbound SSH 22 and DUOVPN 443 preserved'
  else
    echo 'Firewall not changed: existing rules or additional listeners require review'
  fi
  ufw status
else
  echo 'Firewall not changed: ufw unavailable'
fi
# End-to-end VPN test; do not print client credentials.
work="$(mktemp -d /run/duovpn-final.XXXXXX)"
pid=''
cleanup(){ if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$work"; }
trap cleanup EXIT
export work
python3 - <<'PY'
import os,json,urllib.parse
u=urllib.parse.urlsplit(open('/root/duovpn-test.txt').read().strip())
q=urllib.parse.parse_qs(u.query)
c={'log':{'access':'none','error':'none','loglevel':'none','dnsLog':False},'inbounds':[{'listen':'127.0.0.1','port':19837,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':443,'users':[{'id':u.username,'encryption':'none','flow':'xtls-rprx-vision'}]}]},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'fingerprint':'chrome','serverName':'yandex.com','publicKey':q['pbk'][0],'shortId':q['sid'][0],'spiderX':'/'}}}]}
with open(os.environ['work']+'/client.json','w') as f: json.dump(c,f)
PY
"$x" run -config "$work/client.json" >/dev/null 2>&1 &
pid=$!
sleep 2
if ! curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:19837 --max-time 25 https://example.com/ -o /dev/null; then
  if [ "$opened_firewall" = 1 ]; then ufw --force disable >/dev/null; echo 'New firewall disabled to restore previous state'; fi
  echo 'VPN local test FAILED'
  exit 1
fi
code="$(curl -sS --noproxy '*' --max-time 20 --resolve yandex.com:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://yandex.com/)"
printf 'Final VLESS test: PASS; camouflage HTTPS %s\n' "$code"
systemctl is-active xray
printf 'DUOVPN HARDENED OK\n'
