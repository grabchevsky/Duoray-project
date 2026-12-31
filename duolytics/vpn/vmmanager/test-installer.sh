#!/bin/bash
set -Eeuo pipefail
umask 077
stage=preflight
: "${DUO_VPN_HOST:?Set the VPN server IPv4 address}"
DUO_VPN_HOST="$(python3 -c 'from ipaddress import IPv4Address; import sys; print(IPv4Address(sys.argv[1]))' "$DUO_VPN_HOST")"
notify_fail(){ printf '\nDUOVPN SETUP FAILED: %s at line %s\n' "$stage" "$1" > /dev/tty1 || true; lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS > /dev/tty1 || true; }
trap 'notify_fail $LINENO' ERR
printf '\033[H\033[2JDUOVPN: checking Ubuntu and target TLS...\n' > /dev/tty1
test "$(id -u)" = 0
if ss -H -ltn 'sport = :443' | grep -q .; then echo 'Port 443 already in use'; false; fi
echo 'DISK LAYOUT'; lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS > /dev/tty1
stage=target_tls
tls="$(timeout 20 openssl s_client -connect yandex.com:443 -servername yandex.com -tls1_3 -alpn h2 -verify_return_error -verify_hostname yandex.com </dev/null 2>&1)"
grep -q 'ALPN protocol: h2' <<< "$tls"
grep -q 'Verify return code: 0 (ok)' <<< "$tls"
echo 'Verified yandex.com TLS 1.3, ALPN h2 and certificate'
stage=download
exec 3>&2
exec 2>/dev/tty1
printf 'DUOVPN: downloading official Xray release...\n' > /dev/tty1
tmp="$(mktemp -d)"
test "$(uname -m)" = x86_64
url=https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip
if command -v curl >/dev/null; then
  curl -fL --connect-timeout 15 --max-time 120 --retry 2 "$url" -o "$tmp/release.zip"
  curl -fL --connect-timeout 15 --max-time 45 --retry 2 "$url.dgst" -o "$tmp/release.dgst"
else
  wget -O "$tmp/release.zip" "$url"
  wget -O "$tmp/release.dgst" "$url.dgst"
fi
exec 2>&3
stage=verify_release
export tmp
python3 - <<'PY'
import os,re,hashlib,zipfile
p=os.environ['tmp']
data=open(p+'/release.zip','rb').read()
digest=hashlib.sha256(data).hexdigest()
expected=re.findall(r'(?i)\b[0-9a-f]{64}\b',open(p+'/release.dgst').read())
assert digest.lower() in [x.lower() for x in expected], 'SHA-256 verification failed'
with zipfile.ZipFile(p+'/release.zip') as z:
    for name in ['xray','geoip.dat','geosite.dat']:
        with open(p+'/'+name,'wb') as f:f.write(z.read(name))
PY
stage=install_binary
install -m 755 "$tmp/xray" /usr/local/bin/xray
install -d -m 755 /usr/local/etc/xray /usr/local/share/xray
install -m 644 "$tmp/geoip.dat" "$tmp/geosite.dat" /usr/local/share/xray/
rm -rf "$tmp"
cat > /etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=DUOVPN Xray
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=nobody
Group=nogroup
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
StandardOutput=null
StandardError=null
LimitCORE=0
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
x=/usr/local/bin/xray
stage=configure
uuid="$("$x" uuid)"
keys="$("$x" x25519)"
priv="$(awk -F ': *' 'tolower($1) ~ /private.?key/ {print $2;exit}' <<< "$keys")"
pub="$(awk -F ': *' 'tolower($1) ~ /public.?key|password/ {print $2;exit}' <<< "$keys")"
sid="$(openssl rand -hex 8)"
test ${#priv} = 43
test ${#pub} = 43
cfg=/usr/local/etc/xray/config.json
export uuid priv pub sid cfg
python3 - <<'PY'
import os,json
e=os.environ
log={'access':'none','error':'none','loglevel':'none','dnsLog':False}
s={'log':log,'inbounds':[{'port':443,'listen':'0.0.0.0','protocol':'vless','settings':{'clients':[{'id':e['uuid'],'flow':'xtls-rprx-vision'}],'decryption':'none'},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'show':False,'target':'yandex.com:443','serverNames':['yandex.com'],'privateKey':e['priv'],'shortIds':[e['sid']] }},'sniffing':{'enabled':False}}],'outbounds':[{'protocol':'freedom','tag':'direct'},{'protocol':'blackhole','tag':'blocked'}],'routing':{'domainStrategy':'IPIfNonMatch','rules':[{'type':'field','ip':['geoip:private','169.254.0.0/16'],'outboundTag':'blocked'},{'type':'field','domain':['localhost','domain:local'],'outboundTag':'blocked'}]}}
with open(e['cfg'],'w') as f: json.dump(s,f,indent=2)
PY
service_user="$(systemctl show -p User --value xray)"
test -n "$service_user" || service_user=root
chown root:"$(id -gn "$service_user")" "$cfg"
chmod 640 "$cfg"
install -d -m 755 /etc/systemd/system/xray.service.d
cat > /etc/systemd/system/xray.service.d/duovpn-privacy.conf <<'EOF'
[Service]
StandardOutput=null
StandardError=null
LimitCORE=0
EOF
systemctl daemon-reload
"$x" run -test -config "$cfg"
stage=start
if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then ufw allow 443/tcp comment 'DUOVPN'; fi
systemctl enable --now xray
systemctl is-active --quiet xray
sleep 1
ss -H -ltn 'sport = :443' | grep -q .
stage=local_test
work="$(mktemp -d /run/duovpn-test.XXXXXX)"
export work
python3 - <<'PY'
import os,json
e=os.environ
c={'log':{'access':'none','error':'none','loglevel':'none','dnsLog':False},'inbounds':[{'listen':'127.0.0.1','port':19080,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':443,'users':[{'id':e['uuid'],'encryption':'none','flow':'xtls-rprx-vision'}]}]},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'fingerprint':'chrome','serverName':'yandex.com','publicKey':e['pub'],'shortId':e['sid'],'spiderX':'/'}}}]}
with open(e['work']+'/client.json','w') as f: json.dump(c,f)
PY
"$x" run -test -config "$work/client.json"
"$x" run -config "$work/client.json" >/dev/null 2>&1 &
pid=$!
sleep 2
if ! curl --fail --silent --show-error --max-time 25 --proxy socks5h://127.0.0.1:19080 https://example.com/ -o /dev/null; then
  kill "$pid" || true
  rm -rf "$work"
  false
fi
kill "$pid" || true
wait "$pid" || true
rm -rf "$work"
stage=camouflage_test
status="$(curl --silent --show-error --max-time 20 --resolve yandex.com:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://yandex.com/)"
test "$status" != 000
stage=finish
printf 'vless://%s@%s:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=yandex.com&fp=chrome&pbk=%s&sid=%s&type=tcp&spx=%%2F#BG%%3A%%20DUOVPN%%20TEST\n' "$uuid" "$DUO_VPN_HOST" "$pub" "$sid" > /root/duovpn-test.txt
chmod 600 /root/duovpn-test.txt
printf '\033[H\033[2JBG: DUOVPN TEST - VERIFIED\nVLESS test: OK; camouflage HTTP %s; xray: active\nUUID: %s\nPUBLIC: %s\nSHORT: %s\nIP: %s:443\n' "$status" "$uuid" "$pub" "$sid" "$DUO_VPN_HOST" > /dev/tty1
lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS > /dev/tty1
echo 'DUOVPN: local client and unauthenticated TLS fallback passed; service active.'
