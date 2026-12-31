#!/usr/bin/env python3
"""DuoVPN control-plane sync; never inspects or records traffic."""
import json, os, re, subprocess, tempfile, urllib.request, shutil, uuid
from pathlib import Path
from ipaddress import IPv4Address
CONFIG=Path('/usr/local/etc/xray/config.json')
SECRET=Path('/etc/duovpn-sync.secret')
XRAY='/usr/local/bin/xray'
URL='https://vpn.duolytics.space/?api=sync'
HOST=str(IPv4Address(os.environ['DUO_VPN_HOST']))
PREFIX='duolytics-managed-'
def run(*a):
    return subprocess.run(a,check=True,text=True,capture_output=True).stdout

def load():
    raw=CONFIG.read_text(); cfg=json.loads(raw)
    matches=[i for i in cfg.get('inbounds',[]) if i.get('protocol')=='vless' and int(i.get('port',0))==443 and i.get('streamSettings',{}).get('security')=='reality']
    if len(matches)!=1: raise RuntimeError('Expected exactly one VLESS Reality inbound on 443')
    b=matches[0]; stream=b['streamSettings']; reality=stream['realitySettings']; existing=b['settings']['clients']; base=next((x for x in existing if not str(x.get('email','')).startswith(PREFIX)),None)
    if base is None: raise RuntimeError('Existing VLESS client required')
    out=run(XRAY,'x25519','-i',reality['privateKey'])
    pub=re.search(r'(?im)^(?:Public\s*key|Password(?:\s*\(PublicKey\))?):\s*([A-Za-z0-9_-]+)\s*$',out)
    if not pub: raise RuntimeError('Public key could not be derived')
    meta={'host':HOST,'port':443,'security':'reality','type':'tcp' if stream.get('network','tcp')=='raw' else stream.get('network','tcp'),'sni':reality['serverNames'][0],'pbk':pub.group(1),'sid':reality.get('shortIds',[''])[0],'flow':base.get('flow',''),'fingerprint':'chrome'}
    if meta['type'] not in ('tcp','raw'): raise RuntimeError('Unsupported VLESS stream')
    return cfg,b,existing,meta

def request(meta,active):
    data=json.dumps({'secret':SECRET.read_text().strip(),'meta':meta,'active':active}).encode()
    req=urllib.request.Request(URL,data=data,headers={'Content-Type':'application/json','User-Agent':'DuoVPN-Control/1'})
    with urllib.request.urlopen(req,timeout=20) as res:
        out=json.load(res)
    if out.get('ok') is not True or not isinstance(out.get('clients'),list): raise RuntimeError('Invalid policy')
    return sorted(set(str(uuid.UUID(x)) for x in out['clients']))

def main():
    cfg,b,existing,meta=load()
    active=sorted(x['id'] for x in existing if str(x.get('email','')).startswith(PREFIX))
    desired=request(meta,active)
    # Isolate all managed users from private addresses and the VPS itself.
    routes=cfg.setdefault('routing',{}).setdefault('rules',[])
    managed=[PREFIX+x for x in desired]
    old_isolation=[r for r in routes if r.get('outboundTag')=='duo-managed-deny' and isinstance(r.get('user'),list)]
    isolation={'type':'field','user':managed,'ip':['geoip:private',HOST+'/32'],'outboundTag':'duo-managed-deny'} if managed else None
    old_access=cfg.get('log',{}).get('access')
    if active==desired and old_access=='none' and old_isolation==([isolation] if isolation else []): return
    if managed:
        outbounds=cfg.setdefault('outbounds',[])
        if not any(o.get('tag')=='duo-managed-deny' for o in outbounds):outbounds.append({'tag':'duo-managed-deny','protocol':'blackhole','settings':{}})
    routes[:]=[r for r in routes if r not in old_isolation]
    if isolation:routes.insert(0,isolation)
    if managed and cfg['routing'].get('domainStrategy','AsIs')=='AsIs':cfg['routing']['domainStrategy']='IPIfNonMatch'
    b['settings']['clients']=[c for c in existing if not str(c.get('email','')).startswith(PREFIX)]
    b['settings']['clients'] += [{'id':x,'email':PREFIX+x,**({'flow':meta['flow']} if meta['flow'] else {})} for x in desired]
    # No application access logs. Preserve existing error logging and firewall settings.
    cfg.setdefault('log',{})['access']='none'
    fd,tmp=tempfile.mkstemp(prefix='.duo-',suffix='.json',dir=CONFIG.parent)
    backup=CONFIG.with_name('config.duolytics-rollback.json')
    try:
        with os.fdopen(fd,'w') as f: json.dump(cfg,f,indent=2)
        orig=CONFIG.stat();os.chown(tmp,orig.st_uid,orig.st_gid);os.chmod(tmp,orig.st_mode & 0o777);run(XRAY,'run','-test','-config',tmp)
        shutil.copy2(CONFIG,backup);os.chmod(backup,0o600);os.replace(tmp,CONFIG)
        try:run('systemctl','restart','xray');run('systemctl','is-active','xray')
        except Exception:
            os.replace(backup,CONFIG);os.chown(CONFIG,orig.st_uid,orig.st_gid);os.chmod(CONFIG,orig.st_mode & 0o777);run('systemctl','restart','xray');raise
        request(meta,desired)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

if __name__=='__main__':
    try: main()
    except Exception as e:
        print('DuoVPN control sync failed:',type(e).__name__);raise SystemExit(1)
