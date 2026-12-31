import os, re, json, time, sqlite3, secrets, hashlib, hmac, base64, html, threading, unicodedata
from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
from contextlib import contextmanager
import cv2
import numpy as np

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, 'sessions.sqlite')
SITES = os.path.join(ROOT, '..', 'duolytics-private', 'duolytics.sqlite')
BASE = 'https://aaa.duolytics.space/session'
ORIGIN = 'https://aaa.duolytics.space'
TTL = 900
os.umask(0o077)
cv2.setNumThreads(1)
front = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
profile = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_profileface.xml')
lock = threading.Lock()
if front.empty() or profile.empty():
    raise RuntimeError('Vision resources unavailable')

class ApiError(Exception):
    def __init__(self, http_status, message, **details):
        self.status, self.message, self.details = http_status, message, details

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

@contextmanager
def db():
    con = sqlite3.connect(DB, timeout=5)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA busy_timeout=5000')
    con.execute('PRAGMA secure_delete=ON')
    try:
        con.execute('BEGIN IMMEDIATE')
        con.execute('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, site INTEGER, origin TEXT NOT NULL, callback TEXT NOT NULL, status TEXT NOT NULL, sequence TEXT NOT NULL, stage INTEGER NOT NULL, tries INTEGER NOT NULL, issued REAL NOT NULL, expires REAL NOT NULL, hashes TEXT NOT NULL, consumed INTEGER DEFAULT 0)')
        cols={r[1] for r in con.execute('PRAGMA table_info(sessions)')}
        for name,definition in [('project_public',"TEXT NOT NULL DEFAULT ''"),('service_name',"TEXT NOT NULL DEFAULT ''"),('started','INTEGER NOT NULL DEFAULT 1')]:
            if name not in cols:
                con.execute('ALTER TABLE sessions ADD COLUMN '+name+' '+definition)
        con.execute('CREATE TABLE IF NOT EXISTS limits (scope TEXT, bucket INTEGER, count INTEGER, PRIMARY KEY(scope,bucket))')
        con.execute('DELETE FROM sessions WHERE expires<=?', (time.time(),))
        con.execute('DELETE FROM limits WHERE bucket<?', (int(time.time()//60)-1,))
        con.commit()
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def limit(con, scope, maximum):
    b = int(time.time()//60)
    con.execute('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(scope,bucket) DO UPDATE SET count=count+1', (scope,b))
    n = con.execute('SELECT count FROM limits WHERE scope=? AND bucket=?',(scope,b)).fetchone()[0]
    # Persist the rate limit even if the request later fails validation.
    con.commit()
    if n > maximum:
        raise ApiError(429,'Too many requests')
    con.execute('BEGIN IMMEDIATE')

def auth(data):
    public, secret = data.get('site'), data.get('secret')
    if not isinstance(public,str) or not re.fullmatch('[a-f0-9]{32}',public) or not isinstance(secret,str) or len(secret)>256:
        raise ApiError(403,'Forbidden')
    con=sqlite3.connect('file:'+os.path.abspath(SITES)+'?mode=ro', uri=True, timeout=3)
    con.row_factory=sqlite3.Row
    try:
        s=con.execute('SELECT id,origin,public,secret FROM sites WHERE public=?',(public,)).fetchone()
        if not s or not hmac.compare_digest(str(s['secret']),digest(secret)):
            raise ApiError(403,'Forbidden')
        result={k:s[k] for k in ('id','origin','public')}
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verify_settings'").fetchone():
            name=con.execute('SELECT name FROM verify_settings WHERE site=?',(public,)).fetchone()
            if name:
                result['service_name']=clean_name(name[0])
        return result
    finally:
        con.close()

def clean_name(value):
    if not isinstance(value,str):
        return ''
    value=value.strip()
    if len(value)>80 or any(unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp') for c in value):
        return ''
    return value

def create(con, site=None, callback=''):
    direction=secrets.choice(['left','right'])
    opposite='right' if direction=='left' else 'left'
    sequence=['center',direction,'center',opposite,'center']
    now=time.time()
    origin=site['origin'] if site else ''
    if callback is None: callback=''
    if not isinstance(callback,str) or len(callback)>1000 or any(c.isspace() or unicodedata.category(c).startswith('C') for c in callback) or chr(92) in callback:
        raise ApiError(400,'Invalid return_url')
    if callback:
        u=urlsplit(callback)
        o=urlsplit(origin)
        if u.scheme!='https' or u.netloc!=o.netloc or o.scheme!='https' or u.username or u.password or u.fragment:
            raise ApiError(400,'Invalid return_url')
    name=(clean_name(site.get('service_name')) or urlsplit(origin).netloc) if site else ''
    for _ in range(4):
        sid=''.join(secrets.choice('0123456789') for _ in range(64))
        tok=secrets.token_hex(32)
        try:
            con.execute('INSERT INTO sessions(id,token,site,origin,callback,status,sequence,stage,tries,issued,expires,hashes,consumed,project_public,service_name,started) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,0)',(sid,digest(tok),site['id'] if site else None,origin,callback,'pending',json.dumps(sequence),0,0,now,now+TTL,'[]',site['public'] if site else '',name))
            # The fragment keeps the browser token out of HTTP request URLs and referrers.
            return {'session_id':sid,'url':BASE+'/v#'+tok,'expires_in':TTL}
        except sqlite3.IntegrityError:
            continue
    raise ApiError(503,'Session creation failed')

def session(con, tok):
    if not isinstance(tok,str) or not re.fullmatch(r'(?:[a-f0-9]{64}|[A-Za-z0-9_-]{43})',tok):
        raise ApiError(404,'Session not found')
    s=con.execute('SELECT * FROM sessions WHERE token=? AND expires>?',(digest(tok),time.time())).fetchone()
    if not s:
        raise ApiError(410,'Session expired')
    return s

def state(s):
    seq=json.loads(s['sequence'])
    r={'status':s['status'],'step':s['stage'],'total':len(seq),'service_name':clean_name(s['service_name']) or (urlsplit(s['origin']).netloc if s['origin'] else ''),'project_origin':s['origin']}
    if s['status']=='pending':
        r['action']=seq[s['stage']]
    else:
        if s['callback']:
            u=urlsplit(s['callback'])
            qs=[(k,v) for k,v in parse_qsl(u.query,keep_blank_values=True) if k!='duo_session']
            qs.append(('duo_session',s['id']))
            r['return_url']=urlunsplit((u.scheme,u.netloc,u.path,urlencode(qs),''))
    return r

def jpeg_size(raw):
    # Inspect the JPEG SOF segment before asking the decoder to allocate memory.
    i=2
    while i+4 <= len(raw):
        if raw[i]!=255:return None
        while i<len(raw) and raw[i]==255:i+=1
        if i>=len(raw):return None
        marker=raw[i]; i+=1
        if marker in (0xD9,0xDA):return None
        if marker in (0xD8,0x01) or 0xD0<=marker<=0xD7:continue
        if i+2>len(raw):return None
        size=int.from_bytes(raw[i:i+2],'big')
        if size<2 or i+size>len(raw):return None
        if marker in (0xC0,0xC1,0xC2):
            if size<8:return None
            return (int.from_bytes(raw[i+3:i+5],'big'),int.from_bytes(raw[i+5:i+7],'big'))
        i+=size
    return None

def vision(frames, action, previous):
    if not isinstance(frames,list) or len(frames)!=5:
        raise ApiError(400,'Five camera frames required')
    poses=[]; hashes=[]; grays=[]
    with lock:
        for encoded in frames:
            if not isinstance(encoded,str) or len(encoded)>160000:
                raise ApiError(413,'Image too large')
            try:
                raw=base64.b64decode(encoded,validate=True)
            except Exception:
                raise ApiError(400,'Invalid image')
            if len(raw)<800 or not raw.startswith(b'\xff\xd8'):
                raise ApiError(400,'JPEG required')
            sha=hashlib.sha256(raw).hexdigest()
            if sha in previous or sha in hashes:
                raise ApiError(400,'Repeated camera frame')
            hashes.append(sha)
            # Browser captures bounded 320x240 images; reject any other dimensions.
            if jpeg_size(raw)!=(240,320):raise ApiError(400,'Invalid frame dimensions')
            arr=cv2.imdecode(np.frombuffer(raw,np.uint8),cv2.IMREAD_GRAYSCALE)
            if arr is None or arr.shape!=(240,320):
                raise ApiError(400,'Invalid frame dimensions')
            grays.append(arr)
            if arr.std()<7 or cv2.Laplacian(arr,cv2.CV_32F).var()<7:
                poses.append('unknown');continue
            g=cv2.equalizeHist(arr)
            opts=dict(scaleFactor=1.10,minNeighbors=4,minSize=(40,40),maxSize=(235,235))
            f=front.detectMultiScale(g,scaleFactor=1.10,minNeighbors=3,minSize=(40,40),maxSize=(235,235))
            a=profile.detectMultiScale(g,**opts)
            b=profile.detectMultiScale(cv2.flip(g,1),**opts)
            if len(f)>1:
                poses.append('unknown')
            elif action=='center' and len(f)==1:
                poses.append('center')
            elif len(a)==1 and len(b)==0:
                # The raw camera is not mirrored; leftward image profiles
                # correspond to the visitor's rightward turn.
                poses.append('right')
            elif len(b)==1 and len(a)==0:
                poses.append('left')
            elif len(f)==1:
                poses.append('center')
            else:
                poses.append('unknown')
    # Reject static and near-identical frames; require meaningful temporal variation.
    differences=[float(cv2.absdiff(x,y).mean()) for x,y in zip(grays,grays[1:])]
    moving=max(differences)>0.55
    # Straight-facing steps calibrate position; require motion only on turns.
    required=2
    ok=poses.count(action)>=required and (action=='center' or moving)
    reason='position' if poses.count(action)<required else ('motion' if action!='center' and not moving else '')
    if all(p=='unknown' for p in poses):reason='face'
    return ok, hashes, reason

CSS = '''[hidden]{display:none!important}*{box-sizing:border-box}html{font-family:Arial,Helvetica,sans-serif;color:#131512;background:#f6f5f0}body{margin:0}header{max-width:1120px;margin:auto;padding:30px 32px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #d7d9d2}.brand{color:#121411;font-size:26px;font-weight:850;letter-spacing:-1.6px;text-decoration:none}.brand b{color:#e65b35}.context{font-size:12px;color:#686c63}.shell{max-width:1120px;margin:0 auto;padding:68px 32px;display:grid;grid-template-columns:0.9fr 1.1fr;gap:64px;align-items:start}.left{padding-top:16px}.label{font-size:12px;text-transform:uppercase;letter-spacing:1.6px;color:#73776d}h1{font-size:clamp(38px,5vw,68px);line-height:1.02;letter-spacing:-3px;margin:20px 0 24px;font-weight:750}h2{font-size:30px;letter-spacing:-1px;margin:0 0 14px}p{font-size:16px;line-height:1.6;color:#535950}.panel{background:#fff;border:1px solid #dedfd9;border-radius:20px;padding:24px;min-width:0}.camera{aspect-ratio:4/3;background:#20251f;border-radius:12px;overflow:hidden;position:relative;display:grid;place-items:center}.camera video{width:100%;height:100%;object-fit:cover;transform:scaleX(-1)}.oval{position:absolute;width:43%;height:77%;border:2px solid #eee;border-radius:50%;pointer-events:none;box-shadow:0 0 0 500px #1115}.intro{position:absolute;text-align:center;color:#fff;max-width:80%;font-size:14px;line-height:1.5}.bars{display:flex;gap:5px;margin:21px 0}.bars i{height:5px;flex:1;background:#e7e8e4;border-radius:4px}.bars i.done{background:#e65b35}.button{border:0;background:#141813;color:#fff;border-radius:9px;padding:15px 20px;font-size:15px;font-weight:700;cursor:pointer;width:100%;text-decoration:none;display:inline-block;text-align:center}.button:disabled{opacity:.5;cursor:wait}.muted{font-size:13px;color:#70776b}.privacy{border-top:1px solid #d7d9d2;padding-top:22px;margin-top:48px}footer{max-width:1120px;margin:auto;border-top:1px solid #d7d9d2;padding:22px 32px;color:#70776b;font-size:12px}a{color:inherit}@media(max-width:760px){header{padding:18px 20px}.shell{display:block;padding:24px 20px}.left{padding:0}.privacy{margin-top:24px;margin-bottom:24px}h1{letter-spacing:-2px}.panel{padding:16px}footer{padding:20px}.context{display:none}}.left .project-title{font-size:clamp(35px,4.5vw,56px);letter-spacing:-2px;line-height:1.04;overflow-wrap:anywhere;margin:12px 0 16px}.service-name{display:block;color:#e65b35;letter-spacing:-1.6px;margin-top:8px}.project-origin{font-size:14px;color:#686c63;overflow-wrap:anywhere;margin:0 0 24px}'''
JS = '''const token=location.hash.slice(1)||location.pathname.split('/').filter(Boolean).pop();const base='/session';const $=id=>document.getElementById(id);let stream=null,busy=false;
const actions={center:'Посмотрите прямо',left:'Поверните голову влево',right:'Поверните голову вправо'};const reasons={face:'Лицо не распознано. Встаньте ближе к камере и добавьте освещение.',motion:'Движение не распознано. Поворачивайте голову медленно.',position:'Нужное положение лица не распознано. Повторите указанное движение.'};
async function api(path,data){const r=await fetch(base+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data),credentials:'same-origin',cache:'no-store'});let j=await r.json();if(!r.ok)throw Error(r.status===410?'Сессия истекла. Запросите новую проверку.':r.status===429?'Слишком много запросов. Попробуйте через минуту.':j.error||'Ошибка соединения');return j}
function stop(){if(stream)stream.getTracks().forEach(x=>x.stop());stream=null}
function project(s){const heading=$('project-heading'), name=$('service-name'), origin=$('project-origin');if(s.service_name){heading.textContent='Верификация в сервисе';heading.append(name);name.textContent=s.service_name;name.hidden=false;origin.textContent=s.project_origin;origin.hidden=!s.project_origin;heading.classList.add('project-title')}else{heading.textContent='Проверка человека.';heading.classList.remove('project-title');origin.hidden=true}} 
function render(s){project(s);const n=s.step||0;$('bars').innerHTML=Array.from({length:5},(_,i)=>'<i class="'+(i<n?'done':'')+'"></i>').join('');if(s.status==='pending'){$('title').textContent=actions[s.action];$('message').textContent=s.action==='center'?'Расположите лицо по центру овала и смотрите в камеру.':'Медленно поверните голову до видимого профиля и удерживайте положение.';return}stop();$('cam').hidden=true;$('title').textContent=s.status==='passed'?'Проверка пройдена':'Проверка не пройдена';$('message').textContent=s.status==='passed'?'Результат сохранён на сервере.':(reasons[s.reason]||'Движения не подтверждены.')+' Запросите новую проверку.';$('start').hidden=true;if(s.return_url){$('back').href=s.return_url;$('back').hidden=false}else if(s.status==='rejected'){$('back').href=base+'/';$('back').textContent='Начать новую проверку';$('back').hidden=false}}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function capture(){const c=document.createElement('canvas');c.width=320;c.height=240;const ctx=c.getContext('2d',{alpha:false});const frames=[];await sleep(400);for(let n=0;n<5;n++){await sleep(550);ctx.drawImage($('video'),0,0,320,240);frames.push(c.toDataURL('image/jpeg',.72).split(',')[1])}return frames}
async function run(){if(busy)return;busy=true;$('start').disabled=true;try{stream=await navigator.mediaDevices.getUserMedia({video:{width:{ideal:640},height:{ideal:480},facingMode:'user'},audio:false});$('video').srcObject=stream;await $('video').play();$('intro').hidden=true;let s=await api('/api/begin',{token});render(s);while(s.status==='pending'){await sleep(500);const frames=await capture();s=await api('/api/step',{token,frames,stage:s.step});render(s);if(s.retry){$('message').textContent=''+({face:'Не удалось распознать лицо. Поправьте свет и расположите лицо ближе к камере.',motion:'Изображение слишком неподвижно. Медленно поверните голову и удерживайте положение.',position:'Нужное положение лица не распознано. Поверните голову чуть сильнее.'}[s.reason]||'Повторите движение.')+'';await sleep(1300)}}}catch(e){stop();$('message').textContent=e.message==='Permission denied'?'Разрешите доступ к камере.':e.message;$('start').disabled=false;busy=false}}
if($('start')){$('start').onclick=run;api('/api/view',{token}).then(s=>{project(s);if(s.status!=='pending')render(s);else $('start').disabled=false}).catch(e=>{$('message').textContent=e.message;$('start').disabled=true})}
if($('demo'))$('demo').onclick=async()=>{try{$('demo').disabled=true;let s=await api('/api/demo',{});location.href=s.url}catch(e){$('error').textContent=e.message;$('demo').disabled=false}};
window.addEventListener('pagehide',stop);'''
def page(s=None, verify_flow=False):
    if s is None and not verify_flow:
        panel='<section class="panel"><h2>Проверка присутствия</h2><p>Короткая последовательность движений головы через камеру. Без документов, определения возраста или личности.</p><button class="button" id="demo">Начать проверку</button><p class="muted" id="error"></p></section>'
    else:
        panel='<section class="panel"><div class="camera" id="cam"><video id="video" muted playsinline></video><div class="oval"></div><div class="intro" id="intro">Доступ к камере потребуется только на время проверки.</div></div><div class="bars" id="bars"><i></i><i></i><i></i><i></i><i></i></div><h2 id="title">Подтвердите присутствие</h2><p id="message">Расположите лицо внутри контура и следуйте указаниям.</p><button class="button" id="start" disabled>Разрешить камеру и начать</button><a class="button" id="back" hidden>Вернуться к сервису</a></section>'
    return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Duo:верификация</title><link rel="stylesheet" href="/session/style.css"></head><body><header><a class="brand" href="https://duolytics.space">дуо<b>:</b>верификация</a><span class="context">Защищённая сессия · Duo</span></header><main class="shell"><div class="left"><h1 id="project-heading">Проверка человека.<span id="service-name" class="service-name" hidden></span></h1><p id="project-origin" class="project-origin" hidden></p><p>Следуйте указаниям на экране. Подтверждение занимает несколько секунд.</p><div class="privacy"><strong>Кадры не сохраняются.</strong><p class="muted">Кадры обрабатываются на сервере в оперативной памяти и не записываются. Ссылка становится недоступной спустя 15 минут после завершения.</p></div></div>'+panel+'</main><footer>дуо:литика · <a href="https://duolytics.space/#privacy">Приватность</a></footer><script src="/session/app.js" defer></script></body></html>'

def reply(start,status,obj,mime='application/json'):
    data=json.dumps(obj,ensure_ascii=False).encode() if mime=='application/json' else obj.encode()
    reasons={200:'OK',201:'Created',400:'Bad Request',403:'Forbidden',404:'Not Found',405:'Method Not Allowed',410:'Gone',413:'Payload Too Large',429:'Too Many Requests',503:'Service Unavailable'}
    start(str(status)+' '+reasons.get(status,'Error'),[('Content-Type',mime+'; charset=utf-8'),('Content-Length',str(len(data))),('Cache-Control','no-store'),('Referrer-Policy','no-referrer'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Permissions-Policy','camera=(self), microphone=(), geolocation=()'),('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")])
    return [data]

def application(env,start):
    try:
        path=env.get('PATH_INFO','/')
        if path=='/session': path='/'
        elif path.startswith('/session/'): path=path[len('/session'):]
        method=env.get('REQUEST_METHOD','GET')
        if method=='GET':
            if path=='/':return reply(start,200,page(),'text/html')
            if path=='/style.css':return reply(start,200,CSS,'text/css')
            if path=='/app.js':return reply(start,200,JS,'application/javascript')
            if path=='/health':return reply(start,200,{'ok':True,'mechanism':'camera','sessions':True})
            if path=='/v' or path=='/v/':return reply(start,200,page(verify_flow=True),'text/html')
            if path.startswith('/v/'):
                with db() as c:s=session(c,path[3:]);return reply(start,200,page(s,verify_flow=True),'text/html')
            raise ApiError(404,'Not found')
        if method!='POST' or not path.startswith('/api/'):raise ApiError(405,'POST required')
        if not env.get('CONTENT_TYPE','').startswith('application/json'):raise ApiError(400,'JSON required')
        n=int(env.get('CONTENT_LENGTH') or 0)
        if n<2 or n>850000:raise ApiError(413,'Invalid request size')
        data=json.loads(env['wsgi.input'].read(n))
        if not isinstance(data,dict):raise ApiError(400,'Invalid JSON')
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            if path in ['/api/create','/api/status','/api/consume']:
                site=auth(data)
                action=path.rsplit('/',1)[1]
                limit(c,'site:'+site['public']+':'+action,40 if action=='create' else 120)
                if action=='create':return reply(start,201,create(c,site,data.get('return_url','')))
                sid=data.get('session_id')
                if not isinstance(sid,str) or not re.fullmatch('[0-9]{64}',sid):raise ApiError(400,'Invalid session_id')
                s=c.execute("SELECT * FROM sessions WHERE id=? AND site=? AND origin=? AND (project_public=? OR project_public='') AND expires>?",(sid,site['id'],site['origin'],site['public'],time.time())).fetchone()
                if not s:raise ApiError(410,'Session expired',verified=False,status='expired',next_action='reverify')
                next_action='wait' if s['status']=='pending' else ('consume' if s['status']=='passed' and not s['consumed'] else 'reverify')
                if action=='consume':
                    if next_action!='consume':
                        raise ApiError(403,'No unused successful result',verified=False,status=s['status'],consumed=bool(s['consumed']),next_action=next_action)
                    changed=c.execute("UPDATE sessions SET consumed=1 WHERE id=? AND status='passed' AND consumed=0 AND expires>?",(s['id'],time.time())).rowcount
                    if changed!=1:raise ApiError(410,'Session expired',verified=False,status='expired',next_action='reverify')
                    return reply(start,200,{'verified':True,'session_id':s['id'],'next_action':'allow'})
                return reply(start,200,{'status':s['status'],'consumed':bool(s['consumed']),'next_action':next_action})
            if env.get('HTTP_ORIGIN')!=ORIGIN:raise ApiError(403,'Invalid origin')
            if path=='/api/demo':
                limit(c,'demo-global',20)
                return reply(start,201,create(c))
            s=session(c,data.get('token'))
            if path=='/api/view':
                limit(c,'view:'+s['id'],60)
                return reply(start,200,state(session(c,data.get('token'))))
            if s['status']!='pending':return reply(start,200,state(s))
            limit(c,'session:'+s['id'],30)
            s=session(c,data.get('token'))
            if s['status']!='pending':return reply(start,200,state(s))
            if path=='/api/begin':
                if not s['started']:
                    c.execute('UPDATE sessions SET issued=?,started=1 WHERE id=?',(time.time(),s['id']))
                return reply(start,200,state(session(c,data.get('token'))))
            if path!='/api/step':raise ApiError(404,'Not found')
            if not s['started'] or type(data.get('stage')) is not int or data.get('stage')!=s['stage'] or time.time()-s['issued']<1.6:raise ApiError(400,'Invalid challenge timing')
            seq=json.loads(s['sequence']);previous=json.loads(s['hashes'])
            # Do CPU-intensive image processing without holding the SQLite writer lock.
            c.commit()
            ok, hashes, reason=vision(data.get('frames'),seq[s['stage']],previous)
            c.execute('BEGIN IMMEDIATE')
            fresh=session(c,data.get('token'))
            if fresh['status']!='pending':return reply(start,200,state(fresh))
            if any(fresh[k]!=s[k] for k in ('stage','tries','issued','started')):
                return reply(start,200,state(fresh))
            stage=s['stage']+int(ok);tries=0 if ok else s['tries']+1
            status='passed' if stage==len(seq) else ('rejected' if tries>=5 else 'pending')
            expiry=time.time()+TTL if status!='pending' else s['expires']
            c.execute('UPDATE sessions SET status=?,stage=?,tries=?,issued=?,expires=?,hashes=? WHERE id=?',(status,stage,tries,time.time(),expiry,json.dumps((previous+hashes)[-100:]) if status=='pending' else '[]',s['id']))
            out=state(c.execute('SELECT * FROM sessions WHERE id=?',(s['id'],)).fetchone())
            if not ok:
                out['reason']=reason
                if status=='pending':out['retry']=True
            return reply(start,200,out)
    except ApiError as e:return reply(start,e.status,{'error':e.message,**e.details})
    except (ValueError,TypeError,json.JSONDecodeError):return reply(start,400,{'error':'Invalid request'})
    except Exception:
        return reply(start,503,{'error':'Service unavailable'})

if __name__=='__main__':
    with db() as c:
        print('Duo session storage ready.')
        rows=c.execute("SELECT status,stage,tries,COUNT(*) AS n FROM sessions GROUP BY status,stage,tries ORDER BY stage,status").fetchall()
        print(json.dumps([dict(r) for r in rows]))
