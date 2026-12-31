<?php
declare(strict_types=1);
/*
 * DUOLYTICS — independent, minimal aggregated analytics + single-use CAPTCHA.
 * This file and all database files belong outside document roots.
 */
if (!defined('DUO_ROLE')) { http_response_code(404); exit; }
ini_set('display_errors','0');
date_default_timezone_set('UTC');
umask(0077);
$hosts=['home'=>'duolytics.space','account'=>'lk.duolytics.space','collector'=>'st.duolytics.space','captcha'=>'collie.duolytics.space','vpn'=>'vpn.duolytics.space','blocker'=>'rdk.duolytics.space','verify'=>'aaa.duolytics.space'];
$host=$hosts[DUO_ROLE] ?? '';
if (!$host) {http_response_code(404); exit;}
if (strtolower($_SERVER['HTTP_HOST'] ?? '')!==$host || empty($_SERVER['HTTPS']) || $_SERVER['HTTPS']==='off') {
    // POST requests are never redirected across hosts or from unencrypted HTTP.
    if (($_SERVER['REQUEST_METHOD']??'GET')!=='GET') {http_response_code(400);exit;}
    header('Location: https://'.$host.'/',true,302);exit;
}
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()');
header('Strict-Transport-Security: max-age=31536000');
header('X-Robots-Tag: noindex',true);
header('Cache-Control: no-store');
header('X-Frame-Options: DENY');
$cspNonce=base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-$cspNonce'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
function h($v):string{return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function token(int $bytes=24):string{return bin2hex(random_bytes($bytes));}
function jsonout(array $data,int $code=200):void{http_response_code($code);header('Content-Type: application/json; charset=utf-8');echo json_encode($data,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);exit;}
function fail(string $message,int $code=400):void{jsonout(['ok'=>false,'error'=>$message],$code);}
function db():PDO{
    static $db=null;
    if($db) return $db;
    $dir=__DIR__.'/duolytics-private';
    if(!is_dir($dir) && !@mkdir($dir,0700,true) && !is_dir($dir))throw new RuntimeException('Storage unavailable');
    $db=new PDO('sqlite:'.$dir.'/duolytics.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    $db->exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
    $db->exec("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, password TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), origin TEXT NOT NULL, public TEXT NOT NULL UNIQUE, secret TEXT NOT NULL, durations INTEGER NOT NULL DEFAULT 0, paths TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, UNIQUE(owner,origin));
    CREATE TABLE IF NOT EXISTS hourly(site INTEGER NOT NULL REFERENCES sites(id), bucket TEXT NOT NULL, path TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0, seconds INTEGER NOT NULL DEFAULT 0, samples INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(site,bucket,path));
    CREATE TABLE IF NOT EXISTS limits(scope TEXT NOT NULL, bucket INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(scope,bucket));
    CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, site TEXT NOT NULL, answer TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS passes(id TEXT PRIMARY KEY, site TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS challenge_expiry ON challenges(expires); CREATE INDEX IF NOT EXISTS pass_expiry ON passes(expires);");
    return $db;
}
function q(string $sql,array $args=[]):PDOStatement{$s=db()->prepare($sql);$s->execute($args);return $s;}
function rate(string $scope,int $max,int $window):bool{
    $now=time();$bucket=intdiv($now,$window)*$window;
    q('INSERT INTO limits(scope,bucket,n) VALUES(?,?,1) ON CONFLICT(scope,bucket) DO UPDATE SET n=n+1',[$scope,$bucket]);
    if(random_int(1,100)===1)q('DELETE FROM limits WHERE bucket<?',[$now-86400]);
    return (int)q('SELECT n FROM limits WHERE scope=? AND bucket=?',[$scope,$bucket])->fetchColumn()<=$max;
}
function body():array{
    if(($_SERVER['REQUEST_METHOD']??'')!=='POST')fail('POST required',405);
    if((int)($_SERVER['CONTENT_LENGTH']??0)>4096)fail('Too large',413);
    $raw=file_get_contents('php://input',false,null,0,4097);
    if(strlen($raw)>4096)fail('Too large',413);
    $r=json_decode($raw,true);
    if(!is_array($r))fail('Invalid JSON');
    return $r;
}
function origin():string{return (string)($_SERVER['HTTP_ORIGIN']??'');}
function cors(string $origin):void{if($origin!==''){header('Access-Control-Allow-Origin: '.$origin);header('Vary: Origin');}}
function sitekey($key):?array{if(!is_string($key)||!preg_match('/^[a-f0-9]{32}$/D',$key))return null;$s=q('SELECT * FROM sites WHERE public=?',[$key])->fetch();return $s?:null;}
function secureOrigin(string $origin):?string{
    $origin=strtolower(trim($origin));if(!preg_match('~^https://([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63})(?::([0-9]{1,5}))?/?$~D',$origin,$m))return null;
    if(strlen($m[1])>253||str_contains($m[1],'..')||!filter_var($m[1],FILTER_VALIDATE_DOMAIN,FILTER_FLAG_HOSTNAME))return null;
    if(isset($m[2])&&$m[2]!==''&&((int)$m[2]<1||(int)$m[2]>65535))return null;
    return 'https://'.$m[1].(isset($m[2])&&$m[2]!==''&&$m[2]!=='443'?':'.$m[2]:'');
}
// Input can be a domain or a full public URL; keep only the HTTPS origin.
function enteredOrigin(string $input):?string{
    $input=trim($input);if($input===''||strlen($input)>600||preg_match('/[\s\x00-\x1f]/',$input))return null;
    if(!str_contains($input,'://'))$input='https://'.$input;
    $parts=parse_url($input);if(!is_array($parts)||strtolower($parts['scheme']??'')!=='https'||empty($parts['host'])||isset($parts['user'])||isset($parts['pass']))return null;
    return secureOrigin('https://'.strtolower($parts['host']).(isset($parts['port'])?':'.$parts['port']:''));
}
// Public, credential-free API. Origin authorization is still enforced on every POST.
// Allow the calling page to read helpful error responses (no private account data).
function publicCors():void{
    $o=origin();if($o!==''&&secureOrigin($o)===$o)cors($o);
    if(($_SERVER['REQUEST_METHOD']??'')==='OPTIONS'){
        if($o===''||secureOrigin($o)!==$o)fail('Origin not allowed',403);
        if(($_SERVER['HTTP_ACCESS_CONTROL_REQUEST_METHOD']??'')!=='POST')fail('POST required',405);
        header('Access-Control-Allow-Methods: POST, OPTIONS');header('Access-Control-Allow-Headers: Content-Type');header('Access-Control-Max-Age: 300');http_response_code(204);exit;
    }
}
function cleanPath($p):string{
    if(!is_string($p)||strlen($p)>180||!str_starts_with($p,'/')||str_contains($p,'?')||str_contains($p,'#'))return '/:other';
    $out=[];foreach(explode('/',trim($p,'/')) as $seg){
        if($seg==='')continue;
        if(!preg_match('/^[a-zA-Z_-][a-zA-Z0-9._:-]{0,39}$/D',$seg)||preg_match('/[0-9]{3,}|[a-fA-F0-9]{12,}|@/',$seg))$seg=':id';
        $out[]=$seg;
    }return '/'.implode('/',array_slice($out,0,8));
}
function clientAsset(string $name,string $js):void{
    header_remove('X-Frame-Options');header('Cross-Origin-Resource-Policy: cross-origin');
    header('Content-Type: application/javascript; charset=utf-8');header('Cache-Control: public, max-age=60, must-revalidate');header('Access-Control-Allow-Origin: *');echo $js;exit;
}
function trackAsset():void{clientAsset('track.js',<<<'JS'
(()=>{"use strict";
const s=document.currentScript;
if(!s||!s.dataset.site){console.warn("[Duolytics] Не найден ключ сайта. Скопируйте код из кабинета.");return;}
const state=(v,msg)=>{s.dataset.duoStatus=v;if(msg)console.warn("[Duolytics] "+msg);};
state("loaded");
const key=s.dataset.site;
const flag=Symbol.for("duolytics.page."+key);if(document[flag]){state("duplicate","Счётчик уже установлен на этой странице.");return;}document[flag]=true;
const clean=p=>{let a=String(p).split(/[?#]/,1)[0].split("/").filter(Boolean).slice(0,8).map(x=>/^[a-zA-Z_-][a-zA-Z0-9._:-]{0,39}$/.test(x)&&!/[0-9]{3,}|[a-fA-F0-9]{12,}|@/.test(x)?x:":id");return "/"+a.join("/")};
const pathOf=()=>clean(s.dataset.page||location.pathname),duration=s.dataset.duration==="1";
const send=async(path,kind,seconds=0,continuation)=>{
 try{
  const r=await fetch("https://st.duolytics.space/?api=collect",{mode:"cors",method:"POST",body:JSON.stringify({site:key,path,kind,seconds,continuation}),headers:{"Content-Type":"text/plain"},credentials:"omit",referrerPolicy:"no-referrer",keepalive:true});
  if(!r.ok){state("rejected",r.status===403?"Адрес сайта или ключ не совпадает. Проверьте проект в кабинете.":"Сервер отклонил событие (HTTP "+r.status+").");return false;}
  const d=await r.json();if(d.ok!==true){state("rejected","Событие не принято сервером.");return false;}
  state("received");return true;
 }catch(e){state("unreachable","Запрос не доставлен: соединение, CSP или настройка приватности браузера. Мы не обходим блокировки.");return false;}
};
let visit=null;
function flush(v){
 const total=Math.floor(v.elapsed/1000);
 if(!v.accepted||total<=v.sent)return;
 // Only the first non-zero interval counts as a sample for the page average.
 send(v.path,"duration",total-v.sent,v.sent>0);
 v.sent=total;
}
function end(){
 if(!duration||!visit||visit.start===null)return;
 visit.elapsed=Math.min(1800000,visit.elapsed+(performance.now()-visit.start));
 visit.start=null;
 flush(visit);
}
function begin(){
 if(document.visibilityState!=="visible")return;
 const path=pathOf();
 if(visit&&visit.path===path){
  if(visit.start===null)visit.start=performance.now();
  return;
 }
 end();
 const v={path,start:performance.now(),elapsed:0,sent:0,accepted:false};
 visit=v;
 state("sending");
 // A hide or route change may precede the response for this view.
 send(path,"view").then(ok=>{v.accepted=ok;flush(v);});
}
document.addEventListener("visibilitychange",()=>{if(document.visibilityState==="visible")begin();else end();});
window.addEventListener("pagehide",end);window.addEventListener("pageshow",begin);window.addEventListener("popstate",begin);
if(window.navigation&&typeof window.navigation.addEventListener==="function")window.navigation.addEventListener("navigatesuccess",begin);
begin();
})();
JS
);}
function capture():void{
    if(isset($_GET['asset'])&&$_GET['asset']==='track.js')trackAsset();
    if(($_GET['api']??'')!=='collect'){db()->query('SELECT 1');jsonout(['service'=>'duo:литика','endpoint'=>'POST /?api=collect','status'=>'online','privacy'=>'hourly aggregates only']);}
    publicCors();$a=body();$s=sitekey($a['site']??null);if(!$s||!hash_equals($s['origin'],origin()))fail('Origin or site not allowed',403);
    if(!rate('collect:'.$s['public'],12000,3600)||!rate('collect:all',120000,3600))fail('Rate limit',429);
    $path=cleanPath($a['path']??null);$allowed=array_filter(explode("\n",$s['paths']));
    if($allowed&&!in_array($path,$allowed,true))$path='/:other';
    $bucket=gmdate('Y-m-d H:00');
    if($path!=='/:other' && !q('SELECT 1 FROM hourly WHERE site=? AND bucket=? AND path=?',[$s['id'],$bucket,$path])->fetchColumn() && (int)q('SELECT COUNT(*) FROM hourly WHERE site=? AND bucket=?',[$s['id'],$bucket])->fetchColumn()>=250)$path='/:other';
    $kind=$a['kind']??'';$v=0;$sec=0;$n=0;
    if($kind==='view')$v=1;
    elseif($kind==='duration' && (int)$s['durations']===1 && is_int($a['seconds']??null) && $a['seconds']>0 && $a['seconds']<=1800){
        $sec=$a['seconds'];
        $n=($a['continuation']??false)===true?0:1;
    }else fail('Unsupported event');
    q('INSERT INTO hourly(site,bucket,path,views,seconds,samples) VALUES(?,?,?,?,?,?) ON CONFLICT(site,bucket,path) DO UPDATE SET views=views+excluded.views, seconds=seconds+excluded.seconds, samples=samples+excluded.samples',[$s['id'],$bucket,$path,$v,$sec,$n]);
    if(random_int(1,100)===1)q('DELETE FROM hourly WHERE bucket<?',[gmdate('Y-m-d H:00',time()-365*86400)]);
    jsonout(['ok'=>true]);
}
function captchaAsset():void{clientAsset('captcha.js',<<<'JS'
(()=>{"use strict";const script=document.currentScript,site=script&&script.dataset.site;if(!site){console.warn("[Дуо:капча] Не найден ключ сайта.");return;}const root=document.createElement("div");root.style.cssText="font:15px system-ui,sans-serif;max-width:320px;padding:17px;border:1px solid #222;background:#faf9f6;color:#111;box-sizing:border-box";const form=script.closest("form");if(form)form.insertBefore(root,script.parentNode===form?script:null);else if(script.parentNode===document.head)document.body.appendChild(root);else script.parentNode.insertBefore(root,script);
const label=document.createElement("strong");label.textContent="дуо:капча · без слежки";root.append(label);
const pic=document.createElement("img");pic.alt="Изображение проверочного кода";pic.style.cssText="display:block;width:100%;margin:12px 0";pic.referrerPolicy="no-referrer";root.append(pic);
const field=document.createElement("input");field.placeholder="Код с изображения";field.setAttribute("aria-label","Код с изображения");field.autocomplete="off";field.maxLength=6;field.style.cssText="box-sizing:border-box;width:100%;padding:10px;border:1px solid #888;font:inherit";root.append(field);
const row=document.createElement("div");row.style.cssText="display:flex;gap:8px;margin-top:8px";root.append(row);const check=document.createElement("button"),renew=document.createElement("button");check.type=renew.type="button";check.textContent="Проверить";renew.textContent="Другой код";for(const b of [check,renew]){b.style.cssText="padding:9px;border:1px solid #222;cursor:pointer;font:inherit";row.append(b)}check.style.background="#ff591f";check.style.color="#111";
const status=document.createElement("p");status.setAttribute("role","status");root.append(status);const hidden=document.createElement("input");hidden.type="hidden";hidden.name="duo_captcha_token";root.append(hidden);
let id="",busy=false;const api=async(action,data)=>{const r=await fetch("https://collie.duolytics.space/?api="+action,{method:"POST",body:JSON.stringify({site,...data}),headers:{"Content-Type":"text/plain"},credentials:"omit",referrerPolicy:"no-referrer"});if(!r.ok)throw Error(r.status===403?"Адрес сайта не совпадает с проектом.":"Сервер вернул HTTP "+r.status);return r.json()};
async function load(message=""){if(busy)return;busy=true;check.disabled=renew.disabled=true;hidden.value="";id="";status.textContent=message||"Загрузка…";try{const d=await api("challenge",{});if(!d.ok)throw Error();id=d.id;pic.src=d.image;field.value="";field.disabled=false;status.textContent=message||"Введите шесть символов."}catch(e){status.textContent="Не удалось загрузить проверку. "+(e.message==="Failed to fetch"?"Проверьте соединение и правила CSP.":(e.message||"Попробуйте позже."));}finally{busy=false;check.disabled=renew.disabled=false}}
check.onclick=async()=>{if(busy||!id)return;busy=true;check.disabled=renew.disabled=true;try{const d=await api("solve",{id,answer:field.value});if(d.ok){hidden.value=d.token;status.textContent="✓ Проверка пройдена";field.disabled=true;check.disabled=true;root.dispatchEvent(new CustomEvent("duo:verified",{bubbles:true}));busy=false;renew.disabled=false;return}}catch{}busy=false;load("Неверный или просроченный код. Попробуйте снова.")};renew.onclick=()=>load();load();
})();
JS
);}
function captchaImage(string $answer):string{
    // Randomized raster glyphs; no plaintext answer sent to browser.
    if(!function_exists('imagecreatetruecolor'))throw new RuntimeException('GD extension required');
    $im=imagecreatetruecolor(300,88);$bg=imagecolorallocate($im,246,244,238);imagefill($im,0,0,$bg);
    for($i=0;$i<9;$i++){$c=imagecolorallocate($im,random_int(130,190),random_int(120,180),random_int(100,160));imageline($im,0,random_int(0,87),299,random_int(0,87),$c);}
    for($i=0;$i<6;$i++){
        $g=imagecreatetruecolor(18,23);$white=imagecolorallocate($g,246,244,238);imagefill($g,0,0,$white);$black=imagecolorallocate($g,10,10,10);
        imagestring($g,5,4,3,$answer[$i],$black);
        $scaled=imagescale($g,40,52,IMG_NEAREST_NEIGHBOUR);$rot=imagerotate($scaled,random_int(-17,17),$white);
        imagecopy($im,$rot,5+$i*48,random_int(5,20),0,0,imagesx($rot),imagesy($rot));imagedestroy($g);imagedestroy($scaled);imagedestroy($rot);
    }
    for($i=0;$i<340;$i++){$c=imagecolorallocate($im,random_int(90,230),random_int(90,230),random_int(90,230));imagesetpixel($im,random_int(0,299),random_int(0,87),$c);}
    ob_start();imagepng($im);$png=ob_get_clean();imagedestroy($im);return 'data:image/png;base64,'.base64_encode($png);
}
function captchaApi():void{
    $action=$_GET['api']??'';if(in_array($action,['challenge','solve'],true))publicCors();$a=body();$key=$a['site']??'';$demo=$key==='demo'&&origin()==='https://collie.duolytics.space';
    $s=$demo?['public'=>'demo','origin'=>'https://collie.duolytics.space','secret'=>'']:sitekey($key);
    if(!$s)fail('Invalid site',403);
    if($action==='verify'){
        if($demo||!is_string($a['secret']??null)||!hash_equals($s['secret'],hash('sha256',$a['secret'])))fail('Forbidden',403);
        if(!rate('verify:'.$s['public'],600,60))fail('Rate limit',429);
        $t=$a['token']??'';if(!is_string($t)||!preg_match('/^[a-f0-9]{48}$/D',$t))fail('Invalid token');
        $count=q('DELETE FROM passes WHERE id=? AND site=? AND expires>=?',[$t,$s['public'],time()])->rowCount();jsonout(['ok'=>$count===1]);
    }
    if(!hash_equals($s['origin'],origin()))fail('Origin mismatch',403);cors(origin());
    if(!rate('captcha:'.$s['public'],120,60)||!rate('captcha:all',1000,60))fail('Rate limit',429);
    q('DELETE FROM challenges WHERE expires<?',[time()]);q('DELETE FROM passes WHERE expires<?',[time()]);
    if($action==='challenge'){
        $alphabet='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';$answer='';for($i=0;$i<6;$i++)$answer.=$alphabet[random_int(0,strlen($alphabet)-1)];
        $id=token();$image=captchaImage($answer);q('INSERT INTO challenges VALUES(?,?,?,?)',[$id,$s['public'],hash('sha256',$id.$answer),time()+180]);
        jsonout(['ok'=>true,'id'=>$id,'image'=>$image]);
    }
    if($action==='solve'){
        $id=$a['id']??'';$answer=$a['answer']??'';if(!is_string($id)||!preg_match('/^[a-f0-9]{48}$/D',$id)||!is_string($answer)||strlen($answer)>12)fail('Invalid answer');
        // One attempt per challenge; write-lock prevents concurrent replay.
        db()->exec('BEGIN IMMEDIATE');
        try{$row=q('SELECT answer FROM challenges WHERE id=? AND site=? AND expires>=?',[$id,$s['public'],time()])->fetch();q('DELETE FROM challenges WHERE id=? AND site=?',[$id,$s['public']]);$ok=$row&&hash_equals($row['answer'],hash('sha256',$id.strtoupper(trim($answer))));$pass=token();if($ok&&!$demo)q('INSERT INTO passes VALUES(?,?,?)',[$pass,$s['public'],time()+180]);db()->exec('COMMIT');}catch(Throwable $e){db()->exec('ROLLBACK');throw $e;}
        jsonout($ok?['ok'=>true,'token'=>$pass]:['ok'=>false,'error'=>'Invalid or expired']);
    }fail('Unknown action',404);
}
function css():void{echo <<<'CSS'
<style>
:root{--ink:#121212;--paper:#f4f2ed;--orange:#ff5b24;--line:#d3d0c8;--muted:#6d6a64}*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 Arial,Helvetica,sans-serif;-webkit-font-smoothing:antialiased}a{color:inherit;text-decoration:none}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--orange);outline-offset:3px}button,input,textarea,select{font:inherit}button,.btn{border:1px solid var(--ink);background:var(--ink);color:#fff;padding:13px 19px;display:inline-flex;align-items:center;justify-content:center;gap:12px;font-weight:700;cursor:pointer;transition:background .15s,color .15s;text-decoration:none}button:hover,.btn:hover{background:var(--orange);color:var(--ink)}.btn.orange{background:var(--orange);color:var(--ink);border-color:var(--orange)}.btn.orange:hover{background:var(--ink);color:white}.btn.ghost{color:var(--ink);background:transparent}.btn.ghost:hover{background:var(--ink);color:white}header{border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:20px;padding:22px max(5vw,20px);background:var(--paper)}.brand{font-size:27px;font-weight:900;letter-spacing:-.07em;white-space:nowrap}.brand b{color:var(--orange)}nav{display:flex;align-items:center;gap:24px;flex-wrap:wrap;font-size:14px;font-weight:700}.wrap{max-width:1400px;margin:auto;padding:0 5vw}.hero{padding:70px 0 56px;display:grid;grid-template-columns:1.55fr .65fr;gap:6vw;align-items:end;border-bottom:1px solid var(--ink)}.eyebrow{text-transform:uppercase;letter-spacing:.11em;font:700 12px/1.4 Arial,sans-serif;display:flex;align-items:center;gap:10px}.dot{width:9px;height:9px;background:var(--orange);display:inline-block}h1,h2,h3,p{margin:0}h1{font-size:clamp(54px,8.3vw,132px);line-height:.91;letter-spacing:-.09em;font-weight:900;margin:25px 0 34px}h1 span{color:var(--orange)}h2{font-size:clamp(31px,4.5vw,72px);line-height:1;letter-spacing:-.075em;font-weight:900}h3{font-size:23px;line-height:1.1;letter-spacing:-.045em}.lead{font-size:clamp(19px,2vw,28px);line-height:1.3;letter-spacing:-.035em;max-width:640px}.muted{color:var(--muted)}.mini{font-size:13px}.home-hero h1{font-size:clamp(54px,6.4vw,99px)}.hero-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:30px}.motif{background:var(--ink);aspect-ratio:1/1;position:relative;overflow:hidden;padding:7%;display:flex;flex-direction:column;justify-content:space-between;color:var(--paper)}.motif .bars{display:flex;align-items:end;gap:6%;height:55%}.motif .bars i{display:block;width:20%;background:var(--orange)}.motif .cross{position:absolute;height:60%;width:60%;border:1px solid #8e8d87;right:-20%;top:-20%;border-radius:50%}.motif strong{font-size:clamp(18px,2vw,32px);line-height:1;letter-spacing:-.05em}.section{padding:65px 0;border-bottom:1px solid var(--ink)}.section-head{display:flex;justify-content:space-between;align-items:end;gap:20px;margin-bottom:32px}.projects{display:grid;grid-template-columns:1fr 1fr;border:1px solid var(--ink)}.project{padding:38px;min-height:320px;display:flex;flex-direction:column;justify-content:space-between;gap:30px}.project:first-child{background:var(--orange);border-right:1px solid var(--ink)}.project:last-child{background:var(--ink);color:var(--paper)}.project h3{font-size:clamp(34px,6vw,80px);letter-spacing:-.09em}.project p{max-width:400px;font-size:18px}.project .link{font-weight:bold;align-self:start;border-bottom:1px solid currentColor}.principles{display:grid;grid-template-columns:repeat(3,1fr);gap:30px}@media(min-width:851px){#privacy .principles{grid-template-columns:repeat(2,1fr)}}.principles article{border-top:4px solid var(--ink);padding:20px 0;display:grid;gap:12px}.principles article:first-child{border-color:var(--orange)}footer{padding:35px 5vw;display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap;font-size:13px}.notice{border-left:4px solid var(--orange);background:#fff;padding:15px 20px;margin:17px 0;line-height:1.5}.error{border-color:#b52f10}.auth{max-width:510px;margin:60px auto;padding:30px;border:1px solid var(--ink);background:#fff}.auth h1{font-size:58px;margin:20px 0;letter-spacing:-.07em}.stack{display:grid;gap:15px}.field{display:grid;gap:6px;font-size:13px;font-weight:bold}.field input,.field textarea,.field select{background:#fff;padding:12px;border:1px solid #aaa;color:var(--ink);width:100%;font-weight:normal;border-radius:0}.field textarea{min-height:87px;resize:vertical}.main{max-width:1450px;padding:35px 5vw 60px;margin:auto}.dashboard-head{display:flex;justify-content:space-between;align-items:start;gap:15px;flex-wrap:wrap;margin:15px 0 25px}.dashboard-head h1{font-size:clamp(34px,5vw,62px);margin:8px 0 12px;line-height:1.05;overflow-wrap:anywhere;letter-spacing:-.065em}.toolbar{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:15px 0}.toolbar a,.tabs a{border:1px solid var(--line);padding:9px 13px;font-size:14px;font-weight:bold;background:white}.toolbar a.active,.tabs a.active{background:var(--ink);color:white;border-color:var(--ink)}.tabs{display:flex;flex-wrap:wrap;gap:7px}.cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:18px 0}.metric,.panel{background:#fff;border:1px solid var(--line);padding:22px}.metric:first-child{border-top:4px solid var(--orange)}.metric .num{font-size:clamp(34px,4.6vw,64px);font-weight:900;letter-spacing:-.08em;line-height:1.2;overflow-wrap:anywhere}.metric .unit{font-size:12px;color:var(--muted)}.panel{margin:12px 0}.panel h3{margin:0 0 18px}.chart{display:flex;align-items:end;height:192px;gap:4px;padding-top:12px;border-bottom:1px solid var(--line)}.chart .col{flex:1;min-width:0;height:100%;display:flex;align-items:end;position:relative}.chart .bar{background:var(--orange);width:100%;min-height:2px;transition:background .15s}.chart .col:hover .bar,.chart .col:focus .bar{background:var(--ink)}.chart .col:hover:after,.chart .col:focus:after{content:attr(data-tip);position:absolute;bottom:100%;left:0;padding:7px;background:var(--ink);color:#fff;white-space:nowrap;font-size:12px;z-index:2}.chart-label{display:flex;justify-content:space-between;font-size:12px;color:var(--muted);gap:8px;margin-top:8px}.grid2{display:grid;grid-template-columns:1.25fr 1fr;gap:12px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:13px 8px;border-bottom:1px solid var(--line)}th{font-size:12px;color:var(--muted)}td:first-child{overflow-wrap:anywhere}td.numcell,th.numcell{text-align:right;white-space:nowrap}.meter{height:5px;background:#eee;margin-top:6px}.meter i{height:100%;background:var(--orange);display:block}.snippet{background:#171717;color:#f4f2ed;padding:17px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.55 monospace;user-select:all;display:block;margin:10px 0}.copy{font-size:13px;font-weight:normal;padding:9px 13px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:15px}.checkbox{display:flex;align-items:start;gap:8px;font-size:14px}.checkbox input{accent-color:var(--orange);margin-top:5px}details{border-top:1px solid var(--line);padding:15px 0}summary{cursor:pointer;font-weight:700}.divider{height:1px;background:var(--line);margin:20px 0}.badge{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:bold;padding:6px 9px;border:1px solid var(--line)}.code-text{font-family:monospace;overflow-wrap:anywhere}.auth .btn{width:100%}.captcha-demo{max-width:400px;background:white;padding:25px;border:1px solid var(--ink)}.privacy-grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}.privacy-grid article{padding:22px;border:1px solid var(--line);background:white}.empty{padding:45px;text-align:center;border:1px dashed #aaa;background:white;display:grid;gap:20px;justify-items:center}.orange-text{color:#d4400c}.topnav{border:0;background:transparent;padding:0;color:var(--ink);font-size:14px}.topnav:hover{background:transparent;color:var(--orange)}@media(max-width:850px){.hero{grid-template-columns:1fr;padding-top:35px}.motif{aspect-ratio:2/1;max-width:100%}.project{padding:22px;min-height:240px}.principles{grid-template-columns:1fr}.grid2,.privacy-grid{grid-template-columns:1fr}.form-grid{grid-template-columns:1fr}.cards{grid-template-columns:1fr 1fr}.cards .metric:last-child{grid-column:span 2}header{align-items:flex-start}nav{gap:11px}.section{padding:44px 0}}@media(max-width:520px){header{flex-wrap:wrap;padding:16px 5vw}.hero h1{font-size:57px}.hero{gap:25px}.projects{grid-template-columns:1fr}.project:first-child{border-right:none;border-bottom:1px solid var(--ink)}.section-head{align-items:start;flex-direction:column}.auth{padding:20px;margin:28px 5vw}.metric,.panel{padding:15px}.cards{grid-template-columns:1fr}.cards .metric:last-child{grid-column:auto}.chart{gap:2px}.chart .col:after{display:none}.dashboard-head{margin-bottom:10px}.dashboard-head h1{font-size:36px}.main{padding-top:18px}}
</style>
CSS;}
function head(string $title,bool $public=false):void{if($public)header_remove('X-Robots-Tag');echo '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'.h($title).' — duolytics</title>';css();echo '</head><body>';}
function brand():void{echo '<a class="brand" href="https://duolytics.space">дуо<b>:</b>литика</a>';}
function foot():void{echo '<footer><a class="brand" href="https://duolytics.space">дуо<b>:</b>литика</a><span>Независимый сервис · Без продажи данных</span></footer></body></html>';}
function landing():void{
head('Чистая аналитика',true);echo <<<'HTML'
<header><a class="brand" href="/">дуо<b>:</b>литика</a><nav><a href="#projects">Проекты</a><a href="https://lk.duolytics.space/">Войти</a><a class="btn orange" href="https://lk.duolytics.space/?register=1">Зарегистрироваться ↗</a></nav></header>
<main class="wrap"><section class="hero home-hero"><div><div class="eyebrow"><span class="dot"></span> Независимые интернет-инструменты</div><h1>Знай цифры.<br>Не знай <span>людей.</span></h1><p class="lead">Аналитика без слежки. Узнайте, что читают, куда заходят и какие страницы интереснее — без профилей посетителей.</p><div class="hero-actions"><a class="btn orange" href="https://lk.duolytics.space/?register=1">Начать бесплатно ↗</a><a class="btn ghost" href="#projects">Наши проекты ↓</a></div></div><div class="motif" aria-hidden="true"><div class="cross"></div><strong>Меньше данных.<br>Больше смысла.</strong><div class="bars"><i style="height:25%"></i><i style="height:42%"></i><i style="height:34%"></i><i style="height:68%"></i><i style="height:96%"></i></div><span class="eyebrow">Информация ≠ наблюдение</span></div></section>
<section class="section" id="projects"><div class="section-head"><h2>Инструменты<br>для честного веба.</h2><p class="muted">Пять независимых сервисов.<br>Один принцип: меньше данных.</p></div><div class="projects"><article class="project"><div class="eyebrow">Веб-аналитика / бесплатно</div><div><h3>дуо:литика</h3><p>Просмотры страниц, динамика посещений и необязательное активное время. Только агрегированные числа.</p></div><a class="link" href="https://lk.duolytics.space/?register=1">Подключить аналитику ↗</a></article><article class="project"><div class="eyebrow">Защита форм</div><div><h3>дуо:капча</h3><p>Одноразовые проверочные коды без отслеживания действий посетителя и сторонних идентификаторов.</p></div><a class="link" href="https://collie.duolytics.space/">Попробовать капчу ↗</a></article></div></section>
<section class="section"><div class="section-head"><h2>Ещё три сервиса.</h2></div><div class="principles"><article><h3>дуо:VPN</h3><p>Бесплатный персональный VPN для аккаунтов Duolytics.</p><a class="btn ghost" href="https://vpn.duolytics.space/">Открыть VPN ↗</a></article><article><h3>дуо:блокер</h3><p>Ограничения по стране, городу, региону и URL.</p><a class="btn ghost" href="https://rdk.duolytics.space/">Открыть блокер ↗</a></article><article><h3>дуо:верификация</h3><p>Локальная проверка присутствия человека.</p><a class="btn ghost" href="https://aaa.duolytics.space/">Открыть верификацию ↗</a></article></div></section></main>
HTML;foot();}
function startSession():void{
    ini_set('session.use_strict_mode','1');ini_set('session.use_only_cookies','1');ini_set('session.gc_maxlifetime','28800');
    session_name('__Host-duo');session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Strict']);
    session_start();if(isset($_SESSION['at'])&&time()-$_SESSION['at']>28800){session_unset();session_regenerate_id(true);}$_SESSION['at']=time();if(empty($_SESSION['csrf']))$_SESSION['csrf']=token();
}
function csrf():string{return '<input type="hidden" name="csrf" value="'.h($_SESSION['csrf']).'">';}
function redirect(string $url='/'):void{header('Location: '.$url,true,303);exit;}
function flash(string $s):void{$_SESSION['flash']=$s;}
function checkcsrf():void{if(!is_string($_POST['csrf']??null)||!hash_equals($_SESSION['csrf'],$_POST['csrf'])){http_response_code(403);exit('Invalid session token');}}
function userSite(int $uid,$id):?array{if(!is_scalar($id)||!ctype_digit((string)$id))return null;$s=q('SELECT * FROM sites WHERE owner=? AND id=?',[$uid,(int)$id])->fetch();return $s?:null;}
function authPage(string $error=''):void{
    $reg=isset($_GET['register']);head($reg?'Регистрация':'Вход');echo '<header>';brand();echo '<nav><a href="https://duolytics.space">На главную ↗</a></nav></header><main class="auth"><div class="eyebrow"><span class="dot"></span> Личный кабинет</div><h1>'.($reg?'Создать аккаунт.':'С возвращением.').'</h1><p class="muted">'.($reg?'Бесплатно. Только логин и пароль.':'Войдите, чтобы увидеть статистику своих сайтов.').'</p>';
    if($error)echo '<div class="notice error" role="alert">'.h($error).'</div>';echo '<form method="post" class="stack" style="margin-top:24px">'.csrf().'<input type="hidden" name="action" value="'.($reg?'register':'login').'"><label class="field">Логин<input name="login" required minlength="3" maxlength="40" pattern="[A-Za-z0-9_.-]{3,40}" autocomplete="username" placeholder="myproject"></label><label class="field">Пароль<input type="password" name="password" required '.($reg?'minlength="12" autocomplete="new-password"':'autocomplete="current-password"').' maxlength="72" placeholder="Не менее 12 символов"></label><button class="btn orange" type="submit">'.($reg?'Зарегистрироваться ↗':'Войти ↗').'</button></form>';
    echo '<div class="divider"></div><p class="mini">'.($reg?'Мы не запрашиваем email. Восстановление пароля по почте недоступно: сохраните его в своём менеджере паролей.':'Нет аккаунта?').'</p><p style="margin-top:12px"><a class="btn ghost" href="'.($reg?'/':'/?register=1').'">'.($reg?'Уже есть аккаунт? Войти':'Зарегистрироваться').'</a></p></main>';foot();
}
function processAuth():void{
    $a=$_POST['action']??'';$l=$_POST['login']??'';$p=$_POST['password']??'';if(!is_string($l)||!is_string($p)){authPage('Неверные данные.');exit;}$l=strtolower(trim($l));
    if(!preg_match('/^[a-z0-9_.-]{3,40}$/D',$l)||strlen($p)>72||strlen($p)<1){authPage('Проверьте логин и пароль.');exit;}
    if(!rate('auth:all',180,600)||!rate('auth:'.hash('sha256',$l),12,600)){authPage('Слишком много попыток. Попробуйте через 10 минут.');exit;}
    if($a==='register'){
        if(strlen($p)<12){authPage('Используйте пароль от 12 символов.');exit;}
        if(!rate('register:all',60,3600)){authPage('Лимит регистрации. Попробуйте позже.');exit;}
        try{$algo=defined('PASSWORD_ARGON2ID')?PASSWORD_ARGON2ID:PASSWORD_DEFAULT;$hash=password_hash($p,$algo);q('INSERT INTO users(login,password) VALUES(?,?)',[$l,$hash]);$id=(int)db()->lastInsertId();}catch(PDOException $e){authPage('Этот логин недоступен.');exit;}
    }elseif($a==='login'){
        $u=q('SELECT * FROM users WHERE login=?',[$l])->fetch();if(!$u||!password_verify($p,$u['password'])){authPage('Неверный логин или пароль.');exit;}$id=(int)$u['id'];
    }else{authPage('Сначала войдите.');exit;}
    session_regenerate_id(true);$_SESSION=['uid'=>$id,'csrf'=>token(),'at'=>time()];redirect();
}
function pathsFromPost():string{
    $raw=$_POST['paths']??'';if(!is_string($raw)||strlen($raw)>12000)return '';
    $paths=[];foreach(preg_split('/\R/',$raw) as $p){$p=trim($p);if($p!==''&&str_starts_with($p,'/'))$paths[]=cleanPath($p);}return implode("\n",array_slice(array_unique($paths),0,150));
}
function chart(array $values):void{
    $max=max(1,...array_values($values));echo '<div class="chart" role="group" aria-label="График просмотров">';foreach($values as $label=>$v){$pc=max(1,100*$v/$max);$tip=$label.' · '.$v.' просмотров';echo '<div class="col" tabindex="0" data-tip="'.h($tip).'" aria-label="'.h($tip).'"><div class="bar" style="height:'.$pc.'%"></div></div>';}echo '</div><div class="chart-label"><span>'.h(array_key_first($values)).'</span><span>'.h(array_key_last($values)).'</span></div>';
}
function copyBox(string $code,string $id):void{echo '<code class="snippet" id="'.h($id).'">'.h($code).'</code><button class="copy" type="button" data-copy="'.h($id).'">Скопировать код</button>';}
function connectionStatus(array $s,string $base,bool $install=false):void{
    $last=q('SELECT MAX(bucket) FROM hourly WHERE site=? AND views>0',[$s['id']])->fetchColumn();
    $href=$base.($install?'&tab=install&check=1':'&tab=install');
    echo '<div class="notice" role="status"><strong>'.($last?'✓ Счётчик подключён — получены реальные просмотры':'Ожидаем первый просмотр').'</strong><p class="mini">'.($last?'Последний час с просмотром: '.h($last).' UTC.':'Пока сервер не получил ни одного просмотра этого проекта.').'</p><p class="mini">Подключённый адрес: <strong>'.h($s['origin']).'</strong></p><div class="hero-actions" style="margin-top:12px"><a class="btn ghost" target="_blank" rel="noopener noreferrer" href="'.h($s['origin']).'">Открыть сайт ↗</a><a class="btn orange" href="'.$href.'">'.($install?'Обновить статус ↻':'Проверить подключение ↗').'</a></div>';
    if(!$last||$install)echo '<details style="margin-top:12px"><summary>Почему статистика может быть пустой?</summary><ol style="padding-left:22px;margin-top:8px"><li>Сохраните и опубликуйте сайт после установки кода.</li><li>Проверьте точный адрес в настройках — включая www и HTTPS. Если сайт перенаправляет на другой домен, обновите адрес проекта.</li><li>Откройте публичную страницу и вернитесь сюда, затем обновите статус. Просмотр — это открытие страницы, а не прокрутка.</li><li>Если браузер блокирует загрузку счётчика или запрос к серверу, этот просмотр не учитывается.</li><li>Если используется CSP, владельцу сайта нужно разрешить <code>https://st.duolytics.space</code> в <code>script-src</code> и <code>connect-src</code>. В консоли браузера сообщения начинаются с [Duolytics].</li></ol></details>';
    echo '</div>';
}
function checkSiteConnection(int $uid,string $origin,string $returnTo):void{
    require_once __DIR__.'/duolytics-robots.php';
    $error = rate('site-check:'.$uid,30,60)
        ? \Duolytics\Robots\connectionError($origin)
        : 'Слишком много проверок. Повторите попытку через минуту.';
    if($error!==null){flash($error);redirect($returnTo);}
}
function account():void{
    global $cspNonce;
    startSession();db();
    $uid=(int)($_SESSION['uid']??0);
    if(($_SERVER['REQUEST_METHOD']??'')==='POST'){
        checkcsrf();if(!$uid)processAuth();
        $a=$_POST['action']??'';
        if(in_array($a,['vpn-create','vpn-revoke'],true))duoVpnAction($uid,$a);
        if($a==='logout'){session_unset();session_destroy();setcookie(session_name(),'', ['expires'=>time()-3600,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Strict']);redirect();}
        if($a==='add'){
            $o=is_string($_POST['origin']??null)?enteredOrigin($_POST['origin']):null;
            if(!$o){flash('Введите корректный HTTPS-адрес, например https://example.com.');redirect('/?add=1');}
            if((int)q('SELECT COUNT(*) FROM sites WHERE owner=?',[$uid])->fetchColumn()>=30){flash('Достигнут лимит в 30 сайтов.');redirect();}
            checkSiteConnection($uid,$o,'/?add=1');
            $secret=token(32);try{q('INSERT INTO sites(owner,origin,public,secret,durations,paths,created) VALUES(?,?,?,?,?,?,?)',[$uid,$o,token(16),hash('sha256',$secret),isset($_POST['durations'])?1:0,pathsFromPost(),gmdate('c')]);$id=(int)db()->lastInsertId();$_SESSION['newsecret']=$secret;$_SESSION['newsite']=$id;redirect('/?site='.$id.'&tab=install');}catch(PDOException $e){flash('Этот адрес уже подключён или возникла ошибка базы.');redirect('/?add=1');}
        }
        $s=userSite($uid,$_POST['site']??null);if(!$s){http_response_code(403);exit('Forbidden');}
        if($a==='geo-save')duoGeoSave($s);
        if($a==='verify-save')duoVerifySave($s);
        if($a==='settings'){
            $o=isset($_POST['origin'])&&is_string($_POST['origin'])?enteredOrigin($_POST['origin']):$s['origin'];
            if(!$o){flash('Введите корректный HTTPS-адрес.');redirect('/?site='.$s['id'].'&tab=install');}
            if($o!==$s['origin'])checkSiteConnection($uid,$o,'/?site='.$s['id'].'&tab=install');
            try{q('UPDATE sites SET origin=?,durations=?,paths=? WHERE id=? AND owner=?',[$o,isset($_POST['durations'])?1:0,pathsFromPost(),$s['id'],$uid]);flash('Настройки сохранены. Данные и ключ сайта сохранены. Обновите код, если включили время.');}catch(PDOException $e){flash('Этот адрес уже используется в другом вашем проекте.');}
            redirect('/?site='.$s['id'].'&tab=install');
        }
        if($a==='rotate'){ $secret=token(32);q('UPDATE sites SET secret=? WHERE id=? AND owner=?',[hash('sha256',$secret),$s['id'],$uid]);q('DELETE FROM passes WHERE site=?',[$s['public']]);$_SESSION['newsecret']=$secret;$_SESSION['newsite']=$s['id'];flash('Новый секрет создан. Старый больше не работает.');redirect('/?site='.$s['id'].'&tab=captcha');}
        redirect();
    }
    if(!$uid){authPage();return;}
    $user=q('SELECT login FROM users WHERE id=?',[$uid])->fetchColumn();if(!$user){session_unset();redirect();}
    if(is_string($_GET['service']??null)&&in_array($_GET['service'],['vpn','blocker','verify'],true)){duoAccountTools($uid,$_GET['service']);return;}
    $sites=q('SELECT * FROM sites WHERE owner=? ORDER BY id DESC',[$uid])->fetchAll();
    $s=isset($_GET['site'])?userSite($uid,$_GET['site']):($sites[0]??null);
    if(isset($_GET['site'])&&!$s){http_response_code(404);exit('Site not found');}
    $days=in_array($_GET['days']??'', ['1','7','30','90'],true)?(int)$_GET['days']:7;
    $from=gmdate('Y-m-d 00:00',time()-($days-1)*86400);
    if($s&&isset($_GET['csv'])){header('Content-Type: text/csv; charset=utf-8');header('Content-Disposition: attachment; filename="duolytics-pages.csv"');$f=fopen('php://output','w');fputcsv($f,['path','views','active_seconds','duration_samples']);foreach(q('SELECT path,SUM(views) views,SUM(seconds) seconds,SUM(samples) samples FROM hourly WHERE site=? AND bucket>=? GROUP BY path ORDER BY views DESC',[$s['id'],$from]) as $r)fputcsv($f,[$r['path'],$r['views'],$r['seconds'],$r['samples']]);fclose($f);exit;}
    head('Кабинет');echo '<header>';brand();echo '<nav><span class="muted">'.h($user).'</span><a href="https://collie.duolytics.space/">Капча ↗</a><form method="post">'.csrf().'<input type="hidden" name="action" value="logout"><button type="submit" class="topnav">Выйти</button></form></nav></header><main class="main">';
    if(isset($_SESSION['flash'])){echo '<div class="notice" role="status">'.h($_SESSION['flash']).'</div>';unset($_SESSION['flash']);}
    duoServiceNav();
    echo '<div class="toolbar"><a href="/?add=1" class="btn orange">+ Добавить сайт</a>';foreach($sites as $x)echo '<a class="'.($s&&$s['id']===$x['id']&&!isset($_GET['add'])?'active':'').'" href="/?site='.$x['id'].'">'.h(substr($x['origin'],8)).'</a>';echo '</div>';
    if(isset($_GET['add'])||!$sites){
        echo '<div class="dashboard-head"><div><div class="eyebrow"><span class="dot"></span> Шаг 1 из 3</div><h1>Добавьте свой сайт.</h1><p class="muted">Укажите адрес. Мы сразу подготовим код счётчика.</p></div></div><div class="panel" style="max-width:760px"><form method="post" class="stack">'.csrf().'<input type="hidden" name="action" value="add"><label class="field">Адрес вашего сайта<input required name="origin" type="text" inputmode="url" placeholder="example.com" maxlength="600"><span class="muted mini">Например: example.com или https://example.com. Подключаем сайты с HTTPS без файла robots.txt.</span></label><details><summary>Дополнительные настройки (необязательно)</summary><div class="stack" style="margin-top:12px"><label class="checkbox"><input type="checkbox" name="durations"> Измерять активное время на видимой странице</label><label class="field">Разрешённые пути страниц, по одному в строке<textarea name="paths" placeholder="/&#10;/about&#10;/blog"></textarea><span class="muted mini">Для дополнительной приватности перечислите только публичные страницы. Не устанавливайте счётчик там, где в адресе могут быть личные сведения.</span></label></div></details><button class="btn orange">Добавить сайт →</button></form></div></main>';foot();return;
    }
    $id=(int)$s['id'];$tab=in_array($_GET['tab']??'',['install','captcha'],true)?$_GET['tab']:'stats';$base='/?site='.$id;
    echo '<div class="dashboard-head"><div><div class="eyebrow"><span class="dot"></span> '.($tab==='stats'?'Обзор статистики':($tab==='install'?'Подключение счётчика':'Подключение капчи')).'</div><h1>'.h(substr($s['origin'],8)).'</h1><span class="badge"><span class="dot"></span> Бесплатный проект</span></div><div class="tabs"><a class="'.($tab==='stats'?'active':'').'" href="'.$base.'">Статистика</a><a class="'.($tab==='install'?'active':'').'" href="'.$base.'&tab=install">Подключение</a><a class="'.($tab==='captcha'?'active':'').'" href="'.$base.'&tab=captcha">Капча</a></div></div>';
    if($tab==='install'){
        $snippet='<script defer src="https://st.duolytics.space/?asset=track.js" data-site="'.$s['public'].'"'.($s['durations']?' data-duration="1"':'').' referrerpolicy="no-referrer"></script>';
        echo '<section class="panel"><div class="eyebrow"><span class="dot"></span> Шаг 1 из 3</div><h3>Сайт добавлен ✓</h3><p class="muted">Ваш проект: '.h($s['origin']).'. Адрес можно исправить в дополнительных настройках ниже.</p></section>';
        echo '<section class="panel"><div class="eyebrow"><span class="dot"></span> Шаг 2 из 3</div><h3>Скопируйте код на сайт</h3><p>Нажмите «Скопировать код». В редакторе своего сайта вставьте его в общую HTML-шапку сайта (перед <code>&lt;/head&gt;</code>) или перед <code>&lt;/body&gt;</code>, затем сохраните и опубликуйте сайт.</p>';copyBox($snippet,'track');echo '<p class="mini muted" style="margin-top:12px">В конструкторе сайтов ищите раздел «Свой HTML», «Код сайта» или «Код в Head». Счётчик нужен только один раз на каждой публичной странице.</p></section>';
        echo '<section class="panel"><div class="eyebrow"><span class="dot"></span> Шаг 3 из 3</div><h3>Откройте свой сайт и проверьте</h3><p>Перейдите на опубликованный сайт, откройте публичную страницу, затем вернитесь сюда и обновите статус.</p>';connectionStatus($s,$base,true);echo '<a class="btn ghost" href="'.$base.'">Перейти к статистике →</a></section>';
        echo '<section class="panel"><details><summary>Дополнительные настройки счётчика</summary><form method="post" class="stack" style="margin-top:12px">'.csrf().'<input type="hidden" name="site" value="'.$id.'"><input type="hidden" name="action" value="settings"><label class="field">Адрес сайта<input name="origin" type="text" value="'.h($s['origin']).'" required><span class="muted mini">Исправьте адрес, если сайт перенаправляет на www или другой HTTPS-адрес. Ключ и прошлая статистика сохранятся; не используйте один проект для разных сайтов.</span></label><label class="checkbox"><input type="checkbox" name="durations" '.($s['durations']?'checked':'').'> Измерять активное время на видимой странице (до 30 минут за просмотр)</label><label class="field">Разрешённые публичные пути (по одному на строку)<textarea name="paths">'.h($s['paths']).'</textarea><span class="muted mini">Не добавляйте код на страницы с личной информацией. Неизвестные пути при заполненном списке объединяются в /:other. Для динамических путей можно указать на странице data-page="/products/:id". Фрагменты и параметры URL не собираются.</span></label><button class="btn">Сохранить настройки</button></form></details></section>';
    }elseif($tab==='captcha'){
        $secret=isset($_SESSION['newsite'],$_SESSION['newsecret'])&&$_SESSION['newsite']===$id?$_SESSION['newsecret']:null;
        $cap='<script defer src="https://collie.duolytics.space/?asset=captcha.js" data-site="'.$s['public'].'" referrerpolicy="no-referrer"></script>';
        echo '<section class="panel"><h3>Подключение дуо:капчи</h3><p><strong>1.</strong> Скопируйте код ниже и вставьте его внутрь формы, которую нужно защитить.</p><p class="mini muted">Капча добавит поле duo_captcha_token. Одного виджета недостаточно для защиты формы: серверная проверка обязательна.</p>';copyBox($cap,'cap');
        if($secret){echo '<div class="notice"><strong>2. Сохраните секрет для проверки на сервере.</strong> Он показывается один раз. Не вставляйте его в HTML или JavaScript и не публикуйте.</div>';copyBox($secret,'secret');unset($_SESSION['newsite'],$_SESSION['newsecret']);}else echo '<p class="muted mini" style="margin-top:12px">Секрет хранится только как хеш. Если вы его потеряли, создайте новый.</p>';
        echo '<details><summary>Сменить секрет капчи</summary><form method="post" style="margin-top:12px">'.csrf().'<input type="hidden" name="site" value="'.$id.'"><input type="hidden" name="action" value="rotate"><p class="mini">Старый секрет перестанет действовать.</p><button>Создать новый секрет</button></form></details><div class="divider"></div><p><strong>3. Добавьте серверную проверку.</strong> Передайте инструкцию разработчику сайта. Серверный запрос POST, JSON:</p>';
        copyBox('POST https://collie.duolytics.space/?api=verify'."\n".'{"site":"'.$s['public'].'","secret":"YOUR_PRIVATE_SECRET","token":"TOKEN_FROM_FORM"}','verify');
        echo '<p>Обрабатывайте форму только при ответе <code>{"ok":true}</code>. Токен действует 3 минуты и принимается один раз. Не доверяйте проверке в браузере.</p><details><summary>Пример проверки на PHP</summary>';
        copyBox(str_replace('YOUR_PUBLIC_KEY',$s['public'],<<<'EX'
$token = $_POST['duo_captcha_token'] ?? '';
$ch = curl_init('https://collie.duolytics.space/?api=verify');
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_TIMEOUT => 8,
  CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
  CURLOPT_POSTFIELDS => json_encode([
    'site' => 'YOUR_PUBLIC_KEY',
    'secret' => getenv('DUO_CAPTCHA_SECRET'),
    'token' => $token
  ])
]);
$response = curl_exec($ch);
$result = json_decode($response ?: '', true);
curl_close($ch);
if (($result['ok'] ?? false) !== true) {
  http_response_code(403);
  exit('Проверка не пройдена');
}
// Обработка формы после проверки
EX
),'phpExample');echo '</details></section>';
    }else{
        echo '<div class="toolbar" aria-label="Период">';foreach([1=>'Сегодня',7=>'7 дней',30=>'30 дней',90=>'90 дней'] as $n=>$label)echo '<a class="'.($days===$n?'active':'').'" href="'.$base.'&days='.$n.'">'.h($label).'</a>';echo '<a href="'.$base.'&days='.$days.'&csv=1">CSV ↓</a><a href="'.$base.'&days='.$days.'">Обновить ↻</a><span class="mini muted">Часовой пояс UTC</span></div>';
        $tot=q('SELECT COALESCE(SUM(views),0) views,COALESCE(SUM(seconds),0) seconds,COALESCE(SUM(samples),0) samples,COUNT(DISTINCT CASE WHEN views>0 THEN path END) pages FROM hourly WHERE site=? AND bucket>=?',[$id,$from])->fetch();
        $avg=$tot['samples']?round($tot['seconds']/$tot['samples']):null;
        echo '<div class="cards"><div class="metric"><div class="eyebrow">Просмотры страниц</div><div class="num">'.number_format((int)$tot['views'],0,'',' ').'</div><div class="unit">Не уникальные посетители</div></div><div class="metric"><div class="eyebrow">Страниц с просмотрами</div><div class="num">'.(int)$tot['pages'].'</div><div class="unit">Различимых путей</div></div><div class="metric"><div class="eyebrow">Среднее активное время</div><div class="num">'.($avg===null?'—':$avg.' с').'</div><div class="unit">'.($s['durations']?(int)$tot['samples'].' измерений':'Измерение выключено').'</div></div></div>';
        if(!$tot['views'])connectionStatus($s,$base,false);
        $daily=[];for($i=$days-1;$i>=0;$i--)$daily[gmdate('Y-m-d',time()-$i*86400)]=0;
        foreach(q('SELECT substr(bucket,1,10) day,SUM(views) total FROM hourly WHERE site=? AND bucket>=? GROUP BY day',[$id,$from]) as $r)if(isset($daily[$r['day']]))$daily[$r['day']]=(int)$r['total'];
        $hourly=[];for($i=0;$i<24;$i++)$hourly[sprintf('%02d:00',$i)]=0;
        foreach(q('SELECT substr(bucket,12,2) hour,SUM(views) total FROM hourly WHERE site=? AND bucket>=? GROUP BY hour',[$id,$from]) as $r)$hourly[$r['hour'].':00']=(int)$r['total'];
        echo '<div class="grid2"><section class="panel"><h3>Динамика по дням</h3>';chart($days===1?$hourly:$daily);echo '</section><section class="panel"><h3>Время посещений (UTC)</h3>';chart($hourly);echo '</section></div><section class="panel"><h3>Популярные страницы</h3><div class="tablewrap"><table><thead><tr><th>Страница</th><th class="numcell">Просмотры</th><th class="numcell">Доля</th><th class="numcell">Ср. время</th></tr></thead><tbody>';
        $rows=q('SELECT path,SUM(views) views,SUM(seconds) seconds,SUM(samples) samples FROM hourly WHERE site=? AND bucket>=? GROUP BY path ORDER BY views DESC,path ASC LIMIT 150',[$id,$from])->fetchAll();
        foreach($rows as $r){$share=$tot['views']?round(100*$r['views']/$tot['views'],1):0;echo '<tr><td class="code-text">'.h($r['path']).'<div class="meter"><i style="width:'.$share.'%"></i></div></td><td class="numcell">'.(int)$r['views'].'</td><td class="numcell">'.$share.'%</td><td class="numcell">'.($r['samples']?round($r['seconds']/$r['samples']).' с':'—').'</td></tr>';}if(!$rows)echo '<tr><td colspan="4" class="muted">Нет данных за выбранный период.</td></tr>';echo '</tbody></table></div></section><p class="mini muted">Просмотры включают повторные открытия и обновления страниц. Счётчик не различает людей и не гарантирует удаление всех запросов ботов. Счётчик суммирует время, пока вкладка видна, до 30 минут за просмотр. Данные не доказывают, что страница «нравится» пользователю.</p>';
    }
    echo '<script nonce="'.h($cspNonce).'">document.querySelectorAll("[data-copy]").forEach(b=>b.onclick=async()=>{try{await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent);b.textContent="Скопировано ✓"}catch{b.textContent="Выделите и скопируйте код"}});</script>';
    echo '</main>';foot();
}
function captchaPage():void{
    if(($_GET['asset']??'')==='captcha.js')captchaAsset();
    if(isset($_GET['api']))captchaApi();
    head('Капча без слежки',true);echo <<<'HTML'
<header><a class="brand" href="https://duolytics.space">дуо<b>:</b>капча</a><nav><a href="https://duolytics.space">Проекты</a><a class="btn orange" href="https://lk.duolytics.space/">Подключить ↗</a></nav></header>
<main class="wrap"><section class="hero"><div><div class="eyebrow"><span class="dot"></span> Независимая защита форм</div><h1>Проверка.<br>Без <span>слежки.</span></h1><p class="lead">Короткая проверка с одноразовым серверным токеном. Без отпечатков браузера и рекламных профилей.</p><div class="hero-actions"><a class="btn orange" href="https://lk.duolytics.space/">Подключить к сайту ↗</a></div></div><div class="captcha-demo"><div class="eyebrow">Живая проверка</div><p class="mini muted" style="margin:12px 0">Настоящий одноразовый код с сервера.</p><script defer src="/?asset=captcha.js" data-site="demo" referrerpolicy="no-referrer"></script></div></section>
<section class="section"><div class="section-head"><h2>Как это работает.</h2></div><div class="principles"><article><h3>Случайный код</h3><p>Изображение генерируется на сервере. Ответ действителен три минуты и принимается только один раз.</p></article><article><h3>Одноразовый токен</h3><p>Владелец сайта проверяет токен своим закрытым ключом на сервере, прежде чем принять форму.</p></article><article><h3>Без идентификации</h3><p>Нет cookies и хранилища посетителя.</p></article></div></section></main>
HTML;foot();}
require_once __DIR__.'/duolytics-services.php';
try{
    if(in_array(DUO_ROLE,['vpn','blocker','verify'],true))duoPublicService();
    elseif(DUO_ROLE==='collector')capture();
    elseif(DUO_ROLE==='captcha')captchaPage();
    elseif(DUO_ROLE==='account')account();
    else landing();
}catch(Throwable $e){
    // Не записываем содержимое запросов, параметры или посетителей в журналы приложения.
    if(DUO_ROLE==='collector'||isset($_GET['api']))jsonout(['ok'=>false,'error'=>'Service temporarily unavailable'],503);
    http_response_code(503);echo 'Сервис временно недоступен. Попробуйте позже.';
}
