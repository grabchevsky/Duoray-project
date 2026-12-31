from pathlib import Path
import csv, datetime, gzip, hashlib, hmac, io, ipaddress, json, os, re, sqlite3, sys, urllib.request, unicodedata
from urllib.parse import unquote
ROOT = Path(__file__).resolve().parent
GEO = ROOT / "geo.sqlite"
ACCOUNTS = ROOT.parent / "duolytics-private" / "duolytics.sqlite"
SOURCE = "https://download.db-ip.com/free/dbip-city-lite-{}-{}.csv.gz"
MODULE = r"""<?php
// Duo:Blocker 1.0 — generated for your server. Keep these credentials private.
if (!defined('DUO_SITE')) define('DUO_SITE', 'YOUR_SITE_KEY');
if (!defined('DUO_SECRET')) define('DUO_SECRET', 'YOUR_SERVER_SECRET');
if (!defined('DUO_DENIED_PATH')) define('DUO_DENIED_PATH', '/duo-blocker.php');
function duo_blocker_page(bool $unavailable = false): never {
    http_response_code($unavailable ? 503 : 403);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store, private');
    header('X-Robots-Tag: noindex, nofollow');
    $title = $unavailable ? 'Access temporarily unavailable.' : 'Access is restricted.';
    $description = $unavailable ? 'The site could not complete its access check. Please try again later.' : 'The owner of this website has restricted access from your region.';
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.$title.'</title><style>*,*::before,*::after{box-sizing:border-box}body{margin:0;background:#f7f7f3;color:#171b20;font-family:Arial,Helvetica,sans-serif;min-height:100vh;display:grid;grid-template-rows:auto 1fr auto}header,footer{margin:0 clamp(24px,6vw,96px);padding:24px 0;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #d5d7d4}header strong{letter-spacing:-.08em;font-size:26px}header b{color:#e5362b}main{display:grid;align-content:center;max-width:920px;margin:0 auto;width:100%;padding:64px clamp(24px,6vw,96px)}.signal{display:flex;align-items:center;gap:12px;font-size:12px;font-weight:bold;letter-spacing:.1em;text-transform:uppercase}.signal i{width:12px;height:12px;background:#e5362b;display:inline-block}h1{font-size:clamp(54px,9vw,100px);line-height:.96;letter-spacing:-.075em;margin:28px 0}p{font-size:clamp(17px,2.1vw,22px);max-width:560px;line-height:1.55;color:#555b61}footer{border:0;border-top:1px solid #d5d7d4;font-size:12px;color:#666}a{color:inherit;text-decoration:underline}</style></head><body><header><strong>duo<b>:</b>blocker</strong><span>Access policy</span></header><main><div class="signal"><i></i>'.($unavailable?'Service unavailable':'Regional restriction').'</div><h1>'.$title.'</h1><p>'.$description.'</p></main><footer><span>Website access policy</span><a href="https://db-ip.com" rel="noreferrer">IP geolocation data: DB-IP</a></footer></body></html>';
    exit;
}
if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    duo_blocker_page();
}
if (PHP_SAPI === 'cli') return;
if (headers_sent() || !function_exists('curl_init')) { if (!headers_sent()) duo_blocker_page(true); exit; }
$ip = $_SERVER['REMOTE_ADDR'] ?? '';
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = explode('?', $uri, 2)[0];
if (!filter_var($ip,FILTER_VALIDATE_IP) || !preg_match('/^[a-f0-9]{32}$/D', DUO_SITE) || DUO_SECRET === 'YOUR_SERVER_SECRET') duo_blocker_page(true);
$payload = json_encode(['site'=>DUO_SITE,'secret'=>DUO_SECRET,'ip'=>$ip,'path'=>$path], JSON_UNESCAPED_SLASHES);
$curl = curl_init('https://rdk.duolytics.space/engine/check');
curl_setopt_array($curl,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>$payload,CURLOPT_HTTPHEADER=>['Content-Type: application/json','Accept: application/json'],CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT_MS=>1000,CURLOPT_TIMEOUT_MS=>2500,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2]);
$result = curl_exec($curl);
$status = curl_getinfo($curl,CURLINFO_RESPONSE_CODE);
curl_close($curl);
$decision = is_string($result) ? json_decode($result,true) : null;
if ($status !== 200 || !is_array($decision) || ($decision['ok']??false)!==true || !is_bool($decision['blocked']??null)) duo_blocker_page(true);
if ($decision['blocked']) {
    header('Cache-Control: no-store, private');
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if (($decision['mode']??'inside')==='inside' && in_array($method,['GET','HEAD'],true) && $path!==DUO_DENIED_PATH && preg_match('~^/[A-Za-z0-9/_\-.]+$~D',DUO_DENIED_PATH) && !str_starts_with(DUO_DENIED_PATH,'//')) {
        header('Location: '.DUO_DENIED_PATH,true,302); exit;
    }
    duo_blocker_page();
}
"""
def conn(path):
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)

def geo_lookup(ip, path=GEO):
    ip = ipaddress.ip_address(ip)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    with conn(path) as db:
        row = db.execute("SELECT last, country, region, city FROM ranges WHERE family=? AND first<=? ORDER BY first DESC LIMIT 1", (ip.version, ip.packed)).fetchone()
    return row[1:] if row and row[0] >= ip.packed else ("", "", "")

def clean(s):
    return unicodedata.normalize("NFKC", s).strip().casefold()

def matches(rule, location, path):
    for name, value in zip(("country","region","city"), location):
        selector = rule.get(name, "")
        if not isinstance(selector,str) or (selector != "*" and (not value or clean(selector) != clean(value))):
            return False
    target = rule.get("path", "/")
    if target == "/*":
        return True
    if target.endswith("/*"):
        base = normalize_path(target[:-2]).rstrip("/")
        return path == base or path.startswith(base + "/")
    return path == normalize_path(target)

def normalize_path(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 4096:
        raise ValueError("Invalid path")
    value = unquote(value, errors="strict")
    if any(ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError("Invalid path")
    parts = []
    for item in value.split("/"):
        if item == "..":
            if parts: parts.pop()
        elif item not in ("","."):
            parts.append(item)
    return "/" + "/".join(parts) + ("/" if parts and value.endswith("/") else "")

def check(data, accounts=ACCOUNTS):
    site, secret = data.get("site"), data.get("secret")
    if not isinstance(site,str) or not re.fullmatch(r"[a-f0-9]{32}",site) or not isinstance(secret,str) or len(secret)>256:
        return 403, {"ok":False,"error":"Forbidden"}
    with conn(accounts) as db:
        row = db.execute("SELECT id,secret FROM sites WHERE public=?", (site,)).fetchone()
        if not row or not hmac.compare_digest(str(row[1]), hashlib.sha256(secret.encode()).hexdigest()):
            return 403, {"ok":False,"error":"Forbidden"}
        rr = db.execute("SELECT rules FROM geo_rules WHERE site=?", (row[0],)).fetchone()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='geo_settings'").fetchone():
            mm = db.execute("SELECT mode FROM geo_settings WHERE site=?", (row[0],)).fetchone()
        else: mm = None
    rules = json.loads(rr[0]) if rr else []
    mode = mm[0] if mm and mm[0] in ("inside","inline") else "inside"
    path = normalize_path(data.get("path"))
    ip = ipaddress.ip_address(data.get("ip"))
    if not rules:
        return 200, {"ok":True,"blocked":False,"mode":mode}
    location = geo_lookup(ip)
    if not location[0]:
        return 200, {"ok":True,"blocked":False,"mode":mode}
    return 200, {"ok":True,"blocked":any(matches(r,location,path) for r in rules),"mode":mode}

def response(start, status, data, mime="application/json; charset=utf-8", extra=()):
    if not isinstance(data,bytes):
        data = json.dumps(data,separators=(",",":"),ensure_ascii=False).encode()
    reason = {200:"OK",400:"Bad Request",403:"Forbidden",404:"Not Found",405:"Method Not Allowed",503:"Service Unavailable"}[status]
    start(f"{status} {reason}",[("Content-Type",mime),("Content-Length",str(len(data))),("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),*extra])
    return [data]

def application(env, start):
    path = env.get("PATH_INFO","/").removeprefix("/engine").rstrip("/") or "/"
    method = env.get("REQUEST_METHOD","GET")
    if method == "GET" and path in ("/","/health"):
        try:
            with conn(GEO) as db:
                row = db.execute("SELECT version, rows FROM metadata").fetchone()
            return response(start,200,{"service":"Duo:Blocker","ready":True,"dataset":row[0],"ranges":row[1],"attribution":"IP Geolocation by DB-IP (https://db-ip.com)"})
        except (sqlite3.Error, TypeError):
            return response(start,503,{"service":"Duo:Blocker","ready":False})
    if method == "GET" and path == "/module.php":
        return response(start,200,MODULE.encode(),"text/plain; charset=utf-8",[("Content-Disposition",'attachment; filename="duo-blocker.php"')])
    if path != "/check": return response(start,404,{"ok":False})
    if method != "POST": return response(start,405,{"ok":False})
    try:
        n = int(env.get("CONTENT_LENGTH") or "0")
        if not 0<n<=8192: raise ValueError()
        data = json.loads(env["wsgi.input"].read(n))
        if not isinstance(data,dict): raise ValueError()
        status, result = check(data)
        return response(start,status,result)
    except (ValueError,TypeError,UnicodeError):
        return response(start,400,{"ok":False,"error":"Invalid request"})
    except (sqlite3.Error,OSError):
        return response(start,503,{"ok":False,"error":"Unavailable"})

def import_geo():
    import fcntl
    os.umask(0o077)
    lock = open(ROOT/"import.lock","a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        print("Import already running.")
        return
    now = datetime.date.today()
    release = now.strftime("%Y-%m")
    if GEO.exists():
        try:
            with conn(GEO) as db:
                if db.execute("SELECT version FROM metadata").fetchone()[0] == release:
                    print("Geo database is current:", release)
                    return
        except sqlite3.Error:
            pass
    tmp = ROOT/"geo.build.sqlite"
    tmp.unlink(missing_ok=True)
    total=0
    db=sqlite3.connect(tmp)
    try:
        db.execute("PRAGMA journal_mode=OFF")
        db.execute("PRAGMA synchronous=OFF")
        db.execute("PRAGMA cache_size=-16000")
        db.execute("CREATE TABLE ranges(family INTEGER, first BLOB, last BLOB, country TEXT, region TEXT, city TEXT, PRIMARY KEY(family,first)) WITHOUT ROWID")
        db.execute("CREATE TABLE metadata(version TEXT, rows INTEGER)")
        req=urllib.request.Request(SOURCE.format(now.year, f"{now.month:02d}"),headers={"User-Agent":"Duo-Blocker/1.0"})
        with urllib.request.urlopen(req,timeout=60) as raw:
            with gzip.GzipFile(fileobj=raw) as stream:
                reader=csv.reader(io.TextIOWrapper(stream,encoding="utf-8"))
                batch=[]
                for row in reader:
                    if len(row)!=8: raise ValueError("Unexpected CSV format")
                    first,last=ipaddress.ip_address(row[0]),ipaddress.ip_address(row[1])
                    if first.version!=last.version or int(first)>int(last): raise ValueError("Invalid IP range")
                    batch.append((first.version,first.packed,last.packed,row[3],row[4],row[5]))
                    total+=1
                    if len(batch)>=20000:
                        db.executemany("INSERT INTO ranges VALUES(?,?,?,?,?,?)",batch);db.commit();batch.clear()
                    if total>25000000: raise ValueError("Dataset too large")
                if batch: db.executemany("INSERT INTO ranges VALUES(?,?,?,?,?,?)",batch)
        if total<1000000: raise ValueError("Incomplete database")
        db.execute("INSERT INTO metadata VALUES(?,?)",(release,total));db.commit()
        db.close()
        if not geo_lookup("8.8.8.8",tmp)[0]: raise ValueError("Database check failed")
        os.replace(tmp,GEO)
        print("Geolocation imported:",release,total, "ranges")
    finally:
        db.close()
        tmp.unlink(missing_ok=True)

def selftest():
    assert matches({"country":"US","region":"*","city":"*","path":"/*"},("US","California","Mountain View"),"/test")
    assert matches({"country":"US","region":"California","city":"Mountain View","path":"/api/*"},("US","California","Mountain View"),"/api/v1")
    assert not matches({"country":"US","region":"*","city":"*","path":"/api/*"},("US","California","Mountain View"),"/apiv1")
    assert normalize_path("/x/../api/%76")=="/api/v"
    if GEO.exists():
        import tempfile, secrets
        for ip in ("8.8.8.8","2001:4860:4860::8888"):
            assert geo_lookup(ip)[0]
            print("Geo lookup:",ip,geo_lookup(ip))
        with conn(ACCOUNTS) as db:
            db.execute("SELECT id,public,secret FROM sites LIMIT 0")
            db.execute("SELECT rules FROM geo_rules LIMIT 0")
        with tempfile.TemporaryDirectory(prefix="duo-test-") as directory:
            testdb=Path(directory)/"account-test.sqlite"
            key="a"*32
            secret=secrets.token_hex(32)
            country,region,city=geo_lookup("8.8.8.8")
            rule={"country":country,"region":region,"city":city,"path":"/protected/*"}
            with sqlite3.connect(testdb) as db:
                db.executescript("CREATE TABLE sites(id INTEGER PRIMARY KEY, public TEXT, secret TEXT);CREATE TABLE geo_rules(site INTEGER PRIMARY KEY, rules TEXT);CREATE TABLE geo_settings(site INTEGER PRIMARY KEY, mode TEXT);")
                db.execute("INSERT INTO sites VALUES(1,?,?)",(key,hashlib.sha256(secret.encode()).hexdigest()))
                db.execute("INSERT INTO geo_rules VALUES(1,?)",(json.dumps([rule]),))
                db.execute("INSERT INTO geo_settings VALUES(1,'inside')")
            data={"site":key,"secret":secret,"ip":"8.8.8.8","path":"/protected/page"}
            assert check(data,testdb)==(200,{"ok":True,"blocked":True,"mode":"inside"})
            assert check(dict(data,path="/public"),testdb)[1]["blocked"] is False
            assert check(dict(data,secret="wrong"),testdb)[0]==403
            with sqlite3.connect(testdb) as db:
                db.execute("UPDATE geo_settings SET mode='inline'")
            assert check(data,testdb)[1]["mode"]=="inline"
            print("Authenticated decision with live IPv4/IPv6 data, exact location, path, mode and invalid secret: passed.")
            import subprocess
            modpath=Path(directory)/"duo-blocker.php"
            modpath.write_text(MODULE,encoding="utf-8")
            lint=subprocess.run(["/usr/local/bin/ea-php84","-l",str(modpath)],capture_output=True,check=True)
            page=subprocess.run(["/usr/local/bin/ea-php84",str(modpath)],capture_output=True,check=True)
            assert b"The owner of this website has restricted access from your region." in page.stdout
            assert b'lang="en"' in page.stdout
            print("PHP module syntax and actual English denial page rendering: passed.")
    print("Rule and path tests passed.")

if __name__=="__main__":
    if "--import" in sys.argv: import_geo()
    else: selftest()
