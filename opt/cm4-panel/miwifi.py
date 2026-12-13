#!/usr/bin/python3
"""Xiaomi stock-firmware login, so the panel can open the admin UI already signed in.

The router never sees the plaintext password: /cgi-bin/luci/web computes
SHA1(nonce + SHA1(password + key)) in the browser, where the nonce is generated
client-side. Reproducing that here yields a stok URL that the panel loads directly.
"""
import hashlib, json, os, random, re, time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, ProxyHandler

HOST=os.environ.get('CM4_ROUTER_HOST','http://192.168.88.1')
KEY='a2ffa5c9be07488bbb04a3a47d3c5f6a'
SECRET=Path(os.path.expanduser('~/.config/cm4-panel/router.json'))
MAC=Path('/sys/class/net/eth0/address')
opener=build_opener(ProxyHandler({}))

class RouterError(RuntimeError):pass

def digest_of(password):
    return hashlib.sha1((password+KEY).encode()).hexdigest()

def load_digest(path=None):
    """Only the keyed digest is stored: the file on its own never reveals the password."""
    try:return str(json.loads(Path(path or SECRET).read_text()).get('digest') or '') or None
    except Exception:return None

def save_digest(password,path=None):
    p=Path(path or SECRET);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps({'digest':digest_of(password),'saved':time.strftime('%Y-%m-%d %H:%M')}))
    os.chmod(p,0o600);return digest_of(password)

def nonce(mac=None,now=None):
    """Same shape as Encrypt.nonceCreat(): type_deviceId_timestamp_random."""
    try:device=(mac or MAC.read_text().strip()).upper()
    except Exception:device='00:00:00:00:00:00'
    return '0_%s_%d_%d'%(device,int(now or time.time()),random.randint(1000,9999))

def login(digest,host=HOST,**kw):
    """Returns the stok URL for an already-derived digest."""
    n=nonce(kw.get('mac'),kw.get('now'))
    body=urlencode({'username':'admin','password':hashlib.sha1((n+digest).encode()).hexdigest(),'logtype':2,'nonce':n}).encode()
    req=Request(host+'/cgi-bin/luci/api/xqsystem/login',data=body,headers={'Content-Type':'application/x-www-form-urlencoded'})
    try:
        with opener.open(req,timeout=8) as r:raw=r.read()
    except HTTPError as e:raw=e.read()
    except Exception as e:raise RouterError('连不上小米后台（%s）'%type(e).__name__)
    try:res=json.loads(raw.decode('utf-8','replace'))
    except Exception:raise RouterError('路由器返回了无法识别的内容')
    code=res.get('code')
    if code==0:
        url=str(res.get('url') or '')
        if ';stok=' in url:return url
        raise RouterError('登录成功但没有返回会话地址')
    raise RouterError({403:'路由器暂时拒绝登录，请等 5 分钟再试',401:'后台密码不正确',1:'后台密码不正确'}.get(code,'登录被拒绝（%s）'%code))

def stok_root(url):
    """The stok prefix is the whole credential; every API call hangs off it."""
    m=re.match(r'^(/cgi-bin/luci/;stok=[^/?#]+)',url or '')
    return m.group(1) if m else None

def call(url,path,timeout=6):
    root=stok_root(url)
    if not root:raise RouterError('会话地址无效')
    req=Request(HOST+root+path,headers={'Accept':'application/json'})
    try:
        with opener.open(req,timeout=timeout) as r:raw=r.read()
    except HTTPError as e:raw=e.read()
    except Exception as e:raise RouterError('连不上小米后台（%s）'%type(e).__name__)
    try:res=json.loads(raw.decode('utf-8','replace'))
    except Exception:raise RouterError('路由器返回了无法识别的内容')
    if res.get('code') not in (0,None):raise RouterError(str(res.get('msg') or '请求被拒绝'))
    return res

def post(url,path,data,timeout=40):
    """Form-encoded POST; the mode switches are POSTs and take a while to answer."""
    root=stok_root(url)
    if not root:raise RouterError('会话地址无效')
    req=Request(HOST+root+path,data=urlencode(data).encode(),headers={'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'})
    try:
        with opener.open(req,timeout=timeout) as r:raw=r.read()
    except HTTPError as e:raw=e.read()
    except Exception as e:raise RouterError('连不上小米后台（%s）'%type(e).__name__)
    try:res=json.loads(raw.decode('utf-8','replace'))
    except Exception:raise RouterError('路由器返回了无法识别的内容')
    if res.get('code') not in (0,None):raise RouterError(str(res.get('msg') or '请求被拒绝'))
    return res

# The firmware exposes no API for the current work mode; the only source is a hidden
# input on the WAN page. 0 = 普通路由, 1 = 无线中继, 2 = 有线中继.
MODES={0:'router',1:'repeater',2:'lanap'}
def mode(url,timeout=8):
    root=stok_root(url)
    if not root:raise RouterError('会话地址无效')
    try:
        with opener.open(Request(HOST+root+'/web/setting/wan'),timeout=timeout) as r:h=r.read().decode('utf-8','replace')
    except HTTPError as e:h=e.read().decode('utf-8','replace')
    except Exception as e:raise RouterError('连不上小米后台（%s）'%type(e).__name__)
    for pat in (r'id="currentnetmode"[^>]*value="(\d)"',r'value="(\d)"[^>]*id="currentnetmode"'):
        m=re.search(pat,h)
        if m:return int(m.group(1)),MODES.get(int(m.group(1)),'unknown')
    raise RouterError('这台固件没有工作模式字段')

def scan(url,timeout=25):
    """Nearby networks as the router itself sees them; the relay keeps that radio setup."""
    res=call(url,'/api/xqnetwork/wifi_list',timeout=timeout)
    best={}
    for it in res.get('list') or []:
        ssid=str(it.get('ssid') or '').strip()
        if not ssid:continue
        sig=int(it.get('signal') or 0)
        if ssid in best and int(best[ssid].get('signal') or 0)>=sig:continue
        best[ssid]={'ssid':ssid,'encryption':str(it.get('encryption') or 'NONE'),'enctype':str(it.get('enctype') or 'NONE'),'channel':it.get('channel'),'bandwidth':it.get('bandwidth'),'band':str(it.get('band') or ''),'signal':sig}
    return sorted(best.values(),key=lambda x:-x['signal'])

def relay_on(url,ssid,password,meta=None):
    """Switch to wireless relay, repeating `ssid`. The router reboots into the new mode."""
    data={'ssid':ssid}
    m=meta or {}
    if m.get('encryption'):data['encryption']=m['encryption'];data['enctype']=m.get('enctype') or 'AES'
    if m.get('channel') is not None:data['channel']=m['channel']
    if m.get('band'):data['band']=m['band']
    if password:data['password']=password
    elif not m.get('encryption'):data['encryption']='NONE'
    return post(url,'/api/xqnetwork/set_wifi_ap',data,timeout=45)

def relay_off(url,mode_now=None):
    """Back to a normal router. Wired relay uses a different endpoint than wireless."""
    path='/api/xqnetwork/disable_lan_ap' if mode_now==2 else '/api/xqnetwork/disable_ap'
    return call(url,path,timeout=45)

def devices(url):
    """Online clients as {name, ip}. The router is the DHCP server, so it is the only
    place that knows device names; a scan from the CM4 would yield bare addresses."""
    res=call(url,'/api/misystem/devicelist')
    out=[]
    for d in res.get('list') or res.get('devices') or []:
        if not isinstance(d,dict):continue
        ips=[i for i in (d.get('ip') or []) if isinstance(i,dict) and i.get('ip')]
        online=bool(int(d.get('online') or 0)) if str(d.get('online') or 0).isdigit() else bool(d.get('online'))
        if not online and not any(str(i.get('online') or 0) in ('1','True','true') for i in ips):continue
        name=next((str(d.get(k)).strip() for k in ('name','oname','devname') if d.get(k)),'')
        ip=str(ips[0]['ip']) if ips else ''
        # Firmware writes "Unknown" for clients it has no name for; the app shows 未命名.
        if name.lower() in ('unknown','none','null'):name=''
        out.append({'name':name or '未命名设备','ip':ip})
    def key(d):
        p=d['ip'].split('.')
        return tuple(int(x) for x in p) if len(p)==4 and all(x.isdigit() for x in p) else (999,)
    return sorted(out,key=key)
