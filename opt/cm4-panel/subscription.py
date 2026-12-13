#!/usr/bin/python3
"""Run as cm4core. Imports node data, NEVER a subscription's settings/rules/scripts."""
import base64, binascii, concurrent.futures, fcntl, http.client, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, urljoin, quote, unquote, parse_qs, urlencode
from urllib.request import Request, build_opener, ProxyHandler
import yaml
ROOT=Path('/var/lib/cm4-core'); BASE=Path('/etc/cm4-panel/core.yaml'); STATE=ROOT/'phone-sub.json'; LIVE=ROOT/'phone-runtime.yaml'; PUBLIC=ROOT/'subs-public.json'; MAX=4*1024*1024; GROUP='手机订阅'; MAX_SUBS=5; MIS='请使用含 proxies 的 Clash/Mihomo YAML，或 SS、Trojan、VLESS 节点订阅。'
RESERVED=('GLOBAL','DIRECT','REJECT','REJECT-DROP','COMPATIBLE','PASS','PASS-RULE','DNS')
# Transparent mode. The kernel owns a TUN device, so the CM4's own TCP and UDP leave through
# the tunnel without any application cooperation. The LAN stays out of the tunnel on purpose:
# if the tunnel ever breaks, SSH (arriving over eth0) still reaches the box.
TUN_DEV='cm4tun'; TUN_LAN=('192.168.88.0/24','192.168.100.0/24')
def lan_nets():
    """Every prefix the tunnel must never capture.

    The fixed list covers the LAN. The runtime list is what actually matters once the CM4 gets
    its uplink from Wi-Fi instead of its WAN port: the upstream gateway sits on a link we know
    nothing about, and if the tunnel swallowed that prefix the box would tunnel through a route
    it had just deleted. Reading the live addresses keeps this correct when the upstream moves.
    """
    nets=set(TUN_LAN)
    try:out=subprocess.run(['/usr/sbin/ip','-4','-o','addr','show'],capture_output=True,text=True,timeout=5).stdout
    except (OSError,subprocess.SubprocessError):return sorted(nets)
    for line in out.splitlines():
        m=re.match(r'^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)',line)
        if not m:continue
        dev,addr=m.groups()
        if dev=='lo' or dev==TUN_DEV or addr.startswith('198.18.'):continue
        try:nets.add(str(ipaddress.ip_interface(addr).network))
        except ValueError:pass
    return sorted(nets)
def tun_block():
    return {'enable':True,'stack':'system','device':TUN_DEV,'mtu':1500,'auto-route':True,
            'auto-detect-interface':True,'strict-route':False,'dns-hijack':['any:53'],
            'route-exclude-address':lan_nets()+['127.0.0.0/8','169.254.0.0/16','224.0.0.0/4']}
def dns_block():
    # Nothing queries this listener today; it exists so DNS that reaches the tunnel is answered
    # by the core (fake-ip) instead of leaking to whatever resolver the client believes in.
    return {'enable':True,'ipv6':False,'listen':'127.0.0.1:1053','enhanced-mode':'fake-ip',
            'fake-ip-range':'198.18.0.1/16',
            'fake-ip-filter':['*.lan','*.local','localhost','+.msftconnecttest.com','+.msftncsi.com'],
            'default-nameserver':['223.5.5.5','119.29.29.29'],'nameserver':['223.5.5.5','119.29.29.29']}
class Notice(ValueError):pass
# Providers often add fake "nodes" that only carry account text; selecting one breaks traffic.
INFO=('剩余流量','已用流量','套餐到期','到期时间','过期时间','有效期至','距离下次','下次重置','流量重置','重置时间','过滤掉','已过滤','官网','网址','群组','频道','电报','telegram','邀请','注册','购买','续费','请勿','勿删','公告','客服','更新订阅','当前时间','节点数量','使用说明','点击查看')
def info_node(name):return any(t in str(name).lower() for t in INFO)
def check_url(url, *, allow_wrapper=True):
    """Return a canonical fetch target. Never echo a user URL in an error."""
    if not isinstance(url,str) or not url.strip() or len(url)>4096:raise Notice('U01：请复制完整的订阅地址（最多 4096 个字符）。')
    url=url.strip()
    if any(ord(c)<32 or ord(c)==127 for c in url) or '\\' in url:raise Notice('U02：链接里有换行或无效字符，请使用服务商的复制按钮。')
    try:u=urlsplit(url)
    except ValueError:raise Notice('U02：链接格式不完整，请重新复制。')
    if allow_wrapper and (u.scheme,u.netloc.lower()) in {('clash','install-config'),('clash-verge','install-config'),('sing-box','import-remote-profile')}:
        try:parts=parse_qs(u.query,keep_blank_values=True,max_num_fields=6,errors='strict');values=parts.get('url',[])
        except (ValueError,UnicodeError):raise Notice('U03：一键导入链接不完整。请改用服务商的「复制订阅地址」。')
        if u.path not in ('','/') or any(part.startswith('url=') and '+' in part for part in u.query.split('&')) or len(values)!=1 or not values[0] or set(parts)-{'url','name'}:raise Notice('U03：一键导入链接有歧义。请改用「复制订阅地址」，避免丢失 token。')
        return check_url(values[0],allow_wrapper=False)
    if u.scheme=='http':raise Notice('U04：这是 HTTP 明文地址。请到服务商页面复制 HTTPS 版本；不要自行改协议。')
    if u.scheme in {'ss','ssr','vmess','vless','trojan','tuic','hy2','hysteria','hysteria2','wireguard','socks','socks5','anytls'}:raise Notice('U05：这是单个节点分享链接，不是订阅地址。请复制「Clash / Mihomo 订阅地址」。')
    if u.scheme!='https':raise Notice('U06：未识别到 HTTPS 订阅地址，请复制服务商提供的订阅链接，而不是说明文字或口令。')
    try:host=u.hostname;port=u.port
    except ValueError:raise Notice('U07：端口格式无效，请重新复制服务商的完整链接。')
    if not host or not host.isascii() or '%' in host or any(c.isspace() for c in host):raise Notice('U08：域名缺失或格式不支持，请复制完整的公网 HTTPS 地址。')
    if u.username is not None or u.password is not None:raise Notice('U09：地址中包含用户名或密码。请改用服务商提供的令牌订阅地址。')
    if u.netloc.endswith(':') or (port not in (None,443) and not 1024<=port<=65535):raise Notice('U10：不支持此端口。请使用服务商提供的 HTTPS 443 或 1024–65535 端口。')
    if u.fragment and (unquote(u.fragment).startswith(('/','!/')) or (not u.query and u.path in ('','/') and '=' in unquote(u.fragment))):raise Notice('U11：这像是用户中心的网页地址，不是订阅下载链接。请用页面里的「复制订阅地址」。')
    if any(ord(c)<33 or ord(c)>126 for c in u.path+u.query):raise Notice('U12：路径或参数含空格或未经编码的文字，请用服务商的复制按钮获取原始地址。')
    return u._replace(fragment='')
FAKE=ipaddress.ip_network('198.18.0.0/15')
def trace(stage,host='',ms=0,nodes=None):
    """Sanitized evidence only: stage, host, milliseconds. Never URL path, token or body."""
    try:
        with (ROOT/'import.log').open('a') as f:
            os.chmod(ROOT/'import.log',0o600);f.write(f'{time.strftime("%F %T")} stage={stage} host={host} ms={ms}'+(f' nodes={nodes}' if nodes is not None else '')+'\n')
    except OSError:pass
def fetch(url):
    for hop in range(4):
        u=check_url(url,allow_wrapper=(hop==0));url=u.geturl();host=u.hostname;port=u.port or 443;start=time.monotonic()
        try:addrs=[x[4][0] for x in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)]
        except socket.gaierror:trace('dns_fail',host,0);raise Notice('N01：CM4 无法解析订阅域名，请检查小米侧网络或改用服务商的 IP 订阅地址。')
        ips=[ipaddress.ip_address(a) for a in addrs];fake=bool(ips) and all(ip.version==4 and ip in FAKE for ip in ips)
        if not ips or (not fake and any(not ip.is_global or ip.is_multicast or getattr(ip,'ipv4_mapped',None) for ip in ips)):trace('blocked',host,0);raise Notice('D02：订阅地址指向内网或保留地址，已拒绝下载。')
        trace('dns_ok_fakeip' if fake else 'dns_ok',host,int((time.monotonic()-start)*1000))
        try:raw=socket.create_connection((addrs[0],port),timeout=10)
        except TimeoutError:trace('tcp_timeout',host,int((time.monotonic()-start)*1000));raise Notice('N03a：连接订阅服务器端口超时，尚未发送订阅请求。')
        except OSError:trace('tcp_refused',host,int((time.monotonic()-start)*1000));raise Notice('N04：订阅服务器拒绝连接。')
        conn=http.client.HTTPSConnection(host,port,timeout=15)
        try:
            try:conn.sock=ssl.create_default_context().wrap_socket(raw,server_hostname=host)
            except TimeoutError:trace('tls_timeout',host,int((time.monotonic()-start)*1000));raise Notice('N03b：订阅服务器 TLS 握手超时，尚未发送订阅请求。')
            except ssl.SSLCertVerificationError:trace('tls_cert',host,int((time.monotonic()-start)*1000));raise Notice('N05：订阅服务器证书未通过验证，已停止。请确认没有网络设备在拦截连接。')
            except (ssl.SSLError,OSError):trace('tls_fail',host,int((time.monotonic()-start)*1000));raise Notice('N05：订阅服务器中断了安全连接，请稍后重试。')
            tls=conn.sock;tls.settimeout(20);trace('tls_ok',host,int((time.monotonic()-start)*1000))
            try:conn.request('GET',urlunsplit(('','',u.path or '/',u.query,'')),headers={'User-Agent':'clash.meta/cm4-panel','Accept-Encoding':'identity','Connection':'close'});r=conn.getresponse()
            except TimeoutError:trace('header_timeout',host,int((time.monotonic()-start)*1000));raise Notice('N03c：等待订阅服务器响应头超时，请稍后重试。')
            except (ssl.SSLError,http.client.HTTPException):trace('header_broken',host,int((time.monotonic()-start)*1000));raise Notice('N05：订阅服务器在返回响应头前中断了连接。')
            trace('http_'+str(r.status),host,int((time.monotonic()-start)*1000))
            if r.status in (301,302,303,307,308):
                loc=r.getheader('Location')
                if not loc:raise Notice('服务商跳转地址无效。')
                url=urljoin(url,loc);continue
            if r.status!=200:raise Notice(f'订阅服务返回 HTTP {r.status}，请检查链接是否过期或已被重置。')
            body=bytearray();deadline=time.monotonic()+45
            while True:
                if len(body)>MAX:raise Notice('订阅内容超过 4 MiB，已停止。')
                if r.isclosed():break
                left=deadline-time.monotonic()
                if left<=0:trace('body_timeout',host,int((time.monotonic()-start)*1000));raise Notice('N03d：服务器已响应，但订阅内容读取超时。')
                try:tls.settimeout(min(12.0,left))
                except OSError:break
                try:chunk=r.read(65536)
                except TimeoutError:trace('body_timeout',host,int((time.monotonic()-start)*1000));raise Notice('N03d：服务器已响应，但订阅内容读取超时。')
                except (ssl.SSLError,http.client.HTTPException,OSError):trace('body_broken',host,int((time.monotonic()-start)*1000));raise Notice('N05：订阅内容传输中断，请重试。')
                if not chunk:break
                body+=chunk
            if not body:raise Notice('订阅内容为空，请检查服务商状态。')
            trace('body_ok',host,int((time.monotonic()-start)*1000));return bytes(body).decode('utf-8-sig'),{str(k).lower():v for k,v in r.getheaders()}
        finally:conn.close();raw.close()
    raise Notice('订阅地址跳转次数过多。')
def decode64(s):
    data=''.join(s.split()).encode('ascii');return base64.b64decode(data+b'='*(-len(data)%4),altchars=b'-_',validate=True).decode()
def from_uri(line):
    u=urlsplit(line);t=u.scheme.lower();q={k:v[0] for k,v in parse_qs(u.query).items()};n={'name':unquote(u.fragment) or u.hostname or '', 'type':t,'server':u.hostname,'port':u.port,'udp':True}
    if t=='ss':
        if q.get('plugin'):return None
        if u.username is None:return None
        value=unquote(u.username)+(':'+unquote(u.password) if u.password is not None else '');value=value if ':' in value else decode64(value);n['cipher'],n['password']=value.split(':',1)
    elif t in ('vless','trojan'):
        n['uuid' if t=='vless' else 'password']=unquote(u.username or '');net=q.get('type','tcp');
        if net not in ('tcp','ws','grpc'):return None
        n['network']=net
        if t=='vless':n['tls']=q.get('security') in ('tls','reality');
        if q.get('flow'):n['flow']=q['flow']
        if q.get('sni'):n['servername' if t=='vless' else 'sni']=q['sni']
        if q.get('fp'):n['client-fingerprint']=q['fp']
        if q.get('security')=='reality':n['reality-opts']={'public-key':q.get('pbk',''),'short-id':q.get('sid','')}
        if net=='ws':n['ws-opts']={'path':q.get('path','/'),'headers':{'Host':q.get('host',u.hostname)}}
        if net=='grpc':n['grpc-opts']={'grpc-service-name':q.get('serviceName','')}
    else:return None
    return n
ALLOWED=set('name type server port udp cipher password uuid alterId alter-id tls network servername sni client-fingerprint fingerprint alpn flow skip-cert-verify authentication-str username auth auth-str protocol up down obfs obfs-password congestion-controller udp-relay-mode version token disable-sni reduce-rtt tfo packet-encoding ip-version'.split()); TYPES={'ss','vmess','vless','trojan','hysteria','hysteria2','tuic','http','socks5','anytls'}; OPTS={'ws-opts':{'path','max-early-data','early-data-header-name'},'grpc-opts':{'grpc-service-name'},'reality-opts':{'public-key','short-id','support-x25519mlkem768'},'http-opts':{'method','path'}}
def scalar(x):return isinstance(x,(bool,int,float,str)) and len(str(x))<=4096 and not (isinstance(x,str) and any(ord(c)<32 for c in x))
def plain(x):return scalar(x) or (isinstance(x,list) and len(x)<=16 and all(scalar(y) for y in x))
def clean(x):
    if not isinstance(x,dict) or x.get('type') not in TYPES or x.get('plugin') or any(x.get(k) for k in ('private-key','private-key-path','certificate','certificate-path','dialer-proxy','interface-name','routing-mark')):return None
    n={k:v for k,v in x.items() if k in ALLOWED and plain(v)};name=n.get('name');host=n.get('server');port=n.get('port')
    if not isinstance(name,str) or not 0<len(name)<=128 or info_node(name) or name.upper() in ('GLOBAL','DIRECT','REJECT','REJECT-DROP','COMPATIBLE','PASS','PASS-RULE',GROUP) or not isinstance(host,str) or not 0<len(host)<=253 or not re.fullmatch(r'[a-zA-Z0-9.:_-]+',host) or host.lower()=='localhost' or host.lower().endswith(('.local','.localhost')):return None
    try:
        a=ipaddress.ip_address(host)
        if not a.is_global or a.is_multicast:return None
    except ValueError:pass
    try:n['port']=int(port);assert 1<=n['port']<=65535
    except (AssertionError,TypeError,ValueError):return None
    for k,keys in OPTS.items():
        if isinstance(x.get(k),dict):
            n[k]={a:b for a,b in x[k].items() if a in keys and plain(b)}; hdr=x[k].get('headers',{});
            if k in ('ws-opts','http-opts') and isinstance(hdr,dict):n[k]['headers']={a:b for a,b in hdr.items() if isinstance(a,str) and a.lower()=='host' and plain(b)}
    return n
# Account lines arrive as "nodes" in many subscriptions; keep them as text, never as proxies.
TRAFFIC=re.compile(r'剩余流量[：:\s]*([\d.]+\s*[KMGTP]?i?B)',re.I)
EXPIRE=re.compile(r'(?:套餐到期|到期时间|有效期至|到期)[：:\s]*([^\n|]{1,24})')
RESET=re.compile(r'(?:距离下次重置|下次重置|流量重置(?:时间)?|重置时间)[：:\s]*([^\n|]{1,24})')
def meta_of(names):
    m={}
    for name in names:
        for key,rx in (('traffic',TRAFFIC),('expire',EXPIRE),('reset',RESET)):
            if key in m:continue
            hit=rx.search(str(name))
            if hit:m[key]=hit.group(1).strip(' ·')
    return m
def size(n):
    n=float(max(0,n));units=('B','KB','MB','GB','TB','PB');i=0
    while n>=1024 and i<len(units)-1:n/=1024;i+=1
    v=f'{n:.2f}'
    # 1023.999 MB must not be shown as "1024.00 MB".
    if float(v)>=1024 and i<len(units)-1:n/=1024;i+=1;v=f'{n:.2f}'
    return f'{int(n)} B' if i==0 else f'{v} {units[i]}'
def userinfo(hdr):
    """Several providers publish the quota ONLY in the subscription-userinfo response header."""
    d={}
    for part in str((hdr or {}).get('subscription-userinfo') or '').split(';'):
        k,_,v=part.strip().partition('=')
        if k.strip() in ('upload','download','total','expire') and v.strip().isdigit():d[k.strip()]=int(v.strip())
    out={}
    if d.get('total',0)>0:
        out['traffic']=size(d['total']-d.get('upload',0)-d.get('download',0));out['quota']=size(d['total'])
        out['used']=d.get('upload',0)+d.get('download',0)
    exp=d.get('expire',0)
    # Some panels send milliseconds; a seconds value here would be far in the future, never the past.
    if exp>10**11:exp//=1000
    if exp>0:out['expire']=time.strftime('%Y-%m-%d',time.localtime(exp))
    return out
def src(url):
    """Fetch and parse one subscription. Account text in the body wins, header is the fallback."""
    text,hdr=fetch(url);nodes,skipped,meta=parse(text)
    m=userinfo(hdr);m.update({k:v for k,v in meta.items() if v})
    return nodes,skipped,m
def parse(text):
    t=text.strip(); lines=t.splitlines()
    if len(t)>MAX:raise Notice('订阅体积超限。')
    if '://' not in t and re.fullmatch(r'[a-zA-Z0-9_+/=\s-]+',t):
        try:t=decode64(t)
        except (ValueError,UnicodeError,binascii.Error):pass
    if t.lstrip().startswith(('ss://','trojan://','vless://','vmess://','hysteria2://','tuic://','ssr://')):
        entries=[]
        for l in t.splitlines()[:2000]:
            try:entries.append(from_uri(l.strip()))
            except (ValueError,KeyError,UnicodeError):entries.append(None)
    else:
        depth=0
        try:
            for i,e in enumerate(yaml.parse(t,Loader=yaml.CSafeLoader)):
                if i>150000 or isinstance(e,yaml.AliasEvent):raise Notice('不支持复杂或带别名的 YAML。')
                if isinstance(e,(yaml.SequenceStartEvent,yaml.MappingStartEvent)):depth+=1
                if isinstance(e,(yaml.SequenceEndEvent,yaml.MappingEndEvent)):depth-=1
                if depth>16:raise Notice('订阅结构超出限制。')
            obj=yaml.load(t,Loader=yaml.CSafeLoader);entries=obj.get('proxies') if isinstance(obj,dict) else None
        except yaml.YAMLError:raise Notice(MIS)
    if not isinstance(entries,list) or not entries or len(entries)>2000:raise Notice(MIS)
    meta=meta_of([x.get('name') for x in entries if isinstance(x,dict)])
    result={}
    for x in entries:
        try:n=clean(x)
        except (TypeError,ValueError):continue
        if n:result.setdefault(n['name'],n)
    if not result:raise Notice('没有可导入节点。'+MIS)
    return list(result.values()),len(entries)-len(result),meta
def dump(obj):return yaml.safe_dump(obj,allow_unicode=True,sort_keys=False)
SG=re.compile(r'新加坡|狮城|singapore|🇸🇬|\bsg\d*\b',re.I)
REGIONS=[r'新加坡|狮城|singapore|🇸🇬|\bsg\d*\b',r'香港|hong ?kong|🇭🇰|\bhk\d*\b',r'台湾|台灣|taiwan|🇹🇼|\btw\d*\b',r'日本|东京|大阪|japan|tokyo|🇯🇵|\bjp\d*\b',r'韩国|首尔|korea|🇰🇷|\bkr\d*\b',r'美国|洛杉矶|圣何塞|西雅图|united ?states|usa|🇺🇸|\bus\d*\b',r'英国|伦敦|britain|🇬🇧|\buk\d*\b',r'德国|法兰克福|germany|🇩🇪|\bde\d*\b',r'加拿大|canada|🇨🇦',r'澳大利亚|澳洲|australia|🇦🇺',r'印度|india|🇮🇳']
def rank(name):
    for i,pat in enumerate(REGIONS):
        if re.search(pat,str(name),re.I):return i
    return len(REGIONS)
def ident(n):
    """Full proxy identity: same endpoint with a different transport is a different node."""
    return json.dumps({k:v for k,v in n.items() if k!='name'},sort_keys=True,ensure_ascii=False)
def organize(subs):
    """Dedupe only identical proxies, never empty a subscription, keep every name unique."""
    merged=renamed=0
    for sub in subs:
        seen=set();keep=[]
        for n in sub.get('nodes',[]):
            name=str(n.get('name') or '').strip()
            if not name or info_node(name):merged+=1;continue
            k=ident(n)
            if k in seen:merged+=1;continue
            seen.add(k);n['name']=name;keep.append(n)
        sub['nodes']=keep
    # A proxy identical to one listed for another subscription is redundant, but dropping it
    # must never leave that subscription with nothing to select.
    seen=set()
    for sub in subs:
        nodes=sub.get('nodes',[]);keep=[n for n in nodes if ident(n) not in seen]
        if not keep:keep=nodes
        else:seen.update(ident(n) for n in keep)
        merged+=len(nodes)-len(keep);sub['nodes']=keep
    taken=set(RESERVED)|{GROUP}|{str(s.get('name')) for s in subs}
    for sub in subs:
        owner=str(sub.get('name') or '订阅')
        for n in sub['nodes']:
            name=n['name']
            if name in taken:
                base=name;name=f'{owner}·{base}';i=2
                while name in taken:name=f'{owner}·{base}#{i}';i+=1
                renamed+=1;n['name']=name
            taken.add(name)
    for sub in subs:sub['nodes'].sort(key=lambda n:(rank(n['name']),n['name']))
    return merged,renamed
def cfg(base,subs,mode='rule',tun=False):
    b=dict(base);proxies=[];groups=[];seen=set();gname=set()
    if tun:
        b['tun']=tun_block();b['dns']=dns_block()
    for i,sub in enumerate(subs):
        # A hand-edited state file must never produce a config the core refuses to load.
        nodes=[]
        for n in sub.get('nodes',[]):
            name=str(n.get('name') or '')
            if not name or info_node(name) or name in seen:continue
            seen.add(name);nodes.append(n)
        if not nodes:continue
        proxies+=nodes
        names=[str(n['name']) for n in nodes]
        # mihomo selects a group's first member, so Singapore goes first: the requested default region.
        order=[x for x in names if SG.search(x)]+[x for x in names if not SG.search(x)]
        title=str(sub.get('name') or '').strip() or f'订阅{i+1}'
        while title in gname or title in seen:title+='·'
        gname.add(title);groups.append({'name':title,'type':'select','proxies':order})
    if groups:
        b['proxies']=proxies;b['proxy-groups']=[{'name':GROUP,'type':'select','proxies':[g['name'] for g in groups]}]+groups
        rules=[r for r in base.get('rules',[]) if not str(r).startswith('MATCH,')]
        if mode!='global':rules.append('RULE-SET,cn-cidr,DIRECT')
        rules.append('MATCH,'+GROUP);b['rules']=rules
    return b
def atomic(path,data,mode=0o600):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        tmp=f.name
        try:f.write(data);f.flush();os.fsync(f.fileno());f.close();os.chmod(tmp,mode);os.replace(tmp,path)
        finally:Path(tmp).unlink(missing_ok=True)
@contextmanager
def guard():
    """One writer at a time: the panel and a phone submission must not interleave read/edit/save."""
    with (ROOT/'state.lock').open('a') as l:
        fcntl.flock(l,fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(l,fcntl.LOCK_UN)
def free_name(st,cand,skip=None):
    """Subscription names double as mihomo group names, so they must be unique and never built in."""
    cand=(str(cand or '').strip()[:24]) or '订阅'
    taken={str(s.get('name')) for s in st['subs'] if s is not skip}|set(RESERVED)|{GROUP}
    if cand not in taken:return cand
    i=2
    while f'{cand} {i}' in taken:i+=1
    return f'{cand} {i}'
def load():
    if not STATE.exists():return {'version':2,'mode':'rule','tun':False,'subs':[]}
    try:d=json.loads(STATE.read_text())
    except (ValueError,OSError):return {'version':2,'mode':'rule','tun':False,'subs':[]}
    if isinstance(d.get('subs'),list):
        d.setdefault('mode','rule');d.setdefault('version',2);d.setdefault('tun',False);return d
    subs=[]
    if d.get('url') or d.get('nodes'):
        subs=[{'id':'s1','name':'订阅1','url':d.get('url',''),'nodes':d.get('nodes',[]),'meta':d.get('meta',{}),'updated':d.get('updated')}]
    return {'version':2,'mode':'rule','tun':bool(d.get('tun')),'subs':subs}
def public(st):
    subs=[{'name':s.get('name'),'traffic':(s.get('meta') or {}).get('traffic'),'expire':(s.get('meta') or {}).get('expire'),'reset':(s.get('meta') or {}).get('reset'),'updated':s.get('updated'),'count':len([n for n in s.get('nodes',[]) if not info_node(n.get('name',''))])} for s in st.get('subs',[])]
    atomic(PUBLIC,json.dumps({'mode':st.get('mode','rule'),'tun':bool(st.get('tun')),'total':sum(x['count'] for x in subs),'subs':subs},ensure_ascii=False),0o644)
def save(st):
    if STATE.exists():atomic(ROOT/'phone-sub.prev.json',STATE.read_text())
    atomic(STATE,json.dumps(st,ensure_ascii=False));public(st)
def build(st):
    return dump(cfg(yaml.safe_load(BASE.read_text()),st['subs'],st.get('mode','rule'),bool(st.get('tun'))))
def commit(st):
    """Validate, persist, then publish. The core's boot step rebuilds the runtime file from STATE."""
    text=build(st);validate(text);save(st);atomic(LIVE,text)
def validate(text):
    with (ROOT/'phone.lock').open('a') as l:
        fcntl.flock(l,fcntl.LOCK_EX)
        with tempfile.NamedTemporaryFile(mode='w',suffix='.yaml',dir=ROOT) as f:
            f.write(text);f.flush()
            try:p=subprocess.run(['/opt/cm4-panel/mihomo','-t','-d',str(ROOT),'-f',f.name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
            except subprocess.TimeoutExpired:trace('validate_timeout');raise Notice('节点参数校验超时，原配置未更换。')
            if p.returncode:trace('validate_reject');raise Notice('节点参数未通过内核检查，原配置未更换。')
    trace('validate_ok')
def stage(url,name=''):
    """Add or update one subscription; never touches the others."""
    url=check_url(url).geturl();nodes,skipped,meta=src(url)
    with guard():
        st=load();sub=next((s for s in st['subs'] if s.get('url')==url),None);fresh=sub is None
        if fresh:
            if len(st['subs'])>=MAX_SUBS:raise Notice(f'最多保存 {MAX_SUBS} 个订阅，请先在面板删除不用的订阅。')
            ids={str(s.get('id')) for s in st['subs']};i=1
            while f's{i}' in ids:i+=1
            sub={'id':f's{i}','name':free_name(st,f'订阅{i}'),'url':url,'nodes':[],'meta':{}}
            st['subs'].append(sub)
        if name:sub['name']=free_name(st,name,sub)
        sub['nodes']=nodes;sub['meta']=meta;sub['updated']=time.strftime('%Y-%m-%d %H:%M')
        organize(st['subs']);commit(st)
        trace('staged',nodes=len(sub['nodes']))
        total=sum(len(s['nodes']) for s in st['subs'])
        return f"{'已新增' if fresh else '已更新'}订阅「{sub['name']}」：{len(sub['nodes'])} 个节点"+(f'，跳过 {skipped} 个' if skipped else '')+f'；当前 {len(st["subs"])} 个订阅、共 {total} 个节点。'
def boot():
    """Regenerate the runtime file from base settings plus whatever was staged."""
    with guard():
        st=load()
        try:text=build(st)
        except Exception:
            # A corrupt state file must not stop the core from starting at all.
            trace('boot_build_fail');st={'version':2,'mode':'rule','subs':[]};text=build(st)
        atomic(LIVE,text);public(st)
        return sum(len([n for n in s.get('nodes',[]) if not info_node(n.get('name',''))]) for s in st['subs'])
def refresh():
    st=load();subs=st.get('subs') or []
    if not subs:raise Notice('还没有订阅。')
    got={};fail=[]
    for sub in subs:
        try:got[sub['url']]=src(sub['url'])
        except Exception as e:fail.append(f"{sub['name']}：{e if isinstance(e,Notice) else '连接失败'}")
    if not got:raise Notice('所有订阅都未能更新：'+('；'.join(fail))[:150])
    with guard():
        st=load()
        for sub in st['subs']:
            if sub.get('url') in got:
                sub['nodes'],_,sub['meta']=got[sub['url']];sub['updated']=time.strftime('%Y-%m-%d %H:%M')
        organize(st['subs']);commit(st)
        total=sum(len(s['nodes']) for s in st['subs'])
    return f'已更新 {len(got)} 个订阅，共 {total} 个节点。'+('未更新：'+('；'.join(fail))[:110] if fail else '')
def set_mode(mode):
    if mode not in ('rule','global'):raise Notice('未知的代理模式。')
    with guard():
        st=load();st['mode']=mode;commit(st)
    trace('mode_'+mode);return '已切换到全局代理' if mode=='global' else '已切换到绕过大陆'
def set_tun(on):
    """Only the flag and the runtime file change; the panel restarts the core and verifies."""
    with guard():
        st=load();st['tun']=bool(on);commit(st)
    trace('tun_on' if on else 'tun_off')
    return '已启用 TUN 透明代理' if on else '已关闭 TUN，回到本机回环代理'
def do_organize():
    with guard():
        st=load();merged,renamed=organize(st['subs']);commit(st)
        total=sum(len(s['nodes']) for s in st['subs'])
    trace('organized',nodes=total)
    return f'已整理：合并重复 {merged} 个、重命名 {renamed} 个，当前共 {total} 个节点。'
def drop(name):
    with guard():
        st=load();before=len(st['subs'])
        st['subs']=[x for x in st['subs'] if x.get('name')!=name]
        if len(st['subs'])==before:raise Notice('没有找到这个订阅。')
        commit(st)
    trace('dropped')
    return f'已移除订阅「{name}」，当前 {len(st["subs"])} 个订阅。'
def rollback():
    """Restore the state saved before the last change, then rebuild the runtime file from it."""
    with guard():
        prev=ROOT/'phone-sub.prev.json'
        if prev.exists():atomic(STATE,prev.read_text())
        elif STATE.exists():STATE.unlink()
        st=load()
        try:atomic(LIVE,build(st))
        except Exception:trace('rollback_build_fail')
        try:public(st)
        except Exception:pass
    trace('rolled_back')
# ---- Node quality probe ------------------------------------------------------------------
# Proving a node relays UDP needs a datagram to leave through that exact node, and mihomo
# selects one node per group. Moving the live selection around under the user's traffic is
# not acceptable, so the probe starts its own throwaway core on spare ports and stops it.
AUTO=ROOT/'auto-select.json'
DELAY_URL='https://www.gstatic.com/generate_204'; DNS_TARGET=('8.8.8.8',53); STUN_TARGET=('stun.l.google.com',19302); STUN_MAGIC=b'\x21\x12\xa4\x42'
_stun={}
def _read(sock,n):
    buf=b''
    while len(buf)<n:
        try:chunk=sock.recv(n-len(buf))
        except OSError:break
        if not chunk:break
        buf+=chunk
    return buf
def socks_udp(port,target,payload,timeout=3.0):
    """Send one datagram through a local SOCKS5 relay and return the reply body (or None)."""
    host,dport=target
    try:tcp=socket.create_connection(('127.0.0.1',port),timeout=timeout)
    except OSError:return None
    try:
        tcp.settimeout(timeout)
        tcp.sendall(b'\x05\x01\x00')
        if _read(tcp,2)!=b'\x05\x00':return None
        # UDP ASSOCIATE with an all-zero address: the relay answers with where to send.
        tcp.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
        head=_read(tcp,4)
        if len(head)<4 or head[3] not in (1,3,4):return None
        atyp=head[3]
        if atyp==1:relay=_read(tcp,4)
        elif atyp==4:relay=_read(tcp,16)
        else:relay=_read(tcp,_read(tcp,1)[0] or 0)
        tail=_read(tcp,2)
        if len(tail)<2:return None
        addr=(socket.inet_ntoa(relay),int.from_bytes(tail,'big')) if atyp==1 else ('127.0.0.1',int.from_bytes(tail,'big'))
        u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try:
            u.settimeout(timeout)
            u.sendto(b'\x00\x00\x00\x01'+socket.inet_aton(host)+int(dport).to_bytes(2,'big')+payload,addr)
            deadline=time.monotonic()+timeout
            while True:
                left=deadline-time.monotonic()
                if left<=0:return None
                u.settimeout(left)
                try:data,_=u.recvfrom(4096)
                except OSError:return None
                if len(data)<5:continue
                at=data[3]
                if at==1:off=8
                elif at==4:off=20
                else:off=5+data[4]
                body=data[off+2:]
                if body:return body
        finally:u.close()
    finally:tcp.close()
def _dns_query(qid):
    q=b''.join(bytes([len(p)])+p.encode() for p in 'example.com'.split('.'))+b'\x00'
    return qid.to_bytes(2,'big')+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'+q+b'\x00\x01\x00\x01'
def _stun_ip():
    if 'ip' not in _stun:
        try:_stun['ip']=socket.getaddrinfo(STUN_TARGET[0],STUN_TARGET[1],type=socket.SOCK_DGRAM)[0][4][0]
        except (OSError,IndexError):_stun['ip']=None
    return _stun['ip']
def udp_works(port,timeout=1.8):
    """Two independent UDP targets: a blocked port 53 alone must not condemn a node."""
    qid=os.urandom(2)
    body=socks_udp(port,DNS_TARGET,_dns_query(int.from_bytes(qid,'big')),timeout)
    if body and len(body)>=12 and body[:2]==qid:return True
    ip=_stun_ip()
    if ip:
        body=socks_udp(port,(ip,STUN_TARGET[1]),b'\x00\x01\x00\x00'+STUN_MAGIC+os.urandom(12),timeout)
        if body and len(body)>=20 and body[4:8]==STUN_MAGIC:return True
    return False
def _free_port():
    with socket.socket() as s2:s2.bind(('127.0.0.1',0));return s2.getsockname()[1]
def _api(base,secret,path,method='GET',data=None,timeout=8):
    req=Request(base+path,method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'},data=None if data is None else json.dumps(data).encode())
    with build_opener(ProxyHandler({})).open(req,timeout=timeout) as r:
        b=r.read(2000000);return json.loads(b) if b else {}
def _wait_api(base,secret,limit=20):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        try:_api(base,secret,'/version',timeout=1);return True
        except Exception:time.sleep(0.3)
    return False
def egress_ok():
    """Whether the box can actually reach the internet right now.

    A default route alone is not enough: after a cold boot the wired link may still be up while
    its WAN is dead, and the Wi-Fi uplink is deliberately `autoconnect=no`.
    """
    try:
        r=subprocess.run(['/usr/sbin/ip','route','show','default'],capture_output=True,text=True,timeout=5)
        if not r.stdout.strip():return False
    except (OSError,subprocess.SubprocessError):return False
    for host in ('223.5.5.5','1.1.1.1'):
        try:
            with socket.create_connection((host,80),timeout=4):return True
        except OSError:continue
    return False
def wait_egress(limit=420,step=10):
    """Wait for a real uplink, because measuring without one marks every node dead."""
    end=time.monotonic()+limit
    while True:
        if egress_ok():return True
        if time.monotonic()>=end:return False
        time.sleep(step)
def probe(proxies,workers=6,udp_cap=45,budget=420):
    """Measure every node, then verify UDP on the plausible ones. Returns ({name:{tcp,udp}},secs)."""
    names=[str(p['name']) for p in proxies]
    socks,ctl,secret=_free_port(),_free_port(),'probe-'+os.urandom(6).hex()
    while ctl==socks:ctl=_free_port()
    tmp=Path(tempfile.mkdtemp(prefix='cm4-probe-'))
    conf={'socks-port':socks,'allow-lan':False,'ipv6':False,'log-level':'warning',
          'external-controller':'127.0.0.1:%d'%ctl,'secret':secret,'dns':{'enable':False,'ipv6':False},
          'proxies':proxies,'proxy-groups':[{'name':'probe','type':'select','proxies':names}],'rules':['MATCH,probe']}
    res={n:{'tcp':0,'udp':False} for n in names}; start=time.monotonic(); proc=None
    try:
        (tmp/'config.yaml').write_text(dump(conf));os.chmod(tmp/'config.yaml',0o600)
        base='http://127.0.0.1:%d'%ctl
        proc=subprocess.Popen(['/opt/cm4-panel/mihomo','-d',str(tmp),'-f',str(tmp/'config.yaml')],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL)
        if not _wait_api(base,secret):raise Notice('测速内核未能启动，请稍后重试。')
        # /version answers before the proxies are registered; measuring too early reads as "dead".
        end=time.monotonic()+10
        while time.monotonic()<end:
            try:
                if _api(base,secret,'/proxies/probe',timeout=2).get('all'):break
            except Exception:time.sleep(0.3)
        def delay(n):
            try:return int(_api(base,secret,'/proxies/'+quote(n,safe='')+'/delay?'+urlencode({'url':DELAY_URL,'timeout':5000}),timeout=8).get('delay',0)) or 0
            except Exception:return 0
        def measure(ns):
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                for n,ms in zip(ns,pool.map(delay,ns)):res[n]['tcp']=ms
        measure(names)
        # One time-out is not proof of a dead node; a single retry separates slow from dead.
        miss=[n for n in names if not res[n]['tcp']]
        if miss:measure(miss[:40])
        # UDP must go through the selected node, so this half is serial by construction.
        ok=[n for n in names if res[n]['tcp']]
        ok.sort(key=lambda n:(not bool(SG.search(n)),res[n]['tcp'],n))
        for n in ok[:udp_cap]:
            if time.monotonic()-start>budget:break
            try:
                _api(base,secret,'/proxies/probe','PUT',{'name':n},timeout=5);res[n]['udp']=udp_works(socks)
            except Exception:res[n]['udp']=False
        # Six at a time on one small CPU inflates latency, so the finalists are re-measured alone.
        finalists=[n for n in ok if res[n]['udp']][:6] or ok[:3]
        for n in finalists:
            if time.monotonic()-start>budget:break
            # Three samples, median: one handshake on a busy uplink swings by hundreds of ms.
            seen=[v for v in (delay(n) for _ in range(3)) if v]
            if seen:res[n]['tcp']=sorted(seen)[len(seen)//2]
        return res,time.monotonic()-start
    finally:
        if proc:
            proc.terminate()
            try:proc.wait(8)
            except subprocess.TimeoutExpired:proc.kill()
        shutil.rmtree(tmp,ignore_errors=True)
def sub_of(st,name):
    for sub in st.get('subs',[]):
        if any(str(n.get('name'))==name for n in sub.get('nodes',[])):return str(sub.get('name') or '')
    return None
def best_of(res):
    """UDP-capable nodes win outright (Quest needs it); otherwise fall back to TCP-only."""
    tcp=[n for n in res if res[n]['tcp']]
    pool=[n for n in tcp if res[n]['udp']] or tcp
    if not pool:return None
    # "Singapore first" is the requested preference, so it outranks raw latency.
    return sorted(pool,key=lambda n:(not bool(SG.search(n)),res[n]['tcp'],n))[0]
def autoselect():
    # Cold boot: eth0 is up but its WAN may be dead, and wlan0 is manual-only, so there is no
    # route at all. Measuring in that window records all 86 nodes as dead and the panel then
    # shows "TCP 不通" for every one of them until the next successful run. Wait instead.
    if not wait_egress():
        trace('autoselect_skipped','no-egress')
        raise Notice('当前没有可用出口（无线未连接或上联网线未接），已跳过本次实测，线路保持不变。')
    st=load();proxies=[];seen=set()
    for sub in st['subs']:
        for n in sub.get('nodes',[]):
            name=str(n.get('name') or '')
            if not name or info_node(name) or name in seen:continue
            seen.add(name);proxies.append(n)
    if not proxies:raise Notice('还没有订阅，无法实测节点。')
    res,secs=probe(proxies[:200])
    tcpok=[n for n in res if res[n]['tcp']];udpok=[n for n in tcpok if res[n]['udp']]
    best=best_of(res)
    if not best:
        # Never persist an all-dead result: the panel renders "TCP 不通" from this file and
        # would keep doing so long after the network recovered.
        trace('autoselect_none','',nodes=len(res))
        raise Notice(f'已实测 {len(res)} 个节点，但没有一个可用；已保留当前线路与上一次的结论。')
    rec={'ts':int(time.time()),'at':time.strftime('%Y-%m-%d %H:%M'),'elapsed':int(secs),'tested':len(res),
         'tcpok':len(tcpok),'udpok':len(udpok),'best':best,'group':sub_of(st,best),
         'ms':res[best]['tcp'],'udp':bool(res[best]['udp']),'nodes':res}
    atomic(AUTO,json.dumps(rec,ensure_ascii=False),0o644)
    trace('autoselect',nodes=len(res),ms=rec['ms'] or 0)
    if not best:raise Notice(f'已实测 {len(res)} 个节点，但没有一个可用；已保留当前线路。')
    return (f'已实测 {len(res)} 个节点（{int(secs)} 秒）：TCP 可用 {len(tcpok)}、UDP 可用 {len(udpok)}；'
            f'选中「{best}」（{rec["ms"]} ms · {"TCP+UDP" if rec["udp"] else "仅 TCP"}）。')
if __name__=='__main__':
    os.umask(0o077)
    try:
        mode=sys.argv[1]
        if mode=='boot':boot()
        elif mode=='import':print(stage(sys.stdin.readline(4100).strip(),sys.stdin.readline(200).strip()))
        elif mode=='refresh':print(refresh())
        elif mode=='rollback':rollback()
        elif mode=='mode':print(set_mode(sys.argv[2]))
        elif mode=='tun':print(set_tun(sys.argv[2] not in ('off','0','false','no')))
        elif mode=='organize':print(do_organize())
        elif mode=='autoselect':print(autoselect())
        elif mode=='drop':print(drop(sys.argv[2]))
    except Exception as e:
        msg=str(e) if isinstance(e,Notice) else ('N03：连接或下载订阅超时。' if isinstance(e,TimeoutError) else '未能完成：请检查订阅格式和设备网络。');trace('unexpected_'+type(e).__name__);print(msg);sys.exit(1)
