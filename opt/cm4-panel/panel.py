#!/usr/bin/python3
import collections, concurrent.futures, json, os, re, socket, subprocess, threading, time
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, build_opener, ProxyHandler
import miwifi
import gi
gi.require_version('Gtk','3.0'); gi.require_version('WebKit2','4.1'); gi.require_version('Vte','2.91')
from gi.repository import Gtk, Gdk, GLib, WebKit2, Vte
BASE=Path(__file__).resolve().parent
URI=(BASE/'index.html').as_uri()
KEY=Path('/etc/cm4-panel/controller-token')
PUBLIC=Path('/var/lib/cm4-core/subs-public.json')
AUTO=Path('/var/lib/cm4-core/auto-select.json')
APPLIED=Path(os.path.expanduser('~/.config/cm4-panel/auto-applied'))
SCREEN=Path(os.path.expanduser('~/.config/cm4-panel/screen.json'))
SCREEN_IDLE=300
DLY=Path(os.path.expanduser('~/.config/cm4-panel/delay-cache.json'))
FAST_WORKERS=6
JOB=[None]
opener=build_opener(ProxyHandler({}))
def api(path,method='GET',data=None,timeout=2):
    token=KEY.read_text().strip(); req=Request('http://127.0.0.1:19090'+path,method=method,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},data=None if data is None else json.dumps(data).encode());
    with opener.open(req,timeout=timeout) as r:
        b=r.read(2000000);return json.loads(b) if b else {}
def cmd(args):return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=8).stdout.strip()
def val(p):return Path(p).read_text().strip()
def background(fn):threading.Thread(target=fn,daemon=True).start()
def safejs(fn,arg):
    def post():
        if web.get_uri()==URI:web.evaluate_javascript('window.'+fn+' && window.'+fn+'('+json.dumps(arg,ensure_ascii=True)+')',-1,None,None,None,None,None)
        return False
    GLib.idle_add(post)
state={'iface':'eth0','nodes':[],'groups':{},'subs':[],'mode':'rule','tun':False,'tunup':False,'tunexit':None,'points':[],'devices':[],'devnote':None,'auto':None,'netmode':None,'netmode_note':None,'uplink_dev':None,'lan_ip':None,'lan_gw':None,'router_host':None,'wired':None,'wifi':None,'wifi_hw':None,'wifi_saved':False,'wifi_saved_ssid':None,'wifi_radio':None,'cpu':None,'mem':None,'mempct':None,'job':None,'screen':False}; ready=False; busy=threading.Lock(); router_url=None; mode_cache=None; mode_ts=0.0
TUN_DEV='cm4tun'; tun_fail=0
INFO=('剩余流量','已用流量','套餐到期','到期时间','过期时间','有效期至','距离下次','下次重置','流量重置','重置时间','过滤掉','已过滤','官网','网址','群组','频道','电报','telegram','邀请','注册','购买','续费','请勿','勿删','公告','客服','更新订阅','当前时间','节点数量','使用说明','点击查看')
def read_public():
    """Per-subscription account text; written 0644 by the import service, no URLs in it."""
    try:return json.loads(PUBLIC.read_text())
    except Exception:return {'mode':'rule','subs':[]}
def read_auto():
    """Last measured quality per node, so the panel can say UDP verified instead of "declared"."""
    try:
        d=json.loads(AUTO.read_text())
        return d if isinstance(d.get('nodes'),dict) and d.get('ts') else None
    except Exception:return None
def read_delay():
    """Last manual delay sweep ({name: [ms, ts]}); read_core() overlays it on the core's history."""
    try:
        d=json.loads(DLY.read_text());return d if isinstance(d,dict) else {}
    except Exception:return {}
def save_delay(ms):
    if not ms:return
    ts=int(time.time());d=read_delay();cut=ts-14*86400
    for n,v in ms.items():d[str(n)]=[int(v or 0),ts]
    d={k:v for k,v in d.items() if isinstance(v,list) and len(v)==2 and isinstance(v[1],(int,float)) and v[1]>=cut}
    try:DLY.parent.mkdir(parents=True,exist_ok=True);DLY.write_text(json.dumps(d,ensure_ascii=False))
    except Exception as e:print('delay cache:',type(e).__name__,flush=True)
def read_screen():
    """Whether the DSI panel blanks itself after five idle minutes."""
    try:return bool(json.loads(SCREEN.read_text()).get('auto'))
    except Exception:return False
def screen_apply():
    """Hand idle timing to the panel's own X server: no daemon, no root, any input wakes it.
    Off-only on purpose: standby/suspend keep the backlight lit on this DSI panel, 0 disables them."""
    env=dict(os.environ,DISPLAY=os.environ.get('DISPLAY') or ':0')
    args=['s','off','+dpms','dpms','0','0',str(SCREEN_IDLE)] if read_screen() else ['dpms','force','on','-dpms']
    try:subprocess.run(['xset']+args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
    except Exception as e:print('screen:',type(e).__name__,flush=True)
def screen_set(auto):
    SCREEN.parent.mkdir(parents=True,exist_ok=True)
    SCREEN.write_text(json.dumps({'auto':bool(auto)}))
    screen_apply();state['screen']=read_screen()
def read_core():
    try:
        v=api('/version');proxies=api('/proxies').get('proxies',{});nodes=[];groups={};pub=read_public()
        for n,x in proxies.items():
            typ=str(x.get('type','')).lower()
            # GLOBAL is mihomo's built-in catch-all; exposing it on a touch panel invites mis-clicks.
            if typ=='selector' and n!='GLOBAL':groups[n]={'now':x.get('now'),'all':[a for a in x.get('all',[]) if not any(t in a.lower() for t in INFO)]}
            if any(t in n.lower() for t in INFO) or 'all' in x or typ in ('direct','reject','rejectdrop','pass','passrule','compatible','dns','selector','urltest','fallback','loadbalance','relay') or n in ('GLOBAL','COMPATIBLE'):continue
            hist=x.get('history') or []; nodes.append({'name':n,'udp':x.get('udp') is True,'ms':hist[-1].get('delay') if hist else None})
        auto=read_auto();vmap=(auto or {}).get('nodes') or {}
        for nd in nodes:
            got=vmap.get(nd['name'])
            if isinstance(got,dict):nd['tv']=int(got.get('tcp') or 0);nd['uv']=bool(got.get('udp'))
        dm=read_delay()
        for nd in nodes:
            got=dm.get(nd['name'])
            if isinstance(got,list) and len(got)==2 and got[0] is not None:nd['ms']=int(got[0]);nd['mts']=int(got[1])
        nodes.sort(key=lambda n:(not bool(re.search(r'新加坡|狮城|singapore|🇸🇬|\bsg\d*\b',n['name'],re.I)),n['ms'] or 999999,n['name']))
        # Master group first, then one group per subscription in the order the import service lists them.
        order={s.get('name'):i for i,s in enumerate(pub.get('subs',[]))}
        groups=dict(sorted(groups.items(),key=lambda kv:(kv[0]!='手机订阅',order.get(kv[0],999),kv[0])))
        state.update(core=v['version'],groups=groups,nodes=nodes,subs=pub.get('subs',[]),mode=pub.get('mode','rule'))
        state['auto']={k:x for k,x in auto.items() if k!='nodes'} if auto else None
        state['tun']=bool(pub.get('tun'));state['tunup']=tun_up()
        rule=api('/providers/rules').get('providers',{}).get('ad-domain',{});count=rule.get('ruleCount',0);state['ad']=f'{count} 条' if count else '等待规则';state['updated']=(rule.get('updatedAt') or '')[:19].replace('T',' ') or None
    except Exception:state.update(core='未连接',groups={},nodes=[],ad='未接入',updated=None)
def read_netmode(force=False):
    """0 普通路由 / 1 无线中继 / 2 有线中继. The router has no API for this, only a hidden
    field on its WAN page, so the answer is cached for two minutes instead of every refresh."""
    global router_url,mode_cache,mode_ts
    if not force and mode_cache is not None and time.monotonic()-mode_ts<120:
        state['netmode']=mode_cache;return mode_cache
    digest=miwifi.load_digest()
    if not digest:
        state['netmode']=None;state['netmode_note']='未登录小米后台：在「主路由」打开一次后台后显示';return None
    try:
        if force:router_url=None
        if not router_url:router_url=miwifi.login(digest)
        m,_=miwifi.mode(router_url);mode_cache=m;mode_ts=time.monotonic();state['netmode']=m;state['netmode_note']=None;return m
    except Exception as e:
        if force:router_url=None
        state['netmode']=None;state['netmode_note']=str(e) if isinstance(e,miwifi.RouterError) else '读取工作模式失败（'+type(e).__name__+'）';return None
def read_devices():
    """Online clients with names, straight from the router's own client list.

    The CM4 is not the gateway, so it has no ARP view of the LAN and no source of
    device names; a sweep from here would only produce bare addresses. A stok captured
    from the admin page works just as well as one obtained from the stored digest.
    """
    global router_url
    try:
        digest=miwifi.load_digest()
        if not router_url:
            if not digest:
                state['devices']=[];state['devnote']='未登录小米后台：在「主路由」打开一次后台后自动显示';return
            router_url=miwifi.login(digest)
        try:items=miwifi.devices(router_url)
        except miwifi.RouterError:
            # A stok goes stale on its own schedule; one fresh login covers it.
            if not digest:raise
            router_url=miwifi.login(digest);items=miwifi.devices(router_url)
        # The router names a client from its own DHCP lease; this box uses a static address,
        # so its cached name can be a hostname from before the rename. Show the live one.
        me=state.get('lan_ip');host=socket.gethostname()
        if me:
            for d in items:
                if d.get('ip')==me:d['name']=host
        state['devices']=items;state['devnote']=None;read_netmode()
    except Exception as e:
        router_url=None
        state['devices']=[]
        state['devnote']=str(e) if isinstance(e,miwifi.RouterError) else '读取设备列表失败（'+type(e).__name__+'）'
def tun_up():
    return bool(cmd(['ip','link','show',TUN_DEV]))
def tun_probe(wait=110):
    """Traffic has to actually cross the tunnel before the panel claims it works.

    The core needs 20–25 s after a restart before it relays anything (it parses the 200k-entry
    rule set first, with or without TUN), so this waits and retries instead of concluding
    "broken" from one early failure. An unbound request is exactly what a normal application
    sends once the tunnel is up.
    """
    t0=time.monotonic();last='等待内核就绪'
    while time.monotonic()-t0<wait:
        if not tun_up():last='cm4tun 未创建';time.sleep(3);continue
        try:
            r=subprocess.run(['curl','--noproxy','*','-s','--max-time','8','https://www.cloudflare.com/cdn-cgi/trace'],capture_output=True,text=True,timeout=14)
            f=dict(line.split('=',1) for line in (r.stdout or '').splitlines() if '=' in line)
            if r.returncode==0 and f.get('ip'):
                return True,f"{f['ip']} · {f.get('loc') or '??'}"+(' · UDP 通' if udp_via_tun() else ' · UDP 无响应')
            last='代理未响应'
        except Exception:last='探测超时'
        time.sleep(3)
    return False,last
def udp_via_tun():
    """One NTP datagram: proves the tunnel relays UDP, which the Quest depends on."""
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4)
        try:
            s.sendto(b'\x1b'+47*b'\x00',('162.159.200.1',123))
            return len(s.recvfrom(512)[0])>=48
        finally:s.close()
    except Exception:return False
def tun_alive():
    try:
        r=subprocess.run(['curl','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}','--max-time','8','https://www.gstatic.com/generate_204'],capture_output=True,text=True,timeout=14)
        return r.stdout.strip() in ('204','200')
    except Exception:return False
def tun_watch():
    """A tunnel that stays up while the node is gone means no internet at all.

    Three misses in a row (about nine minutes apart) are treated as a dead route, so the box
    falls back to direct instead of pretending to be online. The panel states why.
    """
    global tun_fail
    if not state.get('tun'):tun_fail=0;return
    if tun_alive():tun_fail=0;return
    tun_fail+=1
    if tun_fail<3:return
    if not busy.acquire(False):return
    try:
        core_cmd(['tun','off'],timeout=180)
        tun_fail=0;state['tunexit']=None
        print('tun_watch reverted',flush=True)
        read_core();safejs('panelUpdate',dict(state))
        safejs('panelResult','TUN 连续三次探测不到出口，已自动关闭并恢复直连')
    except Exception as e:print('tun_watch revert failed',type(e).__name__,flush=True)
    finally:busy.release()
def get_uplink():
    """Report the real default route, whichever link owns it.

    Once the CM4 takes its uplink from Wi-Fi, eth0 has no default route at all; probing "eth0's
    gateway" would then report a false failure. Everything here follows the kernel's choice, so
    the page stays truthful whether the house is wired to the router or the router is only an AP.
    """
    try:routes=json.loads(cmd(['ip','-j','-4','route','show','default']) or '[]')
    except ValueError:routes=[]
    dev=routes[0].get('dev') if routes else None
    state['gateway']=routes[0].get('gateway') if routes else None
    state['uplink_dev']=dev
    ip=None
    if dev:
        try:addrs=json.loads(cmd(['ip','-j','-4','addr','show','dev',dev]) or '[]')
        except ValueError:addrs=[]
        ip=next((a['local'] for x in addrs for a in x.get('addr_info',[]) if a.get('family')=='inet'),None)
    if ip:state['ip']=ip
    # The router and every wired peer only ever see eth0, so report that link separately from
    # whichever interface currently owns the default route.
    try:eaddrs=json.loads(cmd(['ip','-j','-4','addr','show','dev','eth0']) or '[]')
    except ValueError:eaddrs=[]
    state['lan_ip']=next((a['local'] for x in eaddrs for a in x.get('addr_info',[]) if a.get('family')=='inet'),None)
    try:eroutes=json.loads(cmd(['ip','-j','-4','route','show','dev','eth0']) or '[]')
    except ValueError:eroutes=[]
    state['lan_gw']=next((r['gateway'] for r in eroutes if r.get('gateway')),None)
    # eth0 has no default route by design, so show the router's own LAN address instead.
    state['router_host']=miwifi.HOST.split('//')[-1].rstrip('/')
    # The route-policy timer owns this verdict; reading it keeps the panel cheap and honest.
    try:state['wired']=(Path('/run/cm4-wired').read_text().split() or [''])[0] or None
    except OSError:state['wired']=None
    # Probe by bare IP: every name now resolves to a fake IP that only the tunnel can route,
    # so a domain probe bound to the physical uplink would always fail and misreport the link.
    code=cmd(['curl','--noproxy','*','-4','--interface',dev,'-s','-o','/dev/null','-w','%{http_code}','--max-time','4','http://223.5.5.5/']) if dev and ip else '000'
    state['uplink']='可访问' if code!='000' else '未通过'
    # Wi-Fi uplink snapshot. NetworkManager is the only writer, so read it rather than guess.
    wifi=None
    try:
        for line in cmd(['nmcli','-t','-f','NAME,TYPE,DEVICE','con','show','--active']).splitlines():
            p=line.split(':')
            if len(p)>=3 and p[-2]=='802-11-wireless' and p[-1]=='wlan0':
                name=':'.join(p[:-2])
                raw=cmd(['nmcli','-t','-f','802-11-wireless.ssid','con','show',name])
                ssid=raw.split(':',1)[1].strip() if ':' in raw else raw.strip()
                try:waddrs=json.loads(cmd(['ip','-j','-4','addr','show','dev','wlan0']) or '[]')
                except ValueError:waddrs=[]
                wip=next((a['local'] for x in waddrs for a in x.get('addr_info',[]) if a.get('family')=='inet'),None)
                wifi={'conn':name,'ssid':ssid or name,'ip':wip,'default':dev=='wlan0'}
                break
    except Exception:pass
    state['wifi']=wifi
    state['wifi_hw']=val('/sys/class/net/wlan0/operstate') if Path('/sys/class/net/wlan0').exists() else 'absent'
    state['wifi_radio']=cmd(['nmcli','radio','wifi']) or None
    state['wifi_saved']='cm4-uplink' in cmd(['nmcli','-t','-f','NAME','con','show']).splitlines()
    # The saved keyfile is root-owned, so the SSID comes from the helper rather than nmcli.
    state['wifi_saved_ssid']=None
    if state['wifi_saved']:
        try:state['wifi_saved_ssid']=cmd(['sudo','-n','/usr/local/sbin/cm4-uplink','ssid']) or None
        except Exception:pass
_CPUPREV=None
def cpu_use():
    """Busy share since the previous call (None on the first tick)."""
    global _CPUPREV
    try:
        v=[int(x) for x in Path('/proc/stat').read_text().splitlines()[0].split()[1:]]
        idle=v[3]+(v[4] if len(v)>4 else 0);total=sum(v);prev=_CPUPREV;_CPUPREV=(total,idle)
        if not prev or total<=prev[0]:return None
        dt=total-prev[0];di=idle-prev[1]
        return max(0,min(100,round(100*(dt-di)/dt)))
    except Exception:return None
def mem_use():
    """(used, total) in kB, from MemAvailable so page cache is not counted as pressure."""
    try:
        d={l.split(':',1)[0]:int(l.split()[1]) for l in Path('/proc/meminfo').read_text().splitlines() if ':' in l}
        total=d['MemTotal'];free=d.get('MemAvailable',d.get('MemFree',0)+d.get('Buffers',0)+d.get('Cached',0))
        return total-free,total
    except Exception:return None
def sample():
    prev=None;hist=collections.deque(maxlen=31);i=0;last=0
    while True:
        try:
            now=time.monotonic();root='/sys/class/net/eth0/';a,b=[int(val(root+'statistics/'+x+'_bytes')) for x in ('rx','tx')];state['link']=val(root+'operstate')=='up';state['temp']=f"{int(val('/sys/class/thermal/thermal_zone0/temp'))/1000:.1f}";u=int(float(val('/proc/uptime').split()[0]));state['uptime']=f'{u//3600} 时 {(u//60)%60} 分';
            c=cpu_use()
            if c is not None:state['cpu']=c
            m=mem_use()
            if m:state['mem']=f'{m[0]/1048576:.1f} / {m[1]/1048576:.1f} GB';state['mempct']=round(100*m[0]/m[1])
            if prev:
                dt=now-last;state['rx'],state['tx']=max(0,int((a-prev[0])/dt)),max(0,int((b-prev[1])/dt));hist.append([state['rx'],state['tx']]);state['points']=list(hist)
            prev=(a,b);last=now
            if i%5==0:read_core()
            # Uplink state and the router's client list both change slowly; 30 s is plenty.
            if i%15==0:background(get_uplink);background(read_devices)
            if i%10==3:background(check_auto)
            if i%90==45:background(tun_watch)
            if ready:safejs('panelUpdate',dict(state))
            i+=1
        except Exception as e:print('sample:',type(e).__name__,flush=True)
        time.sleep(2)
def core_cmd(args,timeout=120):
    """Run the import service as cm4core, then make the core pick the new file up."""
    r=subprocess.run(['sudo','-n','-u','cm4core','--','/usr/bin/python3','-I','/opt/cm4-panel/subscription.py']+args,capture_output=True,text=True,timeout=timeout)
    msg=((r.stdout or '')+(r.stderr or '')).strip()[:160]
    if r.returncode:raise RuntimeError(msg or 'subscription.py failed')
    if not reload_core():
        # Never leave the panel claiming success while the core runs the previous file.
        subprocess.run(['sudo','-n','-u','cm4core','--','/usr/bin/python3','-I','/opt/cm4-panel/subscription.py','rollback'],check=False,capture_output=True,timeout=60)
        if not reload_core():raise RuntimeError('内核未加载新配置，回滚也未确认')
        raise RuntimeError('新配置未被内核接受，已恢复上一次配置')
    return msg
def uplink_cmd(on):
    """Bring the CM4's own Wi-Fi up or down.

    Bringing it up is only safe once the wired gateway is no longer the default route; until
    then the Wi-Fi connection is just a second link and the house keeps using eth0. The helper
    is the only root path: peng cannot reconfigure networking directly.
    """
    action='up' if on else 'down'
    r=subprocess.run(['sudo','-n','/usr/local/sbin/cm4-uplink',action],capture_output=True,text=True,timeout=90)
    msg=((r.stdout or '')+(r.stderr or '')).strip()[:160]
    if r.returncode:raise RuntimeError(msg or ('无线%s失败'%('连接' if on else '断开')))
    background(get_uplink)
    if not on:return '无线接入已断开，默认出口交回有线'
    dev=state.get('uplink_dev');ssid=(state.get('wifi') or {}).get('ssid')
    return '无线接入已连接'+(('：'+ssid) if ssid else '')+('（当前默认出口）' if dev=='wlan0' else '')
def reload_core():
    subprocess.run(['sudo','-n','systemctl','restart','cm4-core'],check=False,timeout=60)
    for _ in range(45):
        time.sleep(1)
        try:
            if api('/proxies/'+quote('手机订阅',safe=''),timeout=3).get('all'):return True
        except Exception:pass
    return False
def auto_cmd(timeout=900):
    """The probe runs its own core on spare ports, so the live one is never restarted for it."""
    r=subprocess.run(['sudo','-n','-u','cm4core','--','/usr/bin/python3','-I','/opt/cm4-panel/subscription.py','autoselect'],capture_output=True,text=True,timeout=timeout)
    msg=((r.stdout or '')+(r.stderr or '')).strip()[:200]
    if r.returncode:raise RuntimeError(msg or 'autoselect failed')
    return msg
def applied_ts():
    try:return int(APPLIED.read_text().strip() or 0)
    except Exception:return 0
def mark_applied(ts):
    try:APPLIED.parent.mkdir(parents=True,exist_ok=True);APPLIED.write_text(str(int(ts)))
    except Exception:pass
def apply_auto(rec):
    """Two levels: the rules point at the master group, and the master points at a subscription."""
    g=str((rec or {}).get('group') or '');n=str((rec or {}).get('best') or '')
    gs=state.get('groups') or {}
    if not g or not n or n not in (gs.get(g) or {}).get('all',[]):return False
    try:
        if '手机订阅' in gs and gs['手机订阅'].get('now')!=g:api('/proxies/'+quote('手机订阅',safe=''),'PUT',{'name':g},timeout=6)
        api('/proxies/'+quote(g,safe=''),'PUT',{'name':n},timeout=6)
    except Exception:return False
    mark_applied(rec.get('ts') or 0);return True
def check_auto():
    """The 04:00 timer only records its verdict; applying it is the panel's job."""
    rec=state.get('auto') or {}
    if int(rec.get('ts') or 0)<=applied_ts():return
    if not busy.acquire(False):return
    try:
        if apply_auto(rec):
            print('auto_applied',rec.get('best'),flush=True)
            read_core();safejs('panelUpdate',dict(state))
    finally:busy.release()
def start_check():
    """A TUN flag that survived a reboot must not strand the box if the tunnel never came up."""
    time.sleep(10)
    if not state.get('tun'):return
    ok,info=tun_probe(70)
    if ok:
        state['tunexit']=info;print('tun_ok_at_boot',info,flush=True)
    else:
        print('tun_bad_at_boot',info,flush=True)
        try:
            core_cmd(['tun','off'],timeout=180);state['tunexit']=None
        except Exception as e:print('tun_boot_revert failed',type(e).__name__,flush=True)
    read_core();safejs('panelUpdate',dict(state))
def task(k,d):
    if not busy.acquire(False):safejs('panelResult','已有任务正在进行');return
    try:
        if k=='select':
            n=d.get('node');g=d.get('group');gs=state.get('groups',{});assert g in gs and n in gs[g]['all']
            # The rules point at the master group, so a node from another subscription needs both switches.
            if '手机订阅' in gs and gs['手机订阅'].get('now')!=g:api('/proxies/'+quote('手机订阅',safe=''),'PUT',{'name':g})
            api('/proxies/'+quote(g,safe=''),'PUT',{'name':n});text='已切换线路：'+n
        elif k=='rules':api('/providers/rules/ad-domain','PUT',timeout=30);text='规则更新请求已完成'
        elif k=='mode':
            m=d.get('mode');assert m in ('rule','global');text=core_cmd(['mode',m])
        elif k=='organize':text=core_cmd(['organize'])
        elif k=='drop':text=core_cmd(['drop',str(d.get('group') or '')])
        elif k=='autoselect':
            safejs('panelResult','正在实测节点质量（TCP 延时 + UDP 转发），约 1–2 分钟；期间不影响当前线路')
            text=auto_cmd()
        elif k=='unrelay':
            safejs('panelResult','正在把小米路由切回普通路由模式（约 1–2 分钟）…')
            text=relay_back()
        elif k=='uplink':
            on=bool(d.get('on'))
            safejs('panelResult','正在%s无线接入…'%('连接' if on else '断开'))
            text=uplink_cmd(on)
        elif k=='tun':
            on=bool(d.get('on'))
            safejs('panelResult','正在%s TUN 透明代理…'%('启用' if on else '关闭'))
            text=core_cmd(['tun','on' if on else 'off'],timeout=180)
            if on:
                safejs('panelResult','TUN 已启用，正在等内核接管并试连代理（约 30 秒）…')
                ok,info=tun_probe()
                if not ok:
                    # A tunnel that cannot carry traffic must not stay in the route table.
                    core_cmd(['tun','off'],timeout=180)
                    state['tunexit']=None
                    raise RuntimeError('TUN 已启用但代理未连通（%s），已自动关闭并恢复原线路'%info)
                state['tunexit']=info;text+='；代理连通，出口 '+info
            else:state['tunexit']=None
        else:
            # Every node in the current filter. Testing only the first 24 made the rest look dead
            # and hid whichever subscription happened to sort last; RAM is no longer the constraint.
            ns=[n['name'] for n in state['nodes'] if d.get('filter')!='Quest' or n['udp']]
            if not ns:raise ValueError('empty')
            def test(n):
                # 3.5 s was too tight for this provider under 4-way concurrency; failures looked like "untested".
                try:return int(api('/proxies/'+quote(n,safe='')+'/delay?'+urlencode({'url':'https://www.gstatic.com/generate_204','timeout':5000} ),timeout=7).get('delay',0)) or 0
                except Exception:return 0
            workers=FAST_WORKERS if k=='fast' else 1
            stop=threading.Event();JOB[0]=stop
            job={'kind':k,'done':0,'total':len(ns),'ok':0,'started':int(time.time())}
            state['job']=dict(job)
            safejs('panelResult','正在检测 %d 个节点的延时，不切换业务线路；可点「停止测试」中断'%len(ns))
            ms={};t0=time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs={pool.submit(test,n):n for n in ns}
                for fut in concurrent.futures.as_completed(futs):
                    n=futs[fut]
                    try:v=fut.result()
                    except Exception:v=0
                    ms[n]=v;job['done']+=1
                    if v:job['ok']+=1
                    if stop.is_set():
                        for f2 in futs:f2.cancel()
                        break
                    if job['done']%workers==0 or job['done']==len(ns):
                        state['job']=dict(job);safejs('panelUpdate',dict(state))
            took=time.monotonic()-t0;stopped=job['done']<len(ns)
            passed=sum(1 for v in ms.values() if v)
            if stopped:text=f'已停止测试：测完 {job["done"]}/{len(ns)} 个节点，其中 {passed} 个有响应'
            else:
                best=min(((v,n) for n,v in ms.items() if v),default=None)
                # Flag emoji render as tofu boxes on the panel font; the list strips them too.
                bname=re.sub(r'[^\u0000-\uFFFF]','',best[1]).strip() if best else ''
                text=f'延时检测完成：{passed}/{len(ns)} 个节点有响应（{took:.0f} 秒）'+(f'，最快 {best[0]} ms · {bname}' if best else '')
            save_delay(ms);JOB[0]=None;state['job']=None
        read_core()
        if k=='autoselect':
            rec=state.get('auto') or {}
            text+=(' 已切换线路：'+str(rec.get('best'))) if apply_auto(rec) else ' 线路未切换（订阅分组尚未就绪）。'
        if k in ('fast','serial'):
            # Show what we just measured even if the core keeps its own history untouched.
            for n in state['nodes']:
                if n['name'] in ms:n['ms']=ms[n['name']]
            state['nodes'].sort(key=lambda n:(not bool(re.search(r'新加坡|狮城|singapore|🇸🇬|\bsg\d*\b',n['name'],re.I)),n['ms'] or 999999,n['name']))
        safejs('panelUpdate',dict(state));safejs('panelResult',text)
    except Exception as e:
        # Service-side text is already user-facing Chinese (e.g. "已恢复上一次配置").
        text=str(e) if isinstance(e,RuntimeError) and re.search(r'[\u4e00-\u9fff]',str(e)) else '操作未完成，请检查内核和规则连接（'+type(e).__name__+'）'
        safejs('panelResult',text)
    finally:busy.release()
page_label=None
def toolbar(label,extra=None):
    global page_label
    box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL);head=Gtk.Box(spacing=10);back=Gtk.Button(label='‹ 返回面板');back.set_size_request(120,44);back.connect('clicked',lambda *_:closepage());head.pack_start(back,False,False,0);page_label=Gtk.Label(label=label);head.pack_start(page_label,False,False,0)
    for title,cb in (extra or []):
        b=Gtk.Button(label=title);b.set_size_request(96,44);b.connect('clicked',lambda *_,f=cb:f());head.pack_end(b,False,False,0)
    box.pack_start(head,False,False,0)
    kb=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=1);kb.set_no_show_all(True);kb.set_border_width(2);kb.set_hexpand(True);shift=[False]
    def draw():
        for child in kb.get_children():kb.remove(child)
        rows=['1234567890','qwertyuiop','asdfghjkl','zxcvbnm.-'] if not shift[0] else ['!@#$%^&*()','QWERTYUIOP','ASDFGHJKL','ZXCVBNM_/']
        for chars in [list(r) for r in rows]+[['切换','空格','退格','回车','收起']]:
            row=Gtk.Box(spacing=2);row.set_homogeneous(True);row.set_hexpand(True);kb.pack_start(row,True,True,0)
            for ch in chars:
                b=Gtk.Button(label=ch);b.set_can_focus(False);b.set_size_request(-1,34);row.pack_start(b,True,True,0)
                def key(_,c=ch):
                    if c=='收起':kb.hide();return
                    if c=='切换':shift[0]=not shift[0];draw();return
                    a=['xdotool','key',{'空格':'space','退格':'BackSpace','回车':'Return'}[c]] if c in ('空格','退格','回车') else ['xdotool','type','--clearmodifiers','--',c];subprocess.run(a,check=False)
                b.connect('clicked',key)
            row.show_all()
    draw();box.pack_end(kb,False,True,0);button=Gtk.Button(label='触屏键盘');button.set_size_request(96,44);button.set_can_focus(False);button.connect('clicked',lambda *_:kb.set_visible(not kb.get_visible()));head.pack_end(button,False,False,0);return box
def closepage():
    global page_label
    p=stack.get_visible_child();stack.set_visible_child(web)
    if p!=web:stack.remove(p);p.destroy()
    page_label=None
def keypad(entry):
    """Types into the entry's buffer directly; xdotool would go to whatever X calls focused."""
    kb=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=2);kb.set_border_width(2);shift=[False]
    def ins(ch):
        p=entry.get_position();entry.insert_text(ch,p);entry.set_position(p+len(ch))
    def press(c):
        if c=='切换':shift[0]=not shift[0];draw()
        elif c=='空格':ins(' ')
        elif c=='退格':entry.delete_text(max(0,entry.get_position()-1),entry.get_position())
        elif c=='清空':entry.set_text('')
        else:ins(c)
    def draw():
        for child in kb.get_children():kb.remove(child)
        rows=['1234567890','qwertyuiop','asdfghjkl','zxcvbnm.-'] if not shift[0] else ['!@#$%^&*()','QWERTYUIOP','ASDFGHJKL','ZXCVBNM_/']
        for chars in [list(r) for r in rows]+[['切换','空格','退格','清空']]:
            row=Gtk.Box(spacing=2);row.set_homogeneous(True);kb.pack_start(row,False,False,0)
            for ch in chars:
                b=Gtk.Button(label=ch);b.set_can_focus(False);b.set_size_request(-1,32);row.pack_start(b,True,True,0);b.connect('clicked',lambda _,c=ch:press(c))
        kb.show_all()
    draw();return kb
CSS=b'#cm4ask{background-color:#16231d}#cm4ask label,#cm4ask button{color:#edf3ec}#cm4ask button{background-image:none;background-color:#22352b;border:1px solid #35483c;border-radius:8px}#cm4ask entry{background-image:none;background-color:#0c1511;color:#edf3ec;border:1px solid #4c6553;border-radius:8px;font-size:22px;padding:0 10px}#cm4ask button.suggested-action{background-image:none;background-color:#c2f783;border:1px solid #c2f783}#cm4ask button.suggested-action,#cm4ask button.suggested-action label{color:#0c1511;font-weight:600}'
def ask_password(message,on_ok,on_cancel):
    """One-time entry. The typed text stays in this widget and becomes a digest, nothing else."""
    d=Gtk.Dialog(transient_for=win,modal=True);d.set_decorated(False);d.set_name('cm4ask');d.set_position(Gtk.WindowPosition.CENTER_ALWAYS)
    # There is no window manager on vt7, so the size and the position are ours to set.
    d.set_default_size(720,420);d.move(40,24)
    area=d.get_content_area();area.set_border_width(14);area.set_spacing(8)
    head=Gtk.Label(label=message,xalign=0);head.set_line_wrap(True);area.add(head)
    row=Gtk.Box(spacing=6);entry=Gtk.Entry();entry.set_visibility(False);entry.set_input_purpose(Gtk.InputPurpose.PASSWORD);entry.set_hexpand(True);entry.set_size_request(-1,44);row.pack_start(entry,True,True,0)
    peek=Gtk.Button(label='显示');peek.set_size_request(64,44)
    def toggle(*_):
        entry.set_visibility(not entry.get_visibility());peek.set_label('隐藏' if entry.get_visibility() else '显示')
    peek.connect('clicked',toggle);row.pack_start(peek,False,False,0);area.add(row);area.add(keypad(entry))
    acts=Gtk.Box(spacing=8);acts.set_homogeneous(True);area.add(acts)
    later=Gtk.Button(label='以后再说');save=Gtk.Button(label='保存并进入');save.get_style_context().add_class('suggested-action')
    for b in (later,save):b.set_size_request(-1,44);acts.pack_start(b,True,True,0)
    def submit(*_):
        pwd=entry.get_text()
        # An empty box must never overwrite a working password.
        if not pwd:head.set_text('密码不能为空。');return
        d.destroy();on_ok(pwd)
    save.connect('clicked',submit);entry.connect('activate',submit)
    later.connect('clicked',lambda *_:(d.destroy(),on_cancel()))
    css=Gtk.CssProvider();css.load_from_data(CSS);Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(),css,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    d.show_all();entry.grab_focus()
def router():
    box=toolbar('小米原厂后台 · 正在自动登录',[('重新登录',lambda:attempt(None))]);lbl=page_label
    browser=WebKit2.WebView.new_with_context(WebKit2.WebContext.new_ephemeral());browser.get_settings().set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.NEVER)
    # Follow the router's own LAN address; hardcoding it breaks every time the LAN moves.
    lan_host=urlsplit(miwifi.HOST).hostname
    def restrict(view,decision,kind):
        if kind in (WebKit2.PolicyDecisionType.NAVIGATION_ACTION,WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION):
            url=urlsplit(decision.get_navigation_action().get_request().get_uri())
            if url.hostname not in (lan_host,'miwifi.com','www.miwifi.com') or url.scheme not in ('http','https'):decision.ignore();return True
        return False
    browser.connect('decide-policy',restrict);box.pack_start(browser,True,True,0);stack.add_named(box,'router');box.show_all();stack.set_visible_child(box)
    def on_load(view,event):
        # Whatever session the page ends up holding is also good for the client list.
        global router_url
        if event!=WebKit2.LoadEvent.FINISHED:return
        uri=view.get_uri() or ''
        if ';stok=' in uri:
            router_url=uri;background(lambda:(read_devices(),safejs('panelUpdate',dict(state))))
    browser.connect('load-changed',on_load)
    def ui(fn):
        def run():
            try:fn()
            except Exception as e:print('router_ui:',type(e).__name__,flush=True)
            return False
        GLib.idle_add(run)
    def open_at(path,text):
        def go():
            try:lbl.set_text(text)
            except Exception:pass
            browser.load_uri(miwifi.HOST+(path if path.startswith('/') else '/'))
        ui(go)
    def prompt(message,cancel_text='小米原厂后台 · 请手动登录'):
        ui(lambda:ask_password(message,accept,lambda:open_at('/',cancel_text)))
    def accept(pwd):
        # Saving first keeps the digest even if this very login attempt fails.
        attempt(miwifi.save_digest(pwd))
    def attempt(digest=None):
        def work():
            d=digest or miwifi.load_digest()
            if not d:
                # Show the login page behind the dialog, so cancelling still leaves a usable screen.
                open_at('/','小米原厂后台 · 需要先录入一次密码')
                prompt('首次使用：请输入小米路由器后台密码。\n只在本机保存不可逆摘要（权限 600），不上传、不写日志。');return
            try:url=miwifi.login(d)
            except miwifi.RouterError as e:
                print('router_login failed:',str(e),flush=True)
                prompt('%s\n\n可以重新输入密码；点「以后再说」则以未登录状态打开后台。'%e);return
            except Exception as e:
                print('router_login error:',type(e).__name__,flush=True)
                open_at('/','小米原厂后台 · 无法自动登录，请手动登录');return
            print('router_login ok',flush=True)
            open_at(url,'小米原厂后台 · 已自动登录')
        background(work)
    attempt()
def terminal():
    box=toolbar('本机终端 · peng');term=Vte.Terminal();term.set_scroll_on_output(True);term.set_size(60,6);box.pack_start(term,True,True,0);keys=Gtk.Box(spacing=4)
    for title,txt in [('网卡','ip -br a\n'),('路由','ip -4 route\n'),('服务','systemctl is-active cm4-panel cm4-core\n'),('清屏','clear\n'),('中断','\x03')]:
        b=Gtk.Button(label=title);b.set_size_request(76,42);b.connect('clicked',lambda _,t=txt:term.feed_child(t.encode()));keys.pack_start(b,False,False,0)
    box.pack_start(keys,False,False,0);stack.add_named(box,'terminal');box.show_all();stack.set_visible_child(box);term.spawn_async(Vte.PtyFlags.DEFAULT,os.path.expanduser('~'),['/bin/bash','--noprofile','--norc'],None,GLib.SpawnFlags.DEFAULT,None,None,-1,None,None,None);term.grab_focus()
pair=None
def pair_message(text):
    safejs('pairMessage',text)
    # Only a finished import changes the node list; "正在验证订阅…" must not trigger a refresh.
    if re.match(r'^已(新增|更新)订阅',str(text)):
        read_core();safejs('panelUpdate',dict(state))
    # The phone triggers the mode switch, so the panel has to re-read it once the router is back.
    if re.match(r'^已提交无线中继',str(text)):
        def after():
            time.sleep(30);read_netmode(force=True);read_devices();safejs('panelUpdate',dict(state))
        background(after)
def wait_mode(want,timeout=150):
    """The mode switches answer immediately but the router reboots afterwards, so poll the
    real mode instead of trusting the API reply."""
    global router_url,mode_cache,mode_ts
    digest=miwifi.load_digest();t0=time.monotonic()
    while time.monotonic()-t0<timeout:
        time.sleep(6)
        try:
            if not router_url:
                if not digest:return None
                router_url=miwifi.login(digest)
            try:m,_=miwifi.mode(router_url)
            except miwifi.RouterError:
                router_url=None;continue
            if m==want:
                mode_cache=m;mode_ts=time.monotonic();state['netmode']=m;state['netmode_note']=None;return m
        except Exception:router_url=None
    return None
def relay_back():
    global router_url
    digest=miwifi.load_digest()
    if not digest:raise RuntimeError('未登录小米后台：请先在「主路由」打开一次后台')
    if not router_url:router_url=miwifi.login(digest)
    m,_=miwifi.mode(router_url)
    if m==0:return '当前已是普通路由模式'
    miwifi.relay_off(router_url,m);router_url=None
    if wait_mode(0) is None:raise RuntimeError('已发出切换请求，但 150 秒内未确认切回普通路由；请到小米后台核对')
    read_devices();return '已切回普通路由模式'
def open_pair(kind='sub'):
    global pair
    try:
        from pairing import Pair
        if pair:pair.stop()
        pair=Pair(pair_message,kind);safejs('showPair',{'qr':pair.qr,'host':pair.host,'fp':pair.fingerprint,'ttl':300,'kind':kind})
    except Exception as e:
        safejs('panelResult',{'relay':'无法开启中继配置入口，请确认小米侧有线连接正常。','uplink':'无法开启无线接入入口，请确认本机屏幕与网络正常。'}.get(kind,'无法开启扫码入口，请确认小米侧有线网络已连接。'));print('pair:',type(e).__name__,flush=True)
def message(manager,m):
    global ready
    if web.get_uri()!=URI:return
    try:d=json.loads(m.get_js_value().to_string());k=d.get('k')
    except Exception:return
    if k=='ready':ready=True;state['screen']=read_screen();screen_apply();safejs('panelUpdate',dict(state));print('CM4_PANEL_READY',flush=True);background(start_check)
    elif k in ('rules','select','fast','serial','mode','organize','drop','autoselect','tun','unrelay','uplink'):background(lambda:task(k,d))
    elif k=='stop':
        ev=JOB[0]
        if ev:ev.set();safejs('panelResult','正在停止测试…')
    elif k=='pair':open_pair(d.get('kind') or 'sub')
    elif k=='unpair' and pair:pair.stop()
    elif k=='terminal':terminal()
    elif k=='router':router()
    elif k=='screen':screen_set(d.get('auto'));safejs('panelUpdate',dict(state));safejs('panelResult','自动熄屏已开启 · 5 分钟无操作后熄灭，触摸即亮' if state['screen'] else '自动熄屏已关闭')
    elif k=='blank' and state['screen']:background(lambda:subprocess.run(['xset','dpms','force','off'],env=dict(os.environ,DISPLAY=os.environ.get('DISPLAY') or ':0'),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8));safejs('panelResult','屏幕已熄灭，触摸屏幕即可点亮')
win=Gtk.Window();win.set_title('CM4 · 旁路由控制台');win.set_decorated(False);screen=Gdk.Screen.get_default();win.set_default_size(screen.get_width(),screen.get_height());win.move(0,0);win.fullscreen();stack=Gtk.Stack();win.add(stack);mgr=WebKit2.UserContentManager();mgr.register_script_message_handler('panel');mgr.connect('script-message-received::panel',message);web=WebKit2.WebView.new_with_user_content_manager(mgr);web.get_settings().set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.NEVER);web.get_settings().set_enable_developer_extras(False)
def panel_policy(view,decision,kind):
    if kind in (WebKit2.PolicyDecisionType.NAVIGATION_ACTION,WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION) and decision.get_navigation_action().get_request().get_uri()!=URI:decision.ignore();return True
    return False
web.connect('decide-policy',panel_policy);stack.add_named(web,'home');win.connect('destroy',Gtk.main_quit);win.show_all();web.load_uri(URI);background(sample);Gtk.main()
