"""Short-lived HTTPS form; only in-person pairing can open a listener."""
import base64, datetime as dt, hashlib, html, ipaddress, json, os, re, secrets, socket, ssl, subprocess, threading, time
from http.server import HTTPServer,BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from pathlib import Path
from urllib.parse import parse_qs,quote
from urllib.error import HTTPError
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from subscription import check_url, Notice
import miwifi
PORT=18443;TTL=300;PUBLIC=Path('/var/lib/cm4-core/subs-public.json');GROUP='手机订阅'
STYLE='*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;background:#101915;color:#edf4ea;font:16px/1.55 system-ui,sans-serif}main{max-width:480px;margin:8vh auto;padding:22px}header{color:#baf182;letter-spacing:2px;font-size:13px}h1{font-size:29px;margin:12px 0}p,small{color:#bccabf}label{display:block;margin:18px 0 6px}input,select,button{width:100%;padding:14px;font:inherit;border-radius:12px}input,select{background:#18261e;border:1px solid #4c6353;color:#fff}button{background:#c2f783;color:#162116;border:0;font-weight:bold;margin-top:18px;min-height:50px}.note{margin-top:22px;padding-top:12px;border-top:1px solid #34483b}'
# Shared countdown/submit guard; the label differs per form, so it is substituted in.
CLOCK='''<script nonce="NONCE">const f=document.querySelector('form'),b=f.querySelector('button'),info=document.querySelector('#state'),end=Date.now()+LEFT*1000;let pending=false;function tick(){if(pending)return;const n=Math.max(0,Math.ceil((end-Date.now())/1000));info.textContent=n?'二维码剩余 '+Math.floor(n/60)+' 分 '+(n%60)+' 秒':'二维码已过期，请在 CM4 重新生成后扫码。';b.disabled=!n}tick();setInterval(tick,1000);f.addEventListener('submit',function(e){if(pending||Date.now()>=end){e.preventDefault();tick();return}pending=true;b.textContent='正在提交…';b.disabled=true;info.textContent='正在联系 CM4。请稍候；如已收到，CM4 屏幕会显示状态。'});window.addEventListener('pageshow',function(){pending=false;b.textContent='LABEL';tick()});</script>'''
def clock(label):return CLOCK.replace('LABEL',label)
def relay_form(s,nonce,left):
    """Pick the network to repeat. The list comes from the router itself, so the phone form
    does not need the phone to be on that network yet."""
    opts=[]
    for n in s.scan:
        band={'5g':' · 5G','2g':' · 2.4G'}.get(str(n.get('band') or ''),'')
        lock=' · 开放' if str(n.get('encryption') or 'NONE') in ('NONE','') else ' · 加密'
        opts.append('<option value="%s">%s%s%s</option>'%(html.escape(n['ssid']),html.escape(n['ssid']),band,lock))
    sel=''.join(opts) or '<option value="">附近未扫描到网络，请手工输入名称</option>'
    tip='' if s.scan else '<p class="note">'+html.escape(s.scanerr or '附近网络暂时读不到，可直接手工输入名称和密码。')+'</p>'
    body=('<p>选一个附近网络并填它的密码。提交后小米路由器会重启并切换到无线中继，网络中断约 1–2 分钟；中继成功后 CM4 仍通过它上网。</p>'
          '<form method="post" autocomplete="off"><input type="hidden" name="check" value="CSRF">'
          '<label for="ssid">附近网络</label><select id="ssid" name="ssid">'+sel+'</select>'
          '<label for="manual">或手工输入名称（隐藏网络）</label><input id="manual" type="text" name="ssid_manual" maxlength="32" autocapitalize="off" spellcheck="false" placeholder="留空则用上面的选择">'
          '<label for="pw">Wi-Fi 密码</label><input id="pw" type="password" name="password" maxlength="63" autocomplete="new-password" spellcheck="false" placeholder="开放网络留空">'
          '<button type="submit">切换为无线中继</button><p id="state" aria-live="polite">请在本次配对有效期内提交。</p></form>'
          '<p class="note">只把网络名和密码交给小米路由器，CM4 不保存密码。切换后管理地址可能变化，可在 CM4「主路由」页核对。</p>'+tip)
    return (body.replace('CSRF',s.csrf)+clock('切换为无线中继').replace('NONCE',nonce).replace('LEFT',str(left)))
def uplink_form(s,nonce,left):
    """Pick the Wi-Fi the CM4 itself should use as its uplink.

    This does not touch the LAN: the address, the DHCP pool and the gateway handed to the house
    all stay as they are, so the house never renumbers when the uplink changes.
    """
    opts=[]
    for n in s.scan:
        lock=' · 开放' if str(n.get('encryption') or 'NONE') in ('NONE','--','') else ' · 加密'
        opts.append('<option value="%s">%s%s</option>'%(html.escape(n['ssid']),html.escape(n['ssid']),lock))
    sel=''.join(opts) or '<option value="">附近未扫描到网络，请手工输入名称</option>'
    tip='' if s.scan else '<p class="note">'+html.escape(s.scanerr or '附近网络暂时读不到；可以先手工输入名称和密码，稍后再连接。')+'</p>'
    body=('<p>选一个能上网的网络，填它的密码。这里只保存 CM4 自己的一条无线连接，不改全屋网段，网关与地址保持原样。</p>'
          '<form method="post" autocomplete="off"><input type="hidden" name="check" value="CSRF">'
          '<label for="ssid">附近网络</label><select id="ssid" name="ssid">'+sel+'</select>'
          '<label for="manual">或手工输入名称（隐藏网络）</label><input id="manual" type="text" name="ssid_manual" maxlength="32" autocapitalize="off" spellcheck="false" placeholder="留空则用上面的选择">'
          '<label for="pw">Wi-Fi 密码</label><input id="pw" type="password" name="password" maxlength="63" autocomplete="new-password" spellcheck="false" placeholder="开放网络留空">'
          '<button type="submit">保存这条无线连接</button><p id="state" aria-live="polite">请在本次配对有效期内提交。</p></form>'
          '<p class="note">密码只写进本机一条 0600 的连接配置，不进聊天、不回显、不写日志。保存后不会立刻切换，回「主路由」页点「连接无线」才生效。</p>'+tip)
    return (body.replace('CSRF',s.csrf)+clock('保存这条无线连接').replace('NONCE',nonce).replace('LEFT',str(left)))
def wifi_scan():
    """Reuse the root helper: NetworkManager must do the scan, peng may not touch wlan0."""
    try:out=subprocess.run(['sudo','-n','/usr/local/sbin/cm4-uplink','scan'],capture_output=True,text=True,timeout=25).stdout
    except (OSError,subprocess.SubprocessError):return []
    nets=[];seen=set()
    for line in out.splitlines():
        parts=re.split(r'(?<!\\):',line)
        if len(parts)<3:continue
        ssid=parts[0].replace('\\:',':').replace('\\\\','\\').strip()
        if not ssid or ssid in seen:continue
        seen.add(ssid);sec=parts[2].strip() or 'NONE'
        nets.append({'ssid':ssid,'encryption':'NONE' if sec=='--' else sec})
    return nets
def core_api(path,timeout=4):
    """Panel runs as peng; core.yaml is root:cm4core, so use the peng-readable token file."""
    from urllib.request import Request,build_opener,ProxyHandler
    secret=Path('/etc/cm4-panel/controller-token').read_text().strip()
    req=Request('http://127.0.0.1:19090'+path,headers={'Authorization':'Bearer '+secret})
    with build_opener(ProxyHandler({})).open(req,timeout=timeout) as r:return r.read(4000000)
def trace_apply(reason):
    try:
        with open('/var/lib/cm4-core/import.log','a') as f:f.write(time.strftime('%F %T')+f' stage=apply_fail reason={reason}\n')
    except OSError:pass
def apply_core():
    """Restart the core from the staged file, then check that every stored subscription really loaded.

    An empty master group alone is not proof: it would also pass if the new subscription was the
    one that failed to appear. Compare the group list and each group's member count with the state.
    """
    subprocess.run(['sudo','-n','systemctl','restart','cm4-core'],check=False,timeout=60)
    last=None
    for _ in range(60):
        time.sleep(1)
        try:
            want={s.get('name'):s.get('count') for s in json.loads(PUBLIC.read_text()).get('subs',[]) if s.get('count')}
            proxies=json.loads(core_api('/proxies'))['proxies'];master=proxies.get(GROUP) or {}
            if not master.get('all'):continue
            if set(master['all'])!=set(want):last='group_mismatch';continue
            if all(len((proxies.get(n) or {}).get('all') or [])==c for n,c in want.items()):return True
            last='count_mismatch'
        except HTTPError as e:last='http_'+str(e.code)
        except Exception as e:last=type(e).__name__
    trace_apply(last or 'no_response');return False
def restore():
    """Put the previous subscription state back and confirm the core still serves a group."""
    r=subprocess.run(['sudo','-n','-u','cm4core','--','/usr/bin/python3','-I','/opt/cm4-panel/subscription.py','rollback'],check=False,capture_output=True,text=True,timeout=60)
    subprocess.run(['sudo','-n','systemctl','restart','cm4-core'],check=False,timeout=60)
    if r.returncode:trace_apply('rollback_denied');return False
    for _ in range(45):
        time.sleep(1)
        try:
            if json.loads(core_api('/proxies/'+quote(GROUP,safe=''))).get('all'):return True
        except Exception:pass
    return False
def page(title,body,sub='订阅导入'):return ('<!doctype html><html lang="zh-CN"><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>栖岸 · '+html.escape(sub)+'</title><style>'+STYLE+'</style><main><header>栖岸 / CM4 本地配对</header><h1>'+html.escape(title)+'</h1>'+body+'</main></html>').encode()
def cert(ip):
    folder=Path.home()/'.local/share/cm4-panel-pair';folder.mkdir(parents=True,exist_ok=True,mode=0o700); folder.chmod(0o700);crt=folder/('lan-'+ip+'.crt');key=folder/('lan-'+ip+'.key');now=dt.datetime.now(dt.timezone.utc)
    valid=False
    if crt.is_file() and key.is_file():
        try:c=x509.load_pem_x509_certificate(crt.read_bytes());valid=c.not_valid_after_utc>now+dt.timedelta(days=1)
        except OSError:valid=False  # unreadable (left behind by a root-owned run) or corrupt: reissue
    if not valid:
        # The folder belongs to peng, so unlink works even if the files were created by root.
        for p in (crt,key):
            try:p.unlink()
            except OSError:pass
        k=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'CM4 local panel')]);c=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=360)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),False).sign(k,hashes.SHA256());
        for path,data in [(key,k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),(crt,c.public_bytes(serialization.Encoding.PEM))]:
            with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600),'wb') as out:out.write(data)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(crt,key);return ctx,c.fingerprint(hashes.SHA256()).hex().upper()
class Server(ThreadingMixIn,HTTPServer):
    daemon_threads=True;allow_reuse_address=True
    def get_request(self):
        c,a=super().get_request();c.settimeout(5);return c,a
    def verify_request(self,req,addr):return ipaddress.ip_address(addr[0]) in self.session.net and self.slots.acquire(False)
    def process_request_thread(self,req,a):
        try:
            with self.ctx.wrap_socket(req,server_side=True) as wrapped:super().process_request_thread(wrapped,a)
        except (OSError,ValueError):pass
        finally:self.slots.release()
    def handle_error(self,*_):pass
class H(BaseHTTPRequestHandler):
    server_version='CM4';sys_version='';protocol_version='HTTP/1.0'
    def log_message(self,*args):pass
    def reply(self,code,title,body,nonce=None,sub='订阅导入'):
        data=page(title,body,sub);self.send_response(code);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('Referrer-Policy','strict-origin');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'none';style-src 'unsafe-inline';form-action 'self';base-uri 'none';frame-ancestors 'none'"+(";script-src 'nonce-"+nonce+"'" if nonce else ''));self.end_headers();self.wfile.write(data)
    def allowed(self):
        s=self.server.session
        if self.headers.get('Host')!=s.host or not secrets.compare_digest(self.path.encode(),s.path.encode()) or not s.active or time.monotonic()>=s.expiry:
            self.reply(404,'配对不可用','<p>请回到 CM4 的「线路」页，重新生成二维码。</p>');return False
        return True
    def do_GET(self):
        if not self.allowed():return
        s=self.server.session
        nonce=secrets.token_urlsafe(20);left=max(0,int(s.expiry-time.monotonic()))
        if s.kind=='relay':return self.reply(200,'中继到已有 Wi-Fi',relay_form(s,nonce,left),nonce,'无线中继')
        if s.kind=='uplink':return self.reply(200,'CM4 无线接入',uplink_form(s,nonce,left),nonce,'无线接入')
        body='''<p>链接直接交给这台 CM4，不会发到聊天或云端。会新增一个订阅，或更新同一条链接；已导入的其他订阅不受影响。不会修改路由器网关。</p><form method="post" autocomplete="off"><input type="hidden" name="check" value="CSRF"><label for="url">订阅链接</label><input id="url" type="password" inputmode="url" autocapitalize="off" spellcheck="false" name="url" required maxlength="4096" placeholder="粘贴 https:// 订阅链接"><label for="name">备注名（可选）</label><input id="name" type="text" name="name" maxlength="12" autocapitalize="off" placeholder="例如：主用机场"><button type="submit">验证并导入</button><p id="state" aria-live="polite">请在本次配对有效期内提交。</p></form><p class="note">在服务商页面选择「复制订阅地址」，优先用 Clash / Mihomo 格式；不要复制单个节点或账户后台地址。带查询参数的链接请完整粘贴。遇到错误，只需记下提示编号，无需分享链接。</p><script nonce="NONCE">const f=document.querySelector('form'),b=f.querySelector('button'),info=document.querySelector('#state'),end=Date.now()+LEFT*1000;let pending=false;function tick(){if(pending)return;const n=Math.max(0,Math.ceil((end-Date.now())/1000));info.textContent=n?'二维码剩余 '+Math.floor(n/60)+' 分 '+(n%60)+' 秒':'二维码已过期，请在 CM4 重新生成后扫码。';b.disabled=!n}tick();setInterval(tick,1000);f.addEventListener('submit',function(e){if(pending||Date.now()>=end){e.preventDefault();tick();return}pending=true;b.textContent='正在提交…';b.disabled=true;info.textContent='正在联系 CM4。请稍候；如已收到，CM4 屏幕会显示验证状态。'});window.addEventListener('pageshow',function(){pending=false;b.textContent='验证并导入';tick()});</script>'''.replace('CSRF',s.csrf).replace('NONCE',nonce).replace('LEFT',str(left));self.reply(200,'导入代理订阅',body,nonce)
    def do_POST(self):
        if not self.allowed():return
        s=self.server.session
        if self.headers.get('Origin') not in (None,'https://'+s.host) or self.headers.get('Sec-Fetch-Site')=='cross-site':
            s.say('提交未通过来源校验，请在系统浏览器重新扫码。');return self.reply(403,'提交来源未通过校验','<p>请关闭旧页，用手机系统浏览器打开 CM4 上的新二维码后重试。</p>',sub='无线中继' if s.kind=='relay' else '订阅导入')
        if self.headers.get('Transfer-Encoding') or self.headers.get_content_type()!='application/x-www-form-urlencoded':return self.reply(415,'提交格式不支持','<p>请用扫码打开的表单提交。</p>')
        if s.kind=='relay':return self.relay(s)
        if s.kind=='uplink':return self.uplink(s)
        try:
            n=int(self.headers.get('Content-Length',''));assert 0<n<=20000; data=parse_qs(self.rfile.read(n).decode(),strict_parsing=True,max_num_fields=3);assert set(data)<={'url','check','name'} and len(data['url'])==len(data['check'])==1 and secrets.compare_digest(data['check'][0],s.csrf);url=check_url(data['url'][0].strip()).geturl();label=(data.get('name') or [''])[0].strip()[:12]
        except Notice as e:s.say('已收到提交：'+str(e));return self.reply(422,'链接不正确','<p>'+html.escape(str(e))+' 请返回上一页修改。</p>')
        except (ValueError,AssertionError,UnicodeError,TypeError):return self.reply(400,'提交无效','<p>请重新扫码。</p>')
        if not s.lock.acquire(False):return self.reply(409,'正在处理','<p>请等本次提交完成。</p>')
        try:
            if not s.active or time.monotonic()>=s.expiry:return self.reply(410,'配对已结束','<p>请重新扫码。</p>')
            s.say('正在验证订阅，请勿重复提交…');result=subprocess.run(['sudo','-n','-u','cm4core','--','/usr/bin/python3','-I','/opt/cm4-panel/subscription.py','import'],input=url+'\n'+label+'\n',text=True,capture_output=True,timeout=110);msg=result.stdout.strip()[:170] or '导入未完成，请重试。'
            if result.returncode:s.say(msg);return self.reply(422,'未导入', '<p>'+html.escape(msg)+'</p><p>原有节点未更换。请返回上一页修改，或重新扫码。</p>')
            s.say('订阅已下载，正在重启代理内核…')
            if not apply_core():
                back=restore();s.say('应用失败，'+('已恢复上一次配置' if back else '回滚未确认，请在面板核对'))
                return self.reply(502,'应用失败','<p>订阅已下载，但内核未能加载这些节点。'+('已回滚到上一次配置，请稍后重试或换一条订阅。' if back else '已尝试回滚，但未能确认结果，请到 CM4「线路」页核对当前节点。')+'</p>')
            s.active=False;s.say(msg);threading.Timer(0.3,s.stop).start();return self.reply(200,'订阅已导入','<p>'+html.escape(msg)+'</p><p>可以关闭网页，到 CM4「线路」页查看。本次二维码已失效。</p>')
        except subprocess.TimeoutExpired:s.say('下载超时，请在面板核对状态后重试。');return self.reply(504,'下载超时','<p>请在 CM4 查看当前节点后重试。</p>')
        finally:s.lock.release()
    def relay(self,s):
        """Hand the chosen Wi-Fi to the router. The password is never echoed back or logged."""
        try:
            n=int(self.headers.get('Content-Length',''));assert 0<n<=4000
            data=parse_qs(self.rfile.read(n).decode(),strict_parsing=True,max_num_fields=5)
            assert set(data)<={'ssid','ssid_manual','password','check'}
            assert secrets.compare_digest(data['check'][0],s.csrf)
            ssid=((data.get('ssid_manual') or [''])[0].strip() or (data.get('ssid') or [''])[0].strip())[:32]
            pw=(data.get('password') or [''])[0][:63]
            assert ssid and all(ord(c)>31 and c!='"' and c!='\\' for c in ssid)
        except (ValueError,AssertionError,UnicodeError,TypeError,KeyError):
            return self.reply(400,'提交无效','<p>请返回重新扫码后填写。</p>',sub='无线中继')
        if not s.lock.acquire(False):return self.reply(409,'正在处理','<p>请等本次提交完成。</p>',sub='无线中继')
        try:
            if not s.active or time.monotonic()>=s.expiry:return self.reply(410,'配对已结束','<p>请重新扫码。</p>',sub='无线中继')
            digest=miwifi.load_digest()
            if not digest:return self.reply(422,'需要先登录后台','<p>请先在 CM4「主路由」打开一次小米后台并输入密码，再来扫码。原有网络未改动。</p>',sub='无线中继')
            s.say('正在把「'+ssid+'」交给小米路由器…')
            url=miwifi.login(digest)
            meta=next((x for x in s.scan if x['ssid']==ssid),None)
            res=miwifi.relay_on(url,ssid,pw,meta)
            ip=str(res.get('ip') or '');got=str(res.get('ssid') or ssid)
            s.active=False;s.say('已提交无线中继：'+got)
            threading.Timer(0.4,s.stop).start()
            return self.reply(200,'已切换为中继模式','<p>路由器正在重启并连接「'+html.escape(ssid)+'」，约 1–2 分钟后生效。'+(('中继后的管理地址：'+html.escape(ip)+'。') if ip else '管理地址可能变化，可在 CM4「主路由」页核对。')+'</p><p>本次二维码已失效。</p>',sub='无线中继')
        except miwifi.RouterError as e:
            s.say('切换失败：'+str(e));return self.reply(502,'未能切换','<p>'+html.escape(str(e))+'</p><p>路由器仍保持原来的工作模式，可稍后重试。</p>',sub='无线中继')
        except Exception as e:
            s.say('切换失败：'+type(e).__name__);return self.reply(500,'提交出错','<p>请回 CM4 屏幕核对状态后重试。</p>',sub='无线中继')
        finally:s.lock.release()
    def uplink(self,s):
        """Store the CM4's own Wi-Fi connection. Nothing is activated here: the uplink only
        becomes the default route after the panel brings it up, so the house keeps working
        while the antenna is still being fitted."""
        try:
            n=int(self.headers.get('Content-Length',''));assert 0<n<=4000
            data=parse_qs(self.rfile.read(n).decode(),strict_parsing=True,max_num_fields=5)
            assert set(data)<={'ssid','ssid_manual','password','check'}
            assert secrets.compare_digest(data['check'][0],s.csrf)
            ssid=((data.get('ssid_manual') or [''])[0].strip() or (data.get('ssid') or [''])[0].strip())[:32]
            pw=(data.get('password') or [''])[0][:63]
            assert ssid and all(ord(c)>31 for c in ssid)
        except (ValueError,AssertionError,UnicodeError,TypeError,KeyError):
            return self.reply(400,'提交无效','<p>请返回重新扫码后填写。</p>',sub='无线接入')
        if not s.lock.acquire(False):return self.reply(409,'正在处理','<p>请等本次提交完成。</p>',sub='无线接入')
        try:
            if not s.active or time.monotonic()>=s.expiry:return self.reply(410,'配对已结束','<p>请重新扫码。</p>',sub='无线接入')
            s.say('正在保存「'+ssid+'」…')
            r=subprocess.run(['sudo','-n','/usr/local/sbin/cm4-uplink','save'],input=ssid+'\n'+pw+'\n',text=True,capture_output=True,timeout=30)
            if r.returncode:
                s.say('保存失败：'+(r.stderr.strip()[:80] or '未知原因'))
                return self.reply(422,'未能保存','<p>这条无线连接没有保存成功，请回到 CM4 屏幕核对后重试。</p>',sub='无线接入')
            s.active=False;s.say('已保存无线接入：'+ssid)
            threading.Timer(0.4,s.stop).start()
            return self.reply(200,'已保存上游 Wi-Fi','<p>CM4 已保存「'+html.escape(ssid)+'」这条无线连接，但还没有切换。</p><p>回到 CM4 屏幕的「主路由」页，点「连接无线（'+html.escape(ssid)+'）」即可切换。全屋网段和网关地址不受影响。</p><p>本次二维码已失效。</p>',sub='无线接入')
        except subprocess.TimeoutExpired:
            s.say('保存超时');return self.reply(504,'保存超时','<p>请在 CM4 屏幕核对后重试。</p>',sub='无线接入')
        except Exception as e:
            s.say('保存失败：'+type(e).__name__);return self.reply(500,'提交出错','<p>请回 CM4 屏幕核对状态后重试。</p>',sub='无线接入')
        finally:s.lock.release()
class Pair:
    def __init__(self,say,kind='sub'):
        self.say=say;self.kind=kind;self.scan=[];self.scanerr=None;self.active=True;self.lock=threading.Lock();self.end=threading.Lock();self.stopped=False;self.expiry=time.monotonic()+TTL
        ipinfo=json.loads(subprocess.check_output(['ip','-j','-4','addr','show','dev','eth0']))[0];a=next(a for a in ipinfo['addr_info'] if a['scope']=='global');self.ip=a['local'];self.net=ipaddress.ip_network(self.ip+'/'+str(a['prefixlen']),strict=False)
        if not ipaddress.ip_address(self.ip).is_private:raise ValueError('not LAN')
        self.host=f'{self.ip}:{PORT}';self.path='/p/'+secrets.token_urlsafe(24);self.csrf=secrets.token_urlsafe(24);self.url='https://'+self.host+self.path;self.qr=base64.b64encode(subprocess.check_output(['qrencode','-t','PNG','-s','6','-m','4','-o','-'],input=self.url.encode())).decode();ctx,self.fingerprint=cert(self.ip);self.server=Server((self.ip,PORT),H);self.server.ctx=ctx;self.server.slots=threading.BoundedSemaphore(6);self.server.session=self;threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.1},daemon=True).start();self.timer=threading.Timer(TTL,self.stop);self.timer.daemon=True;self.timer.start()
        if self.kind in ('relay','uplink'):threading.Thread(target=self.load_scan,daemon=True).start()
    def load_scan(self):
        """A radio scan takes seconds; the phone needs the QR immediately, so fill this in later."""
        try:
            if self.kind=='uplink':
                self.scan=wifi_scan()
                if not self.scan:self.scanerr='无线没有开启，或附近没有扫到网络。可以先手工输入名称，稍后再连接。'
                return
            digest=miwifi.load_digest()
            if not digest:raise miwifi.RouterError('未登录小米后台')
            self.scan=miwifi.scan(miwifi.login(digest))
        except Exception as e:self.scanerr='扫描附近网络失败（'+(str(e) if isinstance(e,miwifi.RouterError) else type(e).__name__)+'），可手工输入。'
    def stop(self):
        with self.end:
            if self.stopped:return
            self.stopped=True;self.active=False;self.timer.cancel();self.server.shutdown();self.server.server_close()
