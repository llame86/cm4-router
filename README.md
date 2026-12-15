# CM4 旁路由（面板 + 网关 + 透明代理）

树莓派 CM4（aarch64 / Debian 13，800×480 DSI 五寸屏）当全屋网关：
DHCP + DNS + mihomo TUN 透明代理 + GTK/WebKit 触摸面板，小米 R4A 降级为 AP/交换机。
本仓库保存**除 LibreTV 之外**的全部配置与自研脚本，用于刷机/换卡后快速还原。

## 目录

```
deploy/install.sh            一键还原（root，幂等）
etc/cm4-panel/core.yaml      mihomo 基础配置（无节点，secret 由安装脚本注入）
etc/dnsmasq.d/cm4-lan.conf   DHCP 88.2–88.87 / 88.89–88.254，网关与 DNS 均为 88.88
etc/resolv.conf              本机 DNS 指向 127.0.0.1
etc/sudoers.d/cm4-uplink     peng 免密执行 cm4-uplink
etc/NetworkManager/…         有线（manual 静态）+ 两个无线上行模板（psk 已脱敏）
etc/systemd/system/          cm4-core / cm4-panel / cm4-route-policy / autoselect / sub-refresh
opt/cm4-panel/
  panel.py                   面板后端：总览 / 线路 / 规则 / 设备 / 系统（CPU·内存占用、自动熄屏）
  index.html                 前端单页（800×480）
  subscription.py            订阅解析、节点测速、自动选点（boot/import/refresh/autoselect/rollback）
  pairing.py                 扫码配网（HTTPS 18443 自签证书 + 表单）
  miwifi.py                  小米路由器 API（登录 STOK、WAN 状态）
  session.sh                 启动 X + 面板
usr/local/sbin/
  cm4-uplink                 无线上行 up/down/status/ssid/save/forget
  cm4-route-policy           有线优先：探测小米出口，通则加默认路由（20 秒一次）
var/lib/cm4-core/
  subs-public.json           订阅公开摘要（名称/节点数/流量），面板读这个
  auto-select.json           最近一次测速结论
  phone-runtime.example.yaml 运行配置样例（已去掉节点与 secret）
```

**本仓库不含**：`opt/cm4-panel/mihomo`（二进制，安装脚本自动下载）、
`/opt/libretv` 与 LibreTV 相关 unit/nginx/补丁、`phone-sub.json`、`phone-runtime.yaml`、
`cache.db`（均可由面板导入订阅后重建）。

## 部署

目标机先装依赖（Debian 13）：

```bash
sudo apt update && sudo apt install -y \
  python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-vte-2.91 \
  xserver-xorg xinit dbus-x11 openbox dnsmasq network-manager \
  qrencode curl openssl iproute2
```

拉仓库并执行：

```bash
sudo git clone https://github.com/llame86/cm4-router.git /root/cm4-router
sudo bash /root/cm4-router/deploy/install.sh          # 先 --dry-run 看动作
```

`install.sh` 做的事：建 `cm4core` 用户 → 铺文件与权限 → 生成 mihomo secret 与
`/etc/cm4-panel/controller-token` → 下载 mihomo（arm64-compatible）→ `daemon-reload`
→ 启动 core / panel / 三个 timer。已存在的 `core.yaml`、`controller-token`、
`phone-runtime.yaml` 不会被覆盖（除非 `--force`）。

### 部署后必须手工确认

1. **Wireless**：仓库里的 `.nmconnection` 里 `psk=__WIFI_PASSWORD__`，脚本检测到占位符
   会跳过不装。上行 Wi-Fi 请用面板或 `sudo cm4-uplink save`（口令走 stdin）重新保存。
2. **eth0 静态地址**：`Wired connection 1.nmconnection` 里 `uuid=__UUID__`，装之前替换成
   `uuidgen` 的值，或直接用 `nmcli` 重设：
   ```bash
   sudo nmcli con mod "Wired connection 1" ipv4.method manual \
     ipv4.addresses 192.168.88.88/24 ipv4.never-default yes ipv4.route-metric 1000
   ```
3. **小米路由器**：关 DHCP，LAN 口地址改 `192.168.88.1`，作为 AP/交换机。
4. **订阅**：面板「规则」页扫码导入，或 `sudo -u cm4core python3 -I /opt/cm4-panel/subscription.py import`。
5. **主机名**：镜像默认是 `IDEX`，改成 `CM4` 才会以 `CM4.local` 出现在局域网：
   ```bash
   sudo hostnamectl set-hostname CM4
   sudo sed -i 's/^127\.0\.1\.1.*/127.0.1.1 CM4 CM4/' /etc/hosts
   sudo systemctl restart avahi-daemon
   ```

### 核对

```bash
systemctl is-active cm4-core cm4-panel dnsmasq cm4-route-policy.timer
ip -4 -br addr          # eth0 = 192.168.88.88/24
ip route                # 有线通时有 default via 192.168.88.1 dev eth0 metric 100
cat /run/cm4-wired      # up / down
```

## 架构要点

### 网段

| 角色 | 地址 |
|---|---|
| CM4 eth0（LAN 网关） | `192.168.88.88/24`，manual 静态、never-default、metric 1000 |
| 小米路由器 | `192.168.88.1`（DHCP 关闭，AP/交换机） |
| DHCP 池 | `88.2–88.87`、`88.89–88.254` |
| DNS | `88.88` → dnsmasq → `127.0.0.1#1053`（mihomo fake-ip） |
| 上游（小米 WAN） | 由光猫 DHCP，示例 `192.168.1.4/24` → `192.168.1.1` |

eth0 地址与上行方式无关：切有线/无线不改 `192.168.88.88`。唯一要避免的是上游 Wi-Fi
也用 `192.168.88.0/24`（撞段）。

### 出口优先级

1. `cm4-route-policy`（20 s）：探测 `192.168.88.1` + HTTP 204 兜底 → 加
   `default via 192.168.88.1 dev eth0 metric 100`，写 `/run/cm4-wired=up`；失败则删路由写 `down`。
2. `wlan0`（OP_5G / 其他）作为兜底：`route-metric 600`、`autoconnect=false`，全手动。
3. 面板据 `/run/cm4-wired` 显示「有线 · 优先」或「上游未连通」（判断的是外网可达，不是网线插没插）。

### TUN 与 fake-ip

- `fake-ip-range=198.18.0.1/16`，`/etc/resolv.conf → 127.0.0.1`，dnsmasq `server=127.0.0.1#1053`
- TUN 劫持所有 `:53`：发往 `192.168.88.1` / `223.5.5.5` 的查询同样返回 `198.18.0.x`，换 DNS 无效
- 因此任何「校验对端 IP」的程序都会把外网误判为内网；探针请用裸 IP + 204，别用域名

### 系统页（CPU / 内存）

`sample()` 每 2 秒采一次：CPU 用 `/proc/stat` 首行前后差值算忙时占比（第一帧没有基准，显示 `—`）；
内存用 `MemAvailable` 折算已用，page cache 不计入压力，显示成 `0.4 / 1.8 GB · 24%`。
两项随 `panelUpdate` 实时刷新，不需要额外守护进程。

### 线路页：测延时（全量 · 进度 · 可停止）

- 「快速测延时」（6 并发）与「逐个测延时」（1 并发）测的是**当前筛选下的全部节点**（全部 86 个，或「Quest 候选」子集），不再只测前 24 个。
- 测试期间按钮区换成「停止测试」，下方出进度条（`done/total` + 已响应数）；`state.job={kind,done,total,ok,started}` 随 `panelUpdate` 刷新。
- 实测结果写入 `~/.config/cm4-panel/delay-cache.json`（`{节点名: [ms, ts]}`，保留 14 天），`read_core()` 每次刷新都会叠加，所以结果不会在 10 秒后被内核历史冲掉，面板重启也在；比 `auto-select.json` 的 `ts` 新时，节点行显示「本次实测 xxx ms / 超时」。
- 内存：测试走主内核的 `/proxies/<name>/delay` 接口，实测期间常驻内存不变（约 410 MB / 1.8 GB），klipper 已删，无需再限量。

### 自动熄屏（5 分钟）

「系统」页开关，状态存 `~/.config/cm4-panel/screen.json`，面板启动（`ready`）时重新应用。
不写守护进程，空闲计时交给 X：

```bash
# 开：5 分钟无输入直接断电（跳过 standby/suspend，那两阶段背光不灭）
xset s off +dpms dpms 0 0 300
# 关：先唤醒再禁用，顺序不能反
xset dpms force on -dpms
```

任何触摸/点击都会唤醒；熄屏只关背光（`/sys/class/backlight/10-0045/bl_power` 0→4），
X、mihomo、面板继续跑。「立即熄屏」按钮仅在开关为开启时出现。

### 订阅与选点

- 只导入 `proxies`，**不导入**订阅里的 rules/scripts/设置；节点名去广告词，最多 5 个订阅
- `cm4-sub-refresh.timer`：每日刷新订阅后 `restart cm4-core`
- `cm4-autoselect.timer`：开机 2 分钟 + 每日 04:00 测速（TCP + UDP），结果写 `auto-select.json`
- 面板改模式/TUN → 重写 `phone-runtime.yaml` → 重启 core 并回读校验

## 脱敏占位符

| 文件 | 占位符 | 说明 |
|---|---|---|
| `etc/cm4-panel/core.yaml` | `__MIHOMO_SECRET__` | `install.sh` 用 `controller-token` 内容替换 |
| `etc/NetworkManager/system-connections/*.nmconnection` | `psk=__WIFI_PASSWORD__` | 安装脚本检测到即跳过，需重新保存 |
| 同上 | `uuid=__UUID__` | 先用 `uuidgen` 替换 |
| `var/lib/cm4-core/phone-runtime.example.yaml` | 无 | 已删除 proxies / proxy-groups / secret |

`/etc/cm4-panel/controller-token` 不入库：`install.sh` 首次运行时 `openssl rand -hex 24` 生成，
权限 `0640 root:peng`；`core.yaml` 为 `0640 root:cm4core`。

## 常见故障

| 现象 | 先查 |
|---|---|
| 全屋断网 | `ip route` 有无 default；`cat /run/cm4-wired`；`journalctl -u cm4-route-policy -n 20` |
| 重启后没出口 | wlan0 是 `autoconnect=no`，需 `sudo cm4-uplink up <ssid>` 或接有线 |
| 面板显示出口不通但能上网 | 探针必须走裸 IP `223.5.5.5`，域名会被 fake-ip 干扰 |
| 小米后台空白 | `miwifi.HOST` 必须是 `192.168.88.1`；白名单用 `urlsplit(HOST).hostname` |
| 扫码页 404 / 不监听 | `/etc/cm4-panel` 下证书属主须为 `peng`，别用 sudo 跑测试 |
| 面板整页「TCP 不通」 | `auto-select.json` 是断网时测的，`systemctl start cm4-autoselect` 重测 |
| 屏幕不熄 / 关不掉 | `DISPLAY=:0 xset q \| grep -A2 DPMS`，Off 应为 300，Enabled/Disabled 随开关 |
| core 起不来 | `journalctl -u cm4-core -n 40`；`mihomo -t -d /var/lib/cm4-core -f /etc/cm4-panel/core.yaml` |

## 已知硬件问题

```
vcgencmd get_throttled = 0x50005
```

bit0 当前欠压、bit2 当前降频、bit16/18 开机以来发生过。表现为偶发重启、SSH 握手前断开、
卡顿。换 **5V/3A 以上（最好 5V/5A）** 电源与粗线 USB-C，否则反复欠压容易写坏 SD 卡。
