# Clash Verge Google 出口 IP 与归属地提示工具

一个轻量、跨平台（Windows 10/11 & macOS）的本地网络诊断与系统托盘提示工具。无需修改 Clash Verge Rev（Mihomo）任何配置文件，即可在切换代理节点或运行模式时，实时检测 Google 流量的实际出口 IP 与归属地。

## 核心特性

- **零配置入侵**：直接通过 Mihomo 本地控制接口（Windows 命名管道 `\\.\pipe\verge-mihomo-*`、macOS Unix Socket 或 TCP `external-controller`）只读获取配置与规则。
- **实时模式与链路同步**：
  - 每 **1 秒** 同步一次 `/configs`（`mode` / `tun`）与 Google 路由链上涉及的单个代理组（`/proxies/<group>`，低 CPU 开销），并在后台每 12 秒刷新 `/rules`。
  - 双重防混拼保护：在切换 `rule / global / direct` 或切节点时立即作废旧探测，并在探测完成后再次校验状态，杜绝直连 IP 与代理定位拼接错位。
- **与无痕模式一致的 Google 定位**：
  - 请求 `https://www.google.com/maps?hl=zh-CN`（附匿名 `SOCS` Cookie，不绕过任何验证码），解析 Google 服务端识别的 `gl` 国家代码与精确坐标，并通过 BigDataCloud / Nominatim 反查中文省市。
  - 针对代理切换瞬间的 TLS 抖动支持自动重试，并在失败时自动回退 YouTube `GL` 兜底。
- **精准出口 IP 检测（支持 TUN 与非 TUN）**：
  - 优先通过 `stun.l.google.com:19302` 获取走 Google 路由链的真实出口 IP（TUN 模式下直连 UDP，非 TUN 模式下自动通过 `mixed-port` 的 SOCKS5 `UDP ASSOCIATE` 转发）。
  - 若节点未开 UDP 或 STUN 不通，仅在确认默认 HTTPS 路由与 Google 落地节点相同时才回退 HTTPS 探测，防止分流串线。
- **系统托盘 / 菜单栏交互**：
  - **Windows**：动态绘制两位国家/状态徽标（蓝 `US` / 青 `SG`/`JP`/`HK` / 红 `CN` 警告 / 灰 `DI` 直连 / 橙 `..` 检测中 / 灰 `--` 未连接），左键单击重弹通知、双击立即重测、右键菜单支持复制、无痕浏览器打开 Google 核对、查看日志、退出。
  - **macOS**：顶部菜单栏国旗与国家代码（`🇺🇸 US` / `🔴 CN`）及原生通知横幅。

## 快速安装与使用

### Windows 10 / 11

1. 确保已安装 **Python 3.9+**（安装时勾选 `Add Python to PATH`）和 **Clash Verge Rev**。
2. 双击运行 `setup_windows.bat`：
   - 自动创建本地 `.venv` 并安装 `pywin32`、`Pillow`。
   - 自动注册登录自启（`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ClashVergeGoogleIpNotifier`，以 `--silent` 静默启动）。
   - 自动启动托盘程序。
3. 日常管理脚本：
   - `start.bat`：后台静默启动（无控制台窗口）
   - `stop.bat`：优雅停止并清理托盘图标
   - `install_startup.bat` / `uninstall_startup.bat`：安装 / 卸载开机自启

### macOS

1. 确保已安装 **Python 3.9+** 和 **Clash Verge Rev**。
2. 在终端运行：
   ```bash
   chmod +x *.sh
   ./setup_macos.sh
   ```
   脚本会自动创建 `.venv`、安装 `rumps`、写入并加载 `~/Library/LaunchAgents/com.clashverge.google-ip-notifier.plist`。
3. 日常管理脚本：`./start_macos.sh`、`./stop_macos.sh`、`./uninstall_macos.sh`。

## 命令行参数

```bash
python google_ip_notifier.py --test-once       # 执行单次检测并输出 JSON
python google_ip_notifier.py --silent          # 静默启动（首次连接不弹窗）
python google_ip_notifier.py --stop            # 优雅停止已运行的实例
python google_ip_notifier.py --group "Proxy"   # 手动指定 Google 所走代理组
python google_ip_notifier.py --poll-interval 2 # 自定义轮询间隔（秒）
```

## 隐私与免责声明

- 本工具仅读取本地 Mihomo 控制接口并在节点变更时发起低频只读网络请求，不转发流量，不修改 Clash 配置，也不绕过任何访问控制或验证码机制。
- 运行日志 `notifier.log` 与 PID 文件 `notifier.pid` 包含本地出口 IP 与节点名称，已在 `.gitignore` 中排除，切勿提交到公开仓库。
- 本工具仅用于个人本地网络出口诊断与学习研究，请遵守所在国家/地区法律法规与第三方服务条款，勿用于高频批量探测。
