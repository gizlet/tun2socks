## 掌机透明代理服务

**tun2socks** 通过虚拟网卡（`tun-proxy0`）与 Linux 策略路由，将掌机流量透明转发至电脑、路由器或游戏加速器提供的 **SOCKS5**、**HTTP** 或 **HTTPS** 代理。无需各应用单独支持代理环境变量，商店下载、系统 OTA、AI 网关、Flutter 应用、RetroArch / PPSSPP 及各类原生游戏均可直接走代理。

- **支持 SOCKS5 / HTTP / HTTPS。** SOCKS5 同时转发 TCP 与 UDP（适配游戏联机与加速器）；HTTP 与 HTTPS 仅将 TCP 送入 TUN，UDP 自动跳过 TUN 直连物理网络，不丢包、不卡 DNS。
- **两档清晰路由范围。** 默认 **剔除本地局域网**（保住 SSH、Wi-Fi 访问、USB 直连、AirPlay、Tailscale 与局域网联机），也可按需切换为 **全部网段**。
- **隔离且故障安全。** 以服务专属非 root UID 配合最小权限 `CAP_NET_ADMIN` 运行，利用内核 UID 策略防回环、不改防火墙；停机或异常退出后自动撤销策略并恢复直连，绝不留死路由。
- **掌机手柄直接配置。** 打开 **服务 → tun2socks → 打开设置** 即可填写协议、地址、端口、选填账号密码、切换两档网段并一键测试连接。

## 开始使用

1. 连接 Wi-Fi，在商店 **服务** 分类安装 **tun2socks**。
2. 打开 **服务 → tun2socks → 打开设置**。
3. 选择代理类型（**SOCKS5** / **HTTP** / **HTTPS**），填写服务器地址与端口，选择 **剔除本地局域网** 或 **全部网段**，打开 **启用代理**。
4. 按 **测试连接** 验证代理连通性与延迟，按 **Fn** 退出设置。

基于开源项目 [xjasonlyu/tun2socks](https://github.com/xjasonlyu/tun2socks)（MIT 许可）构建。
