## Transparent proxy for your handheld

**tun2socks** creates a lightweight virtual network interface (`tun-proxy0`) and transparently forwards your handheld's traffic to an upstream **SOCKS5**, **HTTP**, or **HTTPS** proxy server on your computer, router, or game accelerator. Because routing happens at the network layer, Store downloads, OTA updates, AI gateways, Flutter apps, RetroArch / PPSSPP, and native games all work automatically without per-app proxy configuration.

- **SOCKS5, HTTP & HTTPS.** SOCKS5 forwards both TCP and UDP (including game netplay and accelerators); HTTP and HTTPS forward TCP while automatically keeping UDP out of TUN so DNS, NTP, and direct UDP traffic stay fast with zero packet drops.
- **Two clear route scopes.** Choose **Bypass LAN** (default — keeps SSH, Wi-Fi Access, USB sharing, AirPlay, Tailscale, and local LAN play direct) or **All networks** (routes every subnet through your proxy).
- **Safe by design.** Runs under its own non-root service UID with only `CAP_NET_ADMIN`, prevents routing loops via kernel UID rules (no firewall edits), and automatically restores normal routing if stopped or restarted.
- **Configure right on the handheld.** Open **Services → tun2socks → Open settings** to set your proxy type, address, port, route scope, optional credentials, and run a live connection test.

## Getting started

1. Connect the handheld to Wi-Fi and install **tun2socks** from Store → **Services**.
2. Open **Services → tun2socks → Open settings**.
3. Pick **SOCKS5**, **HTTP**, or **HTTPS**, enter your proxy server address and port, choose **Bypass LAN** or **All networks**, and turn on **Enable proxy**.
4. Press **Test connection** to verify proxy reachability and tunnel latency. Press **Fn** to leave settings.

Powered by the open-source [xjasonlyu/tun2socks](https://github.com/xjasonlyu/tun2socks) (MIT).
