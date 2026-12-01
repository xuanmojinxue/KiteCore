# KiteCore

Android Root **eBPF 透明代理**移动端定制内核（Rust + eBPF），为 [Kite](https://github.com/xuanmojinxue/Kite)（`a.moxue.kite`）提供底层数据面与控制面能力。

## 核心特性

- **无感透明劫持**：基于 TC / cgroup eBPF + TPROXY（`12345` 端口）实现全链路透明代理，不占用 Android 系统 VPN 槽位，无状态栏钥匙图标。
- **精简现代协议栈**（`kite-outbound`）：仅保留 `VLESS`（Reality / Vision / TLS / TCP / WebSocket）、`Hysteria2`（QUIC）与 `Trojan`，内置 uTLS Chrome 指纹与多目标并发竞速。
- **移动端深度定制**（`kite-core`）：
  - **API 端口隐身（`CloakListener`）**：本地控制端口（`127.0.0.1:9090`）在内核态校验对端 Socket UID，仅允许 `root` 与 `a.moxue.kite` 访问，防止三方应用扫描探测。
  - **息屏省电联动（`/kite/power`）**：息屏后自动拉长 eBPF Map 清扫周期、暂停后台探活与连接预热，亮屏瞬间恢复。
  - **Wi-Fi ↔ 5G 切网毫秒级自愈（`/kite/net-change`）**：切网瞬间清空失效连接池、释放旧网卡 QUIC 会话、刷新 DNS 缓存并平滑重绑出口网卡。
  - **节点深度检测（`/kite/node-inspect`）**：并发探测 8 连测延迟抖动与丢包、去程逐跳路由追踪、精确落地城市（`ipinfo.io`）及 AI 平台解锁检测。
  - **应用级分流与抓包跟踪**：支持按应用包名/热点客户端 IP 锁定专属节点、直连或拦截（`PolicyBlock` 同步记录至 `/kite/app-trace`），并保留真实嗅探域名。
  - **热点与局域网设备发现**：`/kite/hotspot-clients` 与 `/kite/lan-clients` 自动区分共享网卡与主 Wi-Fi 网卡，排除路由器网关地址。

## 目录结构

- `src/crates/kite-core`：控制面主程序、TPROXY 转发、DNS 解析与 HTTP API
- `src/crates/kite-ebpf` / `kite-ebpf-common`：TC / cgroup eBPF 内核程序与共享结构
- `src/crates/kite-outbound`：现代代理出站协议栈与会话池
- `src/crates/kite-config`：`.dae` 配置解析与校验
- `src/crates/kite-nfqueue`：Netfilter 队列辅助模块
- `build.sh`：交叉编译 `aarch64-unknown-linux-musl` 静态单文件二进制（内嵌 eBPF 对象）

## 编译

```bash
./build.sh --offline
```

编译产物位于 `src/target/aarch64-unknown-linux-musl/release/kite-core`。

## 配套项目与致谢

- **Android 客户端**：[xuanmojinxue/Kite](https://github.com/xuanmojinxue/Kite)
- **分流规则库**：[xuanmojinxue/kite-rules-dat](https://github.com/xuanmojinxue/kite-rules-dat)
- **上游基线**：[Wcoom/honk](https://github.com/Wcoom/honk) · [Glassyiris/honk](https://github.com/Glassyiris/honk) · [daeuniverse/dae](https://github.com/daeuniverse/dae)
