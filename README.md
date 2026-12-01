# KiteCore

专为 Android Root 环境精简定制的 **Rust + eBPF 透明代理内核**，为 [Kite](https://github.com/xuanmojinxue/Kite)（`a.moxue.kite`）提供底层转发与控制能力。

---

## 运行前置要求

- **设备架构**：`aarch64`（`arm64-v8a`）
- **运行权限**：需 **Root** 权限（用于加载 eBPF 程序、配置策略路由与 `iptables` / `TPROXY` 规则）
- **内核版本**：硬性要求 **Linux 6.1+**（[attach.rs](src/crates/kite-core/src/ebpf/real/attach.rs) 最低限制为 `6.1`；`6.1+` 自动使用 Netlink `clsact` 回退，**`6.6+` 启用原生 TCX**）
- **内核特性**：需开启 `BPF` / `BPF_SYSCALL`、`NET_CLS_BPF`（TC eBPF）及 `NETFILTER_XT_TARGET_TPROXY`
- **编译环境**（仅源码自编译需要）：Rust 工具链、`aarch64-unknown-linux-musl` 目标、LLVM/Clang（用于编译 `kite-ebpf`）

---

## 核心特性

- **eBPF + TPROXY 全链路透明接管**
  由 `kite-ebpf`（TC / cgroup）与 `kite-core`（TPROXY `12345` 端口）协同工作，实现直连快路径卸载、进程包名归属识别及免 VPN 槽位的透明代理。
- **纯粹现代出站协议栈（`kite-outbound`）**
  裁剪老旧与桌面冗余协议，聚焦 `VLESS`（Reality / Vision / TLS / TCP / WebSocket）、`Hysteria2`（QUIC）与 `Trojan`，内置 uTLS Chrome 指纹伪装、会话池预热与多目标并发竞速。
- **内核级防探测与隐私保护**
  - **Socket UID 门禁（`CloakListener`）**：本地控制 API（`127.0.0.1:9090`）在接入阶段校验对端 UID，仅放行 `root` 与 `a.moxue.kite`，阻断第三方应用端口扫描。
  - **完整连接与拦截跟踪**：直连、代理与 `PolicyBlock` 拦截请求均保留真实嗅探域名并写入 `/kite/app-trace` 与 `/connections`。
- **移动端专项能力**
  - **切网快速自愈（`/kite/net-change`）**：Wi-Fi 与蜂窝网络切换时清空旧网卡连接池、重置 QUIC 会话并刷新 DNS 缓存。
  - **息屏低功耗模式（`/kite/power`）**：按屏幕亮灭动态调节 eBPF Map 清理与后台探活频率。
  - **节点真机级诊断（`/kite/node-inspect`）**：并发执行 8 连测延迟抖动、ICMP TTL 逐跳路由追踪、精确落地归属地查询及 AI 服务解锁检测。
  - **多维度独立分流**：支持按应用包名或热点客户端 IP 热绑定专属节点、直连或拦截（`/kite/app-pins`、`/kite/hotspot-pins`），并提供 `/kite/hotspot-clients` 与 `/kite/lan-clients` 设备发现（自动排除路由器网关）。

---

## 目录结构

- `src/crates/kite-core`：控制面主程序、TPROXY 转发、DNS 解析与 HTTP 控制 API
- `src/crates/kite-ebpf` / `kite-ebpf-common`：TC / cgroup eBPF 内核程序与共享结构体
- `src/crates/kite-outbound`：现代代理出站协议栈与会话池
- `src/crates/kite-config`：`.dae` 配置语法解析与预检
- `src/crates/kite-nfqueue`：Netfilter 队列辅助模块
- `build.sh`：离线交叉编译脚本

## 编译

```bash
./build.sh --offline
```

编译产物输出至 `src/target/aarch64-unknown-linux-musl/release/kite-core`（静态单文件可执行程序，已内嵌 eBPF 对象），也可直接在 [Releases](https://github.com/xuanmojinxue/KiteCore/releases/tag/v0.4.0) 下载预编译二进制。

---

## 关联项目与致谢

- **Android 客户端**：[xuanmojinxue/Kite](https://github.com/xuanmojinxue/Kite)
- **分流规则库**：[xuanmojinxue/kite-rules-dat](https://github.com/xuanmojinxue/kite-rules-dat)
- **上游基线**：[Wcoom/honk](https://github.com/Wcoom/honk) · [Glassyiris/honk](https://github.com/Glassyiris/honk) · [daeuniverse/dae](https://github.com/daeuniverse/dae)
