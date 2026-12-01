//! KiteCore mobile-native extensions:
//! 1. UID Port Cloaking (`CloakListener`) against anti-proxy port scanners
//! 2. Foreground-only app network guard (`ForegroundGuard`)
//! 3. Deep Node Inspector (`inspect_node`: jitter/ping, outbound TTL traceroute, AI/CF unlock)
//! 4. Dual-WAN (Wi-Fi + 5G) state & Hotspot client ARP discovery

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

static PORT_CLOAK_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn is_port_cloak_enabled() -> bool {
    PORT_CLOAK_ENABLED.load(Ordering::Relaxed)
}

pub fn set_port_cloak_enabled(enabled: bool) {
    PORT_CLOAK_ENABLED.store(enabled, Ordering::Relaxed);
}

static ALLOWED_UID_CACHE: OnceLock<RwLock<(Instant, HashSet<u32>, bool)>> = OnceLock::new();

fn allowed_uids() -> (HashSet<u32>, bool) {
    let lock = ALLOWED_UID_CACHE.get_or_init(|| {
        RwLock::new((
            Instant::now() - Duration::from_secs(60),
            HashSet::new(),
            false,
        ))
    });
    {
        let guard = lock.read();
        if guard.0.elapsed() < Duration::from_secs(15) {
            return (guard.1.clone(), guard.2);
        }
    }
    let mut set = HashSet::new();
    set.insert(0); // root
    set.insert(2000); // adb shell
    let mut android_env = false;
    if let Ok(text) = std::fs::read_to_string("/data/system/packages.list") {
        android_env = true;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(pkg), Some(uid_str)) = (parts.next(), parts.next())
                && (pkg == "a.moxue.kite" || pkg == "io.github.kite")
                && let Ok(uid) = uid_str.parse::<u32>()
            {
                set.insert(uid);
            }
        }
    }
    let mut guard = lock.write();
    *guard = (Instant::now(), set.clone(), android_env);
    (set, android_env)
}

pub fn refresh_allowed_uids() -> Vec<u32> {
    if let Some(lock) = ALLOWED_UID_CACHE.get() {
        let mut guard = lock.write();
        guard.0 = Instant::now() - Duration::from_secs(60);
    }
    let (set, _) = allowed_uids();
    let mut v: Vec<u32> = set.into_iter().collect();
    v.sort_unstable();
    v
}

/// Resolve peer UID for an established loopback TCP connection by reading `/proc/net/tcp{,6}`.
fn lookup_loopback_peer_uid(peer: SocketAddr) -> Option<u32> {
    let target_port = peer.port();
    let hex_target = match peer.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // /proc/net/tcp stores IPv4 in host-endian (little-endian on arm64/x86_64)
            let val = u32::from_ne_bytes(o);
            format!("{val:08X}:{target_port:04X}")
        }
        IpAddr::V6(v6) => {
            let s = v6.octets();
            let w0 = u32::from_ne_bytes([s[0], s[1], s[2], s[3]]);
            let w1 = u32::from_ne_bytes([s[4], s[5], s[6], s[7]]);
            let w2 = u32::from_ne_bytes([s[8], s[9], s[10], s[11]]);
            let w3 = u32::from_ne_bytes([s[12], s[13], s[14], s[15]]);
            format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}:{target_port:04X}")
        }
    };
    let path = if peer.is_ipv4() {
        "/proc/net/tcp"
    } else {
        "/proc/net/tcp6"
    };
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() > 7 && cols[1].eq_ignore_ascii_case(&hex_target) {
            return cols[7].parse::<u32>().ok();
        }
    }
    None
}

fn rst_close_stream(stream: tokio::net::TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(stream);
}

/// Axum listener wrapper that drops/RSTs unauthorized local port-scanner connections.
pub struct CloakListener {
    inner: tokio::net::TcpListener,
}

impl CloakListener {
    pub fn new(inner: tokio::net::TcpListener) -> Self {
        Self { inner }
    }
}

impl axum::serve::Listener for CloakListener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    if is_port_cloak_enabled() && addr.ip().is_loopback() {
                        let (allowed, is_android) = allowed_uids();
                        if is_android
                            && let Some(uid) = lookup_loopback_peer_uid(addr)
                            && !allowed.contains(&uid)
                        {
                            tracing::debug!(uid, %addr, "CloakListener blocked unauthorized local port scan");
                            rst_close_stream(stream);
                            continue;
                        }
                    }
                    return (stream, addr);
                }
                Err(err) => {
                    tracing::warn!("API accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

// ---------------------------------------------------------------------------
// 2. Foreground-only app guard ("切后台 30 秒自动断网")
// ---------------------------------------------------------------------------

struct FgGuardInner {
    restricted_prefixes: Vec<String>,
    last_fg_prefix: HashMap<String, Instant>,
    current_fg: String,
}

static FG_GUARD: OnceLock<RwLock<FgGuardInner>> = OnceLock::new();

fn fg_guard() -> &'static RwLock<FgGuardInner> {
    FG_GUARD.get_or_init(|| {
        RwLock::new(FgGuardInner {
            restricted_prefixes: Vec::new(),
            last_fg_prefix: HashMap::new(),
            current_fg: String::new(),
        })
    })
}

fn norm_pname(name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    trimmed.chars().take(15).collect()
}

pub fn update_foreground_state(foreground: Option<&str>, restricted: Option<Vec<String>>) {
    let mut g = fg_guard().write();
    let now = Instant::now();
    if let Some(fg) = foreground {
        let p = norm_pname(fg);
        if !p.is_empty() {
            g.current_fg = p.clone();
            g.last_fg_prefix.insert(p, now);
        }
    }
    if let Some(list) = restricted {
        g.restricted_prefixes = list
            .into_iter()
            .map(|s| norm_pname(&s))
            .filter(|s| !s.is_empty())
            .collect();
    }
}

/// Returns true if the process is configured as foreground-only and has been in the background > 30s.
pub fn should_block_background_app(process_name: Option<&str>) -> bool {
    let Some(proc_raw) = process_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let g = fg_guard().read();
    if g.restricted_prefixes.is_empty() {
        return false;
    }
    let p = norm_pname(proc_raw);
    if !g
        .restricted_prefixes
        .iter()
        .any(|r| p == *r || p.starts_with(r) || r.starts_with(&p))
    {
        return false;
    }
    if g.current_fg == p {
        return false;
    }
    match g.last_fg_prefix.get(&p) {
        Some(ts) => ts.elapsed() > Duration::from_secs(30),
        None => true,
    }
}

// ---------------------------------------------------------------------------
// 3. Dual-WAN (Wi-Fi + 5G) & Hotspot state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct DualWanConfig {
    pub enabled: bool,
    pub wifi_iface: String,
    pub cell_iface: String,
    /// Apps (15-char prefixes) pinned to 5G cellular interface for low-latency / anti-bad-wifi
    pub cell_apps: Vec<String>,
    /// Auto-failover to 5G when Wi-Fi dial fails
    pub failover_on_stall: bool,
}

static DUAL_WAN: OnceLock<RwLock<DualWanConfig>> = OnceLock::new();

pub fn dual_wan_state() -> DualWanConfig {
    DUAL_WAN
        .get_or_init(|| RwLock::new(DualWanConfig::default()))
        .read()
        .clone()
}

pub fn set_dual_wan_state(cfg: DualWanConfig) {
    let failover = if cfg.enabled && cfg.failover_on_stall && !cfg.cell_iface.is_empty() {
        Some(cfg.cell_iface.clone())
    } else {
        None
    };
    kite_outbound::util::set_failover_cell_iface(failover);
    let lock = DUAL_WAN.get_or_init(|| RwLock::new(DualWanConfig::default()));
    *lock.write() = cfg;
}

/// Pick preferred physical egress device if Dual-WAN is active for the given process.
pub fn preferred_device_for_app(process_name: Option<&str>) -> Option<String> {
    let cfg = dual_wan_state();
    if !cfg.enabled || cfg.cell_iface.is_empty() {
        return None;
    }
    let p = process_name.map(norm_pname).unwrap_or_default();
    if !p.is_empty()
        && cfg
            .cell_apps
            .iter()
            .any(|c| norm_pname(c) == p || p.starts_with(&norm_pname(c)))
    {
        return Some(cfg.cell_iface);
    }
    None
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct HotspotClient {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub reachable: bool,
}

fn discover_arp_clients<F>(pred: F) -> Vec<HotspotClient>
where
    F: Fn(&str, &str) -> bool,
{
    let Ok(arp) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in arp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 {
            let ip = cols[0];
            let flags = cols[2];
            let mac = cols[3];
            let iface = cols[5];
            if mac == "00:00:00:00:00:00" || iface == "lo" || iface.starts_with("kite") {
                continue;
            }
            if pred(ip, iface) {
                out.push(HotspotClient {
                    ip: ip.to_string(),
                    mac: mac.to_ascii_lowercase(),
                    iface: iface.to_string(),
                    reachable: flags != "0x0",
                });
            }
        }
    }
    out
}

pub fn discover_hotspot_clients() -> Vec<HotspotClient> {
    discover_arp_clients(|ip, iface| {
        let is_tether_iface = iface.starts_with("ap")
            || iface.starts_with("softap")
            || iface.starts_with("swlan")
            || iface.starts_with("wlan1")
            || iface.starts_with("wlan2")
            || iface.starts_with("rndis")
            || iface.starts_with("usb")
            || iface.starts_with("ncm")
            || iface.starts_with("bt-pan");
        let is_tether_ip = ip.starts_with("192.168.43.")
            || ip.starts_with("192.168.42.")
            || ip.starts_with("192.168.49.");
        is_tether_iface || is_tether_ip
    })
}

fn wlan0_gateway_ip() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", "1.1.1.1"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains("dev wlan0") {
        return None;
    }
    let mut parts = text.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == "via" {
            return parts.next().map(|s| s.to_string());
        }
    }
    None
}

pub fn discover_lan_clients() -> Vec<HotspotClient> {
    let gw = wlan0_gateway_ip();
    discover_arp_clients(|ip, iface| iface == "wlan0" && gw.as_deref() != Some(ip))
}

// ---------------------------------------------------------------------------
// 3b. Per-app & Per-hotspot-client pinned node overrides (0ms hot apply)
// ---------------------------------------------------------------------------

static APP_PINS: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();
static HOTSPOT_PINS: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();

pub fn get_app_pins() -> HashMap<String, String> {
    APP_PINS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .clone()
}

pub fn set_app_pins(pins: HashMap<String, String>) {
    let mut clean = HashMap::new();
    for (k, v) in pins {
        let nk = norm_pname(&k);
        let nv = v.trim().to_string();
        if !nk.is_empty() && !nv.is_empty() {
            clean.insert(nk, nv);
        }
    }
    let lock = APP_PINS.get_or_init(|| RwLock::new(HashMap::new()));
    *lock.write() = clean;
}

pub fn get_hotspot_pins() -> HashMap<String, String> {
    HOTSPOT_PINS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .clone()
}

pub fn set_hotspot_pins(pins: HashMap<String, String>) {
    let lock = HOTSPOT_PINS.get_or_init(|| RwLock::new(HashMap::new()));
    *lock.write() = pins;
}

pub fn pinned_node_for_flow(process_name: Option<&str>, client_ip: IpAddr) -> Option<String> {
    if let Some(p) = process_name.map(norm_pname).filter(|s| !s.is_empty()) {
        let map = APP_PINS.get_or_init(|| RwLock::new(HashMap::new())).read();
        for (k, v) in map.iter() {
            if p == *k || p.starts_with(k) || k.starts_with(&p) {
                return Some(v.clone());
            }
        }
    }
    let ip_str = client_ip.to_string();
    let hmap = HOTSPOT_PINS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read();
    hmap.get(&ip_str).cloned()
}

// ---------------------------------------------------------------------------
// 4. Deep Node Inspector (Jitter, Outbound TTL Traceroute, Purity & AI Unlock)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, serde::Serialize)]
pub struct TracerouteHop {
    pub ttl: u8,
    pub ip: String,
    pub rtt_ms: u64,
    pub location: String,
    pub asn: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct DeepInspectReport {
    pub node: String,
    pub server_ip: String,
    pub min_ms: u64,
    pub avg_ms: u64,
    pub max_ms: u64,
    pub jitter_ms: u64,
    pub loss_pct: u8,
    pub samples_ms: Vec<Option<u64>>,
    pub egress_ip: String,
    pub egress_country: String,
    pub egress_colo: String,
    pub egress_isp: String,
    pub is_hosting: Option<bool>,
    pub chatgpt: String,
    pub claude: String,
    pub gemini: String,
    pub hops: Vec<TracerouteHop>,
}

/// Concurrent TTL traceroute using `/system/bin/ping` on Android (1s total for 18 hops).
pub fn trace_ipv4_route_blocking(dst: Ipv4Addr) -> Vec<TracerouteHop> {
    let dst_str = dst.to_string();
    let ping_bin = if std::path::Path::new("/system/bin/ping").exists() {
        "/system/bin/ping"
    } else {
        "ping"
    };
    let mut handles = Vec::with_capacity(18);
    for ttl in 1..=18u8 {
        let dst_s = dst_str.clone();
        let bin = ping_bin.to_string();
        handles.push(std::thread::spawn(move || {
            let t0 = Instant::now();
            let out = std::process::Command::new(bin)
                .args(["-n", "-c", "1", "-W", "1", "-t", &ttl.to_string(), &dst_s])
                .output();
            let wall_ms = t0.elapsed().as_millis().max(1) as u64;
            let Ok(out) = out else {
                return (ttl, "*".to_string(), 0, false);
            };
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            for line in text.lines() {
                let l = line.trim();
                if l.starts_with("From ") && l.contains("Time to live exceeded") {
                    if let Some(ip) = l
                        .strip_prefix("From ")
                        .and_then(|rest| rest.split([' ', ':']).next())
                        .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                    {
                        return (ttl, ip.to_string(), wall_ms, false);
                    }
                } else if l.contains("bytes from ") {
                    let ip = l
                        .split("bytes from ")
                        .nth(1)
                        .and_then(|r| r.split([':', ' ']).next())
                        .unwrap_or(&dst_s)
                        .to_string();
                    let rtt = l
                        .split("time=")
                        .nth(1)
                        .and_then(|r| r.split_whitespace().next())
                        .and_then(|v| v.parse::<f64>().ok())
                        .map(|f| f.round().max(1.0) as u64)
                        .unwrap_or(wall_ms);
                    return (ttl, ip, rtt, true);
                }
            }
            (ttl, "*".to_string(), 0, false)
        }));
    }

    let mut hops = Vec::new();
    for h in handles {
        if let Ok((ttl, ip, rtt_ms, reached)) = h.join() {
            hops.push(TracerouteHop {
                ttl,
                ip,
                rtt_ms,
                location: String::new(),
                asn: String::new(),
            });
            if reached {
                break;
            }
        }
    }
    hops
}
