//! Clash-compatible REST API server for zashboard / Metacubexd dashboards.
//!
//! Enabled via `experimental.clash_api.external_controller` and compiled in
//! with the `clash-api` cargo feature (on by default). Implements the
//! sing-box `experimental/clashapi` minimal endpoint set: proxies, rules,
//! connections, configs/mode, delay tests, cache flush, log/traffic
//! websocket streams (with a chunked-HTTP fallback for plain GET clients),
//! `/dns/query`, proxy providers, and optional external UI hosting with
//! automatic dashboard download.

pub mod doh;
pub mod logs;
mod score;
pub mod ui;

use axum::{
    Router,
    body::Body,
    extract::{
        FromRequestParts, Path, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, post},
};
use bytes::Bytes;
use kite_config::Config;
use kite_config::group::GroupPolicy;
use kite_config::node::{Group, Node};
use kite_config::types::NodeProtocol;
use kite_outbound::alive::{AliveDialerSet, HealthCheckError, IpVersion, ProbeDomain, ProbeTicket};
use kite_outbound::group::SelectionNetwork;
use kite_outbound::group::{GroupManager, SharedGroupManager};
use kite_outbound::urltest::{
    speedtest_node_in_generation, urltest_group_with_feedback,
    urltest_node_in_generation_with_feedback,
};
use std::sync::{Arc, Weak};
use std::time::Duration;

const STREAM_CHANNEL_CAPACITY: usize = 16;
const CONNECTION_INTERVAL_BUCKETS_MS: [u64; 9] =
    [100, 200, 500, 1_000, 2_000, 5_000, 10_000, 30_000, 60_000];

/// Lazily populated fan-out for high-frequency API streams. A sampler checks
/// receiver count before it snapshots or serializes any data.
pub struct StreamSamplers {
    connections: dashmap::DashMap<Duration, tokio::sync::broadcast::Sender<Arc<Bytes>>>,
    traffic: tokio::sync::broadcast::Sender<Arc<Bytes>>,
    traffic_started: std::sync::atomic::AtomicBool,
    memory: tokio::sync::broadcast::Sender<Arc<Bytes>>,
    memory_started: std::sync::atomic::AtomicBool,
}

impl StreamSamplers {
    pub fn new() -> Self {
        let (traffic, _) = tokio::sync::broadcast::channel(STREAM_CHANNEL_CAPACITY);
        let (memory, _) = tokio::sync::broadcast::channel(STREAM_CHANNEL_CAPACITY);
        Self {
            connections: dashmap::DashMap::new(),
            traffic,
            traffic_started: std::sync::atomic::AtomicBool::new(false),
            memory,
            memory_started: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Default for StreamSamplers {
    fn default() -> Self {
        Self::new()
    }
}

use crate::mode::{DatapathFlagsHandle, ModeState, SharedModeState};

pub struct ClashState {
    pub config: Arc<tokio::sync::RwLock<Arc<Config>>>,
    /// Access only while holding `config`; reload publishes both under that lock.
    pub diagnostics: crate::config_diagnostics::SharedDiagnostics,
    pub stats: Arc<crate::stats::StatsManager>,
    pub alive_set: Arc<AliveDialerSet>,
    /// Hot-swappable group manager cell; a config reload swaps the inner
    /// manager and this API sees the new groups on the next request.
    pub group_manager: SharedGroupManager,
    pub cache_db: Option<Arc<crate::state::cache::CacheDb>>,
    pub connection_tracker: Arc<crate::connection_tracker::ConnectionTracker>,
    pub proxy_registry: Arc<kite_outbound::proxy::ProxyRegistry>,
    /// Hot-swappable runtime generation cell; delay measurements resolve
    /// their node's runtime through it so session protocols probe over the
    /// same generation-warm session the data path uses.
    pub runtime_registry: kite_outbound::runtime::SharedRuntimeRegistry,
    /// Shared clash mode + GLOBAL selection (also held by the control
    /// plane, which applies the mode override on the outbound path).
    pub mode_state: SharedModeState,
    /// Sole writer for mode/global persistence and datapath policy flags.
    pub datapath_flags: DatapathFlagsHandle,
    pub control: Option<crate::control::ControlClient>,
    pub ui_download: Arc<tokio::sync::Mutex<Option<ui::UiDownloadTask>>>,
    /// Bearer secret from `experimental.clash_api.secret`; empty = no auth.
    pub secret: String,
    /// Shared connection pool (ready-pool hit/miss metrics in `/stats`).
    pub connection_pool: Arc<crate::pool::ConnectionPool>,
    /// External UI directory (`experimental.clash_api.external_ui`).
    pub external_ui: String,
    /// Traffic router; the external-UI download routes its fetch through it
    /// like user traffic.
    pub router: Arc<tokio::sync::RwLock<crate::routing::Router>>,
    /// Active-level handle for the Clash API tracing layer.
    pub log_handle: logs::ClashLogHandle,
    pub dns_service: crate::dns::DnsService,
    /// Shared lazy samplers for high-fanout websocket/HTTP streams.
    pub stream_samplers: Arc<StreamSamplers>,
}

pub fn router(state: Arc<ClashState>) -> Router {
    let mut app = Router::new()
        .route("/", get(hello))
        .route("/version", get(version))
        .route("/kite/status", get(get_kite_status))
        .route("/kite/reload", post(post_kite_reload))
        .route("/kite/power", post(post_kite_power))
        .route("/kite/net-change", post(post_kite_net_change))
        .route("/kite/route-test", get(get_kite_route_test))
        .route("/kite/app-stats", get(get_kite_app_stats))
        .route("/kite/app-trace", get(get_kite_app_trace))
        .route("/kite/node-scores", get(get_kite_node_scores))
        .route("/kite/cloak", post(post_kite_cloak))
        .route("/kite/foreground", post(post_kite_foreground))
        .route("/kite/node-inspect", get(get_kite_node_inspect))
        .route("/kite/hotspot-clients", get(get_kite_hotspot_clients))
        .route("/kite/lan-clients", get(get_kite_lan_clients))
        .route("/kite/app-pins", get(get_kite_app_pins).post(post_kite_app_pins))
        .route(
            "/kite/hotspot-pins",
            get(get_kite_hotspot_pins).post(post_kite_hotspot_pins),
        )
        .route(
            "/kite/dual-wan",
            get(get_kite_dual_wan).post(post_kite_dual_wan),
        )
        .route(
            "/configs",
            get(get_configs).put(put_configs).patch(patch_configs),
        )
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy).put(put_proxy))
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route("/proxies/{name}/speed", get(get_proxy_speed))
        .route("/group/{name}/delay", get(get_group_delay))
        .route("/rules", get(get_rules))
        .route(
            "/connections",
            get(get_connections).delete(delete_connections),
        )
        .route("/connections/{id}", delete(delete_connection))
        .route("/traffic", get(get_traffic))
        .route("/memory", get(get_memory))
        .route("/stats", get(get_outbound_stats))
        .route("/logs", get(get_logs))
        .route("/dns/query", get(get_dns_query))
        .route("/cache/fakeip/flush", post(flush_fakeip))
        .route("/cache/dns/flush", post(flush_dns))
        .route("/providers/proxies", get(get_proxy_providers))
        .route("/providers/rules", get(get_rule_providers))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // Dashboards are served from a different origin; allow cross-origin
    // calls the same way sing-box does (AccessControlAllowOrigin: *).
    let _ = &state.external_ui;
    let _ = &state.ui_download;
    app.layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

async fn bind_listener(
    listen: std::net::SocketAddr,
    connection_tracker: &crate::connection_tracker::ConnectionTracker,
) -> Option<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(listen).await {
        Ok(listener) => {
            connection_tracker.enable();
            Some(listener)
        }
        Err(error) => {
            tracing::error!("clash API failed to bind {}: {}", listen, error);
            None
        }
    }
}

pub async fn serve(state: Arc<ClashState>, listen: std::net::SocketAddr) {
    KITE_START_TIME.get_or_init(std::time::Instant::now);
    let Some(listener) = bind_listener(listen, &state.connection_tracker).await else {
        return;
    };
    spawn_mobile_guardians(Arc::clone(&state));
    let app = router(state.clone());
    tracing::info!("clash API listening on http://{listen} (UID port cloak enabled)");
    let cloaked = crate::kite_ext::CloakListener::new(listener);
    if let Err(error) = axum::serve(cloaked, app).await {
        tracing::error!("clash API server error: {}", error);
        state.connection_tracker.disable_api();
    }
}

/// Optional websocket upgrade: `None` when the request has no valid WS
/// handshake headers (plain GET). Used so endpoints can serve both the
/// JSON document and the WS stream on the same path.
struct MaybeWs(Option<WebSocketUpgrade>);

impl<S> FromRequestParts<S> for MaybeWs
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .ok(),
        ))
    }
}

/// When `secret` is configured, every request needs
/// `Authorization: Bearer <secret>` — except websocket upgrades, which may
/// pass `?token=<secret>` because browsers cannot set headers on WS
/// handshakes. The query token is percent-decoded before comparison so
/// secrets containing reserved characters (`+`, `=`, `&`, ...) match.
/// Failures get 401 `{"message":"Unauthorized"}`.
async fn auth_middleware(
    State(s): State<Arc<ClashState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if s.secret.is_empty() {
        return next.run(req).await;
    }

    let is_ws_upgrade = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if is_ws_upgrade
        && let Some(token) = req
            .uri()
            .query()
            .and_then(|q| query_param(q, "token"))
            .filter(|t| !t.is_empty())
    {
        let decoded = percent_encoding::percent_decode_str(token).decode_utf8_lossy();
        if decoded.as_ref() == s.secret.as_str() {
            return next.run(req).await;
        }
        return unauthorized();
    }

    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|h| h == format!("Bearer {}", s.secret))
        .unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        unauthorized()
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"message": "Unauthorized"})),
    )
        .into_response()
}

/// Extract `key` from a raw `a=1&b=2` query string. The value is returned
/// verbatim (not percent-decoded); callers decode as needed — the WS auth
/// path percent-decodes the token before comparing it to the secret.
fn query_param<'q>(query: &'q str, key: &str) -> Option<&'q str> {
    query.split('&').find_map(|pair| {
        pair.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    })
}

/// JSON error body in the clash `{"message": ...}` shape.
fn error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"message": message}))).into_response()
}

/// GET / — health check; redirects browsers to the UI when one is hosted.
async fn hello(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    let accepts_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("application/json"))
        .unwrap_or(false);
    if !s.external_ui.is_empty() && !accepts_json {
        // 302 Found, same as a dashboard would follow after login.
        return Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, "/ui/")
            .body(axum::body::Body::empty())
            .expect("static redirect response");
    }
    Json(serde_json::json!({"hello": "clash"})).into_response()
}

/// GET /version — version info enabling premium/meta features in dashboards.
async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "version": concat!("KiteCore ", env!("KITE_VERSION")),
        "premium": true,
        "meta": true,
    }))
}

static KITE_START_TIME: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
static KITE_CONFIG_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub(crate) fn set_config_path(path: std::path::PathBuf) {
    let _ = KITE_CONFIG_PATH.set(path);
}

/// GET /kite/status — single-request status & traffic snapshot for Kite Android app.
async fn get_kite_status(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let uptime_sec = KITE_START_TIME
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs();
    let config = s.config.read().await;
    let group_manager = s.group_manager.read().clone();
    let mut groups = serde_json::Map::new();
    for group in &config.groups {
        let now = resolve_group_now(group, &group_manager);
        groups.insert(group.name.clone(), serde_json::Value::String(now));
    }
    let stats_snap = s.stats.snapshot();
    let mut up_total: u64 = 0;
    let mut down_total: u64 = 0;
    let mut node_traffic = serde_json::Map::new();
    for (name, st) in stats_snap {
        up_total = up_total.saturating_add(st.tx_bytes);
        down_total = down_total.saturating_add(st.rx_bytes);
        node_traffic.insert(name, serde_json::json!([st.tx_bytes, st.rx_bytes]));
    }
    let active_connections = s.connection_tracker.snapshot().len();
    let power_mode = if kite_outbound::alive::is_sleep_mode() {
        "sleep"
    } else {
        "active"
    };
    let ebpf_direct_bytes = crate::ebpf::EBPF_DIRECT_BYTES.load(std::sync::atomic::Ordering::Relaxed);
    let ebpf_direct_packets =
        crate::ebpf::EBPF_DIRECT_PACKETS.load(std::sync::atomic::Ordering::Relaxed);
    Json(serde_json::json!({
        "core": "KiteCore",
        "version": concat!("KiteCore ", env!("KITE_VERSION")),
        "power_mode": power_mode,
        "port_cloak": crate::kite_ext::is_port_cloak_enabled(),
        "dual_wan": crate::kite_ext::dual_wan_state(),
        "uptime_sec": uptime_sec,
        "rss_bytes": rss_bytes(),
        "active_connections": active_connections,
        "up_total": up_total,
        "down_total": down_total,
        "ebpf_direct_bytes": ebpf_direct_bytes,
        "ebpf_direct_packets": ebpf_direct_packets,
        "groups": groups,
        "node_traffic": node_traffic,
    }))
}

/// POST /kite/reload — validate config.dae first, then trigger SIGHUP hot-reload without dropping connections.
async fn post_kite_reload() -> Response {
    let path = KITE_CONFIG_PATH
        .get()
        .and_then(|p| p.to_str())
        .unwrap_or("/data/adb/kite-core/config.dae");
    let mut diagnostics = Vec::new();
    if let Err(err) = crate::load_operator_config(path, &mut diagnostics) {
        let detail = if diagnostics.is_empty() {
            err.to_string()
        } else {
            diagnostics
                .iter()
                .map(|d| match d.line {
                    Some(l) => format!("第 {l} 行: {}", d.message),
                    None => d.message.to_string(),
                })
                .collect::<Vec<_>>()
                .join("; ")
        };
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "reloaded": false,
                "error": detail,
            })),
        )
            .into_response();
    }
    let rc = unsafe { libc::kill(libc::getpid(), libc::SIGHUP) };
    if rc == 0 {
        Json(serde_json::json!({"reloaded": true})).into_response()
    } else {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to signal SIGHUP reload",
        )
    }
}

#[derive(Debug, serde::Deserialize)]
struct PowerBody {
    mode: String,
}

/// POST /kite/power — toggle screen-off low-power mode (`{"mode": "sleep" | "active"}`).
async fn post_kite_power(State(s): State<Arc<ClashState>>, body: Bytes) -> Response {
    let parsed: PowerBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
    };
    let sleep = parsed.mode.eq_ignore_ascii_case("sleep") || parsed.mode.eq_ignore_ascii_case("off");
    apply_power_mode(&s, sleep).await;
    Json(serde_json::json!({
        "power_mode": if sleep { "sleep" } else { "active" }
    }))
    .into_response()
}

async fn apply_power_mode(s: &Arc<ClashState>, sleep: bool) {
    if kite_outbound::alive::set_sleep_mode(sleep) {
        if sleep {
            s.connection_pool.clear();
            let reg = Arc::clone(&s.runtime_registry.read());
            reg.release_all_warm_sessions().await;
            tracing::info!("KiteCore entered low-power sleep mode");
        } else {
            tracing::info!("KiteCore resumed active mode");
        }
    }
}

/// POST /kite/net-change — instant Wi-Fi <-> 5G self-healing without dropping live healthy flows.
async fn post_kite_net_change(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    heal_network_change(&s).await;
    Json(serde_json::json!({"healed": true}))
}

async fn heal_network_change(s: &Arc<ClashState>) {
    s.connection_pool.clear();
    let _ = s.dns_service.flush_cache().await;
    let reg = Arc::clone(&s.runtime_registry.read());
    reg.release_all_warm_sessions().await;
    unsafe {
        libc::kill(libc::getpid(), libc::SIGHUP);
    }
    tracing::info!("KiteCore completed network-change self-healing");
}

#[derive(Debug, Default, serde::Deserialize)]
struct RouteTestQuery {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    process: String,
}

/// GET /kite/route-test?domain=xxx&process=yyy — evaluate routing rule hit for diagnostics.
async fn get_kite_route_test(
    State(s): State<Arc<ClashState>>,
    Query(q): Query<RouteTestQuery>,
) -> Json<serde_json::Value> {
    let clean_dom = q
        .domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let proc_opt = {
        let p = q.process.trim();
        (!p.is_empty()).then(|| p.to_string())
    };
    let synthetic_public = std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));
    let (dst_ip, dom_opt, resolved_ip) = if let Ok(ip) = clean_dom.parse::<std::net::IpAddr>() {
        (ip, None, Some(ip))
    } else if !clean_dom.is_empty() {
        let query = crate::dns::forwarder::build_dns_query(&clean_dom, 1);
        let dns_ip = match tokio::time::timeout(
            std::time::Duration::from_millis(1200),
            s.dns_service
                .resolve(&query, crate::dns::query::IngressProfile::Api),
        )
        .await
        {
            Ok(Ok(resp)) => doh::response_json(&clean_dom, 1, &resp)
                .get("Answer")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        item.get("data")
                            .and_then(|d| d.as_str())
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            .filter(|ip| !ip.is_unspecified())
                    })
                }),
            _ => None,
        };
        (
            dns_ip.unwrap_or(synthetic_public),
            Some(clean_dom.clone()),
            dns_ip,
        )
    } else {
        (synthetic_public, None, None)
    };
    let conn = crate::routing::ConnectionInfo {
        domain: dom_opt,
        dst_ip,
        dst_port: 443,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 2)),
        src_port: 54321,
        protocol: "tcp",
        process_name: proc_opt.clone(),
        mac: None,
        dscp: None,
    };
    let router = s.router.read().await;
    let (action, matched) = router.route_action(&conn);
    let (rule_type, rule_payload, rule_name) = match matched {
        Some(m) => (
            m.rule_type.to_string(),
            m.rule_payload.to_string(),
            m.rule_name.to_string(),
        ),
        None => ("FALLBACK".to_string(), String::new(), "fallback".to_string()),
    };
    Json(serde_json::json!({
        "domain": clean_dom,
        "resolved_ip": resolved_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        "process": proc_opt.unwrap_or_default(),
        "outbound": action.outbound,
        "rule_type": rule_type,
        "rule_payload": rule_payload,
        "rule_name": rule_name,
    }))
}

async fn get_kite_app_stats(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let apps = s.connection_tracker.app_stats_snapshot();
    Json(serde_json::json!({ "apps": apps }))
}

#[derive(Debug, Default, serde::Deserialize)]
struct AppTraceQuery {
    #[serde(default)]
    process: String,
    #[serde(default)]
    only_blocked: bool,
    limit: Option<usize>,
}

async fn get_kite_app_trace(
    State(s): State<Arc<ClashState>>,
    Query(q): Query<AppTraceQuery>,
) -> Json<serde_json::Value> {
    let limit = q.limit.unwrap_or(100).clamp(1, 300);
    let proc_filter = (!q.process.trim().is_empty()).then_some(q.process.as_str());
    let events = s
        .connection_tracker
        .recent_traces(proc_filter, q.only_blocked, limit);
    Json(serde_json::json!({ "events": events }))
}

async fn get_kite_node_scores(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let rel = s.alive_set.reliability_snapshot();
    let mut map = serde_json::Map::new();
    for (name, (score, ok, fail, consec)) in rel {
        map.insert(
            name,
            serde_json::json!({
                "score": score,
                "ok": ok,
                "fail": fail,
                "consecutive_fail": consec,
            }),
        );
    }
    Json(serde_json::json!({ "scores": map }))
}

#[derive(Debug, serde::Deserialize)]
struct CloakBody {
    enabled: Option<bool>,
}

async fn post_kite_cloak(body: Bytes) -> Json<serde_json::Value> {
    if let Ok(parsed) = serde_json::from_slice::<CloakBody>(&body)
        && let Some(en) = parsed.enabled
    {
        crate::kite_ext::set_port_cloak_enabled(en);
    }
    let uids = crate::kite_ext::refresh_allowed_uids();
    Json(serde_json::json!({
        "port_cloak": crate::kite_ext::is_port_cloak_enabled(),
        "allowed_uids": uids,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct ForegroundBody {
    foreground: Option<String>,
    restricted: Option<Vec<String>>,
}

async fn post_kite_foreground(body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<ForegroundBody>(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid json");
    };
    crate::kite_ext::update_foreground_state(parsed.foreground.as_deref(), parsed.restricted);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn get_kite_hotspot_clients() -> Json<serde_json::Value> {
    let clients = crate::kite_ext::discover_hotspot_clients();
    Json(serde_json::json!({ "clients": clients }))
}

async fn get_kite_lan_clients() -> Json<serde_json::Value> {
    let clients = crate::kite_ext::discover_lan_clients();
    Json(serde_json::json!({ "clients": clients }))
}

async fn get_kite_app_pins() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "pins": crate::kite_ext::get_app_pins() }))
}

async fn post_kite_app_pins(body: Bytes) -> Response {
    let Ok(pins) = serde_json::from_slice::<std::collections::HashMap<String, String>>(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid app pins map");
    };
    crate::kite_ext::set_app_pins(pins);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn get_kite_hotspot_pins() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "pins": crate::kite_ext::get_hotspot_pins() }))
}

async fn post_kite_hotspot_pins(body: Bytes) -> Response {
    let Ok(pins) = serde_json::from_slice::<std::collections::HashMap<String, String>>(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid hotspot pins map");
    };
    crate::kite_ext::set_hotspot_pins(pins);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn get_kite_dual_wan() -> Json<serde_json::Value> {
    Json(serde_json::to_value(crate::kite_ext::dual_wan_state()).unwrap_or_default())
}

async fn post_kite_dual_wan(body: Bytes) -> Response {
    let Ok(cfg) = serde_json::from_slice::<crate::kite_ext::DualWanConfig>(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid dual_wan config");
    };
    crate::kite_ext::set_dual_wan_state(cfg.clone());
    Json(serde_json::to_value(cfg).unwrap_or_default()).into_response()
}

#[derive(Debug, serde::Deserialize)]
struct NodeInspectQuery {
    name: String,
}

fn zh_city_hint(city: &str) -> &str {
    match city {
        "Coventry" => "考文垂",
        "London" => "伦敦",
        "Manchester" => "曼彻斯特",
        "Los Angeles" => "洛杉矶",
        "San Jose" => "圣何塞",
        "Seattle" => "西雅图",
        "New York" => "纽约",
        "Tokyo" => "东京",
        "Osaka" => "大阪",
        "Singapore" => "新加坡",
        "Hong Kong" => "香港",
        "Frankfurt" | "Frankfurt am Main" => "法兰克福",
        "Amsterdam" => "阿姆斯特丹",
        "Seoul" => "首尔",
        "Taipei" => "台北",
        _ => "",
    }
}

async fn fetch_json_body(
    client: &crate::marked_http::Client,
    url_str: &str,
) -> Option<serde_json::Value> {
    let url = reqwest::Url::parse(url_str).ok()?;
    let headers = http::HeaderMap::new();
    let resp = client
        .get(&url, &headers, Duration::from_millis(2000))
        .await
        .ok()?;
    let mut body_bytes = Vec::with_capacity(1024);
    let mut body = resp.into_body();
    while body_bytes.len() < 4096 {
        match body.chunk().await {
            Ok(Some(chunk)) => body_bytes.extend_from_slice(&chunk),
            _ => break,
        }
    }
    serde_json::from_slice::<serde_json::Value>(&body_bytes).ok()
}

async fn lookup_ip_geo(
    client: &crate::marked_http::Client,
    ip: &str,
    prefer_ipinfo: bool,
) -> (String, String, Option<bool>) {
    if let Ok(addr) = ip.parse::<std::net::IpAddr>()
        && (addr.is_loopback()
            || matches!(addr, std::net::IpAddr::V4(v4) if v4.is_private() || v4.is_link_local()))
    {
        return ("内网/本地".to_string(), "LAN".to_string(), None);
    }

    let ipapi_url = format!(
        "http://ip-api.com/json/{ip}?fields=country,countryCode,city,isp,as,hosting&lang=zh-CN"
    );
    let ipapi_fut = fetch_json_body(client, &ipapi_url);
    let ipinfo_url = format!("https://ipinfo.io/{ip}/json");
    let ipinfo_fut = async {
        if prefer_ipinfo {
            fetch_json_body(client, &ipinfo_url).await
        } else {
            None
        }
    };
    let (val_api, val_info) = tokio::join!(ipapi_fut, ipinfo_fut);

    let mut country = val_api
        .as_ref()
        .and_then(|v| v.get("country").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let mut city = val_api
        .as_ref()
        .and_then(|v| v.get("city").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let mut isp = val_api
        .as_ref()
        .and_then(|v| {
            v.get("isp")
                .and_then(|s| s.as_str())
                .or_else(|| v.get("as").and_then(|s| s.as_str()))
        })
        .unwrap_or("")
        .to_string();
    let hosting = val_api
        .as_ref()
        .and_then(|v| v.get("hosting").and_then(|s| s.as_bool()));

    if let Some(info) = val_info.as_ref() {
        let info_city = info.get("city").and_then(|s| s.as_str()).unwrap_or("");
        let info_country = info.get("country").and_then(|s| s.as_str()).unwrap_or("");
        let info_org = info.get("org").and_then(|s| s.as_str()).unwrap_or("");
        if country.is_empty() && !info_country.is_empty() {
            country = info_country.to_string();
        }
        if !info_city.is_empty() {
            let zh = zh_city_hint(info_city);
            city = if !zh.is_empty() {
                format!("{zh} ({info_city})")
            } else {
                info_city.to_string()
            };
        }
        if isp.is_empty() && !info_org.is_empty() {
            isp = info_org.to_string();
        }
    }

    let loc = if !city.is_empty() && city != country {
        format!("{country} {city}").trim().to_string()
    } else {
        country
    };
    (loc, isp, hosting)
}

async fn get_kite_node_inspect(
    State(s): State<Arc<ClashState>>,
    Query(q): Query<NodeInspectQuery>,
) -> Response {
    let config = s.config.read().await;
    let Some(node) = config.nodes.iter().find(|n| n.name == q.name).cloned() else {
        return error_response(StatusCode::NOT_FOUND, "node not found");
    };
    let (group_manager, generation, _ticket) = {
        let manager = s.group_manager.read();
        let (generation, ticket) = s.alive_set.clash_node_ticket(&node, &s.runtime_registry);
        (Arc::clone(&manager), generation, ticket)
    };
    drop(config);
    let Some(entry) = s.proxy_registry.find(node.protocol()) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "no handler for the node protocol",
        );
    };
    let tcp = entry.tcp.clone();
    let warmable = entry.warmable.clone();
    let cancel = kite_outbound::alive::ProbeCancellation::default();

    // 1. Resolve node server IP & run root TTL traceroute concurrently with jitter samples
    let raw_host = if let Ok(sa) = node.address.parse::<std::net::SocketAddr>() {
        sa.ip().to_string()
    } else if let Some((h, p)) = node.address.rsplit_once(':')
        && p.parse::<u16>().is_ok()
        && !h.contains(':')
    {
        h.trim_matches(|c| c == '[' || c == ']').to_string()
    } else {
        node.address
            .trim_matches(|c| c == '[' || c == ']')
            .to_string()
    };
    let server_ipv4: Option<std::net::Ipv4Addr> =
        if let Ok(ip) = raw_host.parse::<std::net::Ipv4Addr>() {
            Some(ip)
        } else {
            tokio::net::lookup_host((raw_host.as_str(), node.port))
                .await
                .ok()
                .and_then(|mut it| {
                    it.find_map(|sa| match sa {
                        std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                        _ => None,
                    })
                })
        };

    let trace_fut = tokio::task::spawn_blocking(move || {
        server_ipv4
            .map(crate::kite_ext::trace_ipv4_route_blocking)
            .unwrap_or_default()
    });

    // 2. 8 consecutive latency probes for jitter & loss
    let mut samples_ms: Vec<Option<u64>> = Vec::with_capacity(8);
    let mut ok_vals: Vec<u64> = Vec::with_capacity(8);
    for idx in 0..8 {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let res = urltest_node_in_generation_with_feedback(
            &generation,
            &node,
            tcp.as_ref(),
            warmable.as_deref(),
            "https://cp.cloudflare.com/generate_204",
            Duration::from_millis(2500),
            &group_manager,
            cancel.clone(),
        )
        .await;
        match res {
            Ok(m) => {
                let ms = delay_ms(m.latency);
                ok_vals.push(ms);
                samples_ms.push(Some(ms));
            }
            Err(_) => {
                samples_ms.push(None);
            }
        }
    }

    let loss_pct = (((8 - ok_vals.len()) * 100) / 8) as u8;
    let min_ms = ok_vals.iter().copied().min().unwrap_or(0);
    let max_ms = ok_vals.iter().copied().max().unwrap_or(0);
    let avg_ms = if ok_vals.is_empty() {
        0
    } else {
        ok_vals.iter().sum::<u64>() / ok_vals.len() as u64
    };
    let jitter_ms = if ok_vals.len() < 2 {
        0
    } else {
        let mut diffs = 0u64;
        for w in ok_vals.windows(2) {
            diffs += w[0].abs_diff(w[1]);
        }
        diffs / (ok_vals.len() as u64 - 1)
    };

    // 3. Probe Cloudflare Trace + ChatGPT + Claude + Gemini via node concurrently
    let (cf_res, gpt_res, claude_res, gemini_res) = tokio::join!(
        kite_outbound::urltest::probe_http_get_via_node(
            &generation,
            &node,
            tcp.as_ref(),
            "http://cloudflare.com/cdn-cgi/trace",
            Duration::from_millis(3500),
            cancel.clone(),
        ),
        kite_outbound::urltest::probe_http_get_via_node(
            &generation,
            &node,
            tcp.as_ref(),
            "https://chatgpt.com/",
            Duration::from_millis(3500),
            cancel.clone(),
        ),
        kite_outbound::urltest::probe_http_get_via_node(
            &generation,
            &node,
            tcp.as_ref(),
            "https://claude.ai/login",
            Duration::from_millis(3500),
            cancel.clone(),
        ),
        kite_outbound::urltest::probe_http_get_via_node(
            &generation,
            &node,
            tcp.as_ref(),
            "https://gemini.google.com/app",
            Duration::from_millis(3500),
            cancel.clone(),
        ),
    );

    let mut egress_ip = String::new();
    let mut egress_country = String::new();
    let mut egress_colo = String::new();
    if let Ok((_, body, _)) = cf_res {
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                egress_ip = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("loc=") {
                egress_country = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("colo=") {
                egress_colo = v.trim().to_string();
            }
        }
    }

    let chatgpt = match gpt_res {
        Ok((code, body, _)) => {
            if code == 403 || body.contains("Just a moment") || body.contains("unsupported_country") {
                "受限/盾".to_string()
            } else if code > 0 && code < 400 {
                "解锁".to_string()
            } else {
                format!("HTTP {code}")
            }
        }
        Err(_) => "超时".to_string(),
    };
    let claude = match claude_res {
        Ok((code, body, _)) => {
            if code == 403 || body.contains("Just a moment") || body.contains("unavailable") {
                "受限/盾".to_string()
            } else if code > 0 && code < 400 {
                "解锁".to_string()
            } else {
                format!("HTTP {code}")
            }
        }
        Err(_) => "超时".to_string(),
    };
    let gemini = match gemini_res {
        Ok((code, body, _)) => {
            if body.contains("not available") || code == 403 {
                "受限".to_string()
            } else if code > 0 && code < 400 {
                "解锁".to_string()
            } else {
                format!("HTTP {code}")
            }
        }
        Err(_) => "超时".to_string(),
    };

    let mut hops = trace_fut.await.unwrap_or_default();
    let mut egress_isp = String::new();
    let mut is_hosting = None;

    if let Ok(http_client) = crate::marked_http::Client::new() {
        if !egress_ip.is_empty() {
            let (loc, isp, hosting) = lookup_ip_geo(&http_client, &egress_ip, true).await;
            if !loc.is_empty() {
                egress_country = if egress_country.is_empty() {
                    loc
                } else {
                    format!("{egress_country} · {loc}")
                };
            }
            egress_isp = isp;
            is_hosting = hosting;
        }
        let srv_ip_str = server_ipv4.map(|ip| ip.to_string()).unwrap_or_default();
        let hop_futs = hops.iter().map(|h| {
            let ip = h.ip.clone();
            let is_dest = !srv_ip_str.is_empty() && ip == srv_ip_str;
            let c = &http_client;
            async move {
                if ip == "*" {
                    (String::new(), String::new(), None)
                } else {
                    lookup_ip_geo(c, &ip, is_dest).await
                }
            }
        });
        let geos = futures::future::join_all(hop_futs).await;
        for (hop, (loc, asn, _)) in hops.iter_mut().zip(geos) {
            hop.location = loc;
            hop.asn = asn;
        }
    }

    let report = crate::kite_ext::DeepInspectReport {
        node: node.name,
        server_ip: server_ipv4.map(|ip| ip.to_string()).unwrap_or(node.address),
        min_ms,
        avg_ms,
        max_ms,
        jitter_ms,
        loss_pct,
        samples_ms,
        egress_ip,
        egress_country,
        egress_colo,
        egress_isp,
        is_hosting,
        chatgpt,
        claude,
        gemini,
        hops,
    };
    Json(serde_json::to_value(report).unwrap_or_default()).into_response()
}

fn current_egress_signature() -> (Option<String>, Option<std::net::IpAddr>) {
    let iface = kite_config::config::default_route_interface();
    let local_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("223.5.5.5:53")?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified());
    (iface, local_ip)
}

fn spawn_mobile_guardians(state: Arc<ClashState>) {
    // 1. Zero-polling Linux Netlink route/interface watcher for instant Wi-Fi <-> 5G self-healing
    let net_state = Arc::clone(&state);
    tokio::spawn(async move {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return;
        }
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // RTMGRP_LINK (1) | RTMGRP_IPV4_IFADDR (0x10) | RTMGRP_IPV4_ROUTE (0x40)
        addr.nl_groups = 1 | 0x10 | 0x40;
        if unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            unsafe { libc::close(fd) };
            return;
        }
        use std::os::fd::FromRawFd;
        let std_sock = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
        let Ok(async_fd) = tokio::io::unix::AsyncFd::new(std_sock) else {
            return;
        };
        let mut buf = [0u8; 4096];
        let mut last_heal = std::time::Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(std::time::Instant::now);
        let mut last_sig = current_egress_signature();
        loop {
            let Ok(mut guard) = async_fd.readable().await else {
                break;
            };
            let mut drained = false;
            loop {
                let n = unsafe {
                    libc::recv(
                        std::os::fd::AsRawFd::as_raw_fd(async_fd.get_ref()),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    drained = true;
                } else {
                    break;
                }
            }
            guard.clear_ready();
            if drained && last_heal.elapsed() >= Duration::from_secs(4) {
                // Debounce bursty link+addr+route events during Wi-Fi <-> 5G handover
                tokio::time::sleep(Duration::from_millis(600)).await;
                let cur_sig = current_egress_signature();
                // Only heal when the actual default egress interface or source IP changed
                // (ignore noisy Android keepalive/neighbor/cache netlink events)
                if cur_sig != last_sig && (cur_sig.0.is_some() || cur_sig.1.is_some()) {
                    tracing::info!(
                        ?last_sig,
                        ?cur_sig,
                        "Detected real egress change, triggering self-healing"
                    );
                    last_sig = cur_sig;
                    last_heal = std::time::Instant::now();
                    heal_network_change(&net_state).await;
                }
            }
        }
    });

    // 2. Lightweight Android screen backlight watcher (fallback when Kite UI is closed)
    let pwr_state = state;
    tokio::spawn(async move {
        const BACKLIGHT_PATHS: [&str; 3] = [
            "/sys/class/leds/lcd-backlight/brightness",
            "/sys/class/backlight/panel0-backlight/brightness",
            "/sys/class/backlight/backlight/brightness",
        ];
        let Some(bl_path) = BACKLIGHT_PATHS
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            return;
        };
        let mut off_ticks = 0u32;
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let Ok(txt) = std::fs::read_to_string(bl_path) else {
                continue;
            };
            let Ok(val) = txt.trim().parse::<u32>() else {
                continue;
            };
            if val == 0 {
                off_ticks = off_ticks.saturating_add(1);
                if off_ticks >= 2 && !kite_outbound::alive::is_sleep_mode() {
                    apply_power_mode(&pwr_state, true).await;
                }
            } else {
                off_ticks = 0;
                if kite_outbound::alive::is_sleep_mode() {
                    apply_power_mode(&pwr_state, false).await;
                }
            }
        }
    });
}

/// GET /configs — current configuration snapshot in Clash-compatible format.
async fn get_configs(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    // Reload publishes settings and diagnostic provenance under this lock.
    let config = s.config.read().await;
    let mode = s.mode_state.read().mode.clone();
    let diagnostics = s.diagnostics.read().snapshot(&config.subscriptions);
    Json(serde_json::json!({
        "mode": mode,
        "mode-list": ["Rule", "Global", "Direct"],
        "port": 0,
        "socks-port": 0,
        "mixed-port": 0,
        "allow-lan": false,
        "ipv6": false,
        "bind-address": "*",
        "log-level": config.global.log_level,
        "tun": {"enable": false},
        "kite-diagnostics": diagnostics,
    }))
}

/// PUT /configs — accept full config body (no-op for now).
async fn put_configs() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// PATCH /configs — update specific fields; `{mode}` switches the clash
/// mode (Rule/Global/Direct, case-insensitive) and persists it to the state db.
/// The body is parsed regardless of Content-Type (dashboard parity).
async fn patch_configs(State(s): State<Arc<ClashState>>, body: Bytes) -> Response {
    let body: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
    };
    if let Some(mode_str) = body.get("mode").and_then(|v| v.as_str()) {
        let Some(mode) = ModeState::normalize(mode_str) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid mode (expected Rule/Global/Direct)",
            );
        };
        #[cfg(feature = "native-api")]
        if s.datapath_flags.snapshot().is_native() {
            let Some(control) = &s.control else {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "control owner is unavailable",
                );
            };
            return match control
                .mode(crate::control::client::ModeRequest::ClashMode(mode))
                .await
            {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(_) => error_response(StatusCode::SERVICE_UNAVAILABLE, "mode transition failed"),
            };
        }
        if let Err(error) = s.datapath_flags.set_mode(&mode).await {
            tracing::error!(%error, mode = %mode, "failed to update clash mode");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to update clash mode",
            );
        }
        tracing::info!(%mode, "clash mode updated");
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Map a node protocol to a Clash-compatible type name.
fn clash_protocol_type(protocol: NodeProtocol) -> &'static str {
    match protocol {
        NodeProtocol::SS => "Shadowsocks",
        NodeProtocol::Trojan => "Trojan",
        NodeProtocol::VMess => "Vmess",
        NodeProtocol::VLess => "Vless",
        NodeProtocol::Socks5 => "Socks5",
        NodeProtocol::Hysteria2 => "Hysteria2",
        NodeProtocol::Tuic => "Tuic",
        NodeProtocol::Juicity => "Juicity",
        NodeProtocol::AnyTLS => "AnyTLS",
        NodeProtocol::Direct => "Direct",
        NodeProtocol::Block => "Reject",
        NodeProtocol::Chain => "Chain",
    }
}

/// Map a GroupPolicy to a Clash-compatible type name.
fn clash_group_type(policy: GroupPolicy) -> &'static str {
    match policy {
        GroupPolicy::Selector => "selector",
        GroupPolicy::URLTest => "url_test",
        GroupPolicy::LoadBalance => "load_balance",
        GroupPolicy::Fallback => "fallback",
        GroupPolicy::Score => "url_test",
    }
}

/// Build a single proxy info object used by zashboard/Metacubexd for a group.
fn resolve_group_now(group: &Group, group_manager: &GroupManager) -> String {
    let node_names = group_manager.node_names_in_group(&group.name);
    let verification = (group.policy == GroupPolicy::Score)
        .then(|| score::verification(group_manager, &group.name));
    match (
        group.policy,
        group_manager.get_selector_choice(&group.name, SelectionNetwork::Tcp),
    ) {
        (_, Some(choice)) => choice,
        (GroupPolicy::Selector, None) => group
            .default
            .clone()
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        (GroupPolicy::URLTest, None) => group_manager
            .get_urltest_selection(&group.name)
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        (GroupPolicy::LoadBalance, None) => node_names.first().cloned().unwrap_or_default(),
        (GroupPolicy::Fallback, None) => group_manager
            .get_fallback_selection(&group.name)
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        (GroupPolicy::Score, None) => verification
            .as_ref()
            .and_then(|(selected, _)| selected.clone())
            .or_else(|| {
                group_manager.get_score_selection_for_network(&group.name, SelectionNetwork::Tcp)
            })
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
    }
}

fn build_group_proxy_info(
    group: &Group,
    group_manager: &GroupManager,
    alive_set: &AliveDialerSet,
) -> serde_json::Value {
    let node_names = group_manager.node_names_in_group(&group.name);
    let verification = (group.policy == GroupPolicy::Score)
        .then(|| score::verification(group_manager, &group.name));
    let now = resolve_group_now(group, group_manager);

    let mut history: Vec<serde_json::Value> = Vec::new();
    for name in &node_names {
        // Member tags may name sub-groups; only real nodes carry samples.
        let sample = group_manager
            .node_by_name(name)
            .and_then(|n| alive_set.get_last_real_sample(n.id, ProbeDomain::Tcp, IpVersion::V4));
        if let Some((latency, at)) = sample {
            history.push(delay_history_entry(latency.as_millis() as u64, at));
        }
    }

    let mut info = serde_json::json!({
        "name": group.name,
        "type": clash_group_type(group.policy),
        "all": node_names,
        "now": now,
        "history": history,
    });
    if let Some((_, verification)) = verification {
        info["scoreVerification"] = verification;
    }
    info
}

/// Build a proxy info object for an individual node.
///
/// Includes the per-node delay history (clash `{time, delay}` shape) so
/// dashboards can render per-node latencies — group members included.
/// `alive` is the TCP health of the address families that have a result,
/// so a single-stack node reads as its one family.
fn build_node_proxy_info(
    node: &Node,
    alive: &AliveDialerSet,
    registry: &kite_outbound::runtime::OutboundRuntimeRegistry,
) -> serde_json::Value {
    let mut info = serde_json::json!({
        "name": node.name,
        "type": clash_protocol_type(node.protocol()),
        "udp": true,
        "alive": alive.tcp_alive_any_measured(node.id),
        "history": [],
    });
    if let Some((latency, at)) = alive.clash_node_latency(node.id, registry) {
        let ms = latency.as_millis() as u64;
        info["history"] = serde_json::json!([delay_history_entry(ms, at)]);
    }
    info
}

/// A clash-shaped delay history entry: the measurement's own wall-clock
/// time, not the render time (dashboards treat "now" timestamps as fresh).
fn delay_history_entry(ms: u64, at: std::time::SystemTime) -> serde_json::Value {
    serde_json::json!({
        "time": chrono::DateTime::<chrono::Utc>::from(at).to_rfc3339(),
        "delay": ms,
    })
}

/// Build the synthetic GLOBAL selector from concrete configured groups and
/// nodes. Every `all` member resolves to a top-level proxy document.
fn build_global_proxy_info(config: &Config, global_selection: &str) -> serde_json::Value {
    let mut all: Vec<String> = Vec::new();
    let mut push_unique = |name: &str| {
        if name != "Direct" && name != "Block" && !all.iter().any(|n| n == name) {
            all.push(name.to_string());
        }
    };
    for group in &config.groups {
        push_unique(&group.name);
    }
    for node in &config.nodes {
        push_unique(&node.name);
    }
    let now = all
        .iter()
        .find(|name| name.as_str() == global_selection)
        .or_else(|| all.first())
        .map(String::as_str)
        .unwrap_or("");
    serde_json::json!({
        "name": "GLOBAL",
        "type": "selector",
        "all": all,
        "now": now,
    })
}

async fn get_proxies(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let global_selection = s.mode_state.read().global_selection().to_owned();
    let group_manager = s.group_manager.read().clone();
    let mut proxies = serde_json::Map::new();

    // Emit every node as a top-level proxy — including group members. Clash
    // dashboards resolve group members through these entries to display node
    // names and per-node delay history (real Clash behaves the same way).
    let registry = s.runtime_registry.read();
    for node in &config.nodes {
        proxies.insert(
            node.name.clone(),
            build_node_proxy_info(node, &s.alive_set, &registry),
        );
    }
    drop(registry);

    for group in &config.groups {
        proxies.insert(
            group.name.clone(),
            build_group_proxy_info(group, &group_manager, &s.alive_set),
        );
    }

    proxies.insert(
        "GLOBAL".to_string(),
        build_global_proxy_info(&config, &global_selection),
    );

    Json(serde_json::json!({"proxies": proxies}))
}

async fn get_proxy(State(s): State<Arc<ClashState>>, Path(name): Path<String>) -> Response {
    let config = s.config.read().await;
    let group_manager = s.group_manager.read().clone();

    if name == "GLOBAL" {
        let global_selection = s.mode_state.read().global_selection().to_owned();
        return Json(build_global_proxy_info(&config, &global_selection)).into_response();
    }

    if let Some(group) = config.groups.iter().find(|g| g.name == name) {
        return Json(build_group_proxy_info(group, &group_manager, &s.alive_set)).into_response();
    }

    if let Some(node) = config.nodes.iter().find(|n| n.name == name) {
        return Json(build_node_proxy_info(
            node,
            &s.alive_set,
            &s.runtime_registry.read(),
        ))
        .into_response();
    }

    error_response(StatusCode::NOT_FOUND, "proxy not found")
}

/// Body for `/proxies/{name}` PUT: `{"name": "target_node"}`.
#[derive(Debug, serde::Deserialize)]
struct PutProxyBody {
    name: String,
}

async fn put_proxy(
    State(s): State<Arc<ClashState>>,
    Path(group_name): Path<String>,
    body: Bytes,
) -> Response {
    // Dashboards (metacubexd/zashboard) PUT the selection without a JSON
    // Content-Type; accept any content type (mihomo parity) and fail only
    // on a genuinely malformed body.
    let body: PutProxyBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
    };
    // GLOBAL is a synthetic selector backed by the shared mode state.
    if group_name == "GLOBAL" {
        #[cfg(feature = "native-api")]
        if s.datapath_flags.snapshot().is_native() {
            let Some(control) = &s.control else {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "control owner is unavailable",
                );
            };
            return match control
                .mode(crate::control::client::ModeRequest::ClashSelection(
                    body.name,
                ))
                .await
            {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(crate::control::client::ControlError::Unsupported) => {
                    error_response(StatusCode::BAD_REQUEST, "unknown proxy name")
                }
                Err(_) => error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "GLOBAL selection transition could not be confirmed",
                ),
            };
        }
        let config = s.config.read().await;
        let valid = config.groups.iter().any(|g| g.name == body.name)
            || config.nodes.iter().any(|n| n.name == body.name);
        drop(config);
        if !valid {
            return error_response(StatusCode::BAD_REQUEST, "unknown proxy name");
        }
        if let Err(error) = s
            .datapath_flags
            .set_global_selection(body.name.clone())
            .await
        {
            tracing::error!(%error, selection = %body.name, "failed to update GLOBAL selection");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to update GLOBAL selection",
            );
        }
        return StatusCode::NO_CONTENT.into_response();
    }

    let Some(control) = &s.control else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "control owner is unavailable",
        );
    };
    match control
        .select(crate::control::client::SelectionRequest::Name {
            group: group_name,
            member: body.name,
        })
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(crate::control::client::ControlError::NotFound) => {
            error_response(StatusCode::NOT_FOUND, "group not found")
        }
        Err(crate::control::client::ControlError::Unsupported) => {
            error_response(StatusCode::BAD_REQUEST, "selection is unsupported")
        }
        Err(_) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "selection transition could not be confirmed",
        ),
    }
}

/// Query params for delay endpoints: `?url=<url>&timeout=<ms>`.
#[derive(Debug, serde::Deserialize)]
struct DelayQuery {
    #[serde(default)]
    url: String,
    #[serde(default)]
    timeout: Option<u64>,
}

impl DelayQuery {
    fn timeout(&self) -> Duration {
        // Zero means "use the urltest default" (the measurement normalizes it).
        self.timeout
            .map(Duration::from_millis)
            .unwrap_or(Duration::ZERO)
    }
}

/// Clamp a measured latency to clash's uint16 delay range.
fn delay_ms(d: Duration) -> u64 {
    (d.as_millis() as u64).min(u16::MAX as u64)
}

fn health_probe_error(error: HealthCheckError) -> Response {
    error_response(StatusCode::SERVICE_UNAVAILABLE, &error.to_string())
}

fn capture_delay_leaves<'a>(
    alive_set: &AliveDialerSet,
    members: &'a [(String, Node)],
) -> Vec<(&'a Node, ProbeTicket)> {
    members
        .iter()
        .map(|(_, leaf)| (leaf, alive_set.probe_ticket(leaf.id)))
        .collect()
}

fn reselect_urltest(s: &ClashState, captured: &Arc<GroupManager>, name: &str) {
    if captured.get_group_policy(name) != Some(GroupPolicy::URLTest) {
        return;
    }
    // Keep the manager published through selection and its activity update.
    let published = s.group_manager.read();
    if Arc::ptr_eq(&published, captured) {
        let _ = captured.select_node_for_domain(name, ProbeDomain::Tcp, IpVersion::V4);
    }
}

/// GET /proxies/{name}/delay — live latency measurement (HEAD request
/// through the node / group members). Successful scalar measurements of an
/// unregistered ordinary leaf are display-only. Errors return 503.
async fn get_proxy_delay(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response {
    let owner = Arc::clone(&s.alive_set);
    owner
        .run_external_probe(move |cancel| async move { proxy_delay(s, name, query, cancel).await })
        .await
        .unwrap_or_else(health_probe_error)
}

async fn proxy_delay(
    s: Arc<ClashState>,
    name: String,
    query: DelayQuery,
    cancel: kite_outbound::alive::ProbeCancellation,
) -> Response {
    let config = s.config.read().await;

    if let Some(node) = config.nodes.iter().find(|n| n.name == name).cloned() {
        let (group_manager, generation, ticket) = {
            let manager = s.group_manager.read();
            let (generation, ticket) = s.alive_set.clash_node_ticket(&node, &s.runtime_registry);
            (Arc::clone(&manager), generation, ticket)
        };
        drop(config);
        let Some(entry) = s.proxy_registry.find(node.protocol()) else {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "no handler for the node protocol",
            );
        };
        let tcp = entry.tcp.clone();
        let warmable = entry.warmable.clone();
        let measured = urltest_node_in_generation_with_feedback(
            &generation,
            &node,
            tcp.as_ref(),
            warmable.as_deref(),
            &query.url,
            query.timeout(),
            &group_manager,
            cancel.clone(),
        )
        .await;
        return match measured {
            Ok(measurement) => {
                s.alive_set.record_urltest_latency(
                    &s.runtime_registry,
                    &generation,
                    &ticket,
                    measurement,
                );
                Json(serde_json::json!({"delay": delay_ms(measurement.latency)})).into_response()
            }
            Err(e) => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("An error occurred in the delay test: {e}"),
            ),
        };
    }

    group_delay(&s, config, &name, &query, cancel, GroupDelayView::Selected).await
}

/// GET /proxies/{name}/speed — measure real HTTP download throughput through a node.
async fn get_proxy_speed(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response {
    let owner = Arc::clone(&s.alive_set);
    owner
        .run_external_probe(move |cancel| async move { proxy_speed(s, name, query, cancel).await })
        .await
        .unwrap_or_else(health_probe_error)
}

async fn proxy_speed(
    s: Arc<ClashState>,
    name: String,
    query: DelayQuery,
    cancel: kite_outbound::alive::ProbeCancellation,
) -> Response {
    let config = s.config.read().await;
    let Some(node) = config.nodes.iter().find(|n| n.name == name).cloned() else {
        return error_response(StatusCode::NOT_FOUND, "node not found");
    };
    let (generation, _ticket) = s.alive_set.clash_node_ticket(&node, &s.runtime_registry);
    drop(config);
    let Some(entry) = s.proxy_registry.find(node.protocol()) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "no handler for the node protocol",
        );
    };
    let url = if query.url.is_empty() || query.url.contains("generate_204") {
        "http://speed.cloudflare.com/__down?bytes=524288"
    } else {
        query.url.as_str()
    };
    let timeout = Duration::from_millis(query.timeout.unwrap_or(10_000).clamp(1000, 30_000));
    match speedtest_node_in_generation(&generation, &node, entry.tcp.as_ref(), url, timeout, cancel).await {
        Ok((bytes, elapsed)) => {
            let ms = elapsed.as_millis().max(1) as u64;
            let kbps = (bytes.saturating_mul(8)) / ms;
            let mbps = (bytes as f64 * 8.0) / (ms as f64 * 1000.0);
            Json(serde_json::json!({
                "bytes": bytes,
                "ms": ms,
                "kbps": kbps,
                "mbps": (mbps * 100.0).round() / 100.0,
            }))
            .into_response()
        }
        Err(e) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("speedtest error: {e}"),
        ),
    }
}

/// GET /group/{name}/delay — clash-meta group delay test: measures every
/// member concurrently and returns `{"<memberTag>": ms, ...}`; failed
/// members are omitted (sing-box api_meta_group.go semantics). Nested
/// sub-groups are measured through their representative leaf and reported
/// under their own tag.
async fn get_group_delay(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response {
    let owner = Arc::clone(&s.alive_set);
    owner
        .run_external_probe(move |cancel| async move {
            let config = s.config.read().await;
            group_delay(&s, config, &name, &query, cancel, GroupDelayView::Members).await
        })
        .await
        .unwrap_or_else(health_probe_error)
}

enum GroupDelayView {
    Selected,
    Members,
}

async fn group_delay(
    s: &ClashState,
    config: tokio::sync::RwLockReadGuard<'_, Arc<Config>>,
    name: &str,
    query: &DelayQuery,
    cancel: kite_outbound::alive::ProbeCancellation,
    view: GroupDelayView,
) -> Response {
    if !config.groups.iter().any(|group| group.name == name) {
        let reason = match view {
            GroupDelayView::Selected => "proxy not found",
            GroupDelayView::Members => "group not found",
        };
        return error_response(StatusCode::NOT_FOUND, reason);
    }
    let members;
    let (group_manager, generation, leaves) = {
        let manager = s.group_manager.read();
        let registry = s.runtime_registry.read();
        members = manager.delay_test_members(name);
        let leaves = capture_delay_leaves(&s.alive_set, &members);
        (Arc::clone(&manager), Arc::clone(&registry), leaves)
    };
    if members.is_empty() && matches!(view, GroupDelayView::Selected) {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "group has no members");
    }
    drop(config);
    let results = urltest_group_with_feedback(
        &leaves,
        &generation,
        &s.runtime_registry,
        &s.proxy_registry,
        &s.alive_set,
        &query.url,
        query.timeout(),
        Arc::clone(&group_manager),
        cancel.clone(),
    )
    .await;
    if cancel.is_cancelled() {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "delay test was cancelled");
    }
    reselect_urltest(s, &group_manager, name);
    if matches!(view, GroupDelayView::Selected) {
        // The selected tag may name a subgroup; the latency belongs to its leaf.
        let current = group_manager
            .get_selector_choice(name, SelectionNetwork::Tcp)
            .or_else(|| group_manager.get_urltest_selection(name))
            .or_else(|| group_manager.get_score_selection_for_network(name, SelectionNetwork::Tcp))
            .or_else(|| members.first().map(|(tag, _)| tag.clone()));
        if let Some(current) = current
            && let Some((_, leaf)) = members.iter().find(|(tag, _)| tag == &current)
            && let Some((_, Ok(latency))) = results.iter().find(|(n, _)| n == &leaf.name)
        {
            return Json(serde_json::json!({"delay": delay_ms(*latency)})).into_response();
        }
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        );
    }
    let mut delays = serde_json::Map::new();
    for (tag, leaf) in members {
        if let Some((_, Ok(latency))) = results.iter().find(|(n, _)| n == &leaf.name) {
            delays.insert(tag, serde_json::json!(delay_ms(*latency)));
        }
    }
    Json(serde_json::Value::Object(delays)).into_response()
}

async fn get_rules(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let rules = config
        .routing
        .rules
        .iter()
        .map(|rule| {
            let display = config.routing.clash_rule_display(rule);
            serde_json::json!({
                "type": display.rule_type(),
                "payload": display.payload(),
                "proxy": rule.outbound.as_str(),
            })
        })
        .collect::<Vec<_>>();

    Json(serde_json::json!({"rules": rules}))
}

fn udp_histogram_json(histogram: &crate::stats::UdpLatencyHistogramSnapshot) -> serde_json::Value {
    // The source histogram is a fixed 64-element atomic array. Snapshot
    // serialization allocates only this response array; it does not create
    // labels or unbounded metric state on the packet path.
    serde_json::json!({
        "count": histogram.count,
        "sumNanos": histogram.sum_nanos,
        "buckets": histogram.buckets.to_vec(),
    })
}

/// Per-outbound counters from the userspace stats manager (the datum the
/// retired debug API exposed at `/debug/stats`). Not part of the clash API
/// standard; handy for headless ops.
async fn get_outbound_stats(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let snap = s.stats.snapshot();
    let group_manager = s.group_manager.read().clone();
    let score_cache = group_manager.score_cache_snapshot();
    let score_groups: Vec<_> = group_manager
        .score_reason_snapshot()
        .into_iter()
        .map(|group| {
            let counters = |counters: kite_outbound::group::ScoreReasonCounters| {
                serde_json::json!({
                    "coldExplore": counters.cold_explore,
                    "periodicExplore": counters.periodic_explore,
                    "reliabilityWinner": counters.reliability_winner,
                    "performanceWinner": counters.performance_winner,
                    "incumbentHeld": counters.incumbent_held,
                    "insufficientEvidenceHeld": counters.insufficient_evidence_held,
                    "directionalTradeoffHeld": counters.directional_tradeoff_held,
                    "incumbentIneligible": counters.incumbent_ineligible,
                    "freshFailureBypass": counters.fresh_failure_bypass,
                    "deadFiltered": counters.dead_filtered,
                    "ordinarySwitch": counters.ordinary_switch,
                    "switchFlap": counters.switch_flap,
                    "failStreakExcluded": counters.fail_streak_excluded,
                    "exploreBackedOff": counters.explore_backed_off,
                    "carrierPressure": counters.carrier_pressure,
                    "carrierRttPressure": counters.carrier_rtt_pressure,
                    "carrierLossPressure": counters.carrier_loss_pressure,
                    "carrierValidation": counters.carrier_validation,
                })
            };
            serde_json::json!({
                "name": group.name,
                "tcp": counters(group.tcp),
                "udp": counters(group.udp),
                "verification": {
                    "tcp": score::counters(group_manager.score_verification_counters(&group.name, SelectionNetwork::Tcp)),
                    "udp": score::counters(group_manager.score_verification_counters(&group.name, SelectionNetwork::Udp)),
                },
                "budget": {
                    "tcp": score::budget(group_manager.score_budget_counters(&group.name, SelectionNetwork::Tcp)),
                    "udp": score::budget(group_manager.score_budget_counters(&group.name, SelectionNetwork::Udp)),
                },
            })
        })
        .collect();
    let per_outbound: Vec<serde_json::Value> = snap
        .iter()
        .map(|(name, v)| {
            serde_json::json!({
                "name": name,
                "totalConns": v.total_conns,
                "activeConns": v.active_conns,
                "upload": v.tx_bytes,
                "download": v.rx_bytes,
                "errors": v.errors,
            })
        })
        .collect();
    let pool = s.connection_pool.ready_metrics();
    let tcp = s.stats.tcp_snapshot();
    let udp = s.stats.udp_snapshot();
    let dns = crate::stats::dns::dns_snapshot();
    let warm = s
        .stats
        .warm_snapshot(&s.runtime_registry.read().clone(), &s.connection_pool);
    let quic = kite_outbound::quic::quic_stats_snapshot();
    Json(serde_json::json!({
        "outbounds": per_outbound,
        "dns": {
            "socketAdmission": {
                "refused": dns.socket_admission_refused,
                "timeouts": dns.socket_admission_timeout,
            },
            "proxyAdmission": {
                "timeouts": dns.proxy_admission_timeout,
            },
            "pressure": {
                "retiredUdpPools": dns.pressure_retired_udp_pool,
                "retiredTransports": dns.pressure_retired_transport,
            },
        },
        "score": {
            "groups": score_groups,
            "businessStarts": group_manager.score_state().root_business_starts(),
            "cache": {
                "exactCells": score_cache.exact_cells,
                "aggregateCells": score_cache.aggregate_cells,
                "exactEvictions": score_cache.exact_evictions,
                "aggregateEvictions": score_cache.aggregate_evictions,
                "comparisonCells": score_cache.comparison_cells,
                "comparisonLogicalBytes": score_cache.comparison_logical_bytes,
                "comparisonLogicalCapacity": score_cache.comparison_logical_capacity,
                "comparisonEvictions": score_cache.comparison_evictions,
                "comparisonExpired": score_cache.comparison_expired,
                "comparisonRejected": score_cache.comparison_rejected,
            },
        },
        "pool": {
            "readyHits": pool.hits,
            "readyMisses": pool.misses,
            "entries": pool.entries,
        },
        "quic": {
            "activeConnections": quic.active_connections,
            "srttUs": quic.srtt_us,
            "cwndBytes": quic.cwnd_bytes,
            "flowReceivedBytes": quic.flow_received_bytes,
            "flowSentBytes": quic.flow_sent_bytes,
            "receiveWindowBytes": quic.receive_window_bytes,
            "receiveWindowAvailableBytes": quic.receive_window_available_bytes,
            "streamReceiveWindowBytes": quic.stream_receive_window_bytes,
            "sendWindowBytes": quic.send_window_bytes,
            "sendWindowAvailableBytes": quic.send_window_available_bytes,
            "lossRatePpm": quic.loss_rate_ppm,
            "sentPackets": quic.sent_packets,
            "ackFrames": quic.ack_frames,
            "lostPackets": quic.lost_packets,
            "sentPlpmtudProbes": quic.sent_plpmtud_probes,
            "lostPlpmtudProbes": quic.lost_plpmtud_probes,
            "currentMtu": quic.current_mtu,
            "blackHoles": quic.black_holes,
            "congestionEvents": quic.congestion_events,
            "txBytes": quic.tx_bytes,
            "rxBytes": quic.rx_bytes,
            "txDatagrams": quic.tx_datagrams,
            "rxDatagrams": quic.rx_datagrams,
            "txIos": quic.tx_ios,
            "rxIos": quic.rx_ios,
            "transportTxWouldBlock": quic.transport_tx_would_block,
            "transportTxDrops": quic.transport_tx_drops,
            "transportRxDrops": quic.transport_rx_drops,
            "sessionRxDrops": quic.session_rx_drops,
            "sendTimeouts": quic.send_timeouts,
            "pathStalls": quic.path_stalls,
        },
        "warm": {
            "nodes": {
                "preconnect": warm.preconnect_nodes,
                "health": warm.health_nodes,
                "udp": warm.udp_nodes,
                "selector": warm.selector_nodes,
                "traffic": warm.traffic_nodes,
            },
            "sessions": {
                "anytls": warm.anytls_sessions,
                "vless": warm.vless_sessions,
                "tuic": warm.tuic_clients,
                "juicity": warm.juicity_clients,
                "hysteria2": warm.hysteria2_clients,
            },
        },
        "tcp": {
            "activeFlows": tcp.active_flows,
            "limit": tcp.limit,
            "capacity": {
                "rejected": tcp.capacity_rejections,
            },
        },
        "udp": {
            "endpoint": {
                "hits": udp.endpoint_hits,
                "misses": udp.endpoint_misses,
            },
            "latency": {
                "route": udp_histogram_json(&udp.route_latency),
                "dial": udp_histogram_json(&udp.dial_latency),
                "replyReady": udp_histogram_json(&udp.reply_ready_latency),
                "firstSend": udp_histogram_json(&udp.first_send_latency),
                "firstReply": udp_histogram_json(&udp.first_reply_latency),
            },
            "capacity": {
                "rejected": udp.capacity_rejections,
            },
            "slowPermit": {
                "accepted": udp.slow_permit_accepted,
                "rejected": udp.slow_permit_rejected,
                "closed": udp.slow_permit_closed,
            },
            "queue": {
                "accepted": udp.queue_accepted,
                "full": udp.queue_full,
                "flowFull": udp.flow_queue_full,
                "globalPayloadFull": udp.global_payload_full,
                "closed": udp.queue_closed,
            },
            "firstSend": {
                "failures": udp.first_send_failures,
            },
            "stagger": {
                "attempts": udp.stagger_attempts,
                "winners": udp.stagger_winners,
                "cancellations": udp.stagger_cancellations,
            },
            "warm": {
                "attempts": udp.warm_attempts,
                "successes": udp.warm_successes,
                "failures": udp.warm_failures,
            },
            "nfqueue": {
                "received": udp.nfqueue.received,
                "activeFlows": udp.nfqueue.active_flows,
                "kernelQueueDepth": udp.nfqueue.kernel_queue_depth,
                "kernelStatsAvailable": udp.nfqueue.kernel_stats_available,
                "kernelStatsReadErrors": udp.nfqueue.kernel_stats_read_errors,
                "kernelDropped": udp.nfqueue.kernel_dropped,
                "kernelUserDropped": udp.nfqueue.kernel_user_dropped,
                "heldPackets": udp.nfqueue.held_packets,
                "heldPeak": udp.nfqueue.held_peak,
                "socketReceiveBufferBytes": udp.nfqueue.socket_receive_buffer_bytes,
                "actorQueueFull": udp.nfqueue.actor_queue_full,
                "correlatorFull": udp.nfqueue.correlator_full,
                "actorQueueDepth": udp.nfqueue.actor_queue_depth,
                "actorQueuedBytes": udp.nfqueue.actor_queued_bytes,
                "actorOldestAgeNanos": udp.nfqueue.actor_oldest_age_nanos,
                "directAccepted": udp.nfqueue.direct_accepted,
                "proxyCopied": udp.nfqueue.proxy_copied,
                "proxyDropped": udp.nfqueue.proxy_dropped,
                "block": udp.nfqueue.block,
                "cancel": udp.nfqueue.cancel,
                "drop": udp.nfqueue.drop,
                "tokenMismatch": udp.nfqueue.token_mismatch,
                "tokenExhaustion": udp.nfqueue.token_exhaustion,
                "tokenRollovers": udp.nfqueue.token_rollovers,
                "verdictErrors": udp.nfqueue.verdict_errors,
                "receiptToVerdict": udp_histogram_json(&udp.nfqueue.receipt_to_verdict_latency),
            },
        },
    }))
}

#[derive(Debug, serde::Deserialize)]
struct ConnectionsQuery {
    /// WS push interval in milliseconds (default 1000).
    #[serde(default)]
    interval: Option<u64>,
}

/// Build the clash connections document from the tracker snapshot.
fn connections_json(s: &ClashState) -> serde_json::Value {
    connections_json_tracker(&s.connection_tracker)
}

fn connection_addr_parts(raw: &str) -> (String, String) {
    raw.parse::<std::net::SocketAddr>()
        .map(|addr| (addr.ip().to_string(), addr.port().to_string()))
        .unwrap_or_default()
}

fn connections_json_tracker(
    tracker: &crate::connection_tracker::ConnectionTracker,
) -> serde_json::Value {
    let snapshots = tracker.snapshot();
    let connections: Vec<serde_json::Value> = snapshots
        .iter()
        .map(|e| {
            let (src_ip, src_port) = connection_addr_parts(&e.source);
            let (dst_ip, dst_port) = connection_addr_parts(&e.destination);
            let start = std::time::SystemTime::now()
                .checked_sub(e.start_time.elapsed())
                .map(|time| chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339())
                .unwrap_or_default();

            let mut metadata = serde_json::json!({
                "network": &e.network,
                "type": &e.network,
                "sourceIP": src_ip,
                "destinationIP": dst_ip,
                "sourcePort": src_port,
                "destinationPort": dst_port,
                "host": e.domain.clone().unwrap_or_default(),
                "dnsMode": "normal",
            });
            // mihomo always emits both process keys (empty when unattributed);
            // zashboard's accessor does processPath.replace(...) unguarded, so
            // omitting them breaks its connection detail dialog.
            metadata["process"] = serde_json::Value::String(e.process.clone().unwrap_or_default());
            metadata["processPath"] =
                serde_json::Value::String(e.process_path.clone().unwrap_or_default());

            serde_json::json!({
                "id": e.id,
                "metadata": metadata,
                "upload": e.upload,
                "download": e.download,
                "start": start,
                "chains": e.chains,
                "rule": e.rule,
                "rulePayload": e.rule_payload,
            })
        })
        .collect();

    let (upload, download) = snapshots
        .iter()
        .fold((0, 0), |(up, down), e| (up + e.upload, down + e.download));
    serde_json::json!({
        "downloadTotal": download,
        "uploadTotal": upload,
        "connections": connections,
        "memory": rss_bytes(),
    })
}

async fn get_connections(
    State(s): State<Arc<ClashState>>,
    Query(query): Query<ConnectionsQuery>,
    ws: MaybeWs,
) -> Response {
    if let Some(ws) = ws.0 {
        let interval = normalize_connection_interval(query.interval);
        return ws.on_upgrade(move |socket| connections_ws(socket, s, interval));
    }
    Json(connections_json(&s)).into_response()
}

/// Push the full connections snapshot every `interval` until the client
/// disconnects.
async fn connections_ws(mut socket: WebSocket, s: Arc<ClashState>, interval: Duration) {
    let mut frames = connection_sampler(&s, interval);
    loop {
        match frames.recv().await {
            Ok(frame) => {
                if socket
                    .send(Message::Text(
                        std::str::from_utf8(frame.as_ref())
                            .expect("connections JSON is UTF-8")
                            .into(),
                    ))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn normalize_connection_interval(requested_ms: Option<u64>) -> Duration {
    let requested_ms = requested_ms.unwrap_or(1_000);
    let bucket_ms = CONNECTION_INTERVAL_BUCKETS_MS
        .iter()
        .copied()
        .find(|bucket| requested_ms <= *bucket)
        .unwrap_or(CONNECTION_INTERVAL_BUCKETS_MS[CONNECTION_INTERVAL_BUCKETS_MS.len() - 1]);
    Duration::from_millis(bucket_ms)
}

fn connection_sampler(
    s: &Arc<ClashState>,
    interval: Duration,
) -> tokio::sync::broadcast::Receiver<Arc<Bytes>> {
    subscribe_connection_sampler(
        &s.stream_samplers,
        Arc::clone(&s.connection_tracker),
        interval,
    )
}

fn subscribe_connection_sampler(
    samplers: &Arc<StreamSamplers>,
    tracker: Arc<crate::connection_tracker::ConnectionTracker>,
    interval: Duration,
) -> tokio::sync::broadcast::Receiver<Arc<Bytes>> {
    match samplers.connections.entry(interval) {
        dashmap::mapref::entry::Entry::Occupied(entry) => entry.get().subscribe(),
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            let (tx, receiver) =
                tokio::sync::broadcast::channel::<Arc<Bytes>>(STREAM_CHANNEL_CAPACITY);
            entry.insert(tx.clone());
            spawn_connection_sampler(Arc::downgrade(samplers), tracker, interval, tx);
            receiver
        }
    }
}

struct ConnectionSamplerTaskGuard {
    samplers: Weak<StreamSamplers>,
    interval: Duration,
    tx: tokio::sync::broadcast::Sender<Arc<Bytes>>,
}

impl Drop for ConnectionSamplerTaskGuard {
    fn drop(&mut self) {
        if let Some(samplers) = self.samplers.upgrade() {
            samplers
                .connections
                .remove_if(&self.interval, |_, current| current.same_channel(&self.tx));
        }
    }
}

fn spawn_connection_sampler(
    samplers: Weak<StreamSamplers>,
    tracker: Arc<crate::connection_tracker::ConnectionTracker>,
    interval: Duration,
    tx: tokio::sync::broadcast::Sender<Arc<Bytes>>,
) {
    tokio::spawn(async move {
        let _task_guard = ConnectionSamplerTaskGuard {
            samplers: samplers.clone(),
            interval,
            tx: tx.clone(),
        };
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                let Some(samplers) = samplers.upgrade() else {
                    break;
                };
                if samplers
                    .connections
                    .remove_if(&interval, |_, current| {
                        current.same_channel(&tx) && current.receiver_count() == 0
                    })
                    .is_some()
                {
                    break;
                }
            }
            let frame = Arc::new(Bytes::from(connections_json_tracker(&tracker).to_string()));
            let _ = tx.send(frame);
        }
    });
}

async fn delete_connections(State(s): State<Arc<ClashState>>) -> StatusCode {
    let summary = s
        .connection_tracker
        .close_matching(None, None, usize::MAX)
        .await
        .expect("all current tracked entries fit usize");
    if summary.failed {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}

async fn delete_connection(State(s): State<Arc<ClashState>>, Path(id): Path<String>) -> StatusCode {
    match s.connection_tracker.close_id(&id).await {
        crate::connection_tracker::CloseOutcome::Closed
        | crate::connection_tracker::CloseOutcome::Gone => StatusCode::NO_CONTENT,
        crate::connection_tracker::CloseOutcome::NotClosable => StatusCode::CONFLICT,
        crate::connection_tracker::CloseOutcome::Failed => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn traffic_totals(s: &ClashState) -> (u64, u64) {
    traffic_totals_stats(&s.stats)
}

fn traffic_totals_stats(stats: &crate::stats::StatsManager) -> (u64, u64) {
    stats.snapshot().values().fold((0, 0), |(up, down), value| {
        (up + value.tx_bytes, down + value.rx_bytes)
    })
}

async fn get_traffic(State(s): State<Arc<ClashState>>, ws: MaybeWs) -> Response {
    let Some(ws) = ws.0 else {
        return chunked_json_response(traffic_chunk_stream(s));
    };
    ws.on_upgrade(move |socket| traffic_ws(socket, s))
}

async fn stream_ws_frames(
    mut socket: WebSocket,
    mut frames: tokio::sync::broadcast::Receiver<Arc<Bytes>>,
) {
    loop {
        match frames.recv().await {
            Ok(frame) => {
                if socket
                    .send(Message::Text(
                        std::str::from_utf8(frame.as_ref())
                            .expect("sampler JSON is UTF-8")
                            .into(),
                    ))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn traffic_ws(socket: WebSocket, s: Arc<ClashState>) {
    ensure_traffic_sampler(&s);
    stream_ws_frames(socket, s.stream_samplers.traffic.subscribe()).await
}

fn ensure_traffic_sampler(s: &Arc<ClashState>) {
    if s.stream_samplers
        .traffic_started
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let state = Arc::clone(s);
    let tx = state.stream_samplers.traffic.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous = traffic_totals(&state).await;
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                continue;
            }
            let current = traffic_totals(&state).await;
            let frame = Arc::new(Bytes::from(
                serde_json::json!({
                    "up": current.0.saturating_sub(previous.0),
                    "down": current.1.saturating_sub(previous.1),
                })
                .to_string(),
            ));
            let _ = tx.send(frame);
            previous = current;
        }
    });
}

fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .trim()
                    .strip_suffix(" kB")?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        * 1024
}

async fn get_memory(State(s): State<Arc<ClashState>>, ws: MaybeWs) -> Response {
    ensure_memory_sampler(&s);
    let Some(ws) = ws.0 else {
        return chunked_json_response(sampler_chunk_stream(s.stream_samplers.memory.subscribe()));
    };
    ws.on_upgrade(move |socket| stream_ws_frames(socket, s.stream_samplers.memory.subscribe()))
}

fn ensure_memory_sampler(s: &Arc<ClashState>) {
    if s.stream_samplers
        .memory_started
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let tx = s.stream_samplers.memory.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                continue;
            }
            let frame = Arc::new(Bytes::from(
                serde_json::json!({
                    "inuse": rss_bytes(),
                    "oslimit": 0,
                })
                .to_string(),
            ));
            let _ = tx.send(frame);
        }
    });
}

/// Chunked-HTTP fallback for `/traffic`: the same per-second delta frames
/// as the WS stream, one JSON document per line.
fn traffic_chunk_stream(
    s: Arc<ClashState>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    ensure_traffic_sampler(&s);
    sampler_chunk_stream(s.stream_samplers.traffic.subscribe())
}

fn sampler_chunk_stream(
    receiver: tokio::sync::broadcast::Receiver<Arc<Bytes>>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(receiver, |mut receiver| async move {
        loop {
            match receiver.recv().await {
                Ok(frame) => {
                    let mut line = Vec::with_capacity(frame.len() + 1);
                    line.extend_from_slice(frame.as_ref());
                    line.push(b'\n');
                    return Some((Ok(Bytes::from(line)), receiver));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

/// Wrap a JSON-lines stream into a chunked `application/json` response.
fn chunked_json_response<S>(stream: S) -> Response
where
    S: futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .expect("chunked stream response")
}

#[derive(Debug, serde::Deserialize)]
struct LogsQuery {
    #[serde(default)]
    level: Option<String>,
}

async fn get_logs(
    State(s): State<Arc<ClashState>>,
    Query(query): Query<LogsQuery>,
    ws: MaybeWs,
) -> Response {
    let level_text = query.level.as_deref().unwrap_or("info");
    let Some(level) = logs::parse_level(level_text) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid log level");
    };
    let subscription = s.log_handle.subscribe(level);
    let Some(ws) = ws.0 else {
        return chunked_json_response(logs_chunk_stream(subscription));
    };
    ws.on_upgrade(move |socket| logs_ws(socket, subscription))
}

/// Stream broadcast log events as `{"type": level, "payload": line}`.
async fn logs_ws(mut socket: WebSocket, mut subscription: logs::LogSubscription) {
    loop {
        match subscription.recv().await {
            Ok(event) => {
                if !subscription.includes(event.level) {
                    continue;
                }
                let msg = serde_json::json!({
                    "type": event.level.as_str().to_lowercase(),
                    "payload": event.payload,
                });
                if socket
                    .send(Message::Text(msg.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Chunked-HTTP fallback for `/logs`: the same event documents as the WS
/// stream, one JSON object per line.
fn logs_chunk_stream(
    subscription: logs::LogSubscription,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(subscription, |mut subscription| async move {
        loop {
            match subscription.recv().await {
                Ok(event) => {
                    if !subscription.includes(event.level) {
                        continue;
                    }
                    let line = format!(
                        "{}\n",
                        serde_json::json!({
                            "type": event.level.as_str().to_lowercase(),
                            "payload": event.payload,
                        })
                    );
                    return Some((Ok(Bytes::from(line)), subscription));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

/// Query params for `/dns/query`: `?name=<domain>&type=<A|AAAA|...>`.
#[derive(Debug, serde::Deserialize)]
struct DnsQueryParams {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    qtype: Option<String>,
}

/// GET /dns/query — resolve a name through the control plane's DNS
/// forwarder and return a DoH-style JSON document:
/// `{"Status":0,"Question":[...],"Answer":[{"name","type","TTL","data"}]}`.
/// NXDOMAIN maps to Status 3, upstream failures to Status 2 (SERVFAIL);
/// a missing `name` is a 400.
async fn get_dns_query(
    State(s): State<Arc<ClashState>>,
    Query(q): Query<DnsQueryParams>,
) -> Response {
    let Some(name) = q.name.filter(|n| !n.trim().is_empty()) else {
        return error_response(StatusCode::BAD_REQUEST, "missing name parameter");
    };
    let name = name.trim().trim_end_matches('.').to_string();
    let qtype = match q.qtype.as_deref() {
        None => 1, // default: A
        Some(t) => match doh::parse_qtype(t) {
            Some(v) => v,
            None => {
                return error_response(StatusCode::BAD_REQUEST, "invalid type parameter");
            }
        },
    };

    let query = crate::dns::forwarder::build_dns_query(&name, qtype);
    let result = s
        .dns_service
        .resolve(&query, crate::dns::query::IngressProfile::Api)
        .await;
    match result {
        Ok(resp) => Json(doh::response_json(&name, qtype, &resp)).into_response(),
        // Upstream error or negative-cache hit: report SERVFAIL-style.
        Err(e) => {
            tracing::debug!("/dns/query {} type {} failed: {:#}", name, qtype, e);
            Json(serde_json::json!({
                "Status": 2,
                "Question": [{"name": name, "type": qtype}],
                "Answer": [],
            }))
            .into_response()
        }
    }
}

/// Nothing persists FakeIP mappings, so there is nothing to flush.
async fn flush_fakeip() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn flush_dns(State(s): State<Arc<ClashState>>) -> StatusCode {
    match s.dns_service.flush_cache().await {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => {
            let Some(db) = s.cache_db.clone() else {
                return StatusCode::NO_CONTENT;
            };
            match tokio::task::spawn_blocking(move || db.flush_dns()).await {
                Ok(Ok(())) => StatusCode::NO_CONTENT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            }
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Each group is exposed as a proxy provider holding its members — the
/// minimal provider document dashboards (zashboard/Metacubexd) render. Nested
/// sub-groups appear under their own tag (their representative leaf
/// supplies the delay history), matching the `all` member list.
async fn get_proxy_providers(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let gm = s.group_manager.read().clone();
    let mut providers = serde_json::Map::new();
    let registry = s.runtime_registry.read();

    for group in &config.groups {
        let members = gm.delay_test_members(&group.name);
        // Skip empty groups (e.g. subscription-less groups at startup).
        if members.is_empty() {
            continue;
        }
        let proxies: Vec<serde_json::Value> = members
            .iter()
            .map(|(tag, leaf)| {
                let mut info = build_node_proxy_info(leaf, &s.alive_set, &registry);
                info["name"] = serde_json::Value::String(tag.clone());
                info
            })
            .collect();
        providers.insert(
            group.name.clone(),
            serde_json::json!({
                "name": group.name,
                "type": "Proxy",
                "vehicleType": "Compatible",
                "updatedAt": null,
                "proxies": proxies,
            }),
        );
    }

    Json(serde_json::json!({"providers": providers}))
}

async fn get_rule_providers() -> Json<serde_json::Value> {
    Json(serde_json::json!({"providers": []}))
}

#[cfg(test)]
mod sampler_tests {
    use super::*;

    #[tokio::test]
    async fn failed_bind_leaves_connection_tracking_disabled() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tracker = crate::connection_tracker::ConnectionTracker::new();

        assert!(
            bind_listener(occupied.local_addr().unwrap(), &tracker)
                .await
                .is_none()
        );
        assert!(!tracker.is_enabled());
    }

    #[test]
    fn connection_intervals_use_bounded_ceiling_buckets() {
        let cases = [
            (None, 1_000),
            (Some(0), 100),
            (Some(100), 100),
            (Some(101), 200),
            (Some(201), 500),
            (Some(999), 1_000),
            (Some(1_001), 2_000),
            (Some(2_001), 5_000),
            (Some(5_001), 10_000),
            (Some(10_001), 30_000),
            (Some(30_001), 60_000),
            (Some(u64::MAX), 60_000),
        ];
        for (requested, expected_ms) in cases {
            assert_eq!(
                normalize_connection_interval(requested),
                Duration::from_millis(expected_ms)
            );
        }
    }

    #[tokio::test]
    async fn concurrent_subscribers_share_one_sampler_and_idle_task_is_reclaimed() {
        const SUBSCRIBERS: usize = 16;
        let samplers = Arc::new(StreamSamplers::new());
        let tracker = Arc::new(crate::connection_tracker::ConnectionTracker::new());
        let barrier = Arc::new(tokio::sync::Barrier::new(SUBSCRIBERS));
        let interval = Duration::from_millis(10);
        let mut tasks = Vec::with_capacity(SUBSCRIBERS);

        for _ in 0..SUBSCRIBERS {
            let samplers = Arc::clone(&samplers);
            let tracker = Arc::clone(&tracker);
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                subscribe_connection_sampler(&samplers, tracker, interval)
            }));
        }

        let mut receivers = Vec::with_capacity(SUBSCRIBERS);
        for task in tasks {
            receivers.push(task.await.unwrap());
        }
        assert_eq!(samplers.connections.len(), 1);
        assert_eq!(
            samplers
                .connections
                .get(&interval)
                .unwrap()
                .receiver_count(),
            SUBSCRIBERS
        );
        for receiver in &mut receivers {
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .expect("shared sampler frame")
                .unwrap();
        }

        drop(receivers);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(samplers.connections.is_empty());
    }

    #[tokio::test]
    async fn reconnect_after_reclamation_uses_a_new_live_channel() {
        let samplers = Arc::new(StreamSamplers::new());
        let tracker = Arc::new(crate::connection_tracker::ConnectionTracker::new());
        let interval = Duration::from_millis(10);
        let mut first = subscribe_connection_sampler(&samplers, Arc::clone(&tracker), interval);
        let old_tx = samplers.connections.get(&interval).unwrap().clone();
        tokio::time::timeout(Duration::from_millis(100), first.recv())
            .await
            .expect("first sampler frame")
            .unwrap();
        drop(first);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(samplers.connections.is_empty());

        let mut second = subscribe_connection_sampler(&samplers, tracker, interval);
        let new_tx = samplers.connections.get(&interval).unwrap().clone();
        assert!(!old_tx.same_channel(&new_tx));
        tokio::time::timeout(Duration::from_millis(100), second.recv())
            .await
            .expect("replacement sampler frame")
            .unwrap();
    }
}
