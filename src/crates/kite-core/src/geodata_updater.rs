//! Lightweight built-in `assets.geodata` scheduler and atomic updater.
//!
//! Restores automatic `geosite.dat` / `geoip.dat` updates without requiring
//! `native-api`. Supports startup staleness recovery (when devices sleep across
//! cron windows), `.sha256sum` pre-checks to skip redundant downloads, atomic
//! file replacement, and zero-downtime `SIGHUP` hot-reload when geodata changes.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use kite_config::Config;
use kite_config::cron::Cron;
use kite_outbound::group::ScoreContinuation;
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::download_route::{Detour, Failed, Request, SharedOutbounds};
use crate::marked_http::Deadline;

const STARTUP_WARMUP_DELAY: Duration = Duration::from_secs(25);
const STALE_THRESHOLD: Duration = Duration::from_secs(18 * 3600);
const POLL_TICK: Duration = Duration::from_secs(60);
const MAX_GEODATA_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 16 * 1024;
const MAX_REDIRECTS: usize = 5;

pub(crate) fn spawn(outbounds: SharedOutbounds, default_data_dir: PathBuf) {
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_WARMUP_DELAY).await;

        {
            let cfg = outbounds.config.read().await.clone();
            if cfg.assets.geodata.auto_update.unwrap_or(false) {
                let dir = resolve_data_dir(&cfg, &default_data_dir);
                if is_stale_or_missing(&dir, &cfg) {
                    info!(
                        "geodata files in '{}' are stale or missing; running startup update check",
                        dir.display()
                    );
                    run_update_cycle(&outbounds, &cfg, &dir).await;
                }
            }
        }

        loop {
            let cfg = outbounds.config.read().await.clone();
            if !cfg.assets.geodata.auto_update.unwrap_or(false) {
                tokio::time::sleep(POLL_TICK).await;
                continue;
            }

            let cron = cfg
                .assets
                .geodata
                .cron
                .clone()
                .or_else(|| Cron::parse("20 4,16 * * *").ok());
            let Some(cron) = cron else {
                tokio::time::sleep(POLL_TICK).await;
                continue;
            };

            let now = Utc::now();
            let Some(next_fire) = cron.next_after(now, &chrono::Local) else {
                tokio::time::sleep(POLL_TICK).await;
                continue;
            };
            debug!("geodata auto_update next scheduled at {}", next_fire);

            // Poll wall-clock every 60s so suspend/Doze across `next_fire` fires on wake.
            loop {
                if Utc::now() >= next_fire {
                    break;
                }
                tokio::time::sleep(POLL_TICK).await;
                // Re-read config in case auto_update or cron changed via SIGHUP.
                let latest = outbounds.config.read().await.clone();
                if !latest.assets.geodata.auto_update.unwrap_or(false)
                    || latest.assets.geodata.cron != cfg.assets.geodata.cron
                {
                    break;
                }
            }

            let latest = outbounds.config.read().await.clone();
            if latest.assets.geodata.auto_update.unwrap_or(false) && Utc::now() >= next_fire {
                let dir = resolve_data_dir(&latest, &default_data_dir);
                run_update_cycle(&outbounds, &latest, &dir).await;
            }
        }
    });
}

fn resolve_data_dir(cfg: &Config, fallback: &Path) -> PathBuf {
    let trimmed = cfg.global.data_dir.trim();
    if trimmed.is_empty() {
        fallback.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    }
}

fn is_stale_or_missing(dir: &Path, cfg: &Config) -> bool {
    let entries = [
        ("geosite.dat", cfg.experimental.native_api.geosite_download_url.trim()),
        ("geoip.dat", cfg.experimental.native_api.geoip_download_url.trim()),
    ];
    let now = SystemTime::now();
    for (name, url) in entries {
        if url.is_empty() {
            continue;
        }
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            return true;
        };
        if meta.len() < 1024 {
            return true;
        }
        let Ok(mtime) = meta.modified() else {
            return true;
        };
        if now.duration_since(mtime).unwrap_or(Duration::ZERO) > STALE_THRESHOLD {
            return true;
        }
    }
    false
}

async fn run_update_cycle(outbounds: &SharedOutbounds, cfg: &Config, dir: &Path) {
    let verify_checksum = cfg.assets.geodata.checksum.unwrap_or(true);
    let detour = cfg.experimental.native_api.geodata_download_detour.trim();
    let targets = [
        ("geosite.dat", cfg.experimental.native_api.geosite_download_url.trim()),
        ("geoip.dat", cfg.experimental.native_api.geoip_download_url.trim()),
    ];

    let mut any_changed = false;
    for (filename, url_str) in targets {
        if url_str.is_empty() {
            continue;
        }
        match update_single_asset(outbounds, dir, filename, url_str, detour, verify_checksum).await {
            Ok(changed) => {
                if changed {
                    any_changed = true;
                }
            }
            Err(err) => {
                warn!("geodata update for '{}' failed: {}", filename, err);
            }
        }
    }

    if any_changed {
        info!("geodata updated on disk; sending SIGHUP to reload routing tables");
        unsafe {
            libc::kill(std::process::id() as i32, libc::SIGHUP);
        }
    }
}

async fn update_single_asset(
    outbounds: &SharedOutbounds,
    dir: &Path,
    filename: &str,
    url_str: &str,
    detour: &str,
    verify_checksum: bool,
) -> anyhow::Result<bool> {
    let dest = dir.join(filename);
    let local_hash = file_sha256_hex(&dest);

    let expected_hash = if verify_checksum {
        let sum_url = format!("{url_str}.sha256sum");
        let bytes = fetch_bytes(
            outbounds,
            &sum_url,
            detour,
            Duration::from_secs(25),
            MAX_CHECKSUM_BYTES,
        )
        .await?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("checksum response is not valid UTF-8"))?;
        let hash = parse_sha256_hex(text)
            .ok_or_else(|| anyhow::anyhow!("checksum response contains no 64-hex SHA-256"))?;
        if local_hash.as_deref() == Some(hash.as_str()) {
            // Touch mtime so startup staleness check knows we verified freshness today.
            touch_mtime(&dest);
            info!(
                "geodata '{}' is already up to date (sha256={})",
                filename,
                &hash[..12]
            );
            return Ok(false);
        }
        Some(hash)
    } else {
        None
    };

    let body = fetch_bytes(
        outbounds,
        url_str,
        detour,
        Duration::from_secs(120),
        MAX_GEODATA_BYTES,
    )
    .await?;
    anyhow::ensure!(
        body.len() >= 1024,
        "downloaded '{}' is unexpectedly small ({} bytes)",
        filename,
        body.len()
    );

    let downloaded_hash = hex_sha256(&body);
    if let Some(expected) = &expected_hash {
        anyhow::ensure!(
            downloaded_hash == *expected,
            "SHA-256 mismatch for '{}': expected {}, got {}",
            filename,
            expected,
            downloaded_hash
        );
    }

    if local_hash.as_deref() == Some(downloaded_hash.as_str()) {
        touch_mtime(&dest);
        info!(
            "geodata '{}' content unchanged (sha256={})",
            filename,
            &downloaded_hash[..12]
        );
        return Ok(false);
    }

    std::fs::create_dir_all(dir)?;
    let tmp_path = dir.join(format!(".{filename}.tmp"));
    {
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(&body)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp_path, &dest)?;
    info!(
        "geodata '{}' updated ({} bytes, sha256={})",
        filename,
        body.len(),
        &downloaded_hash[..12]
    );
    Ok(true)
}

fn wants_success_body(status: http::StatusCode, _headers: &http::HeaderMap) -> bool {
    status.is_success()
}

async fn fetch_bytes(
    outbounds: &SharedOutbounds,
    initial_url: &str,
    detour: &str,
    timeout: Duration,
    max_bytes: usize,
) -> anyhow::Result<Arc<[u8]>> {
    let mut url = reqwest::Url::parse(initial_url)
        .map_err(|e| anyhow::anyhow!("invalid geodata URL: {e}"))?;
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_static("kite-core/geodata"),
    );

    let overall_end = Instant::now() + timeout;
    let deadline = Deadline {
        headers: Instant::now() + Duration::from_secs(25).min(timeout),
        idle: Some((Duration::from_secs(30), overall_end)),
    };
    let mut continuation: Option<ScoreContinuation> = None;

    for _ in 0..=MAX_REDIRECTS {
        let req = Request {
            url: &url,
            headers: &headers,
            wants_body: wants_success_body,
            deadline,
            max_bytes,
            bootstrap: None,
        };
        let (reply, _, _) = outbounds
            .outbounds()
            .fetch(
                Detour::parse(detour),
                "assets.geodata.route",
                "geodata download",
                &req,
                &mut continuation,
            )
            .await
            .map_err(|failed| match failed {
                Failed::Route(err) => err,
                Failed::Stage(stage, via) => match via {
                    Some(via) => anyhow::anyhow!("{stage} via {via}"),
                    None => anyhow::anyhow!("{stage}"),
                },
            })?;

        if reply.status.is_redirection() {
            let loc = reply
                .location
                .as_ref()
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("redirect missing Location header"))?;
            url = url
                .join(loc)
                .map_err(|e| anyhow::anyhow!("invalid redirect Location: {e}"))?;
            continue;
        }

        anyhow::ensure!(
            reply.status.is_success(),
            "HTTP status {}",
            reply.status.as_u16()
        );
        return Ok(reply.body);
    }

    anyhow::bail!("too many HTTP redirects")
}

fn parse_sha256_hex(text: &str) -> Option<String> {
    text.split_ascii_whitespace()
        .find(|tok| tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|tok| tok.to_ascii_lowercase())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn file_sha256_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex_sha256(&bytes))
}

fn touch_mtime(path: &Path) {
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}
