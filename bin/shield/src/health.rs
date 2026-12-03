//! `shield health`: liveness probe for container health checks (no curl in
//! the image). `GET <base>/healthz`; exit 0 on 200, 1 otherwise.

use std::path::Path;
use std::time::Duration;

use shield_config::Config;

use crate::init::{host_is_loopback, http_client, split_host_port};

/// Fallback when neither `--url` nor a loadable config is available.
const DEFAULT_BASE: &str = "http://127.0.0.1:8443";

#[derive(Debug, clap::Args)]
pub struct HealthArgs {
    /// Base URL of the running Shield (default: derived from the config,
    /// else http://127.0.0.1:8443).
    #[arg(long)]
    pub url: Option<String>,
    /// Request timeout in seconds.
    #[arg(long, default_value_t = 3)]
    pub timeout: u64,
}

/// The probe URL: `--url` (a full `/healthz` URL or a base), else the
/// config's API listener.
pub fn probe_url(url: Option<&str>, cfg: Option<&Config>) -> String {
    let base = match (url, cfg) {
        (Some(u), _) => u.trim_end_matches('/').to_string(),
        (None, Some(c)) => crate::doctor::api_base_url(c),
        (None, None) => DEFAULT_BASE.to_string(),
    };
    if base.ends_with(shield_proxy::HEALTH_PATH) {
        base
    } else {
        format!("{base}{}", shield_proxy::HEALTH_PATH)
    }
}

/// Returns the process exit code.
pub fn run(args: HealthArgs, config: Option<&Path>) -> i32 {
    let cfg = if args.url.is_none() {
        Config::load(crate::setup::resolve_config_path(config)).ok()
    } else {
        None
    };
    let url = probe_url(args.url.as_deref(), cfg.as_ref());
    match check(&url, Duration::from_secs(args.timeout.max(1))) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("unhealthy: {url}: {e}");
            1
        }
    }
}

/// GETs `url`; loopback targets accept any certificate (a liveness probe
/// sends nothing secret and the serving certificate rarely names 127.0.0.1).
pub fn check(url: &str, timeout: Duration) -> anyhow::Result<()> {
    let loopback = split_host_port(url).is_some_and(|(h, _)| host_is_loopback(&h));
    let client = http_client(timeout, loopback)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let resp = client.get(url).send().await?;
        anyhow::ensure!(resp.status().is_success(), "HTTP {}", resp.status());
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(probe_url(None, None), "http://127.0.0.1:8443/healthz");
        assert_eq!(
            probe_url(Some("https://shield:9443/"), None),
            "https://shield:9443/healthz"
        );
        assert_eq!(
            probe_url(Some("http://h:1/healthz"), None),
            "http://h:1/healthz"
        );
        let cfg = Config::from_yaml_str_with(
            "listen: { api: '0.0.0.0:7000' }\nupstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
            |_| None,
        )
        .unwrap();
        assert_eq!(probe_url(None, Some(&cfg)), "http://127.0.0.1:7000/healthz");
    }

    #[test]
    fn probes_a_live_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for status in ["200 OK", "503 Service Unavailable"] {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\ncontent-length: 3\r\nconnection: close\r\n\r\nok\n"
                );
            }
        });
        let url = probe_url(Some(&format!("http://{addr}")), None);
        assert!(check(&url, Duration::from_secs(2)).is_ok());
        assert!(check(&url, Duration::from_secs(2)).is_err());
        server.join().unwrap();
        // Nothing listening any more.
        assert!(check(&url, Duration::from_millis(500)).is_err());
    }
}
