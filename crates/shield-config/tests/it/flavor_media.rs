//! `upstream.flavor`, `inbound.media`, `inbound.ollama` and
//! `inbound.max_buffered_request_mb`: defaults that keep v0.1.0 configs
//! working, overrides and load-time validation.

use shield_config::{Config, ConfigError, UpstreamFlavor};

const MIN: &str = "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n";

fn load(extra: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(&format!("{MIN}{extra}"), |_| None)
}

#[test]
fn defaults() {
    let c = load("").unwrap();
    assert_eq!(c.upstream.flavor, UpstreamFlavor::Openai);
    let m = &c.inbound.media;
    assert!(m.enabled());
    assert_eq!(
        (m.max_items, m.max_item_kb, m.max_body_kb),
        (16, 10240, 32768)
    );
    assert!(m.allowed_url_hosts.is_empty());
    let o = &c.inbound.ollama;
    assert!(!o.allow_raw);
    assert_eq!(o.max_keep_alive_s, 0);
    assert_eq!(o.max_num_ctx, 131_072);
    assert_eq!(c.inbound.max_buffered_request_mb, 512);
    // The example config still loads.
    let text = include_str!("../../../../config/shield.example.yaml");
    Config::from_yaml_str_with(text, |_| Some("x".repeat(32))).expect("example loads");
}

#[test]
fn overrides() {
    let c = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:11434', flavor: auto }\nauth: { required: false }\n\
         inbound:\n  max_buffered_request_mb: 0\n  media: { max_items: 0, allowed_url_hosts: [CDN.Example.com.] }\n  \
         ollama: { allow_raw: true, max_keep_alive_s: 300, max_num_ctx: 0 }\n",
        |_| None,
    )
    .unwrap();
    assert_eq!(c.upstream.flavor, UpstreamFlavor::Auto);
    assert!(!c.inbound.media.enabled());
    assert_eq!(c.inbound.media.allowed_url_hosts, ["cdn.example.com"]);
    assert!(c.inbound.ollama.allow_raw);
    assert_eq!(c.inbound.ollama.max_keep_alive_s, 300);
    assert_eq!(c.inbound.max_buffered_request_mb, 0);
}

#[test]
fn bad_values_are_rejected_at_load() {
    let bad = "upstream: { url: 'http://x', flavor: vllm }\nauth: { required: false }\n";
    assert!(Config::from_yaml_str_with(bad, |_| None).is_err());
    for bad in [
        "inbound: { media: { allowed_url_hosts: ['https://cdn.example.com'] } }\n",
        "inbound: { media: { allowed_url_hosts: ['cdn.example.com:443'] } }\n",
        "inbound: { media: { allowed_url_hosts: ['*.example.com'] } }\n",
        "inbound: { media: { max_item_kb: 0 } }\n",
        "inbound: { media: { max_items: 5000 } }\n",
        "inbound: { media: { bogus: 1 } }\n",
        "inbound: { ollama: { bogus: 1 } }\n",
    ] {
        assert!(load(bad).is_err(), "{bad}");
    }
}
