//! Request-path micro benchmarks: strict JSON parsing and request
//! preparation (validation + text extraction + re-serialization) for
//! small / medium / large chat bodies; API key authentication.
//!
//! Run: `cargo bench -p shield-proxy --bench request_path`

use std::hint::black_box;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use serde_json::{json, Value};
use shield_config::InboundConfig;
use shield_proxy::request::{prepare, Endpoint};
use shield_proxy::strict_json;

/// A chat body with `turns` user/assistant exchanges of `chars` characters
/// each, a few tool definitions and an assistant tool call per turn.
fn chat_body(turns: usize, chars: usize, max_tokens: bool) -> Vec<u8> {
    let text: String = "안녕하세요 the quick brown fox jumps over the lazy dog. "
        .chars()
        .cycle()
        .take(chars)
        .collect();
    let mut messages = vec![json!({"role":"system","content":"You are a helpful assistant."})];
    for i in 0..turns {
        messages.push(json!({"role":"user","content":text}));
        messages.push(json!({"role":"assistant","content":null,"tool_calls":[
            {"id":format!("c{i}"),"type":"function","function":{"name":"lookup","arguments":"{\"q\":\"weather\"}"}}]}));
        messages.push(json!({"role":"tool","tool_call_id":format!("c{i}"),"content":text}));
        messages.push(json!({"role":"assistant","content":text}));
    }
    let tools: Vec<Value> = (0..4)
        .map(|i| {
            json!({"type":"function","function":{"name":format!("tool_{i}"),
            "description":"Look things up in the knowledge base.",
            "parameters":{"type":"object","properties":{"q":{"type":"string","description":"query"},
                "limit":{"type":"integer"}},"required":["q"]}}})
        })
        .collect();
    let mut body = json!({
        "model":"m","messages":messages,"tools":tools,
        "temperature":0.2,"stream":true,"stream_options":{"include_usage":true}
    });
    if max_tokens {
        // Within the cap: the body is forwarded unchanged.
        body["max_tokens"] = json!(512);
    }
    serde_json::to_vec(&body).unwrap()
}

fn sizes() -> Vec<(&'static str, Vec<u8>)> {
    sizes_with(true)
}

fn sizes_with(max_tokens: bool) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("small", chat_body(1, 200, max_tokens)),
        ("medium", chat_body(8, 2_000, max_tokens)),
        ("large", chat_body(24, 20_000, max_tokens)),
    ]
}

/// strict parse -> prepare -> bytes to forward (the handler's sequence).
fn forward_bytes(bytes: &Bytes, cfg: &InboundConfig) -> Bytes {
    let v = strict_json::parse(bytes, 32).unwrap();
    let p = prepare(Endpoint::ChatCompletions, v, cfg).unwrap();
    p.body_bytes(bytes).unwrap()
}

fn bench_parse(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse");
    for (name, body) in sizes() {
        g.throughput(Throughput::Bytes(body.len() as u64));
        g.bench_with_input(BenchmarkId::new("strict_json", name), &body, |b, body| {
            b.iter(|| strict_json::parse(black_box(body), 32).unwrap())
        });
        g.bench_with_input(BenchmarkId::new("serde_json", name), &body, |b, body| {
            b.iter(|| serde_json::from_slice::<Value>(black_box(body)).unwrap())
        });
    }
    g.finish();
}

fn bench_prepare(c: &mut Criterion) {
    let cfg = InboundConfig {
        max_input_tokens: usize::MAX,
        ..InboundConfig::default()
    };
    let mut g = c.benchmark_group("prepare");
    for (name, body) in sizes() {
        let parsed = strict_json::parse(&body, 32).unwrap();
        g.throughput(Throughput::Bytes(body.len() as u64));
        g.bench_with_input(BenchmarkId::new("prepare", name), &parsed, |b, v| {
            b.iter_batched(
                || v.clone(),
                |v| prepare(Endpoint::ChatCompletions, v, &cfg).unwrap(),
                criterion::BatchSize::LargeInput,
            )
        });
        // Whole request path up to the forwarded bytes (unchanged body:
        // the original bytes are forwarded).
        let bytes = Bytes::from(body);
        g.bench_with_input(BenchmarkId::new("end_to_end", name), &bytes, |b, bytes| {
            b.iter(|| forward_bytes(black_box(bytes), &cfg))
        });
    }
    // `max_tokens` missing with `params.insert_max_tokens` (off by
    // default: such a request is forwarded without one): Shield inserts
    // the cap, spliced into the original bytes.
    let insert = InboundConfig {
        params: shield_config::ParamsConfig {
            insert_max_tokens: true,
            ..cfg.params.clone()
        },
        ..cfg.clone()
    };
    for (name, body) in sizes_with(false) {
        let bytes = Bytes::from(body);
        g.throughput(Throughput::Bytes(bytes.len() as u64));
        g.bench_with_input(
            BenchmarkId::new("end_to_end_inserted", name),
            &bytes,
            |b, bytes| b.iter(|| forward_bytes(black_box(bytes), &insert)),
        );
    }
    // System prompt replaced: the body is re-serialized.
    let replace = InboundConfig {
        client_system_role: shield_config::SystemRolePolicy::Replace,
        system_prompt: Some("Operator policy.".into()),
        ..cfg.clone()
    };
    for (name, body) in sizes() {
        let bytes = Bytes::from(body);
        g.throughput(Throughput::Bytes(bytes.len() as u64));
        g.bench_with_input(
            BenchmarkId::new("end_to_end_reserialized", name),
            &bytes,
            |b, bytes| b.iter(|| forward_bytes(black_box(bytes), &replace)),
        );
    }
    g.finish();
}

/// `Authorization: Bearer <key>` of 16 configured keys (the matching key
/// last; the lookup is constant time over all keys anyway), and a wrong
/// key. `valid_key` / `wrong_key` are the request path of a key without
/// `allowed_ips` (no address needed); `*_from_client` pass the client
/// address as the handler does; `limited_*` use a key with four networks
/// (`auth.keys[].allowed_ips`).
fn bench_auth(c: &mut Criterion) {
    use shield_proxy::auth::{hash_key, Authenticator};
    let mut keys: Vec<Value> = (0..16)
        .map(|i| json!({"id": format!("k{i}"), "sha256": hash_key(&format!("secret-{i}"))}))
        .collect();
    let build = |keys: &[Value]| {
        let cfg: shield_config::AuthConfig =
            serde_json::from_value(json!({ "required": true, "keys": keys })).unwrap();
        Authenticator::from_config(&cfg)
    };
    let auth = build(&keys);
    // The same 16 keys, the last one with networks.
    keys[15]["allowed_ips"] = json!([
        "10.1.0.0/16",
        "192.0.2.0/24",
        "2001:db8:5::/48",
        "198.51.100.7/32"
    ]);
    let auth_limited = build(&keys);
    let header = |key: &str| {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {key}").parse().unwrap(),
        );
        h
    };
    let valid = header("secret-15");
    let wrong = header("not-a-configured-key");
    let mut g = c.benchmark_group("auth");
    g.bench_function("valid_key", |b| {
        b.iter(|| auth.authenticate(black_box(&valid)))
    });
    g.bench_function("wrong_key", |b| {
        b.iter(|| auth.authenticate(black_box(&wrong)))
    });
    let client: Option<std::net::IpAddr> = Some("198.51.100.7".parse().unwrap());
    let outside: Option<std::net::IpAddr> = Some("203.0.113.9".parse().unwrap());
    g.bench_function("valid_key_from_client", |b| {
        b.iter(|| auth.authenticate_from(black_box(&valid), black_box(client)))
    });
    g.bench_function("wrong_key_from_client", |b| {
        b.iter(|| auth.authenticate_from(black_box(&wrong), black_box(client)))
    });
    g.bench_function("limited_key_inside", |b| {
        b.iter(|| auth_limited.authenticate_from(black_box(&valid), black_box(client)))
    });
    g.bench_function("limited_key_outside", |b| {
        b.iter(|| auth_limited.authenticate_from(black_box(&valid), black_box(outside)))
    });
    g.finish();
}

criterion_group!(benches, bench_parse, bench_prepare, bench_auth);
criterion_main!(benches);
