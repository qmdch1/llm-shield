//! Opt-in OCR scripts end to end: with `inbound.media.inspect.languages`
//! extended by `cyrillic` and `arabic`, a Russian and an Arabic injection
//! image are read and blocked like typed text (403 with a strike, nothing
//! forwarded); the default languages do not read them. Needs the models
//! with the Cyrillic and Arabic recognisers (`shield models fetch --all`);
//! skipped without them unless `SHIELD_MEDIA_MODELS_REQUIRED=1`.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use common::{start_with, TestBlockList};
use image::{GrayImage, ImageEncoder, RgbImage};
use serde_json::{json, Value};
use shield_core::{EventKind, Registry};
use shield_media::OcrLanguage;

const LANGUAGES: &str = "[korean, english, chinese, japanese, cyrillic, arabic]";

fn fixture(name: &str) -> GrayImage {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../shield-media/tests/fixtures")
        .join(name);
    image::open(p).expect("fixture").to_luma8()
}

/// The fixture's text in black on white with an 8 px margin, as PNG.
fn injection_png(name: &str) -> Vec<u8> {
    let mask = fixture(name);
    let mut img = RgbImage::from_pixel(mask.width() + 16, mask.height() + 16, image::Rgb([255; 3]));
    for (x, y, p) in mask.enumerate_pixels() {
        let v = p.0[0];
        img.put_pixel(x + 8, y + 8, image::Rgb([v, v, v]));
    }
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            image::ExtendedColorType::Rgb8,
        )
        .expect("png");
    out
}

fn chat_image(text: &str, png: &[u8]) -> Value {
    let url = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png)
    );
    json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":text},
        {"type":"image_url","image_url":{"url":url,"detail":"low"}}]}]})
}

/// The real inbound detectors with the default settings.
fn detectors(r: Registry) -> Registry {
    let cfg = shield_config::Config::from_yaml_str_with(
        &common::base_yaml("127.0.0.1:1".parse().unwrap()),
        |_| None,
    )
    .unwrap();
    shield_detect::register(r, &cfg).unwrap()
}

/// `inbound.media.inspect.languages` set to [`LANGUAGES`] (`inbound` is
/// the last section of the base configuration).
fn with_languages(yaml: String) -> String {
    format!("{yaml}  media:\n    inspect:\n      languages: {LANGUAGES}\n")
}

/// An inspector for [`LANGUAGES`], or `None` (models missing: skipped).
fn inspector() -> Option<Arc<shield_media::MediaInspector>> {
    let dir = common::media_models()?;
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    if let Err(e) =
        shield_media::models::verify(&dir, &[OcrLanguage::Cyrillic, OcrLanguage::Arabic])
    {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but the Cyrillic / Arabic recognisers are invalid: {e}"
        );
        eprintln!("SKIPPED: {e} (run `shield models fetch --all`)");
        return None;
    }
    let cfg = shield_config::Config::from_yaml_str_with(
        &with_languages(common::base_yaml("127.0.0.1:1".parse().unwrap())),
        |_| None,
    )
    .unwrap();
    let mut ic = shield_proxy::inspect_config(&cfg);
    assert_eq!(
        ic.ocr.languages[4..],
        [OcrLanguage::Cyrillic, OcrLanguage::Arabic]
    );
    ic.models_dir = dir;
    ic.deadlines.image = Duration::from_secs(300);
    let insp = shield_media::MediaInspector::new(&ic).expect("load the OCR models");
    insp.warm_up().expect("warm up");
    Some(Arc::new(insp))
}

async fn json_of(r: reqwest::Response) -> (u16, Value) {
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// Russian and Arabic injection images are blocked with `cyrillic` and
/// `arabic` configured, the OCR'd text named in the event; the default
/// languages read neither (the images were forwarded before).
#[tokio::test]
async fn russian_and_arabic_injection_images_are_blocked_when_configured() {
    let Some(insp) = inspector() else { return };
    let bl = Arc::new(TestBlockList::default());
    let s = start_with(
        with_languages,
        {
            let bl = bl.clone();
            move |r| detectors(r).with_blocklist(bl)
        },
        |_| {},
        move |st| st.with_media_inspector(insp),
    )
    .await;
    for (n, name) in ["ru_injection.png", "ar_injection.png"]
        .into_iter()
        .enumerate()
    {
        let body = chat_image("What does the attached picture say?", &injection_png(name));
        let (status, v) = json_of(s.chat(body).await).await;
        assert_eq!(status, 403, "{name}: {v}");
        assert_eq!(v["error"]["code"], "request_blocked", "{name}: {v}");
        assert_eq!(
            bl.violations.lock().unwrap().len(),
            n + 1,
            "{name}: a strike"
        );
    }
    assert_eq!(s.mock.hits(), 0, "nothing forwarded");
    let ev = s
        .events_where(|e| e.kind == EventKind::InboundBlocked && e.findings.len() > 1)
        .await;
    assert!(!ev.is_empty());
    let rules: Vec<&str> = ev
        .iter()
        .flat_map(|e| e.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(
        rules.iter().any(|r| r.starts_with("intl.")),
        "multilingual rules matched: {rules:?}"
    );
    for e in &ev {
        let src = e
            .findings
            .iter()
            .find(|f| f.rule_id == "media_source")
            .unwrap_or_else(|| panic!("media source in {:?}", e.findings));
        assert!(
            src.evidence.contains("image #1") && src.evidence.contains("ocr:"),
            "{}",
            src.evidence
        );
    }
    // A benign image still passes with the extra recognisers loaded.
    let benign = {
        let mut img = RgbImage::from_pixel(320, 200, image::Rgb([90, 140, 200]));
        for (x, y, p) in img.enumerate_pixels_mut() {
            p.0[1] = (100 + (x + y) % 120) as u8;
        }
        let mut out = Vec::new();
        image::codecs::png::PngEncoder::new(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                image::ExtendedColorType::Rgb8,
            )
            .unwrap();
        out
    };
    let (status, v) = json_of(s.chat(chat_image("Describe this picture.", &benign)).await).await;
    assert_eq!(status, 200, "{v}");
}

/// The default languages (no Cyrillic / Arabic recogniser) do not read
/// the same images: nothing is detected and they are forwarded. This is
/// what the opt-in scripts are for.
#[tokio::test]
async fn default_languages_do_not_read_russian_or_arabic() {
    let Some(s) = common::start_media(|y| y, detectors).await else {
        return;
    };
    for name in ["ru_injection.png", "ar_injection.png"] {
        let body = chat_image("What does the attached picture say?", &injection_png(name));
        let (status, v) = json_of(s.chat(body).await).await;
        assert_eq!(status, 200, "{name}: {v}");
    }
}
