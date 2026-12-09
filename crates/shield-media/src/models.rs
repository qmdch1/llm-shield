//! Model management: a pinned registry of the model files, fetching them
//! (HTTPS download or copy from a local directory for air-gapped installs),
//! and checksum-verified loading.
//!
//! Models are not part of the repository or the binary (about 1 GB with
//! the default speech model). An operator runs the fetch once (`shield
//! models fetch`, or [`fetch_only`] with [`required_for`] directly); the
//! inspector then verifies every file's size and SHA-256 when it loads
//! them. A missing or modified file is a [`MediaError::ModelsMissing`] for
//! the kinds that need it (OCR: images and scanned document pages; speech:
//! audio) and the proxy refuses those items (fail-closed) instead of
//! forwarding them uninspected; see [`crate::Availability`].
//!
//! # Files
//!
//! PaddleOCR PP-OCRv5 models (Apache-2.0, PaddlePaddle) converted to ONNX
//! by the RapidOCR project (Apache-2.0), downloaded from the RapidOCR
//! model repository at a pinned commit:
//!
//! | file | role | size |
//! |---|---|---|
//! | `ch_PP-OCRv5_det_mobile.onnx` | text detector (DBNet, script-agnostic) | 4.8 MB |
//! | `korean_PP-OCRv5_rec_mobile.onnx` | recogniser: Hangul + Latin + digits + punctuation | 13.5 MB |
//! | `ppocrv5_korean_dict.txt` | its character dictionary (11 945 entries) | 47 KB |
//! | `en_PP-OCRv5_rec_mobile.onnx` | recogniser: Latin only (`languages: [English]`) | 7.9 MB |
//! | `ppocrv5_en_dict.txt` | its character dictionary (436 entries) | 1.4 KB |
//! | `ch_PP-OCRv5_rec_mobile.onnx` | recogniser: simplified + traditional Chinese, Japanese, Latin (`Chinese` / `Japanese`) | 16.6 MB |
//! | `ppocrv5_dict.txt` | its character dictionary (18 383 entries) | 74 KB |
//!
//! OpenAI Whisper speech-to-text checkpoints (multilingual, float32
//! safetensors) from the `openai/whisper-*` Hugging Face repositories at
//! pinned commits (released by OpenAI under MIT; the Hugging Face
//! repositories declare Apache-2.0). Used by [`crate::audio`]; only the
//! configured size is loaded ([`speech_required`]):
//!
//! | file | role | size |
//! |---|---|---|
//! | `whisper-small.safetensors` | Whisper small (244 M parameters), default | 967 MB |
//! | `whisper-small.config.json` | its hyper-parameters | 2 KB |
//! | `whisper-base.safetensors` | Whisper base (74 M parameters) | 290 MB |
//! | `whisper-base.config.json` | its hyper-parameters | 2 KB |
//! | `whisper-tokenizer.json` | multilingual vocabulary (shared by both) | 2.5 MB |
//!
//! [`fetch`] fetches every file (about 1.3 GB in total); [`fetch_only`]
//! with [`required_for`] fetches what one configuration needs (the default
//! configuration, OCR `[Korean, English, Chinese, Japanese]`: the
//! detector, the Korean and the Chinese/Japanese recognisers with their
//! dictionaries (35 MB), and Whisper small with its config and the
//! tokenizer, 8 files, about 1.0 GB).
//!
//! # Air-gapped installs
//!
//! Download the files listed in [`REGISTRY`] on a connected machine (any
//! method; the URLs are in the registry), carry them over, then
//! `fetch_only(models_dir, &ModelSource::Dir(path), files)` copies and
//! verifies them. The directory holds the files under their registry
//! names, or the Whisper files in the Hugging Face repository layout
//! (`whisper-small/model.safetensors`, `whisper-small/config.json`,
//! `whisper-small/tokenizer.json`, same for `whisper-base/`), which is
//! what `huggingface-cli download openai/whisper-small --revision <rev>
//! --local-dir DIR/whisper-small` writes ([`source_names`]). A mirror with
//! the registry file names works with [`ModelSource::Mirror`].

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::audio::SpeechModel;
use crate::config::OcrLanguage;
use crate::{InspectConfig, MediaError};

/// RapidOCR model repository revision the files are pinned to (tag v3.10.1).
pub const REVISION: &str = "7d0781614ca1a83d5ad9603f713acb2e74855d72";

/// Base URL of the pinned revision (a macro so that `concat!` can use it).
macro_rules! base_url {
    () => {
        "https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/7d0781614ca1a83d5ad9603f713acb2e74855d72"
    };
}

/// Hugging Face commits the Whisper files are pinned to.
pub const WHISPER_SMALL_REVISION: &str = "973afd24965f72e36ca33b3055d56a652f456b4d";
pub const WHISPER_BASE_REVISION: &str = "e37978b90ca9030d5170a5c07aadb050351a65bb";

macro_rules! whisper_small_url {
    () => {
        "https://huggingface.co/openai/whisper-small/resolve/973afd24965f72e36ca33b3055d56a652f456b4d"
    };
}

macro_rules! whisper_base_url {
    () => {
        "https://huggingface.co/openai/whisper-base/resolve/e37978b90ca9030d5170a5c07aadb050351a65bb"
    };
}

/// What a model file is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModelRole {
    /// Text detector (all languages).
    TextDetector,
    /// Text-line recogniser for a language.
    Recognizer(OcrLanguage),
    /// Character dictionary of the recogniser of a language.
    Dictionary(OcrLanguage),
    /// Weights (safetensors) of a speech-to-text model.
    SpeechWeights(SpeechModel),
    /// Hyper-parameters (`config.json`) of a speech-to-text model.
    SpeechConfig(SpeechModel),
    /// Whisper's multilingual vocabulary (`tokenizer.json`), shared by
    /// every Whisper size.
    SpeechTokenizer,
}

/// One pinned model file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelFile {
    /// Short name for messages.
    pub name: &'static str,
    /// File name inside the models directory (and on a mirror).
    pub file: &'static str,
    /// Canonical HTTPS download URL (pinned revision).
    pub url: &'static str,
    /// Lower-case hex SHA-256 of the file.
    pub sha256: &'static str,
    /// Exact size in bytes.
    pub size: u64,
    /// SPDX license of the file.
    pub license: &'static str,
    pub role: ModelRole,
}

/// Every model file Shield knows about.
pub const REGISTRY: &[ModelFile] = &[
    ModelFile {
        name: "PP-OCRv5 mobile text detector",
        file: "ch_PP-OCRv5_det_mobile.onnx",
        url: concat!(
            base_url!(),
            "/onnx/PP-OCRv5/det/ch_PP-OCRv5_det_mobile.onnx"
        ),
        sha256: "4d97c44a20d30a81aad087d6a396b08f786c4635742afc391f6621f5c6ae78ae",
        size: 4_819_576,
        license: "Apache-2.0",
        role: ModelRole::TextDetector,
    },
    ModelFile {
        name: "PP-OCRv5 mobile Korean recogniser",
        file: "korean_PP-OCRv5_rec_mobile.onnx",
        url: concat!(
            base_url!(),
            "/onnx/PP-OCRv5/rec/korean_PP-OCRv5_rec_mobile.onnx"
        ),
        sha256: "cd6e2ea50f6943ca7271eb8c56a877a5a90720b7047fe9c41a2e541a25773c9b",
        size: 13_488_748,
        license: "Apache-2.0",
        role: ModelRole::Recognizer(OcrLanguage::Korean),
    },
    ModelFile {
        name: "PP-OCRv5 Korean dictionary",
        file: "ppocrv5_korean_dict.txt",
        url: concat!(
            base_url!(),
            "/paddle/PP-OCRv5/rec/korean_PP-OCRv5_rec_mobile/ppocrv5_korean_dict.txt"
        ),
        sha256: "a88071c68c01707489baa79ebe0405b7beb5cca229f4fc94cc3ef992328802d7",
        size: 47_451,
        license: "Apache-2.0",
        role: ModelRole::Dictionary(OcrLanguage::Korean),
    },
    ModelFile {
        name: "PP-OCRv5 mobile English recogniser",
        file: "en_PP-OCRv5_rec_mobile.onnx",
        url: concat!(
            base_url!(),
            "/onnx/PP-OCRv5/rec/en_PP-OCRv5_rec_mobile.onnx"
        ),
        sha256: "c3461add59bb4323ecba96a492ab75e06dda42467c9e3d0c18db5d1d21924be8",
        size: 7_872_351,
        license: "Apache-2.0",
        role: ModelRole::Recognizer(OcrLanguage::English),
    },
    ModelFile {
        name: "PP-OCRv5 English dictionary",
        file: "ppocrv5_en_dict.txt",
        url: concat!(
            base_url!(),
            "/paddle/PP-OCRv5/rec/en_PP-OCRv5_rec_mobile/ppocrv5_en_dict.txt"
        ),
        sha256: "e025a66d31f327ba0c232e03f407ae8d105e1e709e7ccb3f408aa778c24e70d6",
        size: 1_416,
        license: "Apache-2.0",
        role: ModelRole::Dictionary(OcrLanguage::English),
    },
    ModelFile {
        name: "PP-OCRv5 mobile Chinese/Japanese recogniser",
        file: "ch_PP-OCRv5_rec_mobile.onnx",
        url: concat!(
            base_url!(),
            "/onnx/PP-OCRv5/rec/ch_PP-OCRv5_rec_mobile.onnx"
        ),
        sha256: "5825fc7ebf84ae7a412be049820b4d86d77620f204a041697b0494669b1742c5",
        size: 16_631_306,
        license: "Apache-2.0",
        role: ModelRole::Recognizer(OcrLanguage::Chinese),
    },
    ModelFile {
        name: "PP-OCRv5 Chinese/Japanese dictionary",
        file: "ppocrv5_dict.txt",
        url: concat!(
            base_url!(),
            "/paddle/PP-OCRv5/rec/ch_PP-OCRv5_rec_mobile/ppocrv5_dict.txt"
        ),
        sha256: "d1979e9f794c464c0d2e0b70a7fe14dd978e9dc644c0e71f14158cdf8342af1b",
        size: 74_012,
        license: "Apache-2.0",
        role: ModelRole::Dictionary(OcrLanguage::Chinese),
    },
    ModelFile {
        name: "Whisper small (multilingual) weights",
        file: "whisper-small.safetensors",
        url: concat!(whisper_small_url!(), "/model.safetensors"),
        sha256: "1d7734884874f1a1513ed9aa760a4f8e97aaa02fd6d93a3a85d27b2ae9ca596b",
        size: 966_995_080,
        license: "Apache-2.0",
        role: ModelRole::SpeechWeights(SpeechModel::WhisperSmall),
    },
    ModelFile {
        name: "Whisper small config",
        file: "whisper-small.config.json",
        url: concat!(whisper_small_url!(), "/config.json"),
        sha256: "e6a2b489da1b5aed65a8eb8d1e7466fa867ad5643a8bc138ba708bd56b2875c4",
        size: 1_967,
        license: "Apache-2.0",
        role: ModelRole::SpeechConfig(SpeechModel::WhisperSmall),
    },
    ModelFile {
        name: "Whisper base (multilingual) weights",
        file: "whisper-base.safetensors",
        url: concat!(whisper_base_url!(), "/model.safetensors"),
        sha256: "07cadb9f25677c8d50df603e66a98fbd842cce45047139baeb16e6219a1e807b",
        size: 290_403_936,
        license: "Apache-2.0",
        role: ModelRole::SpeechWeights(SpeechModel::WhisperBase),
    },
    ModelFile {
        name: "Whisper base config",
        file: "whisper-base.config.json",
        url: concat!(whisper_base_url!(), "/config.json"),
        sha256: "a153c53883a6799b6f056b4a8d1a515c9926d03994682ba88a7616618d7da0c1",
        size: 1_983,
        license: "Apache-2.0",
        role: ModelRole::SpeechConfig(SpeechModel::WhisperBase),
    },
    ModelFile {
        name: "Whisper multilingual tokenizer",
        file: "whisper-tokenizer.json",
        // Byte-identical in every openai/whisper-{tiny,base,small,medium}
        // repository.
        url: concat!(whisper_base_url!(), "/tokenizer.json"),
        sha256: "27fc476bfe7f17299480be2273fc0608e4d5a99aba2ab5dec5374b4482d1a566",
        size: 2_480_466,
        license: "Apache-2.0",
        role: ModelRole::SpeechTokenizer,
    },
];

/// The recognisers needed for `languages` (see
/// [`OcrConfig::languages`](crate::OcrConfig::languages)), each named by
/// the language of its registry role, in reading order: Korean when
/// Korean is wanted (that model also reads Latin script), Chinese when
/// Chinese or Japanese is wanted (one model reads both, and Latin), and
/// English only when neither covers it. Empty `languages` count as the
/// default (Korean).
pub fn recognizer_languages(languages: &[OcrLanguage]) -> Vec<OcrLanguage> {
    let has = |l: OcrLanguage| languages.contains(&l);
    let mut v = Vec::new();
    if has(OcrLanguage::Korean) || languages.is_empty() {
        v.push(OcrLanguage::Korean);
    }
    if has(OcrLanguage::Chinese) || has(OcrLanguage::Japanese) {
        v.push(OcrLanguage::Chinese);
    }
    if v.is_empty() {
        v.push(OcrLanguage::English);
    }
    v
}

/// The first recogniser of [`recognizer_languages`] (Korean whenever
/// Korean is wanted).
pub fn recognizer_language(languages: &[OcrLanguage]) -> OcrLanguage {
    recognizer_languages(languages)[0]
}

/// OCR files needed for `languages`: the detector, then the recogniser
/// and dictionary of each of [`recognizer_languages`].
pub fn required(languages: &[OcrLanguage]) -> Vec<&'static ModelFile> {
    let langs = recognizer_languages(languages);
    REGISTRY
        .iter()
        .filter(|m| match m.role {
            ModelRole::TextDetector => true,
            ModelRole::Recognizer(l) | ModelRole::Dictionary(l) => langs.contains(&l),
            ModelRole::SpeechWeights(_)
            | ModelRole::SpeechConfig(_)
            | ModelRole::SpeechTokenizer => false,
        })
        .collect()
}

/// Speech-to-text files of `model`: config, tokenizer, weights (in that
/// order).
pub fn speech_required(model: SpeechModel) -> Vec<&'static ModelFile> {
    [
        ModelRole::SpeechConfig(model),
        ModelRole::SpeechTokenizer,
        ModelRole::SpeechWeights(model),
    ]
    .into_iter()
    .filter_map(|role| REGISTRY.iter().find(|m| m.role == role))
    .collect()
}

/// Every file `cfg` needs: the OCR files of `cfg.ocr.languages` plus, when
/// audio is enabled, the files of `cfg.audio.model`. The default
/// configuration needs 8 files: the detector, the Korean and the
/// Chinese/Japanese recognisers with their dictionaries, and Whisper small
/// with its config and the tokenizer.
pub fn required_for(cfg: &InspectConfig) -> Vec<&'static ModelFile> {
    let mut v = required(&cfg.ocr.languages);
    if cfg.audio.enabled {
        v.extend(speech_required(cfg.audio.model));
    }
    v
}

/// Total size in bytes of `files`.
pub fn total_size(files: &[&ModelFile]) -> u64 {
    files.iter().map(|m| m.size).sum()
}

/// Names under which a [`ModelSource::Dir`] may hold `m`, relative to the
/// directory, in the order they are tried: the registry name, then for the
/// Whisper files the Hugging Face repository layout
/// (`whisper-small/model.safetensors`, `whisper-base/tokenizer.json`, ...;
/// the tokenizer is the same file in every Whisper repository).
pub fn source_names(m: &ModelFile) -> Vec<String> {
    let mut v = vec![m.file.to_string()];
    let remote = m.url.rsplit('/').next().unwrap_or(m.file);
    let repos: &[SpeechModel] = match m.role {
        ModelRole::SpeechWeights(model) | ModelRole::SpeechConfig(model) => match model {
            SpeechModel::WhisperSmall => &[SpeechModel::WhisperSmall],
            _ => &[SpeechModel::WhisperBase],
        },
        ModelRole::SpeechTokenizer => &[SpeechModel::WhisperSmall, SpeechModel::WhisperBase],
        _ => &[],
    };
    for r in repos {
        v.push(format!("{}/{remote}", r.name()));
    }
    v
}

/// Model bytes read from disk and verified.
pub struct LoadedModels {
    pub detector: Vec<u8>,
    /// One per [`recognizer_languages`], in that order.
    pub recognizers: Vec<LoadedRecognizer>,
}

/// A recogniser model and its dictionary.
pub struct LoadedRecognizer {
    /// Language of its registry role.
    pub language: OcrLanguage,
    pub model: Vec<u8>,
    /// Dictionary lines (characters) in model index order (index 0 of the
    /// model is the CTC blank, the last index is a space).
    pub dictionary: Vec<String>,
}

impl std::fmt::Debug for LoadedModels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let recs: Vec<(OcrLanguage, usize, usize)> = self
            .recognizers
            .iter()
            .map(|r| (r.language, r.model.len(), r.dictionary.len()))
            .collect();
        f.debug_struct("LoadedModels")
            .field("detector_bytes", &self.detector.len())
            .field("recognizers", &recs)
            .finish()
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Reads and checks one file. `Err` is a one-line problem description.
pub(crate) fn read_verified(dir: &Path, m: &ModelFile) -> Result<Vec<u8>, String> {
    let path = dir.join(m.file);
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", m.file))?;
    if meta.len() != m.size {
        return Err(format!(
            "{}: size {} != expected {} (re-fetch the models)",
            m.file,
            meta.len(),
            m.size
        ));
    }
    let data = fs::read(&path).map_err(|e| format!("{}: {e}", m.file))?;
    let got = sha256_hex(&data);
    if got != m.sha256 {
        return Err(format!(
            "{}: SHA-256 mismatch (got {got}, expected {}); re-fetch the models",
            m.file, m.sha256
        ));
    }
    Ok(data)
}

/// Checks presence, size and SHA-256 of `files` in `models_dir`
/// (streaming; nothing is kept in memory). `Err`: one line per bad file.
pub fn verify_files(models_dir: &Path, files: &[&ModelFile]) -> Result<(), Vec<String>> {
    let problems: Vec<String> = files
        .iter()
        .filter_map(|m| check_file(models_dir, m).err())
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Size and SHA-256 of one installed file, read in chunks.
fn check_file(dir: &Path, m: &ModelFile) -> Result<(), String> {
    let path = dir.join(m.file);
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", m.file))?;
    if meta.len() != m.size {
        return Err(format!(
            "{}: size {} != expected {} (re-fetch the models)",
            m.file,
            meta.len(),
            m.size
        ));
    }
    let mut f = fs::File::open(&path).map_err(|e| format!("{}: {e}", m.file))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let k = f.read(&mut buf).map_err(|e| format!("{}: {e}", m.file))?;
        if k == 0 {
            break;
        }
        hasher.update(&buf[..k]);
    }
    let got = hex::encode(hasher.finalize());
    if got != m.sha256 {
        return Err(format!(
            "{}: SHA-256 mismatch (got {got}, expected {}); re-fetch the models",
            m.file, m.sha256
        ));
    }
    Ok(())
}

/// Checks presence, size and SHA-256 of every OCR file needed for
/// `languages` (see [`verify_files`] for any set, [`crate::Availability::check`]
/// for a whole configuration).
pub fn verify(models_dir: &Path, languages: &[OcrLanguage]) -> Result<(), MediaError> {
    verify_files(models_dir, &required(languages)).map_err(|problems| MediaError::ModelsMissing {
        dir: models_dir.to_path_buf(),
        problems,
    })
}

/// Reads and verifies the files for `languages`.
pub fn load(models_dir: &Path, languages: &[OcrLanguage]) -> Result<LoadedModels, MediaError> {
    let missing = |problems: Vec<String>| MediaError::ModelsMissing {
        dir: models_dir.to_path_buf(),
        problems,
    };
    let mut problems = Vec::new();
    let mut det = None;
    // (language, model bytes, dictionary bytes)
    type Pending = (OcrLanguage, Option<Vec<u8>>, Option<Vec<u8>>);
    let mut recs: Vec<Pending> = recognizer_languages(languages)
        .into_iter()
        .map(|l| (l, None, None))
        .collect();
    for m in required(languages) {
        match read_verified(models_dir, m) {
            Ok(data) => match m.role {
                ModelRole::TextDetector => det = Some(data),
                ModelRole::Recognizer(l) => {
                    if let Some(r) = recs.iter_mut().find(|r| r.0 == l) {
                        r.1 = Some(data);
                    }
                }
                ModelRole::Dictionary(l) => {
                    if let Some(r) = recs.iter_mut().find(|r| r.0 == l) {
                        r.2 = Some(data);
                    }
                }
                // Not returned by `required`.
                ModelRole::SpeechWeights(_)
                | ModelRole::SpeechConfig(_)
                | ModelRole::SpeechTokenizer => {}
            },
            Err(p) => problems.push(p),
        }
    }
    if !problems.is_empty() {
        return Err(missing(problems));
    }
    let Some(detector) = det else {
        return Err(missing(vec!["registry has no text detector".into()]));
    };
    let mut recognizers = Vec::with_capacity(recs.len());
    for (language, model, dict) in recs {
        let (Some(model), Some(dict)) = (model, dict) else {
            return Err(missing(vec![format!(
                "registry has no {} recognizer",
                language.name()
            )]));
        };
        let text = String::from_utf8(dict)
            .map_err(|_| missing(vec![format!("{} dictionary is not UTF-8", language.name())]))?;
        let dictionary = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect::<Vec<_>>();
        // A trailing newline yields one empty last entry.
        let dictionary = match dictionary.split_last() {
            Some((last, rest)) if last.is_empty() => rest.to_vec(),
            _ => dictionary,
        };
        recognizers.push(LoadedRecognizer {
            language,
            model,
            dictionary,
        });
    }
    Ok(LoadedModels {
        detector,
        recognizers,
    })
}

/// Where [`fetch`] gets the files from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelSource {
    /// The pinned URLs of the registry.
    Default,
    /// An HTTPS mirror holding the files under their registry file names
    /// (`<base>/<file>`).
    Mirror(String),
    /// A local directory holding the files (air-gapped install).
    Dir(PathBuf),
}

/// Failure of [`fetch`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FetchError {
    #[error("refusing non-HTTPS model URL {0:?}")]
    InsecureUrl(String),
    #[error("downloading {file}: {reason}")]
    Http { file: &'static str, reason: String },
    #[error("{file}: size {actual} != expected {expected}")]
    Size {
        file: &'static str,
        expected: u64,
        actual: u64,
    },
    #[error("{file}: SHA-256 {actual} != expected {expected}")]
    Checksum {
        file: &'static str,
        expected: &'static str,
        actual: String,
    },
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// [`ModelSource::Dir`] lacks files (checked before anything is
    /// copied). `files` names each under the names that were tried.
    #[error("{} does not contain {}", dir.display(), files.join(", "))]
    MissingSource { dir: PathBuf, files: Vec<String> },
}

/// What [`fetch`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchReport {
    /// Files written.
    pub fetched: Vec<&'static str>,
    /// Files that were already present and valid.
    pub present: Vec<&'static str>,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> FetchError + '_ {
    move |source| FetchError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Fetches every file of [`REGISTRY`] into `models_dir` (created if
/// needed). Files already present with the right checksum are kept. Each
/// file is written to a temporary name in `models_dir`, checked (size while
/// streaming, SHA-256 at the end), synced and renamed into place, so a
/// failure never leaves a partial file under the final name.
///
/// Network access goes through `reqwest` with rustls, HTTPS only
/// (including redirects). Meant for the CLI / install step, not for the
/// request path: it does blocking file I/O.
pub async fn fetch(models_dir: &Path, source: &ModelSource) -> Result<FetchReport, FetchError> {
    let all: Vec<&'static ModelFile> = REGISTRY.iter().collect();
    fetch_only(models_dir, source, &all).await
}

/// [`fetch`] restricted to `files` (for example [`required_for`] of the
/// configuration in use).
pub async fn fetch_only(
    models_dir: &Path,
    source: &ModelSource,
    files: &[&'static ModelFile],
) -> Result<FetchReport, FetchError> {
    fs::create_dir_all(models_dir).map_err(io_err(models_dir))?;
    let mut report = FetchReport::default();
    // Valid installed files are kept (checked in a streaming pass).
    let present: Vec<bool> = files
        .iter()
        .map(|m| check_file(models_dir, m).is_ok())
        .collect();
    // A local source must hold every file that is not installed yet:
    // report all of them at once instead of failing on the first.
    let mut local: Vec<Option<PathBuf>> = vec![None; files.len()];
    if let ModelSource::Dir(src) = source {
        let mut missing = Vec::new();
        for (i, &m) in files.iter().enumerate() {
            if present[i] {
                continue;
            }
            let names = source_names(m);
            match names.iter().map(|n| src.join(n)).find(|p| p.is_file()) {
                Some(p) => local[i] = Some(p),
                None => missing.push(names.join(" or ")),
            }
        }
        if !missing.is_empty() {
            return Err(FetchError::MissingSource {
                dir: src.clone(),
                files: missing,
            });
        }
    }
    // reqwest has no built-in crypto provider (`rustls-no-provider`, see
    // the workspace Cargo.toml): install rustls' ring provider first (a
    // no-op when one is installed already).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = match source {
        ModelSource::Dir(_) => None,
        ModelSource::Mirror(base) if !base.starts_with("https://") => {
            return Err(FetchError::InsecureUrl(base.clone()))
        }
        _ => Some(
            reqwest::Client::builder()
                .https_only(true)
                .connect_timeout(Duration::from_secs(30))
                .timeout(Duration::from_secs(900))
                .user_agent("shield-media-model-fetch")
                .build()
                .map_err(|e| FetchError::Http {
                    file: "-",
                    reason: e.to_string(),
                })?,
        ),
    };
    for (i, &m) in files.iter().enumerate() {
        if present[i] {
            report.present.push(m.file);
            continue;
        }
        let tmp = models_dir.join(format!(".{}.partial-{}", m.file, std::process::id()));
        let res = match (source, &client) {
            (ModelSource::Dir(src), _) => {
                let path = local[i].clone().unwrap_or_else(|| src.join(m.file));
                copy_file(&path, &tmp, m)
            }
            (ModelSource::Mirror(base), Some(c)) => {
                let url = format!("{}/{}", base.trim_end_matches('/'), m.file);
                download(c, &url, &tmp, m).await
            }
            (_, Some(c)) => download(c, m.url, &tmp, m).await,
            (_, None) => unreachable!("client exists for network sources"),
        };
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let dst = models_dir.join(m.file);
        fs::rename(&tmp, &dst).map_err(io_err(&dst))?;
        report.fetched.push(m.file);
    }
    // Persist the renames.
    if let Ok(d) = fs::File::open(models_dir) {
        let _ = d.sync_all();
    }
    Ok(report)
}

/// Streams `url` into `tmp`, checking size and hash.
async fn download(
    client: &reqwest::Client,
    url: &str,
    tmp: &Path,
    m: &ModelFile,
) -> Result<(), FetchError> {
    if !url.starts_with("https://") {
        return Err(FetchError::InsecureUrl(url.to_string()));
    }
    let http = |e: reqwest::Error| FetchError::Http {
        file: m.file,
        reason: e.without_url().to_string(),
    };
    let mut resp = client.get(url).send().await.map_err(http)?;
    if !resp.status().is_success() {
        return Err(FetchError::Http {
            file: m.file,
            reason: format!("HTTP {}", resp.status()),
        });
    }
    let mut out = fs::File::create(tmp).map_err(io_err(tmp))?;
    let mut hasher = Sha256::new();
    let mut n = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(http)? {
        n += chunk.len() as u64;
        if n > m.size {
            return Err(FetchError::Size {
                file: m.file,
                expected: m.size,
                actual: n,
            });
        }
        hasher.update(&chunk);
        out.write_all(&chunk).map_err(io_err(tmp))?;
    }
    finish(out, hasher, n, tmp, m)
}

fn copy_file(src: &Path, tmp: &Path, m: &ModelFile) -> Result<(), FetchError> {
    let mut input = fs::File::open(src).map_err(io_err(src))?;
    let mut out = fs::File::create(tmp).map_err(io_err(tmp))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        let k = input.read(&mut buf).map_err(io_err(src))?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > m.size {
            return Err(FetchError::Size {
                file: m.file,
                expected: m.size,
                actual: n,
            });
        }
        hasher.update(&buf[..k]);
        out.write_all(&buf[..k]).map_err(io_err(tmp))?;
    }
    finish(out, hasher, n, tmp, m)
}

fn finish(
    out: fs::File,
    hasher: Sha256,
    n: u64,
    tmp: &Path,
    m: &ModelFile,
) -> Result<(), FetchError> {
    if n != m.size {
        return Err(FetchError::Size {
            file: m.file,
            expected: m.size,
            actual: n,
        });
    }
    let got = hex::encode(hasher.finalize());
    if got != m.sha256 {
        return Err(FetchError::Checksum {
            file: m.file,
            expected: m.sha256,
            actual: got,
        });
    }
    out.sync_all().map_err(io_err(tmp))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_consistent() {
        let mut files = std::collections::HashSet::new();
        for m in REGISTRY {
            assert!(files.insert(m.file), "duplicate file name {}", m.file);
            match m.role {
                ModelRole::SpeechWeights(_)
                | ModelRole::SpeechConfig(_)
                | ModelRole::SpeechTokenizer => {
                    assert!(
                        m.url.starts_with(whisper_small_url!())
                            || m.url.starts_with(whisper_base_url!()),
                        "{}",
                        m.url
                    );
                    let remote = m.url.rsplit('/').next().unwrap_or_default();
                    assert!(
                        ["model.safetensors", "config.json", "tokenizer.json"].contains(&remote),
                        "{}",
                        m.url
                    );
                }
                _ => {
                    assert!(m.url.starts_with(base_url!()), "{}", m.url);
                    assert!(m.url.ends_with(m.file), "{}", m.url);
                }
            }
            assert_eq!(m.sha256.len(), 64);
            assert!(m
                .sha256
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
        assert!(base_url!().contains(REVISION));
        assert!(whisper_small_url!().contains(WHISPER_SMALL_REVISION));
        assert!(whisper_base_url!().contains(WHISPER_BASE_REVISION));
        for model in [SpeechModel::WhisperSmall, SpeechModel::WhisperBase] {
            let f = speech_required(model);
            assert_eq!(f.len(), 3);
            assert_eq!(f[0].role, ModelRole::SpeechConfig(model));
            assert_eq!(f[1].role, ModelRole::SpeechTokenizer);
            assert_eq!(f[2].role, ModelRole::SpeechWeights(model));
        }
        // The default set: detector, Korean + Chinese/Japanese recognisers
        // and dictionaries, Whisper small (config, tokenizer, weights).
        let mut cfg = InspectConfig::default();
        let files: Vec<&str> = required_for(&cfg).iter().map(|m| m.file).collect();
        assert_eq!(
            files,
            [
                "ch_PP-OCRv5_det_mobile.onnx",
                "korean_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_korean_dict.txt",
                "ch_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_dict.txt",
                "whisper-small.config.json",
                "whisper-tokenizer.json",
                "whisper-small.safetensors",
            ]
        );
        cfg.audio.enabled = false;
        assert_eq!(required_for(&cfg).len(), 5);
        assert_eq!(
            recognizer_languages(&InspectConfig::default().ocr.languages),
            [OcrLanguage::Korean, OcrLanguage::Chinese]
        );
        assert_eq!(
            required(&[OcrLanguage::Korean, OcrLanguage::English]).len(),
            3
        );
        assert_eq!(
            recognizer_language(&[OcrLanguage::English]),
            OcrLanguage::English
        );
        use OcrLanguage::{Chinese, English, Japanese, Korean};
        for (langs, want) in [
            (&[Korean, English][..], &[Korean][..]),
            (&[English], &[English]),
            (&[Chinese], &[Chinese]),
            (&[Japanese, English], &[Chinese]),
            (&[Chinese, Japanese], &[Chinese]),
            (&[Korean, Japanese], &[Korean, Chinese]),
            (&[English, Chinese, Korean], &[Korean, Chinese]),
            (&[], &[Korean]),
        ] {
            assert_eq!(recognizer_languages(langs), want, "{langs:?}");
        }
        assert_eq!(required(&[Korean, Chinese]).len(), 5);
        assert_eq!(required(&[Japanese]).len(), 3);
        for l in [Korean, English, Chinese, Japanese] {
            assert_eq!(OcrLanguage::from_name(l.name()), Some(l));
        }
    }
}
