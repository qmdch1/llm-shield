//! The classifier models Shield knows (pinned files) and their
//! installation: verification (size and SHA-256), and fetching from the
//! pinned HTTPS URLs, an HTTPS mirror or a local directory (air-gapped
//! hosts).
//!
//! The files live in the models directory next to the media models
//! (`shield models fetch` installs both). They are not part of the
//! repository or the binary.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// A download fails when no data arrives for this long (a stalled
/// connection). Also the limit for the response headers.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Limit for one file as a whole. Generous, so a slow link finishes: the
/// ONNX file (268 MB) takes about 15 minutes at 300 KB/s.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(4 * 60 * 60);
/// Mode of an installed model file: the user Shield runs as must be able
/// to read what root fetched, whatever the umask.
#[cfg(unix)]
const INSTALLED_MODE: u32 = 0o644;

/// One pinned file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelFile {
    /// Short name for messages.
    pub name: &'static str,
    /// File name in the models directory (and on a mirror).
    pub file: &'static str,
    /// Path of the file in its upstream repository: a local source may
    /// hold the repository as downloaded (`<repo>/<path>`).
    pub repo_path: &'static str,
    /// Canonical HTTPS download URL (pinned revision).
    pub url: &'static str,
    /// Lower-case hex SHA-256.
    pub sha256: &'static str,
    /// Exact size in bytes.
    pub size: u64,
    /// SPDX licence.
    pub license: &'static str,
}

/// A classifier model: its files and how to read its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelSpec {
    /// `inbound.detectors.classifier.model`.
    pub name: &'static str,
    /// Upstream repository and revision, for messages.
    pub source: &'static str,
    /// ONNX graph: inputs `input_ids` and `attention_mask` (int64,
    /// `[1, n]`), output the logits of each label (`[1, labels]`).
    pub onnx: ModelFile,
    /// `tokenizer.json` of the model.
    pub tokenizer: ModelFile,
    /// Index and name of the label that means injection.
    pub positive: usize,
    pub positive_label: &'static str,
    pub labels: usize,
    /// Tokens placed around each window and used as padding.
    pub bos: &'static str,
    pub eos: &'static str,
    pub pad: &'static str,
    /// Tokens of one window, the special tokens included.
    pub window_tokens: usize,
    /// Input lengths compiled at load (each ends with a longer one, the
    /// last is `window_tokens`); an input runs at the shortest that holds
    /// it, padded. Each costs about 175 MB.
    pub lengths: &'static [usize],
}

impl ModelSpec {
    pub fn files(&self) -> [&ModelFile; 2] {
        [&self.onnx, &self.tokenizer]
    }

    pub fn total_size(&self) -> u64 {
        self.onnx.size + self.tokenizer.size
    }
}

macro_rules! horizon_small {
    ($path:literal) => {
        concat!(
            "https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/",
            "e06f9626dc214338093993e1ac7a6bc687b1a555/",
            $path
        )
    };
}

/// Every model the classifier can load (names: `shield_config::CLASSIFIER_MODELS`).
pub const MODELS: &[ModelSpec] = &[ModelSpec {
    name: "prompt-injection-guard-small",
    source: "Horizon-Labs/prompt-injection-guard-small v2.7.2 \
             (e06f9626dc214338093993e1ac7a6bc687b1a555)",
    onnx: ModelFile {
        name: "prompt-injection-guard-small classifier (ONNX, int8 embeddings)",
        file: "prompt-injection-guard-small.onnx",
        repo_path: "onnx/model_quantized.onnx",
        url: horizon_small!("onnx/model_quantized.onnx"),
        sha256: "5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7",
        size: 268_409_234,
        license: "Apache-2.0",
    },
    tokenizer: ModelFile {
        name: "prompt-injection-guard-small tokenizer",
        file: "prompt-injection-guard-small.tokenizer.json",
        repo_path: "tokenizer.json",
        url: horizon_small!("tokenizer.json"),
        sha256: "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
        size: 34_388_095,
        license: "Apache-2.0",
    },
    positive: 1,
    positive_label: "INJECTION",
    labels: 2,
    bos: "<bos>",
    eos: "<eos>",
    pad: "<pad>",
    window_tokens: 512,
    lengths: &[64, 512],
}];

/// The model named `name`.
pub fn spec(name: &str) -> Option<&'static ModelSpec> {
    MODELS.iter().find(|m| m.name == name)
}

/// Names a local source may hold `m` under: the registry name, or the
/// upstream layout below a directory named after the model
/// (`prompt-injection-guard-small/onnx/model_quantized.onnx`).
pub fn source_names(spec: &ModelSpec, m: &ModelFile) -> Vec<String> {
    vec![m.file.to_string(), format!("{}/{}", spec.name, m.repo_path)]
}

fn hex_sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Reads one installed file and checks its size and SHA-256 on the bytes
/// that are returned (what is checked is what is loaded). `Err` is a
/// one-line problem description.
pub fn read_verified(dir: &Path, m: &ModelFile) -> Result<Vec<u8>, String> {
    let path = dir.join(m.file);
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() != m.size {
        return Err(format!(
            "{}: size {} != expected {} (re-fetch the model: shield models fetch)",
            path.display(),
            meta.len(),
            m.size
        ));
    }
    let data = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let got = hex_sha256(&data);
    if got != m.sha256 {
        return Err(format!(
            "{}: SHA-256 {got} != expected {} (re-fetch the model: shield models fetch)",
            path.display(),
            m.sha256
        ));
    }
    Ok(data)
}

/// Checks presence, size and SHA-256 of one installed file, streaming.
pub fn check_file(dir: &Path, m: &ModelFile) -> Result<(), String> {
    let path = dir.join(m.file);
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() != m.size {
        return Err(format!(
            "{}: size {} != expected {}",
            path.display(),
            meta.len(),
            m.size
        ));
    }
    let mut f = fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let k = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if k == 0 {
            break;
        }
        hasher.update(&buf[..k]);
    }
    let got = hex::encode(hasher.finalize());
    if got != m.sha256 {
        return Err(format!(
            "{}: SHA-256 {got} != expected {}",
            path.display(),
            m.sha256
        ));
    }
    Ok(())
}

/// Checks every file of `spec` in `dir`. `Err`: one line per bad file.
pub fn verify(dir: &Path, spec: &ModelSpec) -> Result<(), Vec<String>> {
    let problems: Vec<String> = spec
        .files()
        .iter()
        .filter_map(|m| check_file(dir, m).err())
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Where [`fetch`] gets the files from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The pinned URLs.
    Default,
    /// An HTTPS mirror holding the files under their registry names
    /// (`<base>/<file>`).
    Mirror(String),
    /// A local directory (see [`source_names`]).
    Dir(PathBuf),
}

/// What [`fetch`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchReport {
    /// Files written.
    pub fetched: Vec<&'static str>,
    /// Files already installed and intact.
    pub present: Vec<&'static str>,
}

/// Installs the files of `spec` into `dir`: files already present and
/// intact are kept; the others are written under a temporary name,
/// checked (size and SHA-256) while they are written and renamed into
/// place, so a failed fetch never leaves a file under its final name.
/// HTTPS only (redirects included). A local source gives regular files
/// only (symbolic links are refused). For the CLI, not the request path
/// (blocking file I/O). `Err` is one line.
pub async fn fetch(dir: &Path, spec: &ModelSpec, source: &Source) -> Result<FetchReport, String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let files = spec.files();
    let present: Vec<bool> = files.iter().map(|m| check_file(dir, m).is_ok()).collect();
    // A local source must hold every missing file: all are named at once.
    let mut local: Vec<Option<PathBuf>> = vec![None; files.len()];
    if let Source::Dir(src) = source {
        let mut missing = Vec::new();
        for (i, m) in files.iter().enumerate() {
            if present[i] {
                continue;
            }
            let names = source_names(spec, m);
            match find_source(src, &names)? {
                Some(p) => local[i] = Some(p),
                None => missing.push(names.join(" or ")),
            }
        }
        if !missing.is_empty() {
            return Err(format!(
                "{} does not contain {}",
                src.display(),
                missing.join(", ")
            ));
        }
    }
    let client = match source {
        Source::Dir(_) => None,
        Source::Mirror(base) if !base.starts_with("https://") => {
            return Err(format!("refusing non-HTTPS model mirror {base:?}"));
        }
        _ => {
            // reqwest has no built-in crypto provider (see the workspace
            // Cargo.toml).
            shield_tls::install_crypto_provider();
            // Run by `shield models fetch` only, never by the server: like
            // curl it uses the proxy that `HTTPS_PROXY` / `ALL_PROXY` /
            // `NO_PROXY` name (reqwest's default), and the command prints
            // which one before downloading.
            Some(
                with_time_limits(reqwest::Client::builder(), IDLE_TIMEOUT)
                    .https_only(true)
                    .user_agent("shield-model-fetch")
                    .build()
                    .map_err(|e| format!("http client: {e}"))?,
            )
        }
    };
    let mut report = FetchReport::default();
    for (i, m) in files.iter().enumerate() {
        if present[i] {
            report.present.push(m.file);
            continue;
        }
        let tmp = dir.join(format!(".{}.partial-{}", m.file, std::process::id()));
        let res = match (source, &client, &local[i]) {
            (Source::Dir(_), _, Some(path)) => copy_file(path, &tmp, m),
            (Source::Mirror(base), Some(c), _) => {
                download(
                    c,
                    &format!("{}/{}", base.trim_end_matches('/'), m.file),
                    &tmp,
                    m,
                )
                .await
            }
            (_, Some(c), _) => download(c, m.url, &tmp, m).await,
            _ => Err(format!("{}: no source", m.file)),
        };
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let dst = dir.join(m.file);
        fs::rename(&tmp, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
        report.fetched.push(m.file);
    }
    // Persist the renames.
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(report)
}

/// Creates the partial file of a fetch. Whatever is at `tmp` (a leftover,
/// or a file or symbolic link someone else put there: the name is
/// predictable) is removed, never written through, and the file is created
/// anew (`create_new`, which does not follow a symbolic link). Only its
/// owner can read or write it until it has been verified.
fn create_partial(tmp: &Path) -> Result<fs::File, String> {
    match fs::remove_file(tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", tmp.display())),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))
}

/// The first of `names` that exists below `src`. It must be a regular
/// file: anything else under that name (a symbolic link included) is an
/// error rather than skipped.
fn find_source(src: &Path, names: &[String]) -> Result<Option<PathBuf>, String> {
    for name in names {
        let path = src.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => return Ok(Some(path)),
            Ok(_) => return Err(not_regular(&path)),
            Err(_) => {}
        }
    }
    Ok(None)
}

fn not_regular(path: &Path) -> String {
    format!(
        "{}: refused: not a regular file (symbolic links are not followed), or replaced while \
         it was opened; put the file itself in the directory",
        path.display()
    )
}

/// Opens a file of a local source, without following a symbolic link.
fn open_source(path: &Path) -> Result<fs::File, String> {
    let checked = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    open_checked(path, &checked)
}

/// Opens `path` and makes sure that what was opened is the regular file
/// `checked` describes, so a path replaced in between is refused.
fn open_checked(path: &Path, checked: &fs::Metadata) -> Result<fs::File, String> {
    if !checked.is_file() {
        return Err(not_regular(path));
    }
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !same_file(checked, &opened) {
        return Err(not_regular(path));
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(checked: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    (checked.dev(), checked.ino()) == (opened.dev(), opened.ino())
}

#[cfg(not(unix))]
fn same_file(_checked: &fs::Metadata, opened: &fs::Metadata) -> bool {
    opened.is_file()
}

/// The time limits of a download: connect, no data ([`IDLE_TIMEOUT`]) and
/// the file as a whole.
fn with_time_limits(builder: reqwest::ClientBuilder, idle: Duration) -> reqwest::ClientBuilder {
    builder
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(idle)
        .timeout(TOTAL_TIMEOUT)
}

/// Streams `url` into `tmp`, checking size and hash.
async fn download(
    client: &reqwest::Client,
    url: &str,
    tmp: &Path,
    m: &ModelFile,
) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS model URL {url:?}"));
    }
    receive(client, url, tmp, m).await
}

/// [`download`] after the URL check.
async fn receive(
    client: &reqwest::Client,
    url: &str,
    tmp: &Path,
    m: &ModelFile,
) -> Result<(), String> {
    let http = |e: reqwest::Error| {
        let reason = if e.is_timeout() {
            "timed out (the server did not answer or stopped sending)".to_string()
        } else {
            e.without_url().to_string()
        };
        format!("downloading {}: {reason}", m.file)
    };
    let mut resp = client.get(url).send().await.map_err(http)?;
    if !resp.status().is_success() {
        return Err(format!("downloading {}: HTTP {}", m.file, resp.status()));
    }
    let mut out = create_partial(tmp)?;
    let mut hasher = Sha256::new();
    let mut n = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(http)? {
        n += chunk.len() as u64;
        if n > m.size {
            return Err(format!(
                "{}: larger than the expected {} bytes",
                m.file, m.size
            ));
        }
        hasher.update(&chunk);
        out.write_all(&chunk)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    finish(out, hasher, n, tmp, m)
}

fn copy_file(src: &Path, tmp: &Path, m: &ModelFile) -> Result<(), String> {
    let mut input = open_source(src)?;
    let mut out = create_partial(tmp)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        let k = input
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", src.display()))?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > m.size {
            return Err(format!(
                "{}: larger than the expected {} bytes",
                src.display(),
                m.size
            ));
        }
        hasher.update(&buf[..k]);
        out.write_all(&buf[..k])
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    finish(out, hasher, n, tmp, m)
}

fn finish(out: fs::File, hasher: Sha256, n: u64, tmp: &Path, m: &ModelFile) -> Result<(), String> {
    if n != m.size {
        return Err(format!("{}: size {n} != expected {}", m.file, m.size));
    }
    let got = hex::encode(hasher.finalize());
    if got != m.sha256 {
        return Err(format!(
            "{}: SHA-256 {got} != expected {}",
            m.file, m.sha256
        ));
    }
    // Verified: now the service account may read it.
    #[cfg(unix)]
    out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(INSTALLED_MODE))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    out.sync_all()
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pinned spec whose files are small test files.
    fn test_spec(onnx: &[u8], tokenizer: &[u8]) -> ModelSpec {
        let leak = |b: &[u8]| -> &'static str { Box::leak(hex_sha256(b).into_boxed_str()) };
        let mut s = MODELS[0];
        s.onnx.sha256 = leak(onnx);
        s.onnx.size = onnx.len() as u64;
        s.tokenizer.sha256 = leak(tokenizer);
        s.tokenizer.size = tokenizer.len() as u64;
        s
    }

    #[test]
    fn registry_names_match_the_configuration() {
        let names: Vec<&str> = MODELS.iter().map(|m| m.name).collect();
        assert_eq!(names, shield_config::CLASSIFIER_MODELS);
        for m in MODELS {
            assert_eq!(m.lengths.last(), Some(&m.window_tokens));
            assert!(m.lengths.windows(2).all(|w| w[0] < w[1]));
            assert!(m.positive < m.labels);
            for f in m.files() {
                assert!(f.url.starts_with("https://") && f.url.ends_with(f.repo_path));
                assert_eq!(f.sha256.len(), 64);
            }
        }
    }

    #[tokio::test]
    async fn fetch_from_a_directory_verifies_and_keeps_intact_files() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let spec = test_spec(b"onnx-bytes", b"{\"tokenizer\":1}");
        // Upstream layout for one file, registry name for the other.
        fs::create_dir_all(src.path().join(spec.name).join("onnx")).unwrap();
        fs::write(
            src.path().join(spec.name).join(spec.onnx.repo_path),
            b"onnx-bytes",
        )
        .unwrap();
        fs::write(src.path().join(spec.tokenizer.file), b"{\"tokenizer\":1}").unwrap();
        let r = fetch(dst.path(), &spec, &Source::Dir(src.path().into()))
            .await
            .unwrap();
        assert_eq!(r.fetched.len(), 2);
        assert!(verify(dst.path(), &spec).is_ok());
        assert_eq!(
            read_verified(dst.path(), &spec.onnx).unwrap(),
            b"onnx-bytes"
        );
        let r = fetch(dst.path(), &spec, &Source::Dir(src.path().into()))
            .await
            .unwrap();
        assert_eq!(r.present.len(), 2);
        // A modified file fails verification and is replaced by a fetch.
        fs::write(dst.path().join(spec.onnx.file), b"onnx-bytez").unwrap();
        let problems = verify(dst.path(), &spec).unwrap_err();
        assert!(problems[0].contains("SHA-256"), "{problems:?}");
        assert!(read_verified(dst.path(), &spec.onnx).is_err());
        let r = fetch(dst.path(), &spec, &Source::Dir(src.path().into()))
            .await
            .unwrap();
        assert_eq!(r.fetched, vec![spec.onnx.file]);
    }

    #[tokio::test]
    async fn a_wrong_or_missing_source_installs_nothing() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let spec = test_spec(b"onnx-bytes", b"tok");
        let e = fetch(dst.path(), &spec, &Source::Dir(src.path().into()))
            .await
            .unwrap_err();
        assert!(
            e.contains(spec.onnx.file) && e.contains(spec.tokenizer.file),
            "{e}"
        );
        fs::write(src.path().join(spec.onnx.file), b"onnx-bytez").unwrap();
        fs::write(src.path().join(spec.tokenizer.file), b"tok").unwrap();
        let e = fetch(dst.path(), &spec, &Source::Dir(src.path().into()))
            .await
            .unwrap_err();
        assert!(e.contains("SHA-256"), "{e}");
        let left: Vec<_> = fs::read_dir(dst.path()).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
        let e = fetch(dst.path(), &spec, &Source::Mirror("http://mirror".into()))
            .await
            .unwrap_err();
        assert!(e.contains("non-HTTPS"), "{e}");
    }

    /// A symbolic link planted at the predictable partial-file name is
    /// replaced, not followed.
    #[cfg(unix)]
    #[test]
    fn partial_file_never_writes_through_a_planted_link() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        fs::write(&target, b"keep").unwrap();
        let tmp = d.path().join(".x.partial");
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        let mut f = create_partial(&tmp).unwrap();
        f.write_all(b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(fs::read(&tmp).unwrap(), b"new");
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn partial_files_are_private_and_installed_files_readable() {
        let d = tempfile::tempdir().unwrap();
        let tmp = d.path().join(".x.partial");
        drop(create_partial(&tmp).unwrap());
        assert_eq!(mode(&tmp), 0o600);

        let (src, dst) = (d.path().join("src"), d.path().join("dst"));
        fs::create_dir(&src).unwrap();
        let spec = test_spec(b"onnx-bytes", b"tok");
        fs::write(src.join(spec.onnx.file), b"onnx-bytes").unwrap();
        fs::write(src.join(spec.tokenizer.file), b"tok").unwrap();
        fetch(&dst, &spec, &Source::Dir(src)).await.unwrap();
        for m in spec.files() {
            assert_eq!(mode(&dst.join(m.file)), INSTALLED_MODE, "{}", m.file);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_source_that_is_not_a_regular_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (src, dst) = (d.path().join("src"), d.path().join("dst"));
        fs::create_dir(&src).unwrap();
        let spec = test_spec(b"onnx-bytes", b"tok");
        // A link to a file with the right content is still refused.
        let real = d.path().join("real.onnx");
        fs::write(&real, b"onnx-bytes").unwrap();
        std::os::unix::fs::symlink(&real, src.join(spec.onnx.file)).unwrap();
        fs::write(src.join(spec.tokenizer.file), b"tok").unwrap();
        let source = Source::Dir(src.clone());
        let e = fetch(&dst, &spec, &source).await.unwrap_err();
        assert!(
            e.contains(spec.onnx.file) && e.contains("not a regular file"),
            "{e}"
        );
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 0);
        // So is a directory under the name of a file.
        fs::remove_file(src.join(spec.onnx.file)).unwrap();
        fs::create_dir(src.join(spec.onnx.file)).unwrap();
        let e = fetch(&dst, &spec, &source).await.unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_source_replaced_after_the_check_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (path, moved) = (d.path().join("f"), d.path().join("moved"));
        fs::write(&path, b"one").unwrap();
        let checked = fs::symlink_metadata(&path).unwrap();
        assert!(open_checked(&path, &checked).is_ok());
        // Another file under the same name, then a link to one.
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, b"two").unwrap();
        assert!(open_checked(&path, &checked).is_err());
        fs::remove_file(&path).unwrap();
        let other = d.path().join("other");
        fs::write(&other, b"three").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(open_checked(&path, &checked).is_err());
        assert!(open_source(&path).is_err());
    }

    /// A server that sends the headers and the first bytes of `body_len`
    /// bytes, then nothing, and keeps the connection open.
    fn stalling_server(body_len: u64) -> (String, std::sync::mpsc::Sender<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/m", listener.local_addr().unwrap());
        let (done, wait) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 4096]).unwrap();
            write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-length: {body_len}\r\n\r\nabc"
            )
            .unwrap();
            // Until the test drops the sender.
            let _ = wait.recv();
        });
        (url, done)
    }

    #[tokio::test]
    async fn a_download_that_stops_receiving_times_out() {
        shield_tls::install_crypto_provider();
        // No `https_only` here: the local test server speaks plain HTTP.
        let client = with_time_limits(
            reqwest::Client::builder().no_proxy(),
            Duration::from_secs(2),
        )
        .build()
        .unwrap();
        let (url, done) = stalling_server(1000);
        let d = tempfile::tempdir().unwrap();
        let mut m = MODELS[0].onnx;
        m.size = 1000;
        let partial = d.path().join(".m.partial");
        let e = tokio::time::timeout(
            Duration::from_secs(20),
            receive(&client, &url, &partial, &m),
        )
        .await
        .expect("the idle timeout ends the download")
        .unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        // It stopped in the body: the headers and first bytes had arrived.
        assert_eq!(fs::read(&partial).unwrap(), b"abc");
        drop(done);
    }

    /// `deploy/offline/classifier-model.pins`, which the offline bundle
    /// script checks an operator's model files against, holds exactly the
    /// values pinned here (name, size, SHA-256, upstream layout path).
    #[test]
    fn the_offline_bundle_pins_are_these_pins() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/offline/classifier-model.pins");
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let lines: Vec<Vec<&str>> = text
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| l.split_whitespace().collect())
            .collect();
        let want: Vec<Vec<String>> = MODELS
            .iter()
            .flat_map(|spec| {
                spec.files().into_iter().map(move |m| {
                    vec![
                        m.sha256.to_string(),
                        m.size.to_string(),
                        m.file.to_string(),
                        source_names(spec, m)[1].clone(),
                    ]
                })
            })
            .collect();
        let got: Vec<Vec<String>> = lines
            .iter()
            .map(|l| l.iter().map(|f| f.to_string()).collect())
            .collect();
        assert_eq!(got, want, "update deploy/offline/classifier-model.pins");
    }
}
