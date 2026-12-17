//! Files in directories that another account may control.
//!
//! After an installation `/etc/shield` and `/var/lib/shield` belong to the
//! unprivileged service account, and root runs `shield set`, `shield init`,
//! `shield status`, `shield --check`, `shield setup`, ... on them. Whoever
//! controls that account can put symbolic links, hard links, FIFOs,
//! devices or huge files there. Every path is therefore opened component
//! by component (`openat`), and a symbolic link is followed only when the
//! directory that holds it is trusted: owned by root or by this process'
//! user and writable by no other account (or on a read-only mount, such as
//! a Kubernetes ConfigMap or a `:ro` bind mount). Type, size and link count
//! are checked on the opened handle, never on the path. Writes go to a
//! temporary file created in the same directory (`O_CREAT|O_EXCL`, mode
//! 0600 before the first byte), which is synced and renamed into place
//! relative to the directory handle: a full disk or a crash leaves the old
//! file as it was.
//!
//! For the process' own directories (a user running Shield in their home,
//! the service in its own data directory) nothing changes: they are
//! trusted, so their links are followed as before.

use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

/// Largest configuration file read (the example configuration is ~100 KB).
pub const MAX_CONFIG_BYTES: u64 = 16 << 20;
/// Largest token / key file read.
pub const MAX_SECRET_BYTES: u64 = 64 << 10;

/// Whose directories are trusted: root's and this process' user's (and
/// group's, for group-writable directories).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trust {
    uid: u32,
    gid: u32,
}

impl Trust {
    /// Root and this process' effective user and group.
    pub fn process() -> Self {
        #[cfg(test)]
        if tests::FOREIGN.with(std::cell::Cell::get) {
            // Tests run as the owner of their temporary directories: this
            // makes those directories look like another account's.
            return Self {
                uid: u32::MAX - 1,
                gid: u32::MAX - 1,
            };
        }
        #[cfg(unix)]
        {
            Self {
                uid: rustix::process::geteuid().as_raw(),
                gid: rustix::process::getegid().as_raw(),
            }
        }
        #[cfg(not(unix))]
        Self { uid: 0, gid: 0 }
    }

    fn owner_ok(self, uid: u32) -> bool {
        uid == 0 || uid == self.uid
    }

    fn group_ok(self, gid: u32) -> bool {
        gid == 0 || gid == self.gid
    }
}

/// Runs `f` as if this process were not the owner of the test's
/// temporary directories (they then belong to "another account").
#[cfg(test)]
pub fn as_another_account<R>(f: impl FnOnce() -> R) -> R {
    tests::FOREIGN.with(|c| c.set(true));
    let r = f();
    tests::FOREIGN.with(|c| c.set(false));
    r
}

/// What a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    Device,
    Other,
}

impl Kind {
    pub fn describe(self) -> &'static str {
        match self {
            Kind::File => "a regular file",
            Kind::Dir => "a directory",
            Kind::Symlink => "a symbolic link",
            Kind::Fifo => "a FIFO (named pipe)",
            Kind::Socket => "a socket",
            Kind::Device => "a device",
            Kind::Other => "not a regular file",
        }
    }
}

/// The parts of `stat` used here, in portable types.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    pub kind: Kind,
    /// Permission bits (`& 0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub size: u64,
}

fn other(msg: String) -> io::Error {
    io::Error::other(msg)
}

/// Reads `path` (at most `max` bytes) as this process: see the module
/// docs. Refuses what is not a regular file (a FIFO would block, a device
/// never end), a file larger than `max`, a symbolic link in a directory
/// another account controls, and a file with several hard links there
/// that does not belong to that directory's owner (a link to a file
/// elsewhere).
pub fn read_limited(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    imp::read_limited(path, max, Trust::process())
}

/// [`read_limited`] as UTF-8.
pub fn read_to_string_limited(path: &Path, max: u64) -> io::Result<String> {
    String::from_utf8(read_limited(path, max)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// A configuration file: [`read_to_string_limited`] with
/// [`MAX_CONFIG_BYTES`], then parsed and validated like `Config::load`
/// ([`parse_config`]).
pub fn load_config(path: &Path) -> Result<shield_config::Config, shield_config::ConfigError> {
    let text = read_to_string_limited(path, MAX_CONFIG_BYTES).map_err(|source| {
        shield_config::ConfigError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    parse_config(&text)
}

/// `Config::from_yaml_str`, with the key and the line in a YAML error.
pub fn parse_config(text: &str) -> Result<shield_config::Config, shield_config::ConfigError> {
    parse_config_with(text, |k| std::env::var(k).ok())
}

/// [`parse_config`] with a custom variable lookup.
pub fn parse_config_with(
    text: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<shield_config::Config, shield_config::ConfigError> {
    match shield_config::Config::from_yaml_str_with(text, lookup) {
        Err(shield_config::ConfigError::Yaml(e)) => {
            Err(shield_config::ConfigError::Yaml(locate(text, e)))
        }
        r => r,
    }
}

/// The configuration is parsed, interpolated (`${VAR}`) and then
/// deserialized, which loses the key path and the line of a type error or
/// an unknown key ("unknown field `apii`"). Deserializing the text itself
/// finds them ("listen: unknown field `apii`, ... at line 3 column 3");
/// that error is used when it reports the same problem.
fn locate(text: &str, e: serde_yaml::Error) -> serde_yaml::Error {
    if e.location().is_some() {
        return e;
    }
    let plain = e.to_string();
    match serde_yaml::from_str::<shield_config::Config>(text) {
        Err(direct) => {
            let d = direct.to_string();
            let core = d.split_once(" at line ").map_or(d.as_str(), |(a, _)| a);
            if core == plain || core.ends_with(&format!(": {plain}")) {
                direct
            } else {
                e
            }
        }
        Ok(_) => e,
    }
}

/// The owner of `path` when it is another account than root and this
/// process' user (the service account's configuration checked by root):
/// whoever that is chooses every address and `${VAR}` reference in it.
pub fn foreign_owner(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let uid = std::fs::metadata(path).ok()?.uid();
        (!Trust::process().owner_ok(uid)).then_some(uid)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Writes `contents` to `path`, readable only by its owner, atomically
/// (see the module docs). Missing parent directories are created. A
/// symbolic link or a directory at `path` and a world-writable directory
/// are refused. An existing file keeps its owner when this process may
/// set it (root editing the service account's file).
pub fn write_private(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    stage_private(path, contents)?.commit()
}

/// The first half of [`write_private`]: `contents` written and synced
/// under a temporary name next to `path`. [`Staged::commit`] renames it
/// into place; dropping it removes the temporary file. Staging every file
/// of a change before committing any makes the change all or nothing.
pub fn stage_private(path: &Path, contents: &[u8]) -> anyhow::Result<Staged> {
    imp::stage_private(path, contents, Trust::process())
}

pub use imp::Staged;

/// Creates `path` with `contents`, mode 0600, never replacing anything
/// that exists there: written under a temporary name, synced, then linked
/// to `path` (which fails if `path` exists) so a partial file never
/// carries the name. `Err(AlreadyExists)` when `path` exists. Parent
/// directories are not created.
#[cfg(test)]
pub fn create_new_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    imp::create_new_private(path, contents, Trust::process(), false).map(|_| ())
}

/// [`create_new_private`], and when root writes into a directory that
/// belongs to another account (the service account's `secrets/`), the new
/// file belongs to that account too (set on the open file before it gets
/// its name, never through a path). Returns the owner given, if any.
/// The directory's owner can replace any file in it, so it gains nothing
/// it could not have had.
pub fn create_new_private_for_dir_owner(
    path: &Path,
    contents: &[u8],
) -> io::Result<Option<(u32, u32)>> {
    imp::create_new_private(path, contents, Trust::process(), true)
}

/// The owner a new file gets in a directory owned by `dir` when this
/// process' effective user is `euid`: the directory's owner when root
/// writes into another account's directory, otherwise none (the creator).
pub fn new_file_owner(euid: u32, dir: (u32, u32)) -> Option<(u32, u32)> {
    (euid == 0 && dir.0 != 0).then_some(dir)
}

/// Creates the directory `path` (and missing parents) or keeps it, and
/// sets its mode. Refuses a symbolic link at `path`, something other than
/// a directory, and a world-writable parent.
pub fn ensure_dir(path: &Path, mode: u32) -> anyhow::Result<()> {
    imp::ensure_dir(path, mode, Trust::process())
}

/// Creates the directory `path` and missing parents (mode 0755 minus the
/// umask); an existing one is kept as it is. Links on the way are handled
/// as in [`read_limited`].
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    imp::create_dir_all(path, Trust::process())
}

#[cfg(unix)]
pub use imp::DirHandle;

#[cfg(unix)]
mod imp {
    use std::collections::VecDeque;
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    use anyhow::{bail, Context as _};
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, CWD};

    use super::*;

    /// Most symbolic links followed in one path (Linux: 40).
    const MAX_LINKS: usize = 40;

    /// Mode of a directory created on the way to a file of Shield's (the
    /// umask can only remove bits): never writable by the group or by
    /// others. With 0777, a command run with umask 000 (the `exec` of some
    /// container engines) made directories every user can write to, which
    /// the write that follows refuses.
    const NEW_DIR_MODE: u32 = 0o755;

    /// `mode` as the platform's `mode_t` (16 bits on macOS).
    #[allow(clippy::unnecessary_cast)]
    fn raw_mode(mode: u32) -> Mode {
        Mode::from_raw_mode((mode & 0o7777) as rustix::fs::RawMode)
    }

    fn dir_flags() -> OFlags {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    }

    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    pub(super) fn meta_of(st: &rustix::fs::Stat) -> Meta {
        let kind = match FileType::from_raw_mode(st.st_mode as _) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            FileType::Symlink => Kind::Symlink,
            FileType::Fifo => Kind::Fifo,
            FileType::Socket => Kind::Socket,
            FileType::CharacterDevice | FileType::BlockDevice => Kind::Device,
            _ => Kind::Other,
        };
        Meta {
            kind,
            mode: (st.st_mode as u32) & 0o7777,
            uid: st.st_uid as u32,
            gid: st.st_gid as u32,
            nlink: st.st_nlink as u64,
            size: st.st_size as u64,
        }
    }

    pub(super) fn fstat(fd: impl AsFd) -> io::Result<Meta> {
        Ok(meta_of(&rustix::fs::fstat(fd)?))
    }

    pub(super) fn lstat_at(dir: impl AsFd, name: &OsStr) -> io::Result<Meta> {
        Ok(meta_of(&rustix::fs::statat(
            dir,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?))
    }

    /// Whether links in `dir` may be followed, with its metadata.
    fn trusted(dir: &OwnedFd, trust: Trust) -> io::Result<(bool, Meta)> {
        let m = fstat(dir)?;
        let others_write = m.mode & 0o002 != 0 || (m.mode & 0o020 != 0 && !trust.group_ok(m.gid));
        let ok = (trust.owner_ok(m.uid) && !others_write)
            || rustix::fs::fstatvfs(dir)
                .is_ok_and(|s| s.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY));
        Ok((ok, m))
    }

    /// The directory holding the last component of a path, opened.
    pub(super) struct Resolved {
        pub dir: OwnedFd,
        /// The last component; `.` when the path names a directory
        /// itself (`/`, `a/..`).
        pub name: OsString,
        pub dir_trusted: bool,
        pub dir_meta: Meta,
        /// The path walked, for messages.
        pub shown: PathBuf,
    }

    impl Resolved {
        pub fn path(&self) -> PathBuf {
            self.shown.join(&self.name)
        }
    }

    /// Walks `path` (see the module docs). `follow_last`: a trusted link
    /// in the last position is followed too (reads); otherwise the last
    /// component is returned as it is. `create`: missing parent
    /// directories are created ([`NEW_DIR_MODE`] minus the umask).
    pub(super) fn resolve(
        path: &Path,
        trust: Trust,
        follow_last: bool,
        create: bool,
    ) -> io::Result<Resolved> {
        if path.as_os_str().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        }
        let mut queue: VecDeque<OsString> = VecDeque::new();
        push_components(&mut queue, path, false);
        let (mut cur, mut shown) = start(path)?;
        let mut links = 0;
        loop {
            let Some(comp) = queue.pop_front() else {
                let (dir_trusted, dir_meta) = trusted(&cur, trust)?;
                return Ok(Resolved {
                    dir: cur,
                    name: ".".into(),
                    dir_trusted,
                    dir_meta,
                    shown,
                });
            };
            if comp == ".." {
                cur = rustix::fs::openat(&cur, "..", dir_flags(), Mode::empty())?;
                shown.push("..");
                continue;
            }
            let last = queue.is_empty();
            let found = match lstat_at(&cur, &comp) {
                Ok(m) => Some(m),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            match found {
                None if last => {
                    let (dir_trusted, dir_meta) = trusted(&cur, trust)?;
                    return Ok(Resolved {
                        dir: cur,
                        name: comp,
                        dir_trusted,
                        dir_meta,
                        shown,
                    });
                }
                None if create => {
                    match rustix::fs::mkdirat(&cur, &*comp, raw_mode(NEW_DIR_MODE)) {
                        Ok(()) => {}
                        Err(e) if e == rustix::io::Errno::EXIST => {}
                        Err(e) => {
                            return Err(io::Error::new(
                                io::Error::from(e).kind(),
                                format!("creating {}: {e}", shown.join(&comp).display()),
                            ))
                        }
                    }
                    queue.push_front(comp);
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{} does not exist", shown.join(&comp).display()),
                    ))
                }
                Some(m) if m.kind == Kind::Symlink => {
                    if last && !follow_last {
                        let (dir_trusted, dir_meta) = trusted(&cur, trust)?;
                        return Ok(Resolved {
                            dir: cur,
                            name: comp,
                            dir_trusted,
                            dir_meta,
                            shown,
                        });
                    }
                    let (ok, dm) = trusted(&cur, trust)?;
                    if !ok {
                        return Err(refused_link(&shown.join(&comp), &shown, dm));
                    }
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("{}: too many levels of symbolic links", path.display()),
                        ));
                    }
                    let target = OsString::from_vec(
                        rustix::fs::readlinkat(&cur, &*comp, Vec::new())?.into_bytes(),
                    );
                    let target = PathBuf::from(target);
                    if target.is_absolute() {
                        let (root, s) = start(&target)?;
                        cur = root;
                        shown = s;
                    }
                    push_components(&mut queue, &target, true);
                }
                Some(_) if last => {
                    let (dir_trusted, dir_meta) = trusted(&cur, trust)?;
                    return Ok(Resolved {
                        dir: cur,
                        name: comp,
                        dir_trusted,
                        dir_meta,
                        shown,
                    });
                }
                Some(m) if m.kind == Kind::Dir => {
                    cur = rustix::fs::openat(&cur, &*comp, dir_flags(), Mode::empty())?;
                    shown.push(&comp);
                }
                Some(m) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{} is {}, not a directory",
                            shown.join(&comp).display(),
                            m.kind.describe()
                        ),
                    ))
                }
            }
        }
    }

    /// The components of `path` (`.` dropped), at the back of `queue`, or
    /// at the front (in order) with `front`.
    fn push_components(queue: &mut VecDeque<OsString>, path: &Path, front: bool) {
        use std::path::Component;
        let comps: Vec<OsString> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                Component::ParentDir => Some("..".into()),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
            })
            .collect();
        if front {
            for c in comps.into_iter().rev() {
                queue.push_front(c);
            }
        } else {
            queue.extend(comps);
        }
    }

    /// `/` or the current directory, opened, with its display path.
    fn start(path: &Path) -> io::Result<(OwnedFd, PathBuf)> {
        if path.is_absolute() {
            Ok((
                rustix::fs::openat(CWD, "/", dir_flags(), Mode::empty())?,
                PathBuf::from("/"),
            ))
        } else {
            Ok((
                rustix::fs::openat(CWD, ".", dir_flags(), Mode::empty())?,
                PathBuf::new(),
            ))
        }
    }

    fn refused_link(link: &Path, dir: &Path, dm: Meta) -> io::Error {
        let shown = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        other(format!(
            "{} is a symbolic link in {} (owned by uid {}, mode {:04o}), which another account \
             controls: it is not followed. Replace the link with the file or directory itself",
            link.display(),
            shown.display(),
            dm.uid,
            dm.mode
        ))
    }

    pub(super) fn read_limited(path: &Path, max: u64, trust: Trust) -> io::Result<Vec<u8>> {
        let r = resolve(path, trust, true, false)?;
        if r.name == "." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "is a directory, not a file",
            ));
        }
        let fd = rustix::fs::openat(
            &r.dir,
            &*r.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                refused_link(&r.path(), &r.shown, r.dir_meta)
            } else {
                io::Error::from(e)
            }
        })?;
        let m = fstat(&fd)?;
        if m.kind != Kind::File {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is {}, not a regular file",
                    r.path().display(),
                    m.kind.describe()
                ),
            ));
        }
        if !r.dir_trusted && m.nlink > 1 && m.uid != r.dir_meta.uid {
            return Err(other(format!(
                "{} has {} hard links and belongs to uid {}, not to the owner of its directory \
                 (uid {}): it is not read (it may be a link to a file elsewhere)",
                r.path().display(),
                m.nlink,
                m.uid,
                r.dir_meta.uid
            )));
        }
        let too_large = |size: u64| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} is larger than {max} bytes ({size} bytes); it is not read",
                    r.path().display()
                ),
            )
        };
        if m.size > max {
            return Err(too_large(m.size));
        }
        let mut buf = Vec::with_capacity(usize::try_from(m.size).unwrap_or(0));
        std::fs::File::from(fd)
            .take(max + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > max {
            return Err(too_large(buf.len() as u64));
        }
        Ok(buf)
    }

    /// Removes the temporary file unless the rename happened.
    struct Tmp<'a> {
        dir: &'a OwnedFd,
        name: String,
        armed: bool,
    }

    impl Drop for Tmp<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = rustix::fs::unlinkat(self.dir, self.name.as_str(), AtFlags::empty());
            }
        }
    }

    /// A new temporary file in `dir`, mode 0600, with `contents`, synced.
    fn write_tmp<'a>(dir: &'a OwnedFd, contents: &[u8]) -> io::Result<(Tmp<'a>, std::fs::File)> {
        let name = format!(".shield-{:016x}.tmp", rand::random::<u64>());
        let fd = rustix::fs::openat(
            dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let tmp = Tmp {
            dir,
            name,
            armed: true,
        };
        // The umask can only remove bits; set them exactly anyway, before
        // the first byte is written.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600))?;
        let mut f = std::fs::File::from(fd);
        f.write_all(contents)?;
        f.sync_all()?;
        Ok((tmp, f))
    }

    fn world_writable_dir(dir: &Path) -> anyhow::Error {
        anyhow::anyhow!(
            "{} is writable by every user; refusing to keep Shield files there (use a private \
             directory, e.g. --config /etc/shield/shield.yaml or one under $HOME)",
            dir.display()
        )
    }

    fn shown_dir(r: &Resolved) -> PathBuf {
        if r.shown.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            r.shown.clone()
        }
    }

    /// A file written under a temporary name, waiting to be renamed into
    /// place (see [`super::stage_private`]).
    pub struct Staged {
        dir: OwnedFd,
        tmp: String,
        name: OsString,
        path: PathBuf,
        committed: bool,
    }

    impl Staged {
        /// Renames the file into place (and syncs the directory).
        pub fn commit(mut self) -> anyhow::Result<()> {
            rustix::fs::renameat(&self.dir, self.tmp.as_str(), &self.dir, &*self.name)
                .map_err(io::Error::from)
                .with_context(|| format!("replacing {}", self.path.display()))?;
            self.committed = true;
            // The rename itself survives a crash.
            let _ = rustix::fs::fsync(&self.dir);
            Ok(())
        }
    }

    impl Drop for Staged {
        fn drop(&mut self) {
            if !self.committed {
                let _ = rustix::fs::unlinkat(&self.dir, self.tmp.as_str(), AtFlags::empty());
            }
        }
    }

    pub(super) fn stage_private(
        path: &Path,
        contents: &[u8],
        trust: Trust,
    ) -> anyhow::Result<Staged> {
        let r = resolve(path, trust, false, true).with_context(|| {
            format!(
                "creating {}",
                path.parent().unwrap_or(Path::new(".")).display()
            )
        })?;
        if r.name == "." {
            bail!("{} is a directory", path.display());
        }
        if r.dir_meta.mode & 0o002 != 0 {
            return Err(world_writable_dir(&shown_dir(&r)));
        }
        let owner = match lstat_at(&r.dir, &r.name) {
            Ok(m) if m.kind == Kind::Symlink => bail!(
                "{} is a symbolic link; refusing to use it (replace it with a regular file or \
                 directory)",
                path.display()
            ),
            Ok(m) if m.kind == Kind::Dir => bail!("{} is a directory", path.display()),
            Ok(m) => Some((m.uid, m.gid)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let (mut tmp, f) =
            write_tmp(&r.dir, contents).with_context(|| format!("writing {}", path.display()))?;
        if let Some((uid, gid)) = owner {
            // Root editing the service account's file keeps it theirs.
            let _ = rustix::fs::fchown(
                &f,
                Some(rustix::fs::Uid::from_raw(uid)),
                Some(rustix::fs::Gid::from_raw(gid)),
            );
        }
        drop(f);
        let name = std::mem::take(&mut tmp.name);
        tmp.armed = false;
        drop(tmp);
        Ok(Staged {
            dir: r.dir,
            tmp: name,
            name: r.name,
            path: path.to_path_buf(),
            committed: false,
        })
    }

    pub(super) fn create_new_private(
        path: &Path,
        contents: &[u8],
        trust: Trust,
        dir_owner: bool,
    ) -> io::Result<Option<(u32, u32)>> {
        let r = resolve(path, trust, false, false)?;
        if r.name == "." {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "is a directory",
            ));
        }
        let (tmp, f) = write_tmp(&r.dir, contents)?;
        let euid = rustix::process::geteuid().as_raw();
        let owner = new_file_owner(euid, (r.dir_meta.uid, r.dir_meta.gid)).filter(|_| dir_owner);
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        }
        drop(f);
        // Fails when anything (a file, a link, a directory) has the name.
        rustix::fs::linkat(
            &r.dir,
            tmp.name.as_str(),
            &r.dir,
            &*r.name,
            AtFlags::empty(),
        )?;
        drop(tmp);
        let _ = rustix::fs::fsync(&r.dir);
        Ok(owner)
    }

    pub(super) fn ensure_dir(path: &Path, mode: u32, trust: Trust) -> anyhow::Result<()> {
        let r = resolve(path, trust, false, true)
            .with_context(|| format!("creating {}", path.display()))?;
        if r.name == "." {
            return Ok(());
        }
        if r.dir_meta.mode & 0o002 != 0 {
            return Err(world_writable_dir(&shown_dir(&r)));
        }
        match lstat_at(&r.dir, &r.name) {
            Ok(m) if m.kind == Kind::Symlink => bail!(
                "{} is a symbolic link; refusing to use it (replace it with a regular file or \
                 directory)",
                path.display()
            ),
            Ok(m) if m.kind != Kind::Dir => {
                bail!("{} exists and is not a directory", path.display())
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match rustix::fs::mkdirat(&r.dir, &*r.name, raw_mode(mode & 0o777)) {
                    Ok(()) => {}
                    Err(e) if e == rustix::io::Errno::EXIST => {}
                    Err(e) => {
                        return Err(io::Error::from(e))
                            .with_context(|| format!("creating {}", path.display()))
                    }
                }
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
        let d = rustix::fs::openat(&r.dir, &*r.name, dir_flags(), Mode::empty())
            .map_err(io::Error::from)
            .with_context(|| format!("opening {}", path.display()))?;
        rustix::fs::fchmod(&d, raw_mode(mode))
            .map_err(io::Error::from)
            .with_context(|| format!("chmod {}", path.display()))
    }

    pub(super) fn create_dir_all(path: &Path, trust: Trust) -> io::Result<()> {
        let r = resolve(path, trust, true, true)?;
        if r.name == "." {
            return Ok(());
        }
        match lstat_at(&r.dir, &r.name) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match rustix::fs::mkdirat(&r.dir, &*r.name, raw_mode(NEW_DIR_MODE)) {
                    Ok(()) => Ok(()),
                    Err(e) if e == rustix::io::Errno::EXIST => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// An open directory, for walks that must not follow links
    /// (`shield setup`'s ownership step).
    pub struct DirHandle {
        fd: OwnedFd,
        path: PathBuf,
    }

    impl DirHandle {
        /// Opens the directory `path`: trusted links on the way are
        /// followed, a link at `path` itself never is.
        pub fn open(path: &Path) -> io::Result<Self> {
            Self::open_with(path, false)
        }

        /// Opens the directory `path`, following trusted links also at
        /// `path` itself (a link another account controls is refused).
        pub fn open_following(path: &Path) -> io::Result<Self> {
            Self::open_with(path, true)
        }

        fn open_with(path: &Path, follow_last: bool) -> io::Result<Self> {
            let r = resolve(path, Trust::process(), follow_last, false)?;
            let fd = if r.name == "." {
                r.dir
            } else {
                rustix::fs::openat(&r.dir, &*r.name, dir_flags(), Mode::empty()).map_err(|e| {
                    if matches!(e, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
                        && lstat_at(&r.dir, &r.name).is_ok_and(|m| m.kind == Kind::Symlink)
                    {
                        other(format!("{} is a symbolic link", path.display()))
                    } else {
                        io::Error::from(e)
                    }
                })?
            };
            Ok(Self {
                fd,
                path: path.to_path_buf(),
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn meta(&self) -> io::Result<Meta> {
            fstat(&self.fd)
        }

        /// The names in the directory (without `.` and `..`), sorted.
        pub fn names(&self) -> io::Result<Vec<OsString>> {
            let mut out = Vec::new();
            for e in rustix::fs::Dir::read_from(&self.fd)? {
                let e = e?;
                let n = e.file_name().to_bytes();
                if n != b"." && n != b".." {
                    out.push(OsStr::from_bytes(n).to_os_string());
                }
            }
            out.sort();
            Ok(out)
        }

        /// `lstat` of an entry (a link is described, not followed).
        pub fn lstat(&self, name: &OsStr) -> io::Result<Meta> {
            lstat_at(&self.fd, name)
        }

        /// Opens the subdirectory `name` (never through a link).
        pub fn open_dir(&self, name: &OsStr) -> io::Result<DirHandle> {
            let fd = rustix::fs::openat(&self.fd, name, dir_flags(), Mode::empty())?;
            Ok(DirHandle {
                fd,
                path: self.path.join(name),
            })
        }

        /// Opens the entry `name` for reading its metadata and changing
        /// its owner and mode (never through a link; a FIFO does not
        /// block).
        pub fn open_file(&self, name: &OsStr) -> io::Result<std::fs::File> {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC
                    | OFlags::NOCTTY,
                Mode::empty(),
            )?;
            Ok(std::fs::File::from(fd))
        }

        pub fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    /// Metadata of an open file.
    pub fn file_meta(f: &std::fs::File) -> io::Result<Meta> {
        fstat(f)
    }

    /// Sets the mode of an open file or directory.
    pub fn fchmod(fd: impl AsFd, mode: u32) -> io::Result<()> {
        Ok(rustix::fs::fchmod(fd, raw_mode(mode))?)
    }
}

#[cfg(unix)]
pub use imp::{fchmod, file_meta};

#[cfg(not(unix))]
mod imp {
    //! Without `openat`: plain path operations (no link protection).
    use super::{io, Path, Read as _, Trust};
    use anyhow::Context as _;
    use std::io::Write as _;

    pub(super) fn read_limited(path: &Path, max: u64, _: Trust) -> io::Result<Vec<u8>> {
        let f = std::fs::File::open(path)?;
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let mut buf = Vec::new();
        f.take(max + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("larger than {max} bytes"),
            ));
        }
        Ok(buf)
    }

    pub struct Staged {
        tmp: tempfile::NamedTempFile,
        path: std::path::PathBuf,
    }

    impl Staged {
        pub fn commit(self) -> anyhow::Result<()> {
            self.tmp
                .persist(&self.path)
                .map_err(|e| e.error)
                .with_context(|| format!("replacing {}", self.path.display()))?;
            Ok(())
        }
    }

    pub(super) fn stage_private(path: &Path, contents: &[u8], _: Trust) -> anyhow::Result<Staged> {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".shield-")
            .suffix(".tmp")
            .tempfile_in(dir)?;
        tmp.write_all(contents)?;
        tmp.as_file().sync_all()?;
        Ok(Staged {
            tmp,
            path: path.to_path_buf(),
        })
    }

    pub(super) fn create_new_private(
        path: &Path,
        contents: &[u8],
        _: Trust,
        _: bool,
    ) -> io::Result<Option<(u32, u32)>> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(None)
    }

    pub(super) fn ensure_dir(path: &Path, _: u32, _: Trust) -> anyhow::Result<()> {
        std::fs::create_dir_all(path)?;
        Ok(())
    }

    pub(super) fn create_dir_all(path: &Path, _: Trust) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Write as _;
    use std::time::Duration;

    thread_local! {
        pub(super) static FOREIGN: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn mkfifo(p: &Path) {
        let ok = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "mkfifo {}", p.display());
    }

    /// Runs `f` on a thread: true when it returned within `limit`. A
    /// reader still blocked on the FIFO `fifo` is released afterwards.
    pub(crate) fn finishes<F: FnOnce() + Send + 'static>(
        limit: Duration,
        fifo: &Path,
        f: F,
    ) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        let done = rx.recv_timeout(limit).is_ok();
        if !done {
            // Opening for writing releases a reader blocked in open().
            let _ = std::fs::OpenOptions::new().write(true).open(fifo);
        }
        done
    }

    /// `svc/` (the service account's directory, in tests: "another
    /// account's") and `other/` (somewhere else), with `svc/<link>` a
    /// symbolic link to `other/`.
    fn layout(link: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let svc = dir.path().join("svc");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&svc).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&other, svc.join(link)).unwrap();
        (dir, svc, other)
    }

    /// Root writing into the service account's directory never writes
    /// through a symbolic link it planted (a secret file, `shield init`,
    /// `shield set`, `shield start`).
    #[cfg(unix)]
    #[test]
    fn writes_do_not_follow_links_in_another_accounts_directory() {
        let (_d, svc, other) = layout("secrets");
        let err = as_another_account(|| {
            crate::init::write_private(&svc.join("secrets/admin-token"), "x\n")
        })
        .unwrap_err();
        assert!(!other.join("admin-token").exists());
        assert!(format!("{err:#}").contains("is not followed"), "{err:#}");
        let err = as_another_account(|| crate::init::ensure_dir(&svc.join("secrets/x"), 0o700))
            .unwrap_err();
        assert!(!other.join("x").exists(), "{err:#}");
        // The process' own directories: links are followed as before.
        crate::init::write_private(&svc.join("secrets/admin-token"), "x\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(other.join("admin-token")).unwrap(),
            "x\n"
        );
        // A link in the last position is refused in any directory.
        std::os::unix::fs::symlink(other.join("admin-token"), svc.join("shield.yaml")).unwrap();
        let err = crate::init::write_private(&svc.join("shield.yaml"), "y\n").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(
            std::fs::read_to_string(other.join("admin-token")).unwrap(),
            "x\n"
        );
    }

    /// `shield set` run on a configuration that is a link to a file root
    /// can read must not read it (its parse error would quote it).
    #[cfg(unix)]
    #[test]
    fn shield_set_does_not_read_through_a_planted_link() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("root-only.txt");
        std::fs::write(&secret, "mode: s3cr3t-value\n").unwrap();
        let cfg = dir.path().join("shield.yaml");
        std::os::unix::fs::symlink(&secret, &cfg).unwrap();
        let set = || {
            crate::setup::set(crate::setup::SetArgs {
                what: crate::setup::SetCmd::Input {
                    value: crate::setup::InputSetting::Block,
                },
                cfg: crate::setup::ConfigArg {
                    config: Some(cfg.clone()),
                },
            })
        };
        let err = format!("{:#}", as_another_account(set).unwrap_err());
        assert!(!err.contains("s3cr3t"), "{err}");
        assert!(err.contains("is not followed"), "{err}");
        // `shield status`, `shield --check`, `shield doctor`, the admin
        // commands and `shield models` read the configuration the same way.
        let err = as_another_account(|| load_config(&cfg))
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains("s3cr3t") && err.contains("is not followed"),
            "{err}"
        );
        // A hard link to a file of another owner is not read either (the
        // test can only make one to its own file: shown with the owner
        // check of the directory).
        let hard = dir.path().join("svc");
        std::fs::create_dir(&hard).unwrap();
        std::fs::hard_link(&secret, hard.join("shield.yaml")).unwrap();
        // Same owner as the directory: allowed (it is that account's own file).
        assert!(as_another_account(|| read_limited(&hard.join("shield.yaml"), 100)).is_ok());
    }

    /// A FIFO in place of the configuration does not block `shield status`
    /// (or any other command reading it), and a device or a huge file is
    /// not read into memory.
    #[cfg(unix)]
    #[test]
    fn fifos_devices_and_huge_files_are_refused_on_the_handle() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("shield.yaml");
        mkfifo(&fifo);
        let p = fifo.clone();
        let done = finishes(Duration::from_secs(5), &fifo, move || {
            let err =
                crate::setup::status(crate::setup::ConfigArg { config: Some(p) }).unwrap_err();
            assert!(format!("{err:#}").contains("FIFO"), "{err:#}");
        });
        assert!(done, "shield status blocked on a FIFO");
        let err = read_limited(Path::new("/dev/zero"), 1 << 20).unwrap_err();
        assert!(err.to_string().contains("a device"), "{err}");
        let huge = dir.path().join("huge.yaml");
        std::fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_CONFIG_BYTES + 1)
            .unwrap();
        let err = format!(
            "{:#}",
            crate::setup::status(crate::setup::ConfigArg {
                config: Some(huge.clone())
            })
            .unwrap_err()
        );
        assert!(err.contains("larger than 16777216 bytes"), "{err}");
        let err = read_limited(dir.path(), 10).unwrap_err();
        assert!(err.to_string().contains("directory"), "{err}");
    }

    /// The admin commands read `secrets/admin-token` next to the
    /// configuration and send it to the configured admin address: through
    /// a planted link that would send a file of root's.
    #[cfg(unix)]
    #[test]
    fn admin_token_is_not_read_through_a_planted_link() {
        use std::io::Read as _;
        let (_d, svc, other) = layout("secrets");
        std::fs::write(other.join("admin-token"), "ROOTONLY-CONTENT-123456\n").unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        l.set_nonblocking(true).unwrap();
        std::fs::write(
            svc.join("shield.yaml"),
            format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\nlisten: {{ admin: '{addr}' }}\n"
            ),
        )
        .unwrap();
        let conn = crate::admin_ops::Conn {
            config: Some(svc.join("shield.yaml")),
            url: None,
            client_cert: None,
            client_key: None,
            ca: None,
            insecure: false,
            timeout: 2,
            otp: None,
        };
        let code = as_another_account(|| {
            crate::admin_ops::blocks(crate::admin_ops::BlocksArgs { json: true, conn }, None)
        });
        assert_eq!(code, 1);
        // Nothing was sent at all.
        let mut got = String::new();
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.read_to_string(&mut got);
        }
        assert!(!got.contains("ROOTONLY"), "{got}");
    }

    /// `shield totp new --out` never writes through a planted link, never
    /// replaces a file, and leaves no partial file under the name.
    #[cfg(unix)]
    #[test]
    fn totp_new_does_not_write_through_a_planted_link() {
        let (_d, svc, other) = layout("secrets");
        let args = crate::totp_cmd::TotpArgs {
            command: crate::totp_cmd::TotpCommand::New(crate::totp_cmd::TotpNewArgs {
                id: "kim".into(),
                out: svc.join("secrets/kim.totp"),
                issuer: "LLM Shield".into(),
            }),
        };
        let err = as_another_account(|| crate::totp_cmd::run(&args)).unwrap_err();
        assert!(!other.join("kim.totp").exists(), "{err:#}");
        // A link at the file name itself is never replaced or written.
        std::fs::write(other.join("keep"), "keep").unwrap();
        std::os::unix::fs::symlink(other.join("keep"), svc.join("x.totp")).unwrap();
        let err = create_new_private(&svc.join("x.totp"), b"s\n").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(other.join("keep")).unwrap(), "keep");
        create_new_private(&svc.join("y.totp"), b"s\n").unwrap();
        let names: Vec<_> = std::fs::read_dir(&svc)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(svc.join("y.totp"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// A failed replacement leaves the old file and no temporary file.
    #[cfg(unix)]
    #[test]
    fn a_failed_write_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("shield.yaml");
        write_private(&p, b"old\n").unwrap();
        // A read-only directory: the temporary file cannot be created.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = write_private(&p, b"new\n");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(r.is_err());
        }
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old\n");
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1);
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A world-writable directory is refused.
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = write_private(&open.join("x"), b"x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("writable by every user"), "{err}");
        let mut f = std::fs::File::create(dir.path().join("probe")).unwrap();
        f.write_all(b"x").unwrap();
    }

    /// A configuration error names the key and the line (an upgrade that
    /// left a key the new version does not know, a typo).
    #[test]
    fn configuration_errors_name_the_key_and_the_line() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("shield.yaml");
        for (yaml, want) in [
            (
                "upstream: { url: 'http://127.0.0.1:1' }\nlisten:\n  apii: '0.0.0.0:1'\n",
                "invalid YAML: listen: unknown field `apii`, expected one of",
            ),
            (
                "upstream: { url: 'http://127.0.0.1:1' }\ninbound:\n  max_body_kb: lots\n",
                "invalid YAML: inbound.max_body_kb: invalid type: string \"lots\", expected usize at line 3 column 16",
            ),
            (
                "upstream: { url: 'http://127.0.0.1:1' }\nmode: shadoww\n",
                "invalid YAML: mode: unknown variant `shadoww`, expected `enforce` or `shadow` at line 2 column 7",
            ),
        ] {
            std::fs::write(&p, yaml).unwrap();
            let e = load_config(&p).unwrap_err().to_string();
            assert!(e.starts_with(want), "{e}");
            assert!(e.contains(" at line "), "{e}");
        }
        // A value that only fails after `${VAR}` was replaced keeps the
        // message of the interpolated value.
        let e = parse_config_with(
            "upstream: { url: 'http://127.0.0.1:1' }\ninbound:\n  max_body_kb: ${N}\n",
            |_| Some("many".into()),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("\"many\""), "{e}");
    }

    /// Relative paths, `..`, links in trusted directories.
    #[cfg(unix)]
    #[test]
    fn paths_resolve_like_the_kernel_for_trusted_directories() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::create_dir_all(a.join("b")).unwrap();
        std::fs::write(a.join("f"), "hello").unwrap();
        std::os::unix::fs::symlink("b/..", a.join("up")).unwrap();
        std::os::unix::fs::symlink(a.join("f"), a.join("abs")).unwrap();
        assert_eq!(read_limited(&a.join("b/../f"), 10).unwrap(), b"hello");
        assert_eq!(read_limited(&a.join("up/f"), 10).unwrap(), b"hello");
        assert_eq!(read_limited(&a.join("abs"), 10).unwrap(), b"hello");
        let err = read_limited(&a.join("f"), 3).unwrap_err().to_string();
        assert!(err.contains("larger than 3 bytes"), "{err}");
        std::os::unix::fs::symlink("loop", a.join("loop")).unwrap();
        assert!(read_limited(&a.join("loop"), 10).is_err());
        assert!(read_limited(Path::new(""), 10).is_err());
        let err = read_limited(&a.join("missing"), 10).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
