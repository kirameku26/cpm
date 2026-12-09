use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::artifact::{Artifact, Fingerprint, valid_digest};
use crate::fsutil::{METADATA_LIMIT, path_serde, read_json};
use crate::scan::CommandKind;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Record {
    pub name: String,
    #[serde(default)]
    pub kind: CommandKind,
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    #[serde(with = "path_serde::optional")]
    pub resolved_path: Option<PathBuf>,
    pub version: Option<String>,
    #[serde(flatten)]
    pub registration: Registration,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Registration {
    Tracking {
        candidate_source: Option<String>,
    },
    Managed {
        artifact: Artifact,
        fingerprint: Fingerprint,
    },
}

impl Record {
    pub fn managed(&self) -> Option<(&Artifact, &Fingerprint)> {
        match &self.registration {
            Registration::Tracking { .. } => None,
            Registration::Managed {
                artifact,
                fingerprint,
            } => Some((artifact, fingerprint)),
        }
    }

    pub fn verify_file(&self) -> Result<()> {
        let (_, fingerprint) = self
            .managed()
            .context("Tracking records do not grant file ownership")?;
        fingerprint.verify(&self.path)
    }

    fn validate(&self, root: &Path) -> Result<()> {
        ensure!(
            valid_absolute(&self.path),
            "Invalid registry path {:?}",
            self.path
        );
        ensure!(
            self.resolved_path
                .as_ref()
                .is_some_and(|path| valid_absolute(path)),
            "Invalid resolved path for {:?}",
            self.path
        );
        ensure!(
            match self.kind {
                CommandKind::Executable => self.name == crate::fsutil::command_name(&self.path),
                CommandKind::ShellFunction =>
                    valid_managed_name(&self.name) && self.managed().is_none(),
            },
            "Registry name does not match {:?}",
            self.path
        );
        if let Some((artifact, fingerprint)) = self.managed() {
            ensure!(
                valid_managed_name(&self.name)
                    && self.path == root.join("bin").join(&self.name)
                    && self.resolved_path.as_ref() == Some(&self.path),
                "Managed record escapes the cpm bin directory"
            );
            artifact.validate()?;
            ensure!(
                valid_digest(&fingerprint.sha256) && fingerprint.sha256 == artifact.sha256,
                "Registry digests do not match for {:?}",
                self.path
            );
        }
        Ok(())
    }
}

pub fn valid_managed_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path.components().any(|part| part == Component::ParentDir)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    schema_version: u32,
    pub records: Vec<Record>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            schema_version: 1,
            records: Vec::new(),
        }
    }
}

impl Registry {
    fn validate(&self, root: &Path) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "Unsupported registry format {}",
            self.schema_version
        );
        let mut paths = HashSet::new();
        for record in &self.records {
            record.validate(root)?;
            ensure!(
                paths.insert(&record.path),
                "Duplicate registry path {:?}",
                record.path
            );
        }
        Ok(())
    }

    fn replace(&mut self, path: &Path, record: Option<Record>) {
        self.records.retain(|item| item.path != path);
        self.records.extend(record);
        self.records
            .sort_unstable_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    schema_version: u32,
    before: Option<Record>,
    after: Option<Record>,
}

impl Pending {
    fn path(&self) -> &Path {
        &self
            .after
            .as_ref()
            .or(self.before.as_ref())
            .expect("validated transaction has a record")
            .path
    }

    fn validate(&self, root: &Path) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "Unsupported pending transaction format"
        );
        ensure!(self.before != self.after, "Empty pending transaction");
        for record in self.before.iter().chain(self.after.iter()) {
            record.validate(root)?;
            ensure!(
                record.path == self.path() && record.managed().is_some(),
                "Invalid pending file transaction"
            );
        }
        Ok(())
    }

    fn state(&self, registry: &Registry) -> Result<Option<Record>> {
        let path = self.path();
        let persisted = registry.records.iter().find(|record| record.path == path);
        ensure!(
            persisted == self.before.as_ref() || persisted == self.after.as_ref(),
            "Pending transaction does not match the registry for {:?}",
            path
        );
        for record in [&self.after, &self.before] {
            let matches = match record {
                Some(record) => record.verify_file().is_ok(),
                None => path_is_absent(path)?,
            };
            if matches {
                return Ok(record.clone());
            }
        }
        bail!(
            "Interrupted transaction conflicts with the executable at {:?}; inspect pending.json and the file",
            path
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

pub struct Store {
    pub root: PathBuf,
    pub registry: Registry,
    access: Access,
    _lock: Option<File>,
}

impl Store {
    pub fn open(path: &Path, access: Access) -> Result<Self> {
        let result = Self::open_inner(path, access);
        result.with_context(|| format!("Cannot open the cpm registry at {path:?}"))
    }

    fn open_inner(path: &Path, access: Access) -> Result<Self> {
        if access == Access::Write
            && let Some(parent) = path.parent()
        {
            fs::create_dir_all(parent)?;
        }
        let root = canonical_location(path)?;
        if access == Access::Write {
            private_directory(&root, true)?;
        } else if path_is_absent(&root)? {
            return Ok(Self {
                root,
                registry: Registry::default(),
                access,
                _lock: None,
            });
        } else {
            private_directory(&root, false)?;
        }
        let lock = open_lock(&root.join("registry.lock"), access)?;
        let file = root.join("registry.json");
        let registry = read_if_present(&file)?.unwrap_or_default();
        let mut store = Self {
            root,
            registry,
            access,
            _lock: lock,
        };
        store.registry.validate(&store.root)?;
        if let Some(pending) = read_if_present::<Pending>(&store.root.join("pending.json"))? {
            store.resolve_pending(&pending)?;
        }
        Ok(store)
    }

    pub fn bin(&self, create: bool) -> Result<PathBuf> {
        let bin = self.root.join("bin");
        if create || !path_is_absent(&bin)? {
            private_directory(&bin, create && self.access == Access::Write)?;
        }
        Ok(bin)
    }

    pub fn staging(&self) -> Result<PathBuf> {
        ensure!(self.access == Access::Write, "Registry is read-only");
        let staging = self.root.join("staging");
        private_directory(&staging, true)?;
        Ok(staging)
    }

    pub fn save(&mut self, path: &Path, record: Option<Record>) -> Result<()> {
        ensure!(self.access == Access::Write, "Registry is read-only");
        let mut updated = self.registry.clone();
        updated.replace(path, record);
        updated.validate(&self.root)?;
        write_json(&self.root, "registry.json", &updated)?;
        self.registry = updated;
        Ok(())
    }

    pub fn change_file(
        &mut self,
        before: Option<Record>,
        after: Option<Record>,
        change: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        ensure!(self.access == Access::Write, "Registry is read-only");
        let bin = self.bin(false)?;
        let pending = Pending {
            schema_version: 1,
            before,
            after,
        };
        pending.validate(&self.root)?;
        let path = pending.path();
        ensure!(!path_is_absent(&bin)?, "The cpm bin directory is missing");
        ensure!(
            self.registry.records.iter().find(|item| item.path == path) == pending.before.as_ref(),
            "Registration changed for {:?}",
            path
        );
        match &pending.before {
            Some(record) => record.verify_file()?,
            None => ensure!(
                path_is_absent(path)?,
                "Refusing to replace existing file {:?}",
                path
            ),
        }
        write_json(&self.root, "pending.json", &pending)?;
        if let Some(record) = &pending.before {
            record.verify_file()?;
        }
        change(path)?;
        sync_directory(&bin)?;
        self.resolve_pending(&pending)
    }

    fn resolve_pending(&mut self, pending: &Pending) -> Result<()> {
        pending.validate(&self.root)?;
        self.bin(false)?;
        let record = pending.state(&self.registry)?;
        if self.access == Access::Read {
            self.registry.replace(pending.path(), record);
            self.registry.validate(&self.root)?;
        } else {
            self.save(pending.path(), record)?;
            fs::remove_file(self.root.join("pending.json"))?;
            sync_directory(&self.root)?;
        }
        Ok(())
    }
}

pub fn path_is_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).with_context(|| format!("Cannot inspect {path:?}")),
    }
}

fn canonical_location(path: &Path) -> io::Result<PathBuf> {
    let Some(name) = path.file_name() else {
        return fs::canonicalize(path);
    };
    let parent = path.parent().expect("absolute path has a parent");
    match fs::canonicalize(parent) {
        Ok(parent) => Ok(parent.join(name)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match fs::symlink_metadata(parent)
        {
            Ok(_) => Ok(fs::canonicalize(parent)?.join(name)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok(canonical_location(parent)?.join(name))
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    }
}

fn private_directory(path: &Path, create: bool) -> Result<()> {
    if create {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => sync_directory(path.parent().context("Private directory has no parent")?)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0,
        "Expected a user-owned directory without group or other write permissions at {:?}",
        path
    );
    Ok(())
}

fn open_lock(path: &Path, access: Access) -> Result<Option<File>> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if access == Access::Write {
        options.write(true).create(true).mode(0o600);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if access == Access::Read && error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    ensure!(
        file.metadata()?.is_file(),
        "Registry lock is not a regular file"
    );
    match access {
        Access::Read => file.lock_shared()?,
        Access::Write => file.lock()?,
    }
    Ok(Some(file))
}

fn read_if_present<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match read_json(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Cannot read {path:?}")),
    }
}

fn write_json<T: Serialize>(directory: &Path, name: &str, value: &T) -> Result<()> {
    let mut file = NamedTempFile::new_in(directory)?;
    let contents = serde_json::to_vec_pretty(value)?;
    ensure!(
        (contents.len() as u64) < METADATA_LIMIT,
        "Registry metadata exceeds the size limit"
    );
    file.write_all(&contents)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(directory.join(name))?;
    sync_directory(directory)
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?
        .sync_all()
        .with_context(|| format!("Cannot sync directory {path:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::Source;
    use sha2::{Digest, Sha256};

    #[test]
    fn recovers_transactions_before_and_after_a_file_change() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("cpm");
        let mut store = Store::open(&root, Access::Write)?;
        let path = store.bin(true)?.join("test");
        let bytes = mock_native();
        let artifact_path = temporary.path().join("artifact");
        fs::write(&artifact_path, bytes)?;
        let artifact = Artifact::new(
            Source::Local {
                path: artifact_path,
            },
            &format!("{:x}", Sha256::digest(bytes)),
        )?;
        let (file, fingerprint) = artifact.stage(&store.staging()?)?;
        let record = Record {
            kind: CommandKind::Executable,
            name: "test".into(),
            path: path.clone(),
            resolved_path: Some(path.clone()),
            version: None,
            registration: Registration::Managed {
                artifact,
                fingerprint,
            },
        };

        let interrupted_install = store.change_file(None, Some(record.clone()), |path| {
            file.persist_noclobber(path)?;
            bail!("Interruption after publish")
        });
        assert!(interrupted_install.is_err());
        drop(store);
        let reader = Store::open(&root, Access::Read)?;
        assert_eq!(reader.registry.records, vec![record.clone()]);
        assert!(root.join("pending.json").exists());
        drop(reader);

        let mut writer = Store::open(&root, Access::Write)?;
        assert_eq!(writer.registry.records, vec![record.clone()]);
        assert!(!root.join("pending.json").exists());
        let interrupted_uninstall = writer.change_file(Some(record.clone()), None, |_| {
            bail!("Interruption before removal")
        });
        assert!(interrupted_uninstall.is_err());
        drop(writer);

        let writer = Store::open(&root, Access::Write)?;
        assert_eq!(writer.registry.records, vec![record]);
        assert!(!root.join("pending.json").exists());
        assert!(path.is_file());
        Ok(())
    }

    fn mock_native() -> [u8; 64] {
        let mut bytes = [0; 64];
        if cfg!(target_os = "macos") {
            let cpu: u32 = if cfg!(target_arch = "aarch64") {
                0x0100_000c
            } else {
                0x0100_0007
            };
            bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
            bytes[4..8].copy_from_slice(&cpu.to_le_bytes());
            bytes[12] = 2;
        } else {
            bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            bytes[16] = 2;
            bytes[18] = if cfg!(target_arch = "aarch64") {
                183
            } else {
                62
            };
            bytes[24] = 1;
        }
        bytes
    }
}
