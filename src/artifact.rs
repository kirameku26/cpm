use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::cli::InstallerShell;
use crate::environment::Environment;
use crate::fsutil::{open_regular, path_serde};
use crate::installer::SandboxProfile;

const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const EXECUTABLE_MODE: u32 = 0o755;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    Local {
        #[serde(with = "path_serde")]
        path: PathBuf,
    },
    Https {
        url: String,
    },
}

impl Source {
    pub fn parse(value: &Path, env: &Environment) -> Result<Self> {
        if let Some(url) = value.to_str().filter(|value| value.contains("://")) {
            let url = https_url(url)?;
            Ok(Self::Https { url: url.into() })
        } else {
            let path = env.absolute(value);
            ensure!(
                path.file_name().is_some(),
                "Expected a local executable path"
            );
            Ok(Self::Local { path })
        }
    }

    pub(crate) fn open(&self) -> Result<Box<dyn Read>> {
        self.open_with_redirects(true)
    }

    pub(crate) fn open_with_redirects(&self, follow_redirects: bool) -> Result<Box<dyn Read>> {
        match self {
            Self::Local { path } => {
                let file = open_regular(&fs::canonicalize(path)?)
                    .with_context(|| format!("Cannot open local artifact {path:?}"))?;
                Ok(Box::new(file))
            }
            Self::Https { url } => {
                let response = Client::builder()
                    .https_only(true)
                    .user_agent(concat!("cpm/", env!("CARGO_PKG_VERSION")))
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(180))
                    .redirect(Policy::custom(move |attempt| {
                        if !follow_redirects {
                            return attempt.error(
                                "Native installers must come directly from their official URL",
                            );
                        }
                        if attempt.previous().len() >= 8 || !allowed_https(attempt.url()) {
                            attempt.error("Unsafe or excessive HTTPS redirects")
                        } else {
                            attempt.follow()
                        }
                    }))
                    .build()?
                    .get(https_url(url)?)
                    .send()
                    .context("Cannot download the artifact")?
                    .error_for_status()?;
                Ok(Box::new(response))
            }
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Local { path } => path.display().to_string(),
            Self::Https { url } => url.clone(),
        }
    }
}

fn allowed_https(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

fn https_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("Invalid artifact URL")?;
    ensure!(
        allowed_https(&url) && url.fragment().is_none(),
        "Use a direct HTTPS URL without embedded credentials or a fragment"
    );
    Ok(url)
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub source: Source,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<InstallerRecipe>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerRecipe {
    #[serde(with = "path_serde")]
    pub output: PathBuf,
    pub shell: Option<InstallerShell>,
    pub args: Vec<String>,
    pub allow_network: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<SandboxProfile>,
}

pub fn validate_installer_output(output: &Path) -> Result<()> {
    use std::path::Component;
    ensure!(
        !output.as_os_str().as_encoded_bytes().contains(&0)
            && output.file_name().is_some()
            && output
                .components()
                .all(|part| matches!(part, Component::Normal(_) | Component::CurDir)),
        "Expected --output to be a relative file path inside the installer sandbox"
    );
    Ok(())
}

impl Artifact {
    pub fn new(source: Source, sha256: &str) -> Result<Self> {
        let artifact = Self {
            source,
            sha256: sha256.to_ascii_lowercase(),
            installer_sha256: None,
            installer: None,
        };
        artifact.validate()?;
        Ok(artifact)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_digest(&self.sha256),
            "SHA-256 must contain exactly 64 hexadecimal digits"
        );
        ensure!(
            self.installer_sha256.as_deref().is_none_or(valid_digest),
            "Invalid installer SHA-256"
        );
        if let Some(recipe) = &self.installer {
            ensure!(
                self.installer_sha256.is_some(),
                "Installer settings require a script SHA-256"
            );
            validate_installer_output(&recipe.output)?;
        }
        match &self.source {
            Source::Local { path } => ensure!(
                path.is_absolute()
                    && path.file_name().is_some()
                    && !path.as_os_str().as_encoded_bytes().contains(&0),
                "Invalid local artifact path"
            ),
            Source::Https { url } => {
                https_url(url)?;
            }
        }
        Ok(())
    }

    pub fn stage(&self, bin: &Path) -> Result<(NamedTempFile, Fingerprint)> {
        ensure!(
            self.installer_sha256.is_none(),
            "Installer scripts need explicit approval"
        );
        stage_executable(self.source.open()?, bin, Some(&self.sha256))
    }
}

pub(crate) fn stage_executable(
    input: impl Read,
    staging: &Path,
    expected: Option<&str>,
) -> Result<(NamedTempFile, Fingerprint)> {
    let mut file = NamedTempFile::new_in(staging)?;
    let digest = hash(input, &mut file)?;
    if let Some(expected) = expected {
        ensure!(
            digest == expected,
            "SHA-256 mismatch: expected {expected}, received {digest}"
        );
    }
    check_native(file.as_file_mut())?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(EXECUTABLE_MODE))?;
    file.as_file().sync_all()?;
    let fingerprint = Fingerprint::new(file.as_file(), digest)?;
    Ok((file, fingerprint))
}

pub fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    device: u64,
    inode: u64,
    pub sha256: String,
}

impl Fingerprint {
    fn new(file: &File, sha256: String) -> Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            sha256,
        })
    }

    pub fn verify(&self, path: &Path) -> Result<()> {
        let file = open_regular(path)
            .with_context(|| format!("Cannot verify owned executable {path:?}"))?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.dev() == self.device
                && metadata.ino() == self.inode
                && metadata.nlink() == 1
                && metadata.mode() & 0o7777 == EXECUTABLE_MODE,
            "Executable identity or permissions changed at {:?}",
            path
        );
        let actual = hash(file, &mut std::io::sink())?;
        ensure!(
            actual == self.sha256,
            "Executable contents changed at {:?}",
            path
        );
        Ok(())
    }
}

pub(crate) fn hash(mut input: impl Read, output: &mut impl Write) -> Result<String> {
    let mut sha256 = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0;
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(format!("{:x}", sha256.finalize()));
        }
        total += count as u64;
        ensure!(
            total <= MAX_ARTIFACT_BYTES,
            "Executable exceeds the 256 MiB size limit"
        );
        sha256.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
    }
}

pub(crate) fn check_native(file: &mut File) -> Result<()> {
    let valid = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => check_macho(file, 0x0100_000c),
        ("macos", "x86_64") => check_macho(file, 0x0100_0007),
        ("linux", "aarch64") => check_elf(file, 183),
        ("linux", "x86_64") => check_elf(file, 62),
        _ => false,
    };
    if !valid {
        bail!(
            "Expected a standalone native executable for this OS and CPU; scripts, installers and archives are unsupported"
        );
    }
    Ok(())
}

fn read_header<const N: usize>(file: &mut File, offset: u64) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

fn check_macho(file: &mut File, cpu: u32) -> bool {
    let Some(header) = read_header::<8>(file, 0) else {
        return false;
    };
    match header[..4] {
        [0xcf, 0xfa, 0xed, 0xfe] => macho_slice(file, 0, cpu),
        [0xca, 0xfe, 0xba, wide @ (0xbe | 0xbf)] => {
            let fat64 = wide == 0xbf;
            let slice_count = u32::from_be_bytes(header[4..8].try_into().unwrap()).min(64);
            let file_size = file.metadata().map_or(0, |metadata| metadata.len());
            for index in 0..u64::from(slice_count) {
                let Some(entry) = read_header::<20>(file, 8 + index * if fat64 { 32 } else { 20 })
                else {
                    return false;
                };
                if u32::from_be_bytes(entry[..4].try_into().unwrap()) != cpu {
                    continue;
                }
                let (offset, size) = if fat64 {
                    let Some(segment) = read_header::<16>(file, 16 + index * 32) else {
                        return false;
                    };
                    (
                        u64::from_be_bytes(segment[..8].try_into().unwrap()),
                        u64::from_be_bytes(segment[8..].try_into().unwrap()),
                    )
                } else {
                    (
                        u64::from(u32::from_be_bytes(entry[8..12].try_into().unwrap())),
                        u64::from(u32::from_be_bytes(entry[12..16].try_into().unwrap())),
                    )
                };
                if size >= 32
                    && offset.checked_add(size).is_some_and(|end| end <= file_size)
                    && macho_slice(file, offset, cpu)
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn macho_slice(file: &mut File, offset: u64, cpu: u32) -> bool {
    read_header::<32>(file, offset).is_some_and(|header| {
        header[..4] == [0xcf, 0xfa, 0xed, 0xfe]
            && u32::from_le_bytes(header[4..8].try_into().unwrap()) == cpu
            && u32::from_le_bytes(header[12..16].try_into().unwrap()) == 2
    })
}

fn check_elf(file: &mut File, machine: u16) -> bool {
    read_header::<64>(file, 0).is_some_and(|header| {
        header[..7] == *b"\x7fELF\x02\x01\x01"
            && matches!(
                u16::from_le_bytes(header[16..18].try_into().unwrap()),
                2 | 3
            )
            && u16::from_le_bytes(header[18..20].try_into().unwrap()) == machine
            && u64::from_le_bytes(header[24..32].try_into().unwrap()) != 0
    })
}
