use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::environment::Environment;
use crate::fsutil::{canonical_entry, command_name, open_regular, path_serde, read_text};
use crate::owners::{Evidence, Owners};
use crate::registry::Registry;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Managed,
    UnmanagedCandidate,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    #[default]
    Executable,
    ShellFunction,
}

impl Classification {
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::UnmanagedCandidate => "unmanaged_candidate",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Discovery {
    pub name: String,
    pub kind: CommandKind,
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    #[serde(with = "path_serde::optional")]
    pub resolved_path: Option<PathBuf>,
    pub path_index: Option<usize>,
    pub symlink: bool,
    pub classification: Classification,
    pub evidence: Vec<Evidence>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanIssue {
    #[serde(with = "path_serde")]
    path: PathBuf,
    message: String,
}

impl ScanIssue {
    pub fn text(&self) -> String {
        format!(
            "{:?}: {}",
            self.path,
            crate::fsutil::safe_display(&self.message)
        )
    }
}

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub commands: Vec<Discovery>,
    pub issues: Vec<ScanIssue>,
}

impl ScanResult {
    pub fn retain_unregistered_candidates(&mut self, registry: &Registry) {
        let registered: HashSet<_> = registry.records.iter().map(|record| &record.path).collect();
        self.commands.retain(|entry| {
            entry.classification == Classification::UnmanagedCandidate
                && !registered.contains(&entry.path)
        });
    }
}

pub fn executable(metadata: &fs::Metadata) -> bool {
    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
}

pub fn inspect(
    path: PathBuf,
    path_index: Option<usize>,
    owners: &Owners,
) -> io::Result<Option<Discovery>> {
    Ok(resolve(path, path_index)?.map(|mut entry| {
        classify(&mut entry, owners);
        entry
    }))
}

fn resolve(path: PathBuf, path_index: Option<usize>) -> io::Result<Option<Discovery>> {
    let metadata = fs::symlink_metadata(&path)?;
    let symlink = metadata.is_symlink();
    if !symlink && !executable(&metadata) {
        return Ok(None);
    }

    let (resolved_path, diagnostic) = match fs::canonicalize(&path) {
        Ok(target) => match fs::metadata(&target) {
            Ok(metadata) if executable(&metadata) => (Some(target), None),
            Ok(metadata) if metadata.is_dir() => return Ok(None),
            Ok(_) => (
                Some(target),
                Some("The link target is not an executable regular file".into()),
            ),
            Err(error) => (
                Some(target),
                Some(format!("Cannot read target metadata: {error}")),
            ),
        },
        Err(error) => {
            let message = match error.kind() {
                _ if error.raw_os_error() == Some(libc::ELOOP) => {
                    "Symbolic link loop or excessive link depth".into()
                }
                io::ErrorKind::NotFound if symlink => {
                    "Broken symbolic link: target not found".into()
                }
                _ => format!("Cannot resolve the executable: {error}"),
            };
            (None, Some(message))
        }
    };
    Ok(Some(Discovery {
        name: command_name(&path),
        kind: CommandKind::Executable,
        path,
        resolved_path,
        path_index,
        symlink,
        classification: Classification::Unknown,
        evidence: Vec::new(),
        diagnostic,
    }))
}

fn classify(entry: &mut Discovery, owners: &Owners) {
    entry.evidence = owners.detect(&entry.path, entry.resolved_path.as_deref());
    if entry.diagnostic.is_none()
        && entry.evidence.is_empty()
        && let Some(interpreter) = entry.resolved_path.as_deref().and_then(missing_interpreter)
    {
        entry.diagnostic = Some(format!("Script interpreter is missing at {interpreter:?}"));
    }
    entry.classification = if entry.diagnostic.is_some() {
        Classification::Unknown
    } else if entry.evidence.iter().any(|item| item.confirmed) {
        Classification::Managed
    } else if entry.evidence.is_empty() {
        entry.diagnostic = Some(match entry.kind {
            CommandKind::Executable => "No supported owner evidence was found for this executable",
            CommandKind::ShellFunction => "Function definition found on disk; its activation in the calling shell is unverified",
        }.into());
        Classification::UnmanagedCandidate
    } else {
        Classification::Unknown
    };
}

fn missing_interpreter(path: &Path) -> Option<PathBuf> {
    let mut file = open_regular(path).ok()?;
    let mut prefix = [0; 1024];
    let length = file.read(&mut prefix).ok()?;
    let header = prefix[..length].strip_prefix(b"#!")?;
    let line = header.split(|&byte| byte == b'\n').next()?;
    let interpreter = line
        .split(|&byte| matches!(byte, b' ' | b'\t'))
        .find(|part| !part.is_empty())?;
    let interpreter = Path::new(OsStr::from_bytes(interpreter));
    (interpreter.is_absolute() && interpreter.try_exists().is_ok_and(|exists| !exists))
        .then(|| interpreter.to_owned())
}

pub fn scan(
    env: &Environment,
    owners: &Owners,
    include_system: bool,
    name: Option<&str>,
) -> ScanResult {
    let mut result = ScanResult {
        commands: Vec::new(),
        issues: Vec::new(),
    };
    let mut seen = HashSet::new();
    for (index, directory) in env.search_path().enumerate() {
        let directory = match fs::canonicalize(&directory) {
            Ok(path) if seen.insert(path.clone()) => path,
            Ok(_) => continue,
            Err(error) => {
                result.issues.push(ScanIssue {
                    path: directory,
                    message: error.to_string(),
                });
                continue;
            }
        };
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                result.issues.push(ScanIssue {
                    path: directory,
                    message: error.to_string(),
                });
                continue;
            }
        };
        let mut paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => paths.push(entry.path()),
                Err(error) => result.issues.push(ScanIssue {
                    path: directory.clone(),
                    message: error.to_string(),
                }),
            }
        }
        paths.sort_unstable();
        for path in paths {
            if name.is_some_and(|name| command_name(&path) != name) {
                continue;
            }
            match resolve(path.clone(), Some(index)) {
                Ok(Some(command)) => result.commands.push(command),
                Ok(None) => {}
                Err(error) => result.issues.push(ScanIssue {
                    path,
                    message: error.to_string(),
                }),
            }
        }
    }
    if name.is_none_or(|name| name == "nvm") {
        result.commands.extend(shell_functions(env));
    }
    owners.prepare(result.commands.iter().flat_map(|entry| {
        std::iter::once(entry.path.as_path()).chain(entry.resolved_path.as_deref())
    }));
    for command in &mut result.commands {
        classify(command, owners);
    }
    if !include_system {
        result.commands.retain(|command| !is_system(command));
    }
    result
}

pub(crate) fn is_system(command: &Discovery) -> bool {
    command
        .evidence
        .iter()
        .any(|item| item.confirmed && item.system)
}

pub(crate) fn nvm_roots(env: &Environment) -> impl Iterator<Item = PathBuf> + use<'_> {
    [
        env.directory("NVM_DIR"),
        env.directory("XDG_CONFIG_HOME")
            .map(|root| root.join("nvm")),
        env.home().map(|root| root.join(".nvm")),
    ]
    .into_iter()
    .flatten()
}

fn shell_functions(env: &Environment) -> Vec<Discovery> {
    let brew_prefixes =
        env.directory("HOMEBREW_PREFIX")
            .into_iter()
            .chain(env.search_path().filter_map(|bin| {
                let prefix = bin.parent()?;
                (bin.file_name()? == "bin" && bin.join("brew").is_file()).then(|| prefix.to_owned())
            }));
    let mut seen = HashSet::new();
    nvm_roots(env)
        .chain(brew_prefixes.map(|prefix| prefix.join("opt/nvm")))
        .filter_map(|root| canonical_entry(&root.join("nvm.sh")).ok())
        .filter_map(|path| {
            let target = path.canonicalize().ok()?;
            if !seen.insert(target.clone()) {
                return None;
            }
            let text = read_text(&target).ok()?;
            if !text.lines().any(|line| {
                let line = line.trim_start();
                line.strip_prefix("nvm")
                    .and_then(|tail| tail.trim_start().strip_prefix("()"))
                    .is_some_and(|tail| tail.trim_start().starts_with('{'))
            }) {
                return None;
            }
            Some(Discovery {
                name: "nvm".into(),
                kind: CommandKind::ShellFunction,
                symlink: path != target,
                path,
                resolved_path: Some(target),
                path_index: None,
                classification: Classification::Unknown,
                evidence: Vec::new(),
                diagnostic: None,
            })
        })
        .collect()
}

pub(crate) fn inspect_named(
    env: &Environment,
    path: PathBuf,
    name: &str,
    owners: &Owners,
) -> io::Result<Option<Discovery>> {
    if name == "nvm"
        && let Some(mut function) = shell_functions(env)
            .into_iter()
            .find(|entry| entry.path == path)
    {
        classify(&mut function, owners);
        return Ok(Some(function));
    }
    inspect(path, None, owners)
}
