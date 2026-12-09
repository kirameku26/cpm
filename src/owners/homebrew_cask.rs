use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::BufReader;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use super::{Evidence, OwnerDetector, normalized_root, one_component};
use crate::environment::Environment;
use crate::fsutil::{METADATA_LIMIT, children, open_regular, read_json};

#[derive(Deserialize)]
struct Receipt {
    homebrew_version: String,
    source: Version,
    #[serde(default)]
    uninstall_artifacts: Vec<Artifact>,
}

#[derive(Deserialize)]
struct Version {
    version: String,
}

#[derive(Deserialize)]
struct Artifact {
    binary: Option<Vec<Value>>,
    app: Option<Vec<Value>>,
    command_wrapper: Option<Vec<Value>>,
}

struct Cask {
    token: String,
    receipt: PathBuf,
}

pub(super) struct HomebrewCask {
    casks: Vec<Cask>,
    binaries: HashMap<PathBuf, usize>,
    apps: HashMap<PathBuf, usize>,
}

impl HomebrewCask {
    pub(super) fn new(env: &Environment) -> Self {
        let roots: BTreeSet<_> = [
            env.directory("HOMEBREW_CASKROOM"),
            env.directory("HOMEBREW_PREFIX")
                .map(|prefix| prefix.join("Caskroom")),
            Some(PathBuf::from("/opt/homebrew/Caskroom")),
            Some(PathBuf::from("/usr/local/Caskroom")),
        ]
        .into_iter()
        .flatten()
        .map(normalized_root)
        .collect();

        let mut detector = Self {
            casks: Vec::new(),
            binaries: HashMap::new(),
            apps: HashMap::new(),
        };
        for root in roots {
            let mut directories: Vec<_> = children(&root).collect();
            directories.sort_unstable();
            for directory in directories {
                detector.index(&directory);
            }
        }
        detector
    }

    fn index(&mut self, directory: &Path) {
        let path = directory.join(".metadata/INSTALL_RECEIPT.json");
        let Ok(receipt) = read_json::<Receipt>(&path) else {
            return;
        };
        let version = Path::new(&receipt.source.version);
        if receipt.homebrew_version.is_empty() || !one_component(version) {
            return;
        }
        let stage = directory.join(version);
        if !stage.is_dir() {
            return;
        }
        let id = self.casks.len();
        self.casks.push(Cask {
            token: directory
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            receipt: path,
        });
        for artifact in receipt.uninstall_artifacts {
            if let Some(binary) = artifact_path(artifact.binary.as_deref(), &stage)
                .and_then(|path| fs::canonicalize(path).ok())
            {
                self.binaries.entry(binary).or_insert(id);
            }
            if let Some(name) =
                first_path(artifact.command_wrapper.as_deref()).filter(|path| one_component(path))
                && let Ok(wrapper) =
                    fs::canonicalize(stage.join(".homebrew-command-wrappers").join(name))
            {
                self.binaries.entry(wrapper).or_insert(id);
            }
            if let Some(app) = artifact_path(artifact.app.as_deref(), &stage)
                .and_then(|path| fs::canonicalize(path).ok())
                .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
            {
                self.apps.entry(app.join("Contents")).or_insert(id);
            }
        }
    }
}

impl OwnerDetector for HomebrewCask {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        let (id, reason) = if let Some(id) = self.binaries.get(target) {
            (id, "lists this binary")
        } else {
            let id = target
                .ancestors()
                .find_map(|parent| self.apps.get(parent))?;
            (
                id,
                "lists the application bundle containing this executable",
            )
        };
        let cask = &self.casks[*id];
        Some(Evidence::confirmed(
            "homebrew",
            format!("The installed {} cask receipt {reason}", cask.token),
            cask.receipt.clone(),
        ))
    }
}

fn first_path(artifact: Option<&[Value]>) -> Option<&Path> {
    artifact?
        .first()?
        .as_str()
        .filter(|path| !path.is_empty())
        .map(Path::new)
}

fn artifact_path(artifact: Option<&[Value]>, stage: &Path) -> Option<PathBuf> {
    let path = first_path(artifact)?;
    (path.file_name().is_some() && !path.components().any(|part| part == Component::ParentDir))
        .then(|| stage.join(path))
}

pub(super) struct AppBundle;

#[derive(Deserialize)]
struct BundleInfo {
    #[serde(rename = "CFBundleIdentifier")]
    identifier: String,
}

impl OwnerDetector for AppBundle {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let target = target?;
        let bundle = target
            .ancestors()
            .find(|path| path.extension().is_some_and(|ext| ext == "app"))?;
        let contents = bundle.join("Contents");
        if !target.starts_with(&contents) {
            return None;
        }
        let plist = contents.join("Info.plist");
        let file = open_regular(&plist).ok()?;
        if file.metadata().ok()?.len() > METADATA_LIMIT {
            return None;
        }
        let info: BundleInfo = plist::from_reader(BufReader::new(file)).ok()?;
        if info.identifier.trim().is_empty() {
            return None;
        }
        Some(Evidence::hint(
            "macos-app",
            format!(
                "Executable is part of the {} app bundle; installer ownership is unverified",
                info.identifier
            ),
            plist,
        ))
    }
}
