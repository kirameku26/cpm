use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use super::{Evidence, OwnerDetector, normalized_root, one_component};
use crate::environment::Environment;
use crate::fsutil::read_json;

pub(super) struct VitePlus {
    installs: Vec<PathBuf>,
}

impl VitePlus {
    pub(super) fn new(env: &Environment) -> Self {
        let roots: BTreeSet<_> = [
            env.directory("VP_HOME"),
            env.directory("VP_DATA_DIR"),
            env.data_home().map(|path| path.join("vite-plus")),
            env.home().map(|path| path.join(".vite-plus")),
        ]
        .into_iter()
        .flatten()
        .map(normalized_root)
        .collect();
        Self {
            installs: roots
                .into_iter()
                .filter_map(|root| {
                    let current = fs::canonicalize(root.join("current")).ok()?;
                    let version = current.strip_prefix(&root).ok()?;
                    one_component(version).then_some(current)
                })
                .collect(),
        }
    }
}

impl OwnerDetector for VitePlus {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        let current = self
            .installs
            .iter()
            .find(|root| root.join("bin/vp") == target)?;
        let metadata = current.join("package.json");
        let version = current.file_name()?.to_str()?;
        if let Ok(package) = read_json::<Value>(&metadata)
            && package["name"] == "vp-global"
            && package["version"] == version
            && package["dependencies"]["vite-plus"] == version
        {
            return Some(Evidence::confirmed(
                "vite-plus",
                "The executable resolves to the active Vite+ launcher recorded in its installation package",
                metadata,
            ));
        }
        Some(Evidence::hint(
            "vite-plus",
            "The executable resolves to the active Vite+ launcher path without a matching installation package",
            metadata,
        ))
    }
}

pub(super) struct VsCode {
    roots: BTreeSet<PathBuf>,
}

impl VsCode {
    pub(super) fn new(env: &Environment) -> Self {
        let home = env.home();
        Self {
            roots: [
                env.directory("VSCODE_EXTENSIONS"),
                home.as_ref().map(|path| path.join(".vscode/extensions")),
                home.as_ref()
                    .map(|path| path.join(".vscode-insiders/extensions")),
                home.map(|path| path.join(".vscode-server/extensions")),
            ]
            .into_iter()
            .flatten()
            .map(normalized_root)
            .collect(),
        }
    }
}

#[derive(Deserialize)]
struct ExtensionManifest {
    name: String,
    publisher: String,
    version: String,
    engines: ExtensionEngines,
}

#[derive(Deserialize)]
struct ExtensionEngines {
    vscode: String,
}

#[derive(Deserialize)]
struct ExtensionRecord {
    identifier: ExtensionIdentifier,
    version: String,
    #[serde(rename = "relativeLocation")]
    relative_location: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ExtensionIdentifier {
    id: String,
}

impl OwnerDetector for VsCode {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        let root = self.roots.iter().find(|root| target.starts_with(root))?;
        let directory = target
            .strip_prefix(root)
            .ok()?
            .components()
            .next()?
            .as_os_str();
        let metadata = root.join(directory).join("package.json");
        let manifest: ExtensionManifest = read_json(&metadata).ok()?;
        if manifest.name.is_empty()
            || manifest.publisher.is_empty()
            || manifest.version.is_empty()
            || manifest.engines.vscode.is_empty()
        {
            return None;
        }
        let id = format!("{}.{}", manifest.publisher, manifest.name);
        let installed_name = format!("{id}-{}", manifest.version);
        let directory = directory.to_str()?;
        let registry = root.join("extensions.json");
        let listed = read_json::<Vec<ExtensionRecord>>(&registry).is_ok_and(|records| {
            records.iter().any(|record| {
                record.identifier.id.eq_ignore_ascii_case(&id)
                    && record.version == manifest.version
                    && record.relative_location.as_deref() == Some(Path::new(directory))
            })
        });
        if listed {
            return Some(Evidence::confirmed(
                "vscode",
                format!("Executable is bundled with the registered VS Code extension {id}"),
                registry,
            ));
        }
        if directory == id
            || directory
                .strip_prefix(&installed_name)
                .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('-'))
        {
            return Some(Evidence::hint(
                "vscode",
                format!(
                    "Executable is bundled with a VS Code extension {id} whose installed registry entry could not be verified"
                ),
                metadata,
            ));
        }
        None
    }
}
