mod conda;
mod environments;
mod homebrew_cask;
mod javascript;
#[cfg(target_os = "linux")]
mod linux_apps;
#[cfg(target_os = "linux")]
mod linux_packages;
mod os;
mod python_packages;
mod runtimes;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::environment::Environment;
use crate::fsutil::{path_serde, read_json, read_text};
use crate::registry::Registry;

#[derive(Debug, Serialize)]
pub struct Evidence {
    pub owner: &'static str,
    pub confirmed: bool,
    pub system: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(with = "path_serde")]
    pub metadata: PathBuf,
}

impl Evidence {
    fn confirmed(owner: &'static str, reason: impl Into<String>, metadata: PathBuf) -> Self {
        Self {
            owner,
            confirmed: true,
            system: false,
            reason: reason.into(),
            package: None,
            metadata,
        }
    }

    fn hint(owner: &'static str, reason: impl Into<String>, metadata: PathBuf) -> Self {
        Self {
            owner,
            confirmed: false,
            system: false,
            reason: reason.into(),
            package: None,
            metadata,
        }
    }

    fn system(owner: &'static str, reason: impl Into<String>, metadata: PathBuf) -> Self {
        Self {
            system: true,
            ..Self::confirmed(owner, reason, metadata)
        }
    }

    fn for_package(mut self, package: impl Into<String>) -> Self {
        self.package = Some(package.into());
        self
    }

    pub(crate) fn package_name(&self) -> Option<&str> {
        let package = self.package.as_deref()?;
        Some(if self.owner == "dpkg" {
            package.split_once(':').map_or(package, |(name, _)| name)
        } else {
            package
        })
    }
}

pub trait OwnerDetector {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence>;
}

pub struct Owners<'a> {
    detectors: Vec<Box<dyn OwnerDetector + 'a>>,
    os: os::OsDetector,
    mise: runtimes::Mise,
    mise_launchers: RefCell<HashMap<PathBuf, bool>>,
    #[cfg(target_os = "linux")]
    snap: linux_apps::Snap,
}

impl<'a> Owners<'a> {
    pub fn new(env: &Environment, root: &Path, registry: &'a Registry) -> Self {
        let cargo_home = env
            .directory("CARGO_HOME")
            .or_else(|| env.home().map(|p| p.join(".cargo")));
        let detectors: Vec<Box<dyn OwnerDetector + 'a>> = vec![
            Box::new(CpmDetector {
                root: root.to_owned(),
                registry,
            }),
            Box::new(Homebrew::new(env)),
            Box::new(homebrew_cask::HomebrewCask::new(env)),
            Box::new(homebrew_cask::AppBundle),
            Box::new(Cargo::new(env, cargo_home.clone())),
            Box::new(Uv::new(env)),
            Box::<conda::Conda>::default(),
            Box::new(python_packages::PythonPackages::new(env)),
            Box::new(javascript::Npm::new(env)),
            Box::new(javascript::Pnpm::new(env)),
            Box::new(javascript::Bun::new(env)),
            Box::new(runtimes::Pipx::new(env)),
            Box::new(runtimes::Pyenv::new(env)),
            Box::new(runtimes::Asdf::new(env)),
            Box::new(runtimes::Nvm::new(env)),
            Box::new(runtimes::Rustup::new(env, cargo_home)),
            Box::new(environments::VitePlus::new(env)),
            Box::new(environments::VsCode::new(env)),
        ];
        #[cfg(target_os = "linux")]
        let detectors = {
            let mut detectors = detectors;
            detectors.extend(linux_packages::detectors());
            detectors.push(Box::new(linux_apps::Flatpak::new(env)));
            detectors.push(Box::<linux_apps::Nix>::default());
            detectors
        };
        Self {
            detectors,
            os: os::OsDetector::new(),
            mise: runtimes::Mise::new(env),
            mise_launchers: RefCell::default(),
            #[cfg(target_os = "linux")]
            snap: linux_apps::Snap::default(),
        }
    }

    pub fn prepare<'p>(&self, paths: impl Iterator<Item = &'p Path>) {
        self.os.prepare(paths);
    }

    pub fn detect(&self, path: &Path, target: Option<&Path>) -> Vec<Evidence> {
        #[cfg(target_os = "linux")]
        let snap = self.snap.detect(path, target);
        #[cfg(target_os = "linux")]
        // Snap dispatches by launcher name. A package owning the common dispatcher
        // does not own the application launcher.
        let target = if snap.is_some() { None } else { target };
        let mut evidence: Vec<_> = self
            .detectors
            .iter()
            .filter_map(|detector| detector.detect(path, target))
            .collect();
        #[cfg(target_os = "linux")]
        evidence.extend(snap);
        evidence.extend(self.os.detect(path, target));
        if let Some(mut mise) = self.mise.detect(path, target) {
            if mise.confirmed
                && !*self
                    .mise_launchers
                    .borrow_mut()
                    .entry(mise.metadata.clone())
                    .or_insert_with(|| self.verified_mise(&mise.metadata))
            {
                mise.confirmed = false;
                mise.reason = "The shim resolves to a command named mise, but its identity could not be verified".into();
            }
            evidence.push(mise);
        }
        evidence
    }

    fn verified_mise(&self, launcher: &Path) -> bool {
        self.detectors
            .iter()
            .filter_map(|detector| detector.detect(launcher, Some(launcher)))
            .chain(self.os.detect(launcher, Some(launcher)))
            .any(|evidence| {
                evidence.confirmed
                    && matches!(
                        evidence.owner,
                        "homebrew" | "conda" | "dpkg" | "rpm" | "pacman" | "apk"
                    )
                    && evidence.package_name() == Some("mise")
            })
    }
}

fn normalized_root(path: PathBuf) -> PathBuf {
    fs::canonicalize(&path).unwrap_or(path)
}

fn one_component(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

fn same_file(path: &Path, target: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|path| path == target)
}

struct CpmDetector<'a> {
    root: PathBuf,
    registry: &'a Registry,
}

impl OwnerDetector for CpmDetector<'_> {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let bin = self.root.join("bin");
        let owned_path = [Some(path), target]
            .into_iter()
            .flatten()
            .find(|p| p.parent() == Some(&bin))?;
        let metadata = self.root.join("registry.json");
        match self
            .registry
            .records
            .iter()
            .find(|record| record.path == owned_path && record.managed().is_some())
        {
            Some(record) if record.verify_file().is_ok() => Some(Evidence::confirmed(
                "cpm",
                "The registry and executable identity match",
                metadata,
            )),
            Some(_) => Some(Evidence::hint(
                "cpm",
                "The registered executable failed its ownership check",
                metadata,
            )),
            None => Some(Evidence::hint(
                "cpm",
                "File is in cpm's bin directory without a Managed record",
                metadata,
            )),
        }
    }
}

struct Homebrew {
    cellars: BTreeSet<PathBuf>,
}

impl Homebrew {
    fn new(env: &Environment) -> Self {
        Self {
            cellars: [
                env.directory("HOMEBREW_CELLAR"),
                env.directory("HOMEBREW_PREFIX").map(|p| p.join("Cellar")),
                Some(PathBuf::from("/opt/homebrew/Cellar")),
                Some(PathBuf::from("/usr/local/Cellar")),
                Some(PathBuf::from("/home/linuxbrew/.linuxbrew/Cellar")),
                env.home().map(|p| p.join(".linuxbrew/Cellar")),
            ]
            .into_iter()
            .flatten()
            .map(normalized_root)
            .collect(),
        }
    }
}

impl OwnerDetector for Homebrew {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target.unwrap_or(path);
        for cellar in target
            .ancestors()
            .filter(|p| self.cellars.contains(*p) || p.file_name().is_some_and(|n| n == "Cellar"))
        {
            let mut parts = target.strip_prefix(cellar).ok()?.components();
            let (Some(formula), Some(version), Some(_)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let receipt = cellar
                .join(formula)
                .join(version)
                .join("INSTALL_RECEIPT.json");
            let tab: Option<serde_json::Value> = read_json(&receipt).ok();
            if tab
                .as_ref()
                .and_then(|value| value.get("homebrew_version"))
                .is_some_and(serde_json::Value::is_string)
            {
                return Some(
                    Evidence::confirmed(
                        "homebrew",
                        format!(
                            "Target is in the registered {} {} keg",
                            formula.as_os_str().to_string_lossy(),
                            version.as_os_str().to_string_lossy()
                        ),
                        receipt,
                    )
                    .for_package(formula.as_os_str().to_string_lossy()),
                );
            }
            if self.cellars.contains(cellar) {
                return Some(Evidence::hint(
                    "homebrew",
                    "Target is in a known Cellar but its keg receipt could not be verified",
                    receipt,
                ));
            }
        }
        None
    }
}

#[derive(Deserialize, Default)]
struct CargoV1 {
    v1: HashMap<String, Vec<String>>,
}

#[derive(Deserialize, Default)]
struct CargoV2 {
    installs: HashMap<String, CargoInstall>,
}

#[derive(Deserialize)]
struct CargoInstall {
    bins: Vec<String>,
}

struct Cargo {
    manifests: Vec<CargoManifest>,
}

struct CargoBin {
    name: String,
    package: String,
}

struct CargoManifest {
    bin: PathBuf,
    receipt: PathBuf,
    entries: Vec<CargoBin>,
}

impl Cargo {
    fn new(env: &Environment, cargo_home: Option<PathBuf>) -> Self {
        let roots: BTreeSet<_> = [
            env.directory("CARGO_INSTALL_ROOT"),
            cargo_home.clone(),
            cargo_home.and_then(|home| {
                ["config", "config.toml"].into_iter().find_map(|name| {
                    let text = read_text(&home.join(name)).ok()?;
                    let config: toml::Value = toml::from_str(&text).ok()?;
                    let path = PathBuf::from(config.get("install")?.get("root")?.as_str()?);
                    Some(if path.is_absolute() {
                        path
                    } else {
                        home.parent()?.join(path)
                    })
                })
            }),
        ]
        .into_iter()
        .flatten()
        .map(normalized_root)
        .collect();

        let manifests = roots
            .into_iter()
            .map(|root| {
                let v2 = root.join(".crates2.json");
                let v1 = root.join(".crates.toml");
                let (receipt, packages) = if let Ok(manifest) = read_json::<CargoV2>(&v2) {
                    (
                        v2,
                        manifest
                            .installs
                            .into_iter()
                            .map(|(package, entry)| (package, entry.bins))
                            .collect(),
                    )
                } else {
                    let packages = read_text(&v1)
                        .ok()
                        .and_then(|text| toml::from_str::<CargoV1>(&text).ok())
                        .unwrap_or_default()
                        .v1;
                    (v1, packages)
                };
                let mut entries: Vec<_> = packages
                    .into_iter()
                    .flat_map(|(package, names)| {
                        names.into_iter().map(move |name| (name, package.clone()))
                    })
                    .map(|(name, package)| CargoBin { name, package })
                    .collect();
                entries.sort_unstable_by(|a, b| (&a.name, &a.package).cmp(&(&b.name, &b.package)));
                CargoManifest {
                    bin: normalized_root(root.join("bin")),
                    receipt,
                    entries,
                }
            })
            .collect();
        Self { manifests }
    }
}

impl OwnerDetector for Cargo {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let mut hint = None;
        for manifest in &self.manifests {
            for candidate in [target, Some(path)]
                .into_iter()
                .flatten()
                .filter(|p| p.parent() == Some(&manifest.bin))
            {
                if let Some(entry) = manifest.entries.iter().find(|entry| {
                    candidate
                        .file_name()
                        .is_some_and(|name| name == entry.name.as_str())
                }) {
                    if target == Some(candidate) {
                        return Some(Evidence::confirmed(
                            "cargo",
                            format!("Cargo lists this binary under {}", entry.package),
                            manifest.receipt.clone(),
                        ));
                    }
                    hint = Some(Evidence::hint(
                        "cargo",
                        "Cargo lists this command but the executable does not resolve to its manifest path",
                        manifest.receipt.clone(),
                    ));
                }
            }
        }
        hint
    }
}

struct Uv {
    tools: Option<PathBuf>,
    python: Option<PathBuf>,
}

#[derive(Deserialize)]
struct UvReceipt {
    tool: UvTool,
}

#[derive(Deserialize)]
struct UvTool {
    entrypoints: Vec<UvEntrypoint>,
}

#[derive(Deserialize)]
struct UvEntrypoint {
    name: String,
    #[serde(rename = "install-path")]
    install_path: PathBuf,
}

impl Uv {
    fn new(env: &Environment) -> Self {
        Self {
            tools: env
                .directory("UV_TOOL_DIR")
                .or_else(|| env.data_home().map(|p| p.join("uv/tools")))
                .map(normalized_root),
            python: env
                .directory("UV_PYTHON_INSTALL_DIR")
                .or_else(|| env.data_home().map(|p| p.join("uv/python")))
                .map(normalized_root),
        }
    }

    fn python_evidence(&self, target: &Path) -> Option<Evidence> {
        let root = self.python.as_ref()?;
        let mut parts = target.strip_prefix(root).ok()?.components();
        let installation = root.join(parts.next()?);
        if parts.next()?.as_os_str() != "bin" || !one_component(parts.as_path()) {
            return None;
        }
        let name = parts.as_path().to_str()?;
        let version = name
            .strip_prefix("python")
            .or_else(|| name.strip_prefix("pypy"))?;
        if !version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b't'))
        {
            return None;
        }
        let lib = installation.join("lib");
        let marker = crate::fsutil::children(&lib)
            .map(|path| path.join("EXTERNALLY-MANAGED"))
            .find(|path| {
                read_text(path).is_ok_and(|text| {
                    text.lines().any(|line| {
                        line.starts_with("Error=This Python installation is managed by uv")
                    })
                })
            });
        match marker {
            Some(marker) => Some(Evidence::confirmed(
                "uv",
                "This interpreter belongs to an installation marked as managed by uv",
                marker,
            )),
            None => Some(Evidence::hint(
                "uv",
                "Interpreter is in the uv Python layout without a matching ownership marker",
                installation,
            )),
        }
    }
}

impl OwnerDetector for Uv {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        if let Some(evidence) = target.and_then(|path| self.python_evidence(path)) {
            return Some(evidence);
        }
        let target = target.unwrap_or(path);
        let root = self.tools.as_ref()?;
        let mut parts = target.strip_prefix(root).ok()?.components();
        let tool = parts.next()?;
        if parts.next()?.as_os_str() != "bin" || !one_component(parts.as_path()) {
            return None;
        }
        let receipt = root.join(tool).join("uv-receipt.toml");
        let recorded = read_text(&receipt)
            .ok()
            .and_then(|text| toml::from_str::<UvReceipt>(&text).ok());
        if let Some(entry) = recorded.as_ref().and_then(|receipt| {
            receipt.tool.entrypoints.iter().find(|entry| {
                target
                    .file_name()
                    .is_some_and(|name| name == entry.name.as_str())
                    && entry.install_path.is_absolute()
            })
        }) {
            return Some(Evidence::confirmed(
                "uv",
                format!(
                    "The tool receipt declares entry point {} installed at {}",
                    entry.name,
                    entry.install_path.display()
                ),
                receipt,
            ));
        }
        Some(Evidence::hint(
            "uv",
            "Target is inside a uv tool environment without a matching entry point in its receipt",
            receipt,
        ))
    }
}
