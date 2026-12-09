use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use super::{Evidence, OwnerDetector, normalized_root, one_component, same_file};
use crate::environment::Environment;
use crate::fsutil::{children, read_json, read_text};
use crate::scan::executable;

pub(super) struct Pipx {
    venvs: BTreeSet<PathBuf>,
}

impl Pipx {
    pub(super) fn new(env: &Environment) -> Self {
        let roots = [
            env.directory("PIPX_HOME"),
            env.directory("PIPX_GLOBAL_HOME"),
            env.data_home().map(|p| p.join("pipx")),
            env.home().map(|p| p.join(".local/pipx")),
            Some(PathBuf::from("/opt/pipx")),
        ];
        Self {
            venvs: roots
                .into_iter()
                .flatten()
                .map(|p| normalized_root(p.join("venvs")))
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct PipxReceipt {
    main_package: PipxPackage,
    #[serde(default)]
    injected_packages: std::collections::HashMap<String, PipxPackage>,
}

#[derive(Deserialize)]
struct PipxPackage {
    #[serde(default)]
    app_paths: Vec<Value>,
    #[serde(default)]
    app_paths_of_dependencies: std::collections::HashMap<String, Vec<Value>>,
}

impl PipxPackage {
    fn app_paths(&self) -> impl Iterator<Item = &Value> {
        self.app_paths
            .iter()
            .chain(self.app_paths_of_dependencies.values().flatten())
    }
}

impl OwnerDetector for Pipx {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target.unwrap_or(path);
        let root = self.venvs.iter().find(|root| target.starts_with(root))?;
        let mut parts = target.strip_prefix(root).ok()?.components();
        let tool = parts.next()?;
        if parts.next()?.as_os_str() != "bin" || !one_component(parts.as_path()) {
            return None;
        }
        let metadata = root.join(tool).join("pipx_metadata.json");
        if let Ok(receipt) = read_json::<PipxReceipt>(&metadata) {
            let apps =
                std::iter::once(&receipt.main_package).chain(receipt.injected_packages.values());
            if apps.flat_map(PipxPackage::app_paths).any(|value| {
                value
                    .as_str()
                    .or_else(|| value.get("__Path__")?.as_str())
                    .is_some_and(|app| {
                        let app = Path::new(app);
                        app.is_absolute() && same_file(app, target)
                    })
            }) {
                return Some(Evidence::confirmed(
                    "pipx",
                    "The virtual environment receipt lists the executable as an application",
                    metadata,
                ));
            }
        }
        Some(Evidence::hint(
            "pipx",
            "Target is inside a pipx virtual environment without a matching application in its receipt",
            metadata,
        ))
    }
}

pub(super) struct Pyenv {
    root: Option<PathBuf>,
    launchers: BTreeSet<PathBuf>,
    versions: Vec<PathBuf>,
}

impl Pyenv {
    pub(super) fn new(env: &Environment) -> Self {
        let root = env
            .directory("PYENV_ROOT")
            .or_else(|| env.home().map(|p| p.join(".pyenv")))
            .map(normalized_root);
        let launchers = env
            .search_path()
            .chain(root.iter().map(|path| path.join("bin")))
            .map(|path| path.join("pyenv"))
            .filter(|path| fs::metadata(path).is_ok_and(|metadata| executable(&metadata)))
            .filter_map(|path| fs::canonicalize(path).ok())
            .collect();
        let versions = root
            .iter()
            .flat_map(|path| children(&path.join("versions")))
            .collect();
        Self {
            root,
            launchers,
            versions,
        }
    }
}

impl OwnerDetector for Pyenv {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        let root = self.root.as_ref()?;
        if let Some(evidence) = pyenv_cpython(root, target).or_else(|| pyenv_plugin(root, target)) {
            return Some(evidence);
        }
        let shims = root.join("shims");
        if target.parent() != Some(&shims) {
            return None;
        }
        let text = read_text(target).ok()?;
        let launcher = text.lines().find_map(|line| {
            let command = line
                .trim()
                .strip_prefix("exec \"")?
                .strip_suffix("\" exec \"$program\" \"$@\"")?;
            let command = Path::new(command);
            (command.is_absolute() && command.file_name().is_some_and(|name| name == "pyenv"))
                .then_some(command)
        })?;
        let name = target.file_name()?;
        if fs::canonicalize(launcher).is_ok_and(|path| self.launchers.contains(&path))
            && self.versions.iter().any(|version| {
                fs::metadata(version.join("bin").join(name))
                    .is_ok_and(|metadata| executable(&metadata))
            })
        {
            return Some(Evidence::confirmed(
                "pyenv",
                "The generated shim dispatches to pyenv and a matching installed command exists",
                target.to_owned(),
            ));
        }
        Some(Evidence::hint(
            "pyenv",
            "The shim dispatches to pyenv but its launcher or installed command could not be verified",
            target.to_owned(),
        ))
    }
}

fn pyenv_cpython(root: &Path, target: &Path) -> Option<Evidence> {
    let mut relative = target
        .strip_prefix(root.join("versions"))
        .ok()?
        .components();
    let version = relative.next()?.as_os_str().to_str()?;
    if relative.next()?.as_os_str() != "bin" || !one_component(relative.as_path()) {
        return None;
    }
    let mut components = version.splitn(3, '.');
    let major = components.next()?;
    let minor = format!("{major}.{}", components.next()?);
    let name = relative.as_path().to_str()?;
    let suffix = if let Some(python) = name.strip_prefix("python") {
        python.strip_suffix("-config").unwrap_or(python)
    } else {
        name.strip_prefix("idle")
            .or_else(|| name.strip_prefix("pydoc"))?
    };
    if !suffix.is_empty() && suffix != major && suffix.strip_suffix('t').unwrap_or(suffix) != minor
    {
        return None;
    }

    let include = root.join("versions").join(version).join("include");
    let header = children(&include)
        .map(|path| path.join("patchlevel.h"))
        .find(|path| {
            read_text(path).is_ok_and(|text| {
                text.lines().any(|line| {
                    let mut words = line.split_whitespace();
                    words.next() == Some("#define")
                        && words.next() == Some("PY_VERSION")
                        && words
                            .next()
                            .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
                            == Some(version)
                })
            })
        })?;
    Some(Evidence::confirmed(
        "pyenv",
        "The CPython command matches the installed version recorded in its header",
        header,
    ))
}

fn pyenv_plugin(root: &Path, target: &Path) -> Option<Evidence> {
    let plugins = root.join("plugins");
    let mut parts = target.strip_prefix(plugins).ok()?.components();
    let plugin = parts.next()?.as_os_str().to_string_lossy();
    if parts.next()?.as_os_str() != "bin" || !one_component(parts.as_path()) {
        return None;
    }
    let subcommand = parts.as_path().to_str()?.strip_prefix("pyenv-")?;
    let script = read_text(target).ok()?;
    if script.starts_with("#!")
        && script.lines().any(|line| {
            line.strip_prefix("# Usage: pyenv ")
                .and_then(|usage| usage.split_whitespace().next())
                == Some(subcommand)
        })
    {
        return Some(Evidence::hint(
            "pyenv",
            format!(
                "The executable declares a subcommand in the {plugin} pyenv plugin without a file-level ownership record"
            ),
            target.to_owned(),
        ));
    }
    None
}

pub(super) struct Mise {
    installs: BTreeSet<PathBuf>,
    shims: BTreeSet<PathBuf>,
    commands: BTreeSet<PathBuf>,
}

impl Mise {
    pub(super) fn new(env: &Environment) -> Self {
        let data = env
            .directory("MISE_DATA_DIR")
            .or_else(|| env.data_home().map(|p| p.join("mise")));
        Self {
            installs: [
                env.directory("MISE_INSTALLS_DIR"),
                env.directory("MISE_INSTALL_STORE_DIR"),
                data.as_ref().map(|p| p.join("installs")),
                Some(PathBuf::from("/usr/share/mise/installs")),
            ]
            .into_iter()
            .flatten()
            .map(normalized_root)
            .collect(),
            shims: [
                env.directory("MISE_SHIMS_DIR"),
                data.map(|p| p.join("shims")),
                Some(PathBuf::from("/usr/share/mise/shims")),
            ]
            .into_iter()
            .flatten()
            .map(normalized_root)
            .collect(),
            commands: env
                .search_path()
                .filter_map(|p| fs::canonicalize(p.join("mise")).ok())
                .collect(),
        }
    }
}

impl OwnerDetector for Mise {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let parent = path.parent()?;
        let name = path.file_name()?;
        if name != "mise" && self.shims.contains(parent) {
            if let Some(command) = target.filter(|p| self.commands.contains(*p) && *p != path) {
                return Some(Evidence::confirmed(
                    "mise",
                    "The mise shim resolves to a mise command on PATH",
                    command.to_owned(),
                ));
            }
            return Some(Evidence::hint(
                "mise",
                "The entry is in a mise shim directory but does not resolve to a known mise executable",
                parent.to_owned(),
            ));
        }
        let target = target?;
        let root = self.installs.iter().find(|p| target.starts_with(p))?;
        Some(Evidence::hint(
            "mise",
            "Target is in a mise installation layout without a verified file-level receipt",
            root.clone(),
        ))
    }
}

pub(super) struct Asdf {
    roots: BTreeSet<PathBuf>,
}

impl Asdf {
    pub(super) fn new(env: &Environment) -> Self {
        Self {
            roots: [
                env.directory("ASDF_DATA_DIR"),
                env.home().map(|p| p.join(".asdf")),
            ]
            .into_iter()
            .flatten()
            .map(normalized_root)
            .collect(),
        }
    }
}

fn asdf_shim_entries(shim: &str) -> impl Iterator<Item = (&str, &str)> {
    shim.lines().filter_map(|line| {
        let mut words = line.strip_prefix("# asdf-plugin: ")?.split_whitespace();
        let (plugin, version) = (words.next()?, words.next()?);
        (words.next().is_none()
            && one_component(Path::new(plugin))
            && one_component(Path::new(version)))
        .then_some((plugin, version))
    })
}

impl OwnerDetector for Asdf {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let name = path.file_name()?;
        for root in &self.roots {
            let installs = root.join("installs");
            let shim = root.join("shims").join(name);
            let resolved = target.unwrap_or(path);
            let is_shim = path == shim;
            if !is_shim && !resolved.starts_with(&installs) {
                continue;
            }
            if let Ok(text) = read_text(&shim) {
                for (plugin, version) in asdf_shim_entries(&text) {
                    let installed = installs.join(plugin).join(version).join("bin").join(name);
                    if fs::metadata(&installed).is_ok_and(|metadata| executable(&metadata))
                        && (is_shim || same_file(&installed, resolved))
                    {
                        return Some(Evidence::confirmed(
                            "asdf",
                            format!(
                                "The shim records {plugin} {version} and the installed executable exists"
                            ),
                            shim,
                        ));
                    }
                }
            }
            return Some(Evidence::hint(
                "asdf",
                "An asdf installation or shim could not be verified against installed tools",
                shim,
            ));
        }
        None
    }
}

pub(super) struct Nvm {
    versions: BTreeSet<PathBuf>,
}

impl Nvm {
    pub(super) fn new(env: &Environment) -> Self {
        Self {
            versions: crate::scan::nvm_roots(env)
                .map(|p| normalized_root(p.join("versions/node")))
                .collect(),
        }
    }
}

impl OwnerDetector for Nvm {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target.unwrap_or(path);
        let root = self.versions.iter().find(|root| target.starts_with(root))?;
        let mut parts = target.strip_prefix(root).ok()?.components();
        let version = parts.next()?;
        let runtime = root.join(version);
        let relative = parts.as_path();
        let is_node = relative == Path::new("bin/node");
        let npm = runtime.join("lib/node_modules");
        let npm_manifest = relative
            .starts_with("lib/node_modules/npm")
            .then(|| {
                ["npm", "npx"].into_iter().find_map(|name| {
                    super::javascript::package_bin(&npm, target, name, target)
                        .filter(|(_, package)| package == "npm")
                        .map(|(manifest, _)| manifest)
                })
            })
            .flatten();
        if !is_node && npm_manifest.is_none() {
            return None;
        }
        let header = runtime.join("include/node/node_version.h");
        if read_text(&header)
            .ok()
            .and_then(|text| node_version(&text))
            .is_some_and(|declared| version.as_os_str() == declared.as_str())
        {
            if let Some(manifest) = npm_manifest {
                return Some(Evidence::confirmed(
                    "nvm",
                    "The npm launcher is bundled with a verified nvm Node installation",
                    manifest,
                ));
            }
            return Some(Evidence::confirmed(
                "nvm",
                "The nvm Node installation directory agrees with its installed version header",
                header,
            ));
        }
        Some(Evidence::hint(
            "nvm",
            "A Node runtime in the nvm layout did not match an installed version header",
            header,
        ))
    }
}

fn node_version(header: &str) -> Option<String> {
    let number = |key| {
        header.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "#define" && words.next()? == key)
                .then(|| words.next()?.parse::<u64>().ok())
                .flatten()
        })
    };
    Some(format!(
        "v{}.{}.{}",
        number("NODE_MAJOR_VERSION")?,
        number("NODE_MINOR_VERSION")?,
        number("NODE_PATCH_VERSION")?
    ))
}

pub(super) struct Rustup {
    home: Option<PathBuf>,
    proxy_dir: Option<PathBuf>,
}

impl Rustup {
    pub(super) fn new(env: &Environment, cargo_home: Option<PathBuf>) -> Self {
        Self {
            home: env
                .directory("RUSTUP_HOME")
                .or_else(|| env.home().map(|p| p.join(".rustup")))
                .map(normalized_root),
            proxy_dir: cargo_home.map(|p| normalized_root(p.join("bin"))),
        }
    }
}

impl OwnerDetector for Rustup {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let home = self.home.as_ref()?;
        let target = target.unwrap_or(path);
        let toolchains = home.join("toolchains");
        if let Ok(tail) = target.strip_prefix(&toolchains) {
            let mut parts = tail.components();
            let toolchain = parts.next()?;
            let installed = toolchains.join(toolchain).join("lib/rustlib");
            let relative = parts.as_path().to_str()?;
            for manifest in children(&installed).filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("manifest-"))
            }) {
                if read_text(&manifest).is_ok_and(|text| {
                    text.lines()
                        .any(|line| line.strip_prefix("file:") == Some(relative))
                }) {
                    return Some(Evidence::confirmed(
                        "rustup",
                        "An installed rustup component manifest lists this file",
                        manifest,
                    ));
                }
            }
            return Some(Evidence::hint(
                "rustup",
                "Target is in a rustup toolchain without a matching component manifest entry",
                installed,
            ));
        }

        let proxies = self.proxy_dir.as_ref()?;
        if path.parent() != Some(proxies) {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        if !matches!(
            name,
            "rustc"
                | "rustdoc"
                | "cargo"
                | "rustfmt"
                | "cargo-fmt"
                | "cargo-clippy"
                | "clippy-driver"
                | "rls"
                | "rust-analyzer"
                | "rust-gdb"
                | "rust-gdbgui"
                | "rust-lldb"
                | "cargo-miri"
                | "miri"
        ) {
            return None;
        }
        let settings = home.join("settings.toml");
        let launcher = fs::metadata(proxies.join("rustup")).ok();
        let proxy = fs::metadata(path).ok();
        let same_inode = launcher
            .zip(proxy)
            .is_some_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino());
        let configured = read_text(&settings)
            .ok()
            .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
            .is_some_and(|value| value.get("version").is_some());
        if same_inode && configured {
            return Some(Evidence::confirmed(
                "rustup",
                "This proxy resolves to the rustup launcher beside it, with rustup settings present",
                settings,
            ));
        }
        Some(Evidence::hint(
            "rustup",
            "Command resembles a rustup launcher or proxy without independent ownership evidence",
            settings,
        ))
    }
}
