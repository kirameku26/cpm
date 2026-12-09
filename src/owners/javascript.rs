use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::{Evidence, OwnerDetector, normalized_root, same_file};
use crate::environment::Environment;
use crate::fsutil::{read_json, read_text};

fn clean_path(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::CurDir => {}
            _ => cleaned.push(part),
        }
    }
    cleaned
}

fn link_spelling(path: &Path) -> Option<PathBuf> {
    let link = fs::read_link(path).ok()?;
    Some(clean_path(&path.parent()?.join(link)))
}

pub(super) fn package_bin(
    modules: &Path,
    spelling: &Path,
    name: &str,
    target: &Path,
) -> Option<(PathBuf, String)> {
    let mut parts = spelling.strip_prefix(modules).ok()?.components();
    let first = parts.next()?.as_os_str();
    let mut package = modules.join(first);
    if first.to_str()?.starts_with('@') {
        package.push(parts.next()?.as_os_str());
    }
    let manifest = package.join("package.json");
    let value = read_json::<Value>(&manifest).ok()?;
    let package_name = value.get("name")?.as_str()?;
    let relative = match value.get("bin")? {
        Value::String(value) if package_name.rsplit('/').next() == Some(name) => value.as_str(),
        Value::Object(bins) => bins.get(name)?.as_str()?,
        _ => return None,
    };
    let relative = Path::new(relative);
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| part == Component::ParentDir)
    {
        return None;
    }
    same_file(&package.join(relative), target).then(|| (manifest, package_name.to_owned()))
}

pub(super) struct Npm {
    prefixes: BTreeSet<PathBuf>,
}

impl Npm {
    pub(super) fn new(env: &Environment) -> Self {
        let configured = env
            .directory("npm_config_prefix")
            .or_else(|| env.directory("NPM_CONFIG_PREFIX"));
        let npmrc = env
            .directory("NPM_CONFIG_USERCONFIG")
            .or_else(|| env.home().map(|p| p.join(".npmrc")))
            .and_then(|p| read_text(&p).ok())
            .and_then(|config| {
                config.lines().find_map(|line| {
                    let (key, value) = line.split_once('=')?;
                    let value = PathBuf::from(value.trim().trim_matches(['"', '\'']));
                    (key.trim() == "prefix" && value.is_absolute()).then_some(value)
                })
            });
        Self {
            prefixes: [configured, npmrc]
                .into_iter()
                .flatten()
                .map(normalized_root)
                .collect(),
        }
    }
}

impl OwnerDetector for Npm {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        let name = path.file_name()?.to_str()?;
        let bin = path.parent()?;
        let prefix = bin.parent()?;
        if bin.file_name()? != "bin" && !self.prefixes.contains(prefix) {
            return None;
        }
        let roots = [prefix.join("lib/node_modules"), prefix.join("node_modules")];
        let link = link_spelling(path);
        for root in roots {
            let canonical = normalized_root(root.clone());
            for modules in [&root, &canonical] {
                for spelling in [link.as_deref(), Some(target)].into_iter().flatten() {
                    if let Some((manifest, package)) = package_bin(modules, spelling, name, target)
                    {
                        return Some(Evidence::confirmed(
                            "npm",
                            format!(
                                "The global package {package} declares this bin and its target matches"
                            ),
                            manifest,
                        ));
                    }
                }
            }
            if target.starts_with(&canonical) || link.as_ref().is_some_and(|p| p.starts_with(&root))
            {
                return Some(Evidence::hint(
                    "npm",
                    "Target resembles a global npm executable without a matching package bin entry",
                    root,
                ));
            }
        }
        None
    }
}

pub(super) struct Bun {
    bin: Option<PathBuf>,
    modules: Option<PathBuf>,
}

impl Bun {
    pub(super) fn new(env: &Environment) -> Self {
        let root = env
            .directory("BUN_INSTALL")
            .or_else(|| env.home().map(|p| p.join(".bun")));
        Self {
            bin: env
                .directory("BUN_INSTALL_BIN")
                .or_else(|| root.as_ref().map(|p| p.join("bin")))
                .map(normalized_root),
            modules: env
                .directory("BUN_INSTALL_GLOBAL_DIR")
                .or_else(|| root.map(|p| p.join("install/global")))
                .map(|p| normalized_root(p.join("node_modules"))),
        }
    }
}

impl OwnerDetector for Bun {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let modules = self.modules.as_ref()?;
        let target = target?;
        let name = path.file_name()?.to_str()?;
        let link = link_spelling(path);
        for spelling in [link.as_deref(), Some(target)].into_iter().flatten() {
            if let Some((manifest, package)) = package_bin(modules, spelling, name, target) {
                return Some(Evidence::confirmed(
                    "bun",
                    format!("The global Bun package {package} declares this executable"),
                    manifest,
                ));
            }
        }
        if target.starts_with(modules)
            || (name != "bun" && path.parent() == self.bin.as_deref() && link.is_some())
        {
            return Some(Evidence::hint(
                "bun",
                "A Bun global link could not be matched to package metadata",
                modules.clone(),
            ));
        }
        None
    }
}

pub(super) struct Pnpm {
    bins: BTreeSet<PathBuf>,
    global: BTreeSet<PathBuf>,
}

impl Pnpm {
    pub(super) fn new(env: &Environment) -> Self {
        let homes: BTreeSet<_> = [
            env.directory("PNPM_HOME"),
            env.data_home().map(|p| p.join("pnpm")),
            env.home().map(|p| p.join("Library/pnpm")),
        ]
        .into_iter()
        .flatten()
        .collect();
        Self {
            bins: homes
                .iter()
                .flat_map(|p| [p.clone(), p.join("bin")])
                .chain(env.directory("NPM_CONFIG_GLOBAL_BIN_DIR"))
                .chain(env.directory("npm_config_global_bin_dir"))
                .map(normalized_root)
                .collect(),
            global: homes
                .iter()
                .map(|p| p.join("global"))
                .chain(env.directory("NPM_CONFIG_GLOBAL_DIR"))
                .chain(env.directory("npm_config_global_dir"))
                .map(normalized_root)
                .collect(),
        }
    }
}

impl OwnerDetector for Pnpm {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let bin = path.parent()?;
        let name = path.file_name()?.to_str()?;
        let known_bin = self.bins.contains(bin);
        let link = link_spelling(path);
        let script = known_bin.then(|| read_text(path).ok()).flatten();
        let marker = script
            .as_ref()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("# cmd-shim-target="))
            })
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        for spelling in [link.as_deref(), marker.as_deref(), target]
            .into_iter()
            .flatten()
        {
            if !self.global.iter().any(|root| spelling.starts_with(root)) {
                continue;
            }
            let Ok(resolved) = fs::canonicalize(spelling) else {
                continue;
            };
            if marker.as_deref() != Some(spelling) && target != Some(&resolved) {
                continue;
            }
            for modules in spelling
                .ancestors()
                .filter(|p| p.file_name().is_some_and(|n| n == "node_modules"))
            {
                if let Some((manifest, package)) = package_bin(modules, spelling, name, &resolved) {
                    return Some(Evidence::confirmed(
                        "pnpm",
                        format!(
                            "The global pnpm package {package} declares the linked or shimmed bin"
                        ),
                        manifest,
                    ));
                }
            }
        }
        (known_bin && (name != "pnpm" || marker.is_some())).then(|| {
            Evidence::hint(
                "pnpm",
                "Command is in a pnpm bin directory without a verified global package mapping",
                bin.to_owned(),
            )
        })
    }
}
