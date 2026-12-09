use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::environment::Environment;
use crate::fsutil::{children, path_serde};
use crate::owners::{Evidence, Owners};
use crate::registry::Store;
use crate::scan::{CommandKind, Discovery, inspect_named, nvm_roots, scan};

fn possible_manager(name: &str) -> Option<&'static str> {
    match name {
        "brew" => Some("homebrew"),
        "vp" => Some("vite-plus"),
        "uv" => Some("uv"),
        "bun" => Some("bun"),
        "rustup" => Some("rustup"),
        "nvm" => Some("nvm"),
        "mise" => Some("mise"),
        "asdf" => Some("asdf"),
        "pnpm" => Some("pnpm"),
        "npm" => Some("npm"),
        "pipx" => Some("pipx"),
        "pyenv" => Some("pyenv"),
        "cargo" => Some("cargo"),
        "conda" | "mamba" | "micromamba" => Some("conda"),
        "apk" if cfg!(target_os = "linux") => Some("apk"),
        "apt" | "apt-get" | "aptitude" | "dpkg" | "nala" if cfg!(target_os = "linux") => {
            Some("dpkg")
        }
        "dnf" | "dnf5" | "microdnf" | "rpm" | "yum" | "zypper" if cfg!(target_os = "linux") => {
            Some("rpm")
        }
        "pacman" if cfg!(target_os = "linux") => Some("pacman"),
        "opkg" if cfg!(target_os = "linux") => Some("opkg"),
        "prt-get" | "pkgadd" | "pkginfo" if cfg!(target_os = "linux") => Some("crux-pkgutils"),
        "emerge" if cfg!(target_os = "linux") => Some("portage"),
        "xbps-install" | "xbps-query" if cfg!(target_os = "linux") => Some("xbps"),
        "pkgtool" | "slackpkg" if cfg!(target_os = "linux") => Some("pkgtools"),
        "snap" if cfg!(target_os = "linux") => Some("snap"),
        "flatpak" if cfg!(target_os = "linux") => Some("flatpak"),
        "nix" | "nix-env" | "nix-store" if cfg!(target_os = "linux") => Some("nix"),
        "cpm" => Some("cpm"),
        _ => None,
    }
}

fn verified_manager(command: &Discovery) -> Option<&'static str> {
    let manager = possible_manager(&command.name)?;
    let target = command.resolved_path.as_ref()?;
    let name = command.name.as_str();
    if name == "cpm" {
        return (std::env::current_exe().ok().as_ref() == Some(target)).then_some(manager);
    }
    let launcher_matches = |item: &Evidence| {
        let Some(package) = item.package_name().filter(|_| item.confirmed) else {
            return false;
        };
        matches!(
            (name, item.owner, package),
            ("apk", "apk", "apk-tools" | "apk-tools3")
                | ("snap", "dpkg" | "rpm" | "pacman", "snapd")
                | ("apt" | "apt-get", "dpkg", "apt")
                | ("dnf" | "yum", "rpm", "dnf" | "dnf5")
                | ("pkgadd" | "pkginfo", "crux-pkgutils", "pkgutils")
                | ("prt-get", "crux-pkgutils", "prt-get")
                | ("opkg", "opkg", "opkg")
        ) || (!matches!(
            name,
            "apk" | "snap" | "pkgadd" | "pkginfo" | "prt-get" | "opkg"
        ) && package == name
            && matches!(item.owner, "homebrew" | "conda" | "dpkg" | "rpm" | "pacman")
            && target
                .file_name()
                .is_some_and(|file| file == name || name == "nvm" && file == "nvm.sh"))
    };
    command
        .evidence
        .iter()
        .any(launcher_matches)
        .then_some(manager)
}

#[derive(Serialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Node {
    Ecosystem {
        name: &'static str,
    },
    Command {
        name: String,
        #[serde(with = "path_serde")]
        path: PathBuf,
        command_kind: CommandKind,
    },
}

impl Node {
    pub fn label(&self) -> String {
        match self {
            Self::Ecosystem { name } => (*name).into(),
            Self::Command { name, path, .. } => {
                format!("{} {path:?}", crate::fsutil::safe_display(name))
            }
        }
    }
}

#[derive(Serialize)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub relationship: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

impl Graph {
    fn ecosystem(&mut self, index: &mut HashMap<&'static str, usize>, name: &'static str) -> usize {
        *index.entry(name).or_insert_with(|| {
            let id = self.nodes.len();
            self.nodes.push(Node::Ecosystem { name });
            id
        })
    }
}

pub fn graph(env: &Environment, store: &Store) -> Graph {
    let owners = Owners::new(env, &store.root, &store.registry);
    let mut commands = scan(env, &owners, false, None).commands;
    let paths: HashSet<_> = commands
        .iter()
        .map(|command| command.path.clone())
        .collect();
    for record in &store.registry.records {
        if !paths.contains(&record.path)
            && let Ok(Some(entry)) = inspect_named(env, record.path.clone(), &record.name, &owners)
            && !crate::scan::is_system(&entry)
        {
            commands.push(entry);
        }
    }

    let mut graph = Graph {
        nodes: Vec::new(),
        edges: Vec::new(),
    };
    let mut ecosystems = HashMap::new();
    for command in commands {
        let role = verified_manager(&command);
        if role.is_none() && command.evidence.is_empty() {
            continue;
        }
        let id = graph.nodes.len();
        graph.nodes.push(Node::Command {
            name: command.name,
            path: command.path,
            command_kind: command.kind,
        });
        if let Some(role) = role {
            let ecosystem = graph.ecosystem(&mut ecosystems, role);
            graph.edges.push(Edge {
                from: id,
                to: ecosystem,
                relationship: "provides",
                evidence: None,
            });
        }
        for evidence in command.evidence {
            let owner = graph.ecosystem(&mut ecosystems, evidence.owner);
            let relationship = if evidence.confirmed {
                "owns"
            } else {
                "possible_owner"
            };
            graph.edges.push(Edge {
                from: owner,
                to: id,
                relationship,
                evidence: Some(evidence),
            });
        }
    }
    graph
}

#[derive(Serialize)]
pub struct Impact {
    pub manager: &'static str,
    pub launcher_verified: bool,
    pub inventory_complete: bool,
    pub acknowledgement_required: bool,
    pub dependents: Vec<Dependent>,
}

#[derive(Serialize)]
pub struct Dependent {
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub evidence: &'static str,
}

pub fn impact(env: &Environment, store: &Store, name: &str, removing: &Path) -> Option<Impact> {
    let manager = possible_manager(name)?;
    let owners = Owners::new(env, &store.root, &store.registry);
    let launcher_verified = inspect_named(env, removing.to_owned(), name, &owners)
        .ok()
        .flatten()
        .is_some_and(|command| verified_manager(&command) == Some(manager));
    let complete = manager == "cpm";
    let mut paths = BTreeSet::new();
    let mut dependents = Vec::new();
    if complete {
        for record in &store.registry.records {
            if record.path != removing && record.managed().is_some() {
                dependents.push(Dependent {
                    path: record.path.clone(),
                    evidence: "cpm registry",
                });
            }
        }
    } else {
        for command in scan(env, &owners, false, None).commands {
            if command.path != removing
                && command.resolved_path.as_deref() != Some(removing)
                && command
                    .evidence
                    .iter()
                    .any(|item| item.owner == manager && item.confirmed)
                && paths.insert(command.path.clone())
            {
                dependents.push(Dependent {
                    path: command.path,
                    evidence: "Confirmed PATH ownership",
                });
            }
        }
        for root in inventory_roots(env, manager) {
            for path in children(&root) {
                if path
                    .file_name()
                    .is_some_and(|name| !name.to_string_lossy().starts_with('.'))
                    && path != removing
                    && paths.insert(path.clone())
                {
                    dependents.push(Dependent {
                        path,
                        evidence: "Entry in a manager installation directory",
                    });
                }
            }
        }
    }
    dependents.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    Some(Impact {
        manager,
        launcher_verified,
        inventory_complete: complete,
        acknowledgement_required: !complete || !dependents.is_empty(),
        dependents,
    })
}

fn inventory_roots(env: &Environment, manager: &str) -> Vec<PathBuf> {
    let under_home = |relative: &str| env.home().map(|path| path.join(relative));
    let under_data = |relative: &str| env.data_home().map(|path| path.join(relative));
    let override_dir = |name: &str, fallback: Option<PathBuf>| env.directory(name).or(fallback);
    let child = |root: Option<PathBuf>, relative: &str| root.map(|path| path.join(relative));
    let roots = match manager {
        "homebrew" => {
            let mut roots = Vec::new();
            roots.extend(env.directory("HOMEBREW_CELLAR"));
            roots.extend(env.directory("HOMEBREW_CASKROOM"));
            for prefix in env.directory("HOMEBREW_PREFIX").into_iter().chain(
                ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"]
                    .into_iter()
                    .map(PathBuf::from),
            ) {
                roots.extend([prefix.join("Cellar"), prefix.join("Caskroom")]);
            }
            return roots;
        }
        "uv" => [
            override_dir("UV_TOOL_DIR", under_data("uv/tools")),
            override_dir("UV_PYTHON_INSTALL_DIR", under_data("uv/python")),
        ],
        "bun" => [
            child(
                override_dir(
                    "BUN_INSTALL_GLOBAL_DIR",
                    child(
                        override_dir("BUN_INSTALL", under_home(".bun")),
                        "install/global",
                    ),
                ),
                "node_modules",
            ),
            None,
        ],
        "nvm" => {
            return nvm_roots(env)
                .flat_map(|root| [root.join("versions/node"), root.join("versions/io.js")])
                .collect();
        }
        "rustup" => [
            child(
                override_dir("RUSTUP_HOME", under_home(".rustup")),
                "toolchains",
            ),
            None,
        ],
        "mise" => [
            override_dir(
                "MISE_INSTALLS_DIR",
                child(
                    override_dir("MISE_DATA_DIR", under_data("mise")),
                    "installs",
                ),
            ),
            env.directory("MISE_INSTALL_STORE_DIR"),
        ],
        "asdf" => [
            child(
                override_dir("ASDF_DATA_DIR", under_home(".asdf")),
                "installs",
            ),
            None,
        ],
        "pnpm" => [
            child(override_dir("PNPM_HOME", under_data("pnpm")), "global"),
            under_home("Library/pnpm/global"),
        ],
        "pipx" => [
            child(override_dir("PIPX_HOME", under_data("pipx")), "venvs"),
            under_home(".local/pipx/venvs"),
        ],
        "pyenv" => [
            child(override_dir("PYENV_ROOT", under_home(".pyenv")), "versions"),
            None,
        ],
        "npm" => [
            child(
                env.directory("NPM_CONFIG_PREFIX")
                    .or_else(|| env.directory("npm_config_prefix")),
                "lib/node_modules",
            ),
            None,
        ],
        "cargo" => [
            child(
                override_dir(
                    "CARGO_INSTALL_ROOT",
                    override_dir("CARGO_HOME", under_home(".cargo")),
                ),
                "bin",
            ),
            None,
        ],
        "vite-plus" => [
            child(
                override_dir(
                    "VP_HOME",
                    override_dir("VP_DATA_DIR", under_data("vite-plus")),
                ),
                "js_runtime",
            ),
            None,
        ],
        _ => [None, None],
    };
    roots
        .into_iter()
        .flatten()
        .filter_map(|path| fs::canonicalize(path).ok())
        .collect()
}
