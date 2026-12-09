use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::linux_packages::system_utility;
use super::{Evidence, OwnerDetector, normalized_root};
use crate::environment::Environment;
use crate::fsutil::{METADATA_LIMIT, open_regular, read_text};

const SNAP_SOCKET: &str = "/run/snapd.socket";
const NIX_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";

type SnapAliases = HashMap<String, HashMap<String, SnapAlias>>;

#[derive(Default)]
pub(super) struct Snap {
    dispatcher: OnceCell<Option<PathBuf>>,
    apps: OnceCell<HashMap<String, SnapApp>>,
    aliases: OnceCell<SnapAliases>,
}

impl Snap {
    fn is_dispatch(&self, path: &Path, target: Option<&Path>) -> bool {
        snap_directory(path).is_some()
            && target.is_some_and(|file| {
                self.dispatcher
                    .get_or_init(|| Path::new("/usr/bin/snap").canonicalize().ok())
                    .as_deref()
                    == Some(file)
            })
    }

    fn installed_app(&self, name: &str, peer: &Path) -> Option<&SnapApp> {
        let apps = self.apps.get_or_init(|| {
            snap_request::<Vec<SnapApp>>("apps")
                .unwrap_or_default()
                .into_iter()
                .map(|app| (app.launcher(), app))
                .collect()
        });
        if peer == Path::new("/usr/bin/snap") {
            return apps.get(name);
        }
        if !super::one_component(peer) {
            return None;
        }
        let app = apps.get(peer.to_str()?)?;
        let aliases = self
            .aliases
            .get_or_init(|| snap_request("aliases").unwrap_or_default());
        let alias = aliases.get(&app.snap)?.get(name)?;
        (matches!(alias.status.as_str(), "auto" | "manual") && alias.command == app.launcher())
            .then_some(app)
    }
}

fn snap_directory(path: &Path) -> Option<&Path> {
    path.parent().filter(|parent| {
        ["/snap/bin", "/var/lib/snapd/snap/bin"]
            .iter()
            .any(|directory| parent == &Path::new(directory))
    })
}

#[derive(Deserialize)]
struct SnapApp {
    snap: String,
    name: String,
}

impl SnapApp {
    fn launcher(&self) -> String {
        let base = self
            .snap
            .split_once('_')
            .map_or(self.snap.as_str(), |p| p.0);
        if base == self.name {
            self.snap.clone()
        } else {
            format!("{}.{}", self.snap, self.name)
        }
    }
}

#[derive(Deserialize)]
struct SnapAlias {
    status: String,
    command: String,
}

fn trusted_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket() && meta.uid() == 0)
}

fn snap_request<T: DeserializeOwned>(endpoint: &str) -> Option<T> {
    #[derive(Deserialize)]
    struct Response<T> {
        result: T,
    }

    let socket = Path::new(SNAP_SOCKET);
    if !trusted_socket(socket) {
        return None;
    }
    let response = reqwest::blocking::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?
        .get(format!("http://localhost/v2/{endpoint}"))
        .send()
        .ok()?
        .error_for_status()
        .ok()?;
    let mut body = Vec::new();
    response
        .take(METADATA_LIMIT + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() as u64 > METADATA_LIMIT {
        return None;
    }
    serde_json::from_slice::<Response<T>>(&body)
        .ok()
        .map(|response| response.result)
}

impl OwnerDetector for Snap {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        if !self.is_dispatch(path, target) {
            return None;
        }
        let installed = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| self.installed_app(name, &fs::read_link(path).ok()?));
        Some(match installed {
            Some(app) => Evidence::confirmed(
                "snap",
                format!(
                    "Snapd lists {}.{} as the application behind this launcher",
                    app.snap, app.name
                ),
                PathBuf::from(SNAP_SOCKET),
            ),
            None => Evidence::hint(
                "snap",
                "Launcher targets the Snap dispatcher but its application or alias could not be verified",
                PathBuf::from(SNAP_SOCKET),
            ),
        })
    }
}

pub(super) struct Flatpak {
    roots: Vec<PathBuf>,
}

impl Flatpak {
    pub(super) fn new(env: &Environment) -> Self {
        let roots = env
            .directory("FLATPAK_SYSTEM_DIR")
            .unwrap_or_else(|| PathBuf::from("/var/lib/flatpak"));
        let roots = std::iter::once(roots)
            .chain(
                env.directory("FLATPAK_USER_DIR")
                    .or_else(|| env.data_home().map(|home| home.join("flatpak"))),
            )
            .map(normalized_root)
            .collect();
        Self { roots }
    }

    fn deployment<'a>(&self, target: &'a Path) -> Option<(&Path, &'a str, PathBuf)> {
        for root in &self.roots {
            if let Some((app, deployment)) = flatpak_target(root, target) {
                return Some((root, app, deployment));
            }
        }
        None
    }
}

fn flatpak_target<'a>(root: &Path, target: &'a Path) -> Option<(&'a str, PathBuf)> {
    let mut parts = target.strip_prefix(root.join("app")).ok()?.components();
    let [
        Component::Normal(id),
        Component::Normal(arch),
        Component::Normal(branch),
        Component::Normal(commit),
        Component::Normal(kind),
        Component::Normal(bin),
        Component::Normal(name),
    ] = std::array::from_fn(|_| parts.next().unwrap_or(Component::CurDir))
    else {
        return None;
    };
    let id = id.to_str()?;
    let commit_name = commit.to_str()?;
    let valid_commit = commit_name
        .split_once('-')
        .map_or(commit_name, |(commit, _)| commit);
    if parts.next().is_some()
        || bin != "bin"
        || !((kind == "export" && name == id) || kind == "files")
        || !id.contains('.')
        || valid_commit.len() != 64
        || !valid_commit.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some((
        id,
        root.join("app")
            .join(id)
            .join(arch)
            .join(branch)
            .join(commit),
    ))
}

fn flatpak_application(contents: &str) -> Option<&str> {
    let mut lines = contents.lines().map(str::trim);
    lines.find(|line| *line == "[Application]")?;
    lines
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "name").then(|| value.trim())
        })
}

impl OwnerDetector for Flatpak {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let export = self
            .roots
            .iter()
            .find(|root| path.parent() == Some(root.join("exports/bin").as_path()));
        let target = target.unwrap_or(path);
        if let Some((root, id, deploy)) = self.deployment(target) {
            let metadata = deploy.join("metadata");
            let branch = deploy.parent()?;
            let export_matches = export.is_none_or(|location| {
                location == root
                    && path.file_name().is_some_and(|name| name == id)
                    && root
                        .join("app")
                        .join(id)
                        .join("current")
                        .canonicalize()
                        .ok()
                        .as_deref()
                        == Some(branch)
            });
            let active = branch.join("active").canonicalize().ok();
            let valid_metadata = read_text(&metadata)
                .is_ok_and(|contents| flatpak_application(&contents) == Some(id));
            let receipt = open_regular(&deploy.join("deploy"))
                .ok()
                .and_then(|file| file.metadata().ok());
            return Some(
                if export_matches
                    && active.as_deref() == Some(deploy.as_path())
                    && valid_metadata
                    && receipt.is_some_and(|file| file.len() > 0)
                {
                    Evidence::confirmed(
                        "flatpak",
                        format!("An active Flatpak deployment matches {id}"),
                        metadata,
                    )
                } else {
                    Evidence::hint(
                        "flatpak",
                        "Path matches a Flatpak deployment but its installed application could not be verified",
                        metadata,
                    )
                },
            );
        }
        export.map(|root| {
            Evidence::hint(
                "flatpak",
                "Path is in Flatpak's export directory without a verified deployment",
                root.join("exports/bin"),
            )
        })
    }
}

#[derive(Default)]
pub(super) struct Nix {
    valid: RefCell<HashMap<PathBuf, bool>>,
}

fn nix_store_item(root: &Path, file: &Path) -> Option<PathBuf> {
    let mut components = file.strip_prefix(root).ok()?.components();
    let Component::Normal(item) = components.next()? else {
        return None;
    };
    components.next()?;
    let (hash, name) = item.to_str()?.split_once('-')?;
    (hash.len() == 32
        && !name.is_empty()
        && hash
            .bytes()
            .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&byte)))
    .then(|| root.join(item))
}

fn nix_valid(item: &Path) -> bool {
    if !trusted_socket(Path::new(NIX_SOCKET)) {
        return false;
    }
    let Some(utility) = [
        "/nix/var/nix/profiles/default/bin/nix-store",
        "/run/current-system/sw/bin/nix-store",
        "/usr/bin/nix-store",
    ]
    .iter()
    .map(Path::new)
    .find(|path| system_utility(path)) else {
        return false;
    };
    Command::new(utility)
        .env_clear()
        .env("LC_ALL", "C")
        .env("NIX_USER_CONF_FILES", "/dev/null")
        .args(["--store", "daemon", "--check-validity"])
        .arg(item)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

impl OwnerDetector for Nix {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let root = Path::new("/nix/store");
        let item = nix_store_item(root, target.unwrap_or(path))?;
        let valid = *self
            .valid
            .borrow_mut()
            .entry(item.clone())
            .or_insert_with(|| nix_valid(&item));
        Some(if valid {
            Evidence::confirmed(
                "nix",
                format!("The local Nix daemon recognizes store item {item:?}"),
                PathBuf::from(NIX_SOCKET),
            )
        } else {
            Evidence::hint(
                "nix",
                "Path has a Nix store item but the local daemon could not verify it",
                item,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snap_links_need_a_matching_app_or_enabled_alias() -> anyhow::Result<()> {
        let app: SnapApp = serde_json::from_str(r#"{"name":"run","snap":"tool"}"#)?;
        let aliases: SnapAliases = serde_json::from_str(
            r#"{"tool":{"alias":{"status":"manual","command":"tool.run"},"disabled":{"status":"disabled","command":"tool.run"},"wrong":{"status":"auto","command":"tool.other"}}}"#,
        )?;
        let snap = Snap {
            apps: OnceCell::from(HashMap::from([(app.launcher(), app)])),
            aliases: OnceCell::from(aliases),
            ..Snap::default()
        };
        assert!(
            snap.installed_app("tool.run", Path::new("/usr/bin/snap"))
                .is_some()
        );
        assert!(
            snap.installed_app("other", Path::new("/usr/bin/snap"))
                .is_none()
        );
        let peer = Path::new("tool.run");
        assert!(snap.installed_app("alias", peer).is_some());
        for name in ["disabled", "other", "wrong"] {
            assert!(snap.installed_app(name, peer).is_none());
        }
        let instance = SnapApp {
            snap: "tool_other".into(),
            name: "tool".into(),
        };
        assert_eq!(instance.launcher(), "tool_other");
        Ok(())
    }

    #[test]
    fn nix_store_layout_without_daemon_confirmation_is_an_ownership_hint() {
        let root = Path::new("/nix/store");
        let item = root.join("6ayp5vlwdnbzg8wv8b9jglndrf35bw2p-tool-1.0");
        let executable = item.join("bin/tool");
        let nix = Nix {
            valid: RefCell::new(HashMap::from([(item.clone(), false)])),
        };
        assert_eq!(
            nix.detect(Path::new("/home/test/bin/tool"), Some(&executable))
                .unwrap()
                .metadata,
            item
        );
        assert!(!nix.detect(&executable, None).unwrap().confirmed);
        assert!(nix.detect(&root.join("arbitrary/bin/tool"), None).is_none());
        nix.valid.borrow_mut().insert(item, true);
        assert!(nix.detect(&executable, None).unwrap().confirmed);
    }
}
