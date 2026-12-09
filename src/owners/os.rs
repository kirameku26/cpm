use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use super::{Evidence, OwnerDetector};
use crate::fsutil::{children, open_regular, read_text};

pub(super) struct OsDetector {
    files: OnceCell<HashMap<PathBuf, EvidenceSource>>,
    mac_receipts: OnceCell<MacInventory>,
}

struct MacInventory {
    requested: HashSet<PathBuf>,
    files: HashMap<PathBuf, EvidenceSource>,
}

struct EvidenceSource {
    manager: &'static str,
    package: String,
    metadata: PathBuf,
}

impl OsDetector {
    pub(super) fn new() -> Self {
        Self {
            files: OnceCell::new(),
            mac_receipts: OnceCell::new(),
        }
    }

    pub(super) fn prepare<'a>(&self, paths: impl Iterator<Item = &'a Path>) {
        if cfg!(target_os = "macos") && self.mac_receipts.get().is_none() {
            let paths: HashSet<_> = paths.filter(|p| macos_receipt_location(p)).collect();
            if !paths.is_empty() {
                self.mac_receipts.get_or_init(|| MacInventory {
                    files: macos_receipts(Path::new("/var/db/receipts"), &paths),
                    requested: paths.into_iter().map(Path::to_owned).collect(),
                });
            }
        }
    }

    fn macos(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        const SYSTEM: &[&str] = &[
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/libexec",
            "/System/Library",
            "/System/Cryptexes",
            "/System/Volumes/Preboot/Cryptexes",
            "/Library/Apple/usr/bin",
            "/private/var/run/com.apple.security.cryptexd",
        ];
        for file in [Some(path), target].into_iter().flatten() {
            if let Some(directory) = SYSTEM.iter().find(|directory| file.starts_with(directory)) {
                return Some(Evidence::system(
                    "macos",
                    "Executable is in a macOS system location",
                    PathBuf::from(directory),
                ));
            }
        }
        self.prepare(std::iter::once(path).chain(target));
        for file in [path].into_iter().chain(target.filter(|p| *p != path)) {
            if !macos_receipt_location(file) {
                continue;
            }
            if let Some(inventory) = self.mac_receipts.get()
                && inventory.requested.contains(file)
            {
                if let Some(source) = inventory.files.get(file) {
                    return Some(source.evidence());
                }
                // An individual check can also cover receipts outside the default database.
                if inventory.requested.len() > 16 {
                    continue;
                }
            }
            let utility = Path::new("/usr/sbin/pkgutil");
            if let Some(output) = query(utility, &["--file-info"], file)
                && let Some(package) = pkgutil_package(&output)
            {
                return Some(Evidence::confirmed(
                    "macos-receipt",
                    format!("A macOS installer receipt lists this file under {package}"),
                    utility.to_owned(),
                ));
            }
        }
        None
    }

    fn linux(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let files = self.files.get_or_init(|| {
            linux_packages(
                Path::new("/var/lib/dpkg/info"),
                Path::new("/var/lib/pacman/local"),
            )
        });
        for file in [path].into_iter().chain(target.filter(|p| *p != path)) {
            let alias = file
                .strip_prefix("/usr")
                .ok()
                .filter(|p| {
                    ["bin", "sbin", "lib", "lib64"]
                        .iter()
                        .any(|root| p.starts_with(root))
                })
                .map(|p| Path::new("/").join(p));
            if let Some(source) = files
                .get(file)
                .or_else(|| alias.as_ref().and_then(|p| files.get(p)))
            {
                return Some(source.evidence());
            }
            if ["/usr", "/bin", "/sbin", "/opt"]
                .iter()
                .any(|directory| file.starts_with(directory))
                && let Some(package) = query(
                    Path::new("/usr/bin/rpm"),
                    &["-qf", "--queryformat", "%{NAME}\n", "--"],
                    file,
                )
            {
                return Some(
                    Evidence::system(
                        "rpm",
                        format!("RPM reports ownership by {}", package.trim()),
                        PathBuf::from("/usr/bin/rpm"),
                    )
                    .for_package(package.trim()),
                );
            }
        }
        None
    }
}

impl EvidenceSource {
    fn evidence(&self) -> Evidence {
        if self.manager == "macos-receipt" {
            return Evidence::confirmed(
                self.manager,
                format!(
                    "A macOS installer receipt lists this file under {}",
                    self.package
                ),
                self.metadata.clone(),
            );
        }
        Evidence::system(
            self.manager,
            format!(
                "The OS package database lists this path under {}",
                self.package
            ),
            self.metadata.clone(),
        )
        .for_package(&self.package)
    }
}

fn macos_receipt_location(path: &Path) -> bool {
    ["/usr/local", "/opt", "/Library", "/Applications"]
        .iter()
        .any(|root| path.starts_with(root))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MacReceipt {
    install_prefix_path: String,
    package_identifier: String,
}

fn macos_receipts(directory: &Path, paths: &HashSet<&Path>) -> HashMap<PathBuf, EvidenceSource> {
    let mut registry = HashMap::new();
    let mut manifests: Vec<_> = children(directory)
        .filter(|path| path.extension() == Some(OsStr::new("bom")))
        .collect();
    manifests.sort_unstable();
    for manifest in manifests {
        let Ok(file) = open_regular(&manifest.with_extension("plist")) else {
            continue;
        };
        let Ok(receipt) = plist::from_reader::<_, MacReceipt>(BufReader::new(file)) else {
            continue;
        };
        let prefix = Path::new("/").join(receipt.install_prefix_path);
        if prefix != Path::new("/") && !paths.iter().any(|path| path.starts_with(&prefix)) {
            continue;
        }
        let Ok(mut reader) = Command::new("/usr/bin/lsbom")
            .env_clear()
            .env("LC_ALL", "C")
            .args(["-s", "-f", "-l"])
            .arg(&manifest)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
        else {
            continue;
        };
        let Some(stdout) = reader.stdout.take() else {
            continue;
        };
        let found = matching_bom_paths(BufReader::new(stdout), &prefix, paths);
        if !reader.wait().is_ok_and(|status| status.success()) {
            continue;
        }
        for file in found {
            registry.entry(file).or_insert_with(|| EvidenceSource {
                manager: "macos-receipt",
                package: receipt.package_identifier.clone(),
                metadata: manifest.clone(),
            });
        }
    }
    registry
}

fn matching_bom_paths(reader: impl BufRead, prefix: &Path, paths: &HashSet<&Path>) -> Vec<PathBuf> {
    reader
        .split(b'\n')
        .map_while(Result::ok)
        .filter_map(|line| {
            let relative = Path::new(OsStr::from_bytes(line.strip_prefix(b"./")?));
            if relative.is_absolute()
                || relative
                    .components()
                    .any(|part| part == Component::ParentDir)
            {
                return None;
            }
            let file = prefix.join(relative);
            paths.contains(file.as_path()).then_some(file)
        })
        .collect()
}

impl OwnerDetector for OsDetector {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        if cfg!(target_os = "macos") {
            self.macos(path, target)
        } else if cfg!(target_os = "linux") {
            self.linux(path, target)
        } else {
            None
        }
    }
}

fn query(utility: &Path, args: &[&str], file: &Path) -> Option<String> {
    if !utility.is_file() {
        return None;
    }
    let output = Command::new(utility)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .arg(file)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
        .filter(|text| !text.trim().is_empty())
}

fn pkgutil_package(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("pkgid:")
            .map(str::trim)
            .filter(|name| !name.is_empty())
    })
}

fn linux_packages(dpkg: &Path, pacman: &Path) -> HashMap<PathBuf, EvidenceSource> {
    let mut result = HashMap::new();
    for manifest in children(dpkg).filter(|p| p.extension() == Some(OsStr::new("list"))) {
        let Ok(contents) = read_text(&manifest) else {
            continue;
        };
        let Some(package) = manifest.file_stem() else {
            continue;
        };
        for file in contents
            .lines()
            .filter(|line| line.starts_with('/') && *line != "/.")
        {
            result
                .entry(PathBuf::from(file))
                .or_insert_with(|| EvidenceSource {
                    manager: "dpkg",
                    package: package.to_string_lossy().into_owned(),
                    metadata: manifest.clone(),
                });
        }
    }
    for directory in children(pacman) {
        let manifest = directory.join("files");
        let Ok(contents) = read_text(&manifest) else {
            continue;
        };
        let Some(package) = directory.file_name() else {
            continue;
        };
        let Some(files) = contents.split_once("%FILES%\n").map(|(_, files)| files) else {
            continue;
        };
        let desc = read_text(&directory.join("desc")).ok();
        let package = desc
            .as_deref()
            .and_then(|desc| desc.lines().skip_while(|line| *line != "%NAME%").nth(1))
            .filter(|name| !name.is_empty())
            .map_or_else(|| package.to_string_lossy(), std::borrow::Cow::Borrowed);
        for file in files
            .lines()
            .take_while(|line| !line.is_empty())
            .filter(|line| !line.ends_with('/'))
        {
            result
                .entry(Path::new("/").join(file))
                .or_insert_with(|| EvidenceSource {
                    manager: "pacman",
                    package: package.to_string(),
                    metadata: manifest.clone(),
                });
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pkgutil_records() {
        assert_eq!(
            pkgutil_package(
                "volume: /\npath: usr/local/bin/tool\n\npkgid: com.example.tool\npkg-version: 1\n"
            ),
            Some("com.example.tool")
        );
        assert_eq!(
            pkgutil_package("volume: /\npath: usr/local/bin/other\n"),
            None
        );
    }

    #[test]
    fn matches_receipt_file_paths_relative_to_the_install_prefix() {
        let wanted = Path::new("/opt/example/bin/tool");
        let paths = HashSet::from([wanted, Path::new("/opt/other/bin/tool")]);
        let listing = b"./bin/tool\n./bin/another\n./../other/bin/tool\n";
        assert_eq!(
            matching_bom_paths(&listing[..], Path::new("/opt/example"), &paths),
            [wanted]
        );
    }

    #[test]
    fn reads_package_databases() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let dpkg = dir.path().join("dpkg");
        let pacman = dir.path().join("pacman");
        std::fs::create_dir(&dpkg)?;
        std::fs::create_dir_all(pacman.join("bar-1"))?;
        std::fs::write(dpkg.join("foo.list"), "/.\n/usr/bin/foo\n")?;
        std::fs::write(
            pacman.join("bar-1/files"),
            "%FILES%\nusr/bin/\nusr/bin/bar\n\n%BACKUP%\n",
        )?;
        let owners = linux_packages(&dpkg, &pacman);
        assert_eq!(owners[Path::new("/usr/bin/foo")].manager, "dpkg");
        assert_eq!(owners[Path::new("/usr/bin/bar")].package, "bar-1");
        assert!(!owners.contains_key(Path::new("/usr/bin")));
        std::fs::write(pacman.join("bar-1/desc"), "%NAME%\nbar\n\n%VERSION%\n1\n")?;
        let owners = linux_packages(&dpkg, &pacman);
        assert_eq!(owners[Path::new("/usr/bin/bar")].package, "bar");
        Ok(())
    }
}
