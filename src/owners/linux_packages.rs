use std::cell::OnceCell;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;

use super::{Evidence, OwnerDetector};
use crate::fsutil::{children, open_regular, read_text};

pub(super) fn detectors<'a>() -> impl Iterator<Item = Box<dyn OwnerDetector + 'a>> {
    [
        ("apk", "/lib/apk/db/installed", apk as Loader),
        ("opkg", "/usr/lib/opkg", opkg),
        ("portage", "/var/db/pkg", portage),
        ("crux-pkgutils", "/var/lib/pkg/db", crux),
        ("xbps", "/var/db/xbps", xbps),
        ("pkgtools", "/var/lib/pkgtools/packages", slackware),
    ]
    .into_iter()
    .map(|(manager, location, load)| {
        Box::new(InstalledFiles {
            manager,
            location: PathBuf::from(location),
            load,
            files: OnceCell::new(),
        }) as Box<dyn OwnerDetector + 'a>
    })
}

struct Receipt {
    package: String,
    path: PathBuf,
}

type Files = HashMap<PathBuf, Rc<Receipt>>;
type Loader = fn(&Path) -> Files;

struct InstalledFiles {
    manager: &'static str,
    location: PathBuf,
    load: Loader,
    files: OnceCell<Files>,
}

impl OwnerDetector for InstalledFiles {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let files = self.files.get_or_init(|| (self.load)(&self.location));
        let receipt = std::iter::once(path)
            .chain(target)
            .find_map(|file| files.get(file).or_else(|| merged_usr_receipt(files, file)))?;
        Some(
            Evidence::system(
                self.manager,
                format!(
                    "The OS package database lists this path under {}",
                    receipt.package
                ),
                receipt.path.clone(),
            )
            .for_package(&receipt.package),
        )
    }
}

fn merged_usr_receipt<'a>(files: &'a Files, path: &Path) -> Option<&'a Rc<Receipt>> {
    let relative = path.strip_prefix("/usr").ok()?;
    let Component::Normal(directory) = relative.components().next()? else {
        return None;
    };
    if !["bin", "sbin", "lib", "lib32", "lib64"]
        .iter()
        .any(|name| directory == *name)
    {
        return None;
    }
    let alias = Path::new("/").join(relative);
    let receipt = files.get(&alias)?;
    (alias.parent()?.canonicalize().ok().as_deref() == path.parent()).then_some(receipt)
}

fn record(files: &mut Files, path: PathBuf, receipt: &Rc<Receipt>) {
    if path.is_absolute()
        && path.file_name().is_some()
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path.components().any(|part| part == Component::ParentDir)
    {
        files.entry(path).or_insert_with(|| Rc::clone(receipt));
    }
}

fn apk(database: &Path) -> Files {
    let Ok(file) = open_regular(database) else {
        return Files::new();
    };
    apk_records(BufReader::new(file), database)
}

fn apk_records(reader: impl BufRead, database: &Path) -> Files {
    let mut files = Files::new();
    let mut package = None;
    let mut directory = None;
    for line in reader.split(b'\n').map_while(Result::ok) {
        let Ok(line) = std::str::from_utf8(&line) else {
            continue;
        };
        if line.is_empty() {
            package = None;
            directory = None;
        } else if let Some(name) = line.strip_prefix("P:") {
            package = (!name.is_empty()).then(|| {
                Rc::new(Receipt {
                    package: name.to_owned(),
                    path: database.to_owned(),
                })
            });
            directory = None;
        } else if let Some(name) = line.strip_prefix("F:") {
            let name = Path::new(name);
            directory = (!name.is_absolute()).then(|| Path::new("/").join(name));
        } else if let Some(name) = line.strip_prefix("R:")
            && super::one_component(Path::new(name))
            && let (Some(package), Some(directory)) = (&package, &directory)
        {
            record(&mut files, directory.join(name), package);
        }
    }
    files
}

fn opkg(database: &Path) -> Files {
    let Ok(status) = read_text(&database.join("status")) else {
        return Files::new();
    };
    let mut files = Files::new();
    for stanza in status.split("\n\n") {
        let Some(name) = stanza
            .lines()
            .find_map(|line| line.strip_prefix("Package: "))
        else {
            continue;
        };
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+.-_".contains(&byte))
            || !super::one_component(Path::new(name))
            || !stanza.lines().any(|line| {
                line.strip_prefix("Status: ")
                    .and_then(|s| s.split_ascii_whitespace().last())
                    == Some("installed")
            })
        {
            continue;
        }
        let manifest = database.join("info").join(format!("{name}.list"));
        let Ok(contents) = read_text(&manifest) else {
            continue;
        };
        let receipt = Rc::new(Receipt {
            package: name.to_owned(),
            path: manifest,
        });
        for path in contents.lines().filter(|line| !line.ends_with('/')) {
            record(&mut files, PathBuf::from(path), &receipt);
        }
    }
    files
}

fn crux(database: &Path) -> Files {
    let Ok(contents) = read_text(database) else {
        return Files::new();
    };
    let mut files = Files::new();
    for stanza in contents.split("\n\n") {
        let mut lines = stanza.lines();
        let (Some(name), Some(version)) = (lines.next(), lines.next()) else {
            continue;
        };
        if !super::one_component(Path::new(name)) || version.is_empty() {
            continue;
        }
        let receipt = Rc::new(Receipt {
            package: name.to_owned(),
            path: database.to_owned(),
        });
        for file in lines.filter(|line| !line.ends_with('/')) {
            let file = Path::new(file);
            if file.is_relative() {
                record(&mut files, Path::new("/").join(file), &receipt);
            }
        }
    }
    files
}

fn portage(database: &Path) -> Files {
    let mut files = Files::new();
    for category in children(database) {
        for package in children(&category) {
            let (Some(category), Some(name)) = (category.file_name(), package.file_name()) else {
                continue;
            };
            let manifest = package.join("CONTENTS");
            let Ok(contents) = read_text(&manifest) else {
                continue;
            };
            let receipt = Rc::new(Receipt {
                package: format!("{}/{}", category.to_string_lossy(), name.to_string_lossy()),
                path: manifest,
            });
            for path in contents.lines().filter_map(portage_path) {
                record(&mut files, PathBuf::from(path), &receipt);
            }
        }
    }
    files
}

fn portage_path(line: &str) -> Option<&str> {
    let (entry, mtime) = line.rsplit_once(' ')?;
    mtime.parse::<u64>().ok()?;
    if let Some(entry) = entry.strip_prefix("obj ") {
        let (path, hash) = entry.rsplit_once(' ')?;
        return (hash.len() == 32 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then_some(path);
    }
    let (path, _) = entry.strip_prefix("sym ")?.rsplit_once(" -> ")?;
    Some(path)
}

fn slackware(default_directory: &Path) -> Files {
    let directory = if default_directory.is_dir() {
        default_directory
    } else {
        Path::new("/var/log/packages")
    };
    let mut files = Files::new();
    for manifest in children(directory) {
        let Ok(contents) = read_text(&manifest) else {
            continue;
        };
        let Some(name) = manifest.file_name() else {
            continue;
        };
        let mut lines = contents.lines();
        if !lines.any(|line| line == "FILE LIST:") {
            continue;
        }
        let receipt = Rc::new(Receipt {
            package: name.to_string_lossy().into_owned(),
            path: manifest,
        });
        for file in lines.filter(|line| !line.ends_with('/') && !line.starts_with("install/")) {
            let path = Path::new(file.strip_prefix("./").unwrap_or(file));
            if !path.is_absolute() {
                record(&mut files, Path::new("/").join(path), &receipt);
            }
        }
    }
    files
}

pub(super) fn system_utility(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|file| {
        file.is_file() && file.uid() == 0 && file.mode() & 0o022 == 0 && file.mode() & 0o111 != 0
    })
}

fn xbps(database: &Path) -> Files {
    let utility = Path::new("/usr/bin/xbps-query");
    if !database.is_dir() || !system_utility(utility) {
        return Files::new();
    }
    let Ok(mut child) = Command::new(utility)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-o", "*"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return Files::new();
    };
    let stdout = child.stdout.take().expect("XBPS output is piped");
    let files = xbps_records(BufReader::new(stdout), database);
    if child.wait().is_ok_and(|status| status.success()) {
        files
    } else {
        Files::new()
    }
}

fn xbps_records(reader: impl BufRead, database: &Path) -> Files {
    let mut files = Files::new();
    let mut packages = HashMap::new();
    for line in reader.lines().map_while(Result::ok) {
        let Some((package, reported)) = line.split_once(": ") else {
            continue;
        };
        let path = reported
            .strip_suffix(" (regular file)")
            .or_else(|| reported.strip_suffix(" (configuration file)"))
            .or_else(|| {
                reported
                    .strip_suffix(" (link)")?
                    .split_once(" -> ")
                    .map(|pair| pair.0)
            });
        let Some(path) = path.filter(|_| !package.is_empty()) else {
            continue;
        };
        let receipt = packages.entry(package.to_owned()).or_insert_with(|| {
            Rc::new(Receipt {
                package: package.to_owned(),
                path: database.to_owned(),
            })
        });
        record(&mut files, PathBuf::from(path), receipt);
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apk_uses_the_package_and_directory_of_each_file() {
        let database = Path::new("/lib/apk/db/installed");
        let contents = b"P:busybox\nF:bin\nR:busybox\nR:../not-owned\nF:usr/bin\nR:which\n\nP:curl\nR:unscoped\nF:usr/bin\nR:curl\nF:/tmp\nR:unexpected\n";
        let files = apk_records(&contents[..], database);
        assert_eq!(files[Path::new("/bin/busybox")].package, "busybox");
        assert_eq!(files[Path::new("/usr/bin/which")].package, "busybox");
        assert_eq!(files[Path::new("/usr/bin/curl")].path, database);
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn portage_and_pkgtools_inventory_requires_installed_file_entries() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let portage_database = root.path().join("portage");
        let portage_manifest = portage_database.join("net-misc/wget-1.2/CONTENTS");
        fs::create_dir_all(portage_manifest.parent().unwrap())?;
        fs::write(
            &portage_manifest,
            "dir /usr/bin\nobj /usr/bin/my tool 0123456789abcdef0123456789abcdef 42\nsym /usr/bin/alias -> my tool 43\nobj /usr/bin/unowned invalid 42\n",
        )?;
        let files = portage(&portage_database);
        assert_eq!(
            files[Path::new("/usr/bin/my tool")].package,
            "net-misc/wget-1.2"
        );
        assert_eq!(files[Path::new("/usr/bin/alias")].path, portage_manifest);
        assert_eq!(files.len(), 2);

        let slackware_database = root.path().join("packages");
        fs::create_dir(&slackware_database)?;
        let slackware_manifest = slackware_database.join("wget-1.2-x86_64-1");
        fs::write(
            &slackware_manifest,
            "PACKAGE DESCRIPTION:\nusr/bin/impostor\nFILE LIST:\n./\nusr/bin/\n./usr/bin/wget\ninstall/doinst.sh\n",
        )?;
        let files = slackware(&slackware_database);
        assert_eq!(files[Path::new("/usr/bin/wget")].path, slackware_manifest);
        assert_eq!(files.len(), 1);
        Ok(())
    }

    #[test]
    fn xbps_uses_file_paths_and_leaves_out_link_targets() {
        let database = Path::new("/var/db/xbps");
        let listing = b"utility-1.0_1: /usr/bin/utility (regular file)\nutility-1.0_1: /usr/bin/alias -> /usr/bin/local (link)\nbroken: /usr/bin/not-owned\n";
        let files = xbps_records(&listing[..], database);
        assert_eq!(files[Path::new("/usr/bin/alias")].package, "utility-1.0_1");
        assert_eq!(files[Path::new("/usr/bin/utility")].path, database);
        assert_eq!(files.len(), 2);
    }

    #[test]
    fn opkg_and_crux_use_distinct_installed_file_records() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let opkg_db = root.path().join("opkg");
        fs::create_dir_all(opkg_db.join("info"))?;
        fs::write(
            opkg_db.join("status"),
            "Status: install user installed\nPackage: tools\n\nPackage: removed\nStatus: deinstall ok not-installed\n",
        )?;
        fs::write(
            opkg_db.join("info/tools.list"),
            "/usr/bin/tool\n/usr/../outside\n",
        )?;
        fs::write(opkg_db.join("info/removed.list"), "/usr/bin/removed\n")?;
        let files = opkg(&opkg_db);
        assert_eq!(files[Path::new("/usr/bin/tool")].package, "tools");
        assert_eq!(files.len(), 1);

        let crux_db = root.path().join("db");
        fs::write(
            &crux_db,
            "pkgutils\n1.0-1\nusr/bin/\nusr/bin/pkginfo\n\nprt-get\n2.0-1\nusr/bin/prt-get\n",
        )?;
        let files = crux(&crux_db);
        assert_eq!(files[Path::new("/usr/bin/pkginfo")].package, "pkgutils");
        assert_eq!(files[Path::new("/usr/bin/prt-get")].package, "prt-get");
        assert_eq!(files.len(), 2);
        Ok(())
    }
}
