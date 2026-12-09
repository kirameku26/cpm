use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use super::{Evidence, OwnerDetector};
use crate::fsutil::{children, open_regular, read_json};

#[derive(Default)]
pub(super) struct Conda {
    prefixes: RefCell<HashMap<PathBuf, InstalledFiles>>,
}

type InstalledFiles = HashMap<PathBuf, (String, PathBuf)>;

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    build: String,
    #[serde(default)]
    files: Vec<PathBuf>,
    paths_data: Option<PackagePaths>,
}

#[derive(Deserialize)]
struct PackagePaths {
    paths: Vec<PackagePath>,
}

#[derive(Deserialize)]
struct PackagePath {
    #[serde(rename = "_path")]
    path: PathBuf,
}

impl OwnerDetector for Conda {
    fn detect(&self, path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let mut possible = None;
        for file in std::iter::once(path).chain(target.filter(|target| *target != path)) {
            let Some(directory) = file.parent() else {
                continue;
            };
            if !matches!(
                directory.file_name().and_then(OsStr::to_str),
                Some("bin" | "condabin")
            ) {
                continue;
            }
            let prefix = directory.parent()?;
            let metadata = prefix.join("conda-meta");
            let history = metadata.join("history");
            if open_regular(&history).is_err() {
                continue;
            }
            let mut prefixes = self.prefixes.borrow_mut();
            let files = prefixes
                .entry(prefix.to_owned())
                .or_insert_with(|| installed_files(&metadata));
            if let Some((package, receipt)) = files.get(file.strip_prefix(prefix).ok()?) {
                return Some(
                    Evidence::confirmed(
                        "conda",
                        format!("The Conda environment lists this file under {package}"),
                        receipt.clone(),
                    )
                    .for_package(package),
                );
            }
            possible = Some(Evidence::hint(
                "conda",
                "The command is in a Conda environment but no installed package receipt lists it",
                history,
            ));
        }
        possible
    }
}

fn installed_files(metadata: &Path) -> InstalledFiles {
    let mut files = InstalledFiles::new();
    for receipt in children(metadata).filter(|path| path.extension() == Some(OsStr::new("json"))) {
        let Ok(package) = read_json::<Package>(&receipt) else {
            continue;
        };
        let filename = format!(
            "{}-{}-{}.json",
            package.name, package.version, package.build
        );
        if !super::one_component(Path::new(&package.name))
            || package.version.is_empty()
            || package.build.is_empty()
            || receipt.file_name() != Some(OsStr::new(&filename))
        {
            continue;
        }
        let paths = package.paths_data.map_or(package.files, |data| {
            data.paths.into_iter().map(|entry| entry.path).collect()
        });
        for path in paths {
            let mut components = path.components();
            if matches!(components.next(), Some(Component::Normal(dir)) if dir == "bin" || dir == "condabin")
                && matches!(components.next(), Some(Component::Normal(_)))
                && components.next().is_none()
            {
                files
                    .entry(path)
                    .or_insert_with(|| (package.name.clone(), receipt.clone()));
            }
        }
    }
    files
}
