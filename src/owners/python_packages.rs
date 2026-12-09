use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use super::{Evidence, OwnerDetector, normalized_root};
use crate::environment::Environment;
use crate::fsutil::{METADATA_LIMIT, children, open_regular, read_text};

pub(super) struct PythonPackages {
    directories: BTreeSet<(PathBuf, PathBuf)>,
    records: OnceCell<HashMap<PathBuf, Vec<ScriptRecord>>>,
}

struct ScriptRecord {
    metadata: PathBuf,
    owner: &'static str,
    sha256: Option<String>,
}

impl PythonPackages {
    pub(super) fn new(env: &Environment) -> Self {
        let prefixes: BTreeSet<_> = [
            env.directory("PYTHONUSERBASE"),
            env.home().map(|path| path.join(".local")),
        ]
        .into_iter()
        .flatten()
        .chain(env.search_path().filter_map(|path| {
            (path.file_name()? == "bin")
                .then(|| path.parent().map(Path::to_owned))
                .flatten()
        }))
        .map(normalized_root)
        .collect();
        let mut directories = BTreeSet::new();
        for prefix in prefixes {
            let bin = normalized_root(prefix.join("bin"));
            for lib in ["lib", "lib64"] {
                for path in children(&prefix.join(lib)).filter(|path| python_directory(path)) {
                    let packages = path.join("site-packages");
                    if packages.is_dir() {
                        directories.insert((bin.clone(), normalized_root(packages)));
                    }
                }
            }
        }
        if let Some(home) = env.home() {
            for version in children(&home.join("Library/Python")) {
                let packages = version.join("lib/python/site-packages");
                if packages.is_dir() {
                    directories.insert((
                        normalized_root(version.join("bin")),
                        normalized_root(packages),
                    ));
                }
            }
        }
        Self {
            directories,
            records: OnceCell::new(),
        }
    }

    fn load(&self) -> HashMap<PathBuf, Vec<ScriptRecord>> {
        let mut scripts = HashMap::<_, Vec<_>>::new();
        for (bin, packages) in &self.directories {
            let mut manifests: Vec<_> = children(packages)
                .filter(|path| path.extension().is_some_and(|suffix| suffix == "dist-info"))
                .collect();
            manifests.sort_unstable();
            for manifest in manifests {
                let metadata = manifest.join("RECORD");
                let Ok(contents) = read_text(&metadata) else {
                    continue;
                };
                let installer = read_text(&manifest.join("INSTALLER")).unwrap_or_default();
                let owner = match installer.trim() {
                    "pip" => "pip",
                    "uv" => "uv",
                    _ => "python-package",
                };
                let records = csv::ReaderBuilder::new()
                    .has_headers(false)
                    .from_reader(contents.as_bytes());
                for row in records.into_records().filter_map(Result::ok) {
                    let Some(path) = row.get(0).map(Path::new) else {
                        continue;
                    };
                    if path
                        .parent()
                        .and_then(Path::file_name)
                        .is_none_or(|name| name != "bin")
                    {
                        continue;
                    }
                    let Ok(path) = fs::canonicalize(packages.join(path)) else {
                        continue;
                    };
                    if path.parent() != Some(bin) {
                        continue;
                    }
                    scripts.entry(path).or_default().push(ScriptRecord {
                        metadata: metadata.clone(),
                        owner,
                        sha256: row
                            .get(1)
                            .and_then(|hash| hash.strip_prefix("sha256="))
                            .map(str::to_owned),
                    });
                }
            }
        }
        scripts
    }
}

fn python_directory(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("python"))
        .is_some_and(|version| {
            version
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_digit())
        })
}

impl OwnerDetector for PythonPackages {
    fn detect(&self, _path: &Path, target: Option<&Path>) -> Option<Evidence> {
        let target = target?;
        if !self
            .directories
            .iter()
            .any(|(bin, _)| target.parent() == Some(bin))
        {
            return None;
        }
        let records = self.records.get_or_init(|| self.load()).get(target)?;
        let sha256 = script_digest(target);
        if let Some(record) = records.iter().find(|record| {
            record
                .sha256
                .as_ref()
                .is_some_and(|expected| sha256.as_ref() == Some(expected))
        }) {
            return Some(Evidence::confirmed(
                record.owner,
                "A Python distribution RECORD lists this script and its SHA-256 matches",
                record.metadata.clone(),
            ));
        }
        let record = records.first()?;
        Some(Evidence::hint(
            record.owner,
            "A Python distribution RECORD lists this script but its SHA-256 could not be verified",
            record.metadata.clone(),
        ))
    }
}

fn script_digest(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    open_regular(path)
        .ok()?
        .take(METADATA_LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= METADATA_LIMIT).then(|| URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
}
