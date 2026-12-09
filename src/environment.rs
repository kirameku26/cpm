use std::collections::HashMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub struct Environment {
    vars: HashMap<OsString, OsString>,
    pub cwd: PathBuf,
}

impl Environment {
    #[cfg(test)]
    pub(crate) fn test_home(home: &Path) -> Self {
        Self {
            vars: HashMap::from([("HOME".into(), home.as_os_str().to_owned())]),
            cwd: home.to_owned(),
        }
    }

    pub fn current() -> Result<Self> {
        Ok(Self {
            vars: env::vars_os().collect(),
            cwd: env::current_dir().context("Cannot determine the current directory")?,
        })
    }

    pub fn var(&self, name: &str) -> Option<&OsStr> {
        self.vars.get(OsStr::new(name)).map(OsString::as_os_str)
    }

    pub fn directory(&self, name: &str) -> Option<PathBuf> {
        self.var(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    }

    pub fn home(&self) -> Option<PathBuf> {
        self.directory("HOME")
    }

    pub fn data_home(&self) -> Option<PathBuf> {
        self.directory("XDG_DATA_HOME")
            .or_else(|| self.home().map(|p| p.join(".local/share")))
    }

    pub fn data_dir(&self) -> Result<PathBuf> {
        self.data_home()
            .context("Set HOME or XDG_DATA_HOME to an absolute path")
            .map(|p| p.join("cpm"))
    }

    pub fn absolute(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_owned()
        } else {
            self.cwd.join(path)
        }
    }

    pub fn search_path(&self) -> impl Iterator<Item = PathBuf> {
        self.var("PATH")
            .into_iter()
            .flat_map(env::split_paths)
            .map(|p| self.absolute(&p))
    }
}
