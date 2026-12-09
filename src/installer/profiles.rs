use std::path::Path;
use std::process::Command;

use reqwest::Url;
use serde::{Deserialize, Serialize};

use super::native::NativeProfile;
use crate::artifact::Source;

pub(super) enum Profile {
    Sandbox(SandboxProfile),
    Native(NativeProfile),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxProfile {
    Uv,
    Bun,
    Starship,
}

impl SandboxProfile {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Uv => "uv",
            Self::Bun => "Bun",
            Self::Starship => "Starship",
        }
    }

    pub(super) fn outputs(self) -> &'static [&'static str] {
        match self {
            Self::Uv => &["bin/uv", "bin/uvx"],
            Self::Bun => &[".bun/bin/bun"],
            Self::Starship => &["bin/starship"],
        }
    }

    pub(super) fn args(self) -> &'static [&'static str] {
        match self {
            Self::Starship => &["--yes", "--bin-dir", "bin"],
            Self::Uv | Self::Bun => &[],
        }
    }

    pub(super) fn configure(self, command: &mut Command, home: &Path) {
        match self {
            Self::Uv => {
                command.env("UV_UNMANAGED_INSTALL", home.join("bin"));
            }
            Self::Bun => {
                // Bun expects SHELL even when no profile is being loaded.
                command.env("SHELL", "/bin/sh");
            }
            Self::Starship => {}
        }
    }
}

pub(super) fn lookup(source: &Source) -> Option<Profile> {
    use Profile::{Native, Sandbox};
    let Source::Https { url } = source else {
        return None;
    };
    let url = Url::parse(url).ok()?;
    if url.query().is_some() || url.port().is_some() {
        return None;
    }
    Some(match (url.host_str()?, url.path()) {
        ("astral.sh", "/uv/install.sh") => Sandbox(SandboxProfile::Uv),
        ("astral.sh", path) if uv_versioned(path) => Sandbox(SandboxProfile::Uv),
        ("bun.sh" | "bun.com", "/install") => Sandbox(SandboxProfile::Bun),
        ("starship.rs", "/install.sh") => Sandbox(SandboxProfile::Starship),
        ("sh.rustup.rs", "/") => Native(NativeProfile::Rustup),
        ("raw.githubusercontent.com", "/Homebrew/install/HEAD/install.sh") => {
            Native(NativeProfile::Homebrew)
        }
        ("raw.githubusercontent.com", path) if nvm_tagged(path) => Native(NativeProfile::Nvm),
        _ => return None,
    })
}

fn uv_versioned(path: &str) -> bool {
    path.strip_prefix("/uv/")
        .and_then(|path| path.strip_suffix("/install.sh"))
        .is_some_and(numeric_version)
}

fn nvm_tagged(path: &str) -> bool {
    path.strip_prefix("/nvm-sh/nvm/v")
        .and_then(|path| path.strip_suffix("/install.sh"))
        .is_some_and(numeric_version)
}

fn numeric_version(version: &str) -> bool {
    version.split('.').count() == 3
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}
