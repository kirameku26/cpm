use std::path::PathBuf;
use std::process::Command;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) use linux::{launch, require};
#[cfg(target_os = "macos")]
pub(super) use macos::{launch, require};

pub(super) struct Launch {
    pub command: Command,
    pub home: PathBuf,
    pub script: PathBuf,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub _filter: std::fs::File,
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
)))]
pub(super) fn require() -> anyhow::Result<()> {
    anyhow::bail!("Installer script execution requires macOS or Linux on x86-64 or aarch64")
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
)))]
pub(super) fn launch(_: &std::path::Path, _: &std::path::Path, _: bool) -> anyhow::Result<Launch> {
    require()?;
    unreachable!("Unsupported installer platforms always return an error")
}
