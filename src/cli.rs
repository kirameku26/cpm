use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    /// Emit structured JSON.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Find unregistered candidates on PATH.
    Scan {
        /// Show candidates, managed commands and unknown entries.
        #[arg(long)]
        all: bool,
        /// Show all entries, including commands owned by the operating system.
        #[arg(long)]
        include_system: bool,
    },
    /// Show registered commands or discover unowned candidates.
    List {
        /// Show current unmanaged candidates from PATH.
        #[arg(long)]
        unmanaged: bool,
    },
    /// Explain ownership and registration for matching command paths.
    Info(Selection),
    /// Show the directed ownership relationships for discovered commands.
    Graph,
    /// Record an existing unmanaged candidate without modifying its executable.
    Adopt {
        #[command(flatten)]
        selection: Selection,
        /// Record a version supplied by you.
        #[arg(long)]
        version: Option<String>,
        /// Record a possible distribution source supplied by you.
        #[arg(long)]
        source: Option<String>,
        /// Preview the registration.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove a registration and keep the executable.
    Untrack {
        #[command(flatten)]
        selection: Selection,
        /// Preview the registry update.
        #[arg(long)]
        dry_run: bool,
    },
    /// Install from a URL interactively, or use an explicit checksum.
    Install(Install),
    /// Install or update the private cpm executable.
    #[command(name = "self")]
    SelfManagement {
        #[command(subcommand)]
        action: SelfAction,
    },
    /// Check registered commands for upstream updates.
    Outdated(UpdateSelection),
    /// Apply available binary updates or run a reviewed installer.
    Upgrade(Upgrade),
    /// Replace a managed binary with an older verified release tag.
    Downgrade(Downgrade),
    /// Remove a verified cpm-owned executable and its registration.
    Uninstall {
        #[command(flatten)]
        selection: Selection,
        /// Preview without deleting files.
        #[arg(long)]
        dry_run: bool,
        /// Remove only the launcher after reviewing dependent tools.
        #[arg(long)]
        keep_dependents: bool,
    },
}

impl Command {
    pub fn writes(&self) -> bool {
        match self {
            Self::Adopt { dry_run, .. }
            | Self::Untrack { dry_run, .. }
            | Self::Uninstall { dry_run, .. } => !dry_run,
            Self::Install(args) => {
                !args.dry_run && (!args.installer.script || args.installer.approve_script)
            }
            Self::SelfManagement { action } => action.writes(),
            Self::Upgrade(Upgrade {
                dry_run,
                sha256,
                manifest,
                ..
            }) => !dry_run && (sha256.is_some() || manifest.is_some()),
            Self::Scan { .. }
            | Self::List { .. }
            | Self::Info(_)
            | Self::Graph
            | Self::Outdated(_)
            | Self::Downgrade(_) => false,
        }
    }
}

#[derive(Subcommand)]
pub enum SelfAction {
    /// Copy the running cpm binary into cpm's managed bin directory.
    Install {
        #[arg(long)]
        dry_run: bool,
    },
    /// Check the managed cpm binary against the latest official release.
    Check,
    /// Update the managed cpm binary from GitHub Releases or an explicit pin.
    Update {
        #[arg(requires = "sha256")]
        source: Option<PathBuf>,
        #[arg(long, requires = "source")]
        sha256: Option<String>,
        #[arg(long, requires = "source")]
        version: Option<String>,
        /// Preview the replacement without downloading the executable.
        #[arg(long)]
        dry_run: bool,
    },
}

impl SelfAction {
    fn writes(&self) -> bool {
        match self {
            Self::Install { dry_run }
            | Self::Update {
                source: Some(_),
                dry_run,
                ..
            } => !dry_run,
            Self::Check | Self::Update { source: None, .. } => false,
        }
    }
}

#[derive(Args)]
pub struct Install {
    pub source: PathBuf,
    #[arg(long)]
    pub name: Option<String>,
    /// SHA-256 of the binary or, in script mode, the script.
    #[arg(long)]
    pub sha256: Option<String>,
    /// Record a version supplied by you.
    #[arg(long)]
    pub version: Option<String>,
    /// Preview without downloading, executing or writing files.
    #[arg(long, conflicts_with = "inspect")]
    pub dry_run: bool,
    #[command(flatten)]
    pub installer: ScriptOptions,
}

#[derive(Args, Default)]
pub struct ScriptOptions {
    /// Treat the source as a shell installer script.
    #[arg(long)]
    pub script: bool,
    /// Print the script contents and SHA-256 without executing it.
    #[arg(long, requires = "script", conflicts_with_all = [
        "approve_script", "output", "output_sha256", "shell", "script_arg", "allow_network"
    ])]
    pub inspect: bool,
    /// Explicitly approve running the checksum-pinned script.
    #[arg(long, requires = "script")]
    pub approve_script: bool,
    /// Sandbox-relative path to the produced binary (default: bin/<name>).
    #[arg(long, requires = "script")]
    pub output: Option<PathBuf>,
    /// Independently verify the binary produced by the installer.
    #[arg(long, requires = "script")]
    pub output_sha256: Option<String>,
    /// Shell interpreter for a reviewed script.
    #[arg(long, value_enum, requires = "script")]
    pub shell: Option<InstallerShell>,
    /// Pass an argument to the script. Repeat for multiple arguments.
    #[arg(long, allow_hyphen_values = true, requires = "script")]
    pub script_arg: Vec<String>,
    /// Allow outbound network connections during the script run.
    #[arg(long, requires = "script")]
    pub allow_network: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum InstallerShell {
    Sh,
    Bash,
}

#[derive(Args)]
pub struct Selection {
    pub name: String,
    /// Select a specific executable path when names overlap.
    #[arg(long)]
    pub path: Option<PathBuf>,
}

#[derive(Args)]
pub struct UpdateSelection {
    pub name: Option<String>,
    /// Select a specific executable path when names overlap.
    #[arg(long, requires = "name")]
    pub path: Option<PathBuf>,
}

#[derive(Args)]
pub struct Downgrade {
    #[command(flatten)]
    pub selection: Selection,
    /// Exact tag of an older stable release, including a v prefix if used.
    pub tag: String,
    /// Check release metadata without downloading or replacing the binary.
    #[arg(long)]
    pub dry_run: bool,
}

impl UpdateSelection {
    pub fn selected(&self) -> Option<Selection> {
        self.name.clone().map(|name| Selection {
            name,
            path: self.path.clone(),
        })
    }
}

#[derive(Args)]
pub struct Upgrade {
    pub name: Option<String>,
    #[arg(long, requires = "name")]
    pub path: Option<PathBuf>,
    /// Use a replacement local file or HTTPS URL instead of the registered source.
    #[arg(long, requires = "name")]
    pub source: Option<PathBuf>,
    /// SHA-256 of the replacement executable or, with --script, the installer.
    #[arg(long, requires = "name")]
    pub sha256: Option<String>,
    #[arg(long, requires = "name")]
    pub version: Option<String>,
    /// Read pinned replacements for multiple cpm-owned commands from a JSON file.
    #[arg(long, conflicts_with_all = ["name", "path", "source", "sha256", "version", "script"])]
    pub manifest: Option<PathBuf>,
    /// Preview without downloading replacement executables or writing files.
    #[arg(long, conflicts_with = "inspect")]
    pub dry_run: bool,
    #[command(flatten)]
    pub installer: ScriptOptions,
}

impl Upgrade {
    pub fn checks_for_updates(&self) -> bool {
        !self.installer.script
            && self.source.is_none()
            && self.sha256.is_none()
            && self.version.is_none()
            && self.manifest.is_none()
    }
}
