use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

use crate::artifact::{
    Artifact, Fingerprint, InstallerRecipe, Source, stage_executable, validate_installer_output,
};
use crate::cli::{Install, InstallerShell};
use crate::environment::Environment;
use crate::fsutil::{open_regular, path_serde, safe_display};
use crate::operations::{install_path, publish_install};
use crate::registry::Store;

mod guided;
mod native;
mod profiles;
mod sandbox;
mod upgrade;
pub use guided::{UrlPlan, install_url, url_source};
pub use profiles::SandboxProfile;
pub use upgrade::{UpgradeResult, find_upgrade, upgrade};

const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const LOG_LIMIT: usize = 8192;
const RUN_LIMIT: Duration = Duration::from_secs(180);

#[derive(Serialize)]
pub struct Inspection {
    pub source: Source,
    pub sha256: String,
    pub contents: String,
}

impl Inspection {
    pub fn write(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "Source {}", safe_display(&self.source.label()))?;
        writeln!(output, "Script SHA-256 {}", self.sha256)?;
        for line in self.contents.lines() {
            writeln!(output, "  {}", safe_display(line))?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct Plan {
    operation: &'static str,
    status: &'static str,
    name: String,
    #[serde(with = "path_serde")]
    path: PathBuf,
    version: Option<String>,
    source: Source,
    script_sha256: Option<String>,
    expected_output_sha256: Option<String>,
    installed_sha256: Option<String>,
    #[serde(with = "path_serde::optional")]
    output: Option<PathBuf>,
    shell: Option<InstallerShell>,
    args: Vec<String>,
    allow_network: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<SandboxProfile>,
}

impl Plan {
    pub fn write(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "{} installer for {:?}", self.status, self.path)?;
        writeln!(output, "  Source {}", safe_display(&self.source.label()))?;
        if let Some(digest) = &self.script_sha256 {
            writeln!(output, "  Script SHA-256 {digest}")?;
        }
        if let Some(path) = &self.output {
            writeln!(output, "  Sandbox output {path:?}")?;
        } else {
            writeln!(
                output,
                "  Look for {:?} in the sandbox bin directories",
                self.name
            )?;
        }
        writeln!(
            output,
            "  Interpreter {}",
            self.shell
                .map_or("from the script shebang", InstallerShell::path)
        )?;
        if let Some(version) = &self.version {
            writeln!(output, "  Version {}", safe_display(version))?;
        }
        if let Some(profile) = self.profile {
            writeln!(output, "  Installer profile {}", profile.name())?;
        }
        if !self.args.is_empty() {
            writeln!(
                output,
                "  Script arguments {:?}",
                self.args
                    .iter()
                    .map(|arg| safe_display(arg))
                    .collect::<Vec<_>>()
            )?;
        }
        writeln!(
            output,
            "  Outbound network {}",
            if self.allow_network {
                "enabled"
            } else {
                "disabled"
            }
        )?;
        if let Some(sha256) = &self.expected_output_sha256 {
            writeln!(output, "  Expected executable SHA-256 {sha256}")?;
        }
        if let Some(sha256) = &self.installed_sha256 {
            writeln!(output, "  Installed executable SHA-256 {sha256}")?;
        } else {
            writeln!(output, "  Review the exact script with --script --inspect.")?;
            writeln!(
                output,
                "  cpm will import one native executable from the temporary sandbox."
            )?;
        }
        Ok(())
    }
}

impl InstallerShell {
    fn path(self) -> &'static str {
        match self {
            Self::Sh => "/bin/sh",
            Self::Bash => "/bin/bash",
        }
    }
}

pub fn inspect(env: &Environment, args: &Install) -> Result<Inspection> {
    let source = Source::parse(&args.source, env)?;
    let expected = normalize_digest(&source, args.sha256.as_deref())?;
    read_script(source, expected.as_deref())
}

pub(crate) fn read_script(source: Source, expected: Option<&str>) -> Result<Inspection> {
    read_script_with_redirects(source, expected, true)
}

fn read_script_with_redirects(
    source: Source,
    expected: Option<&str>,
    follow_redirects: bool,
) -> Result<Inspection> {
    let mut bytes = Vec::new();
    source
        .open_with_redirects(follow_redirects)?
        .take(MAX_SCRIPT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_SCRIPT_BYTES,
        "Installer script exceeds the 1 MiB size limit"
    );
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    if let Some(expected) = expected {
        ensure!(
            sha256 == expected,
            "Installer script SHA-256 mismatch: expected {expected}, received {sha256}"
        );
    }
    let contents = String::from_utf8(bytes).context("Installer script must be UTF-8 text")?;
    ensure!(
        !contents.trim().is_empty() && !contents.contains('\0'),
        "Expected a nonempty shell script without NUL bytes"
    );
    Ok(Inspection {
        source,
        sha256,
        contents,
    })
}

fn normalize_digest(source: &Source, value: Option<&str>) -> Result<Option<String>> {
    value
        .map(|value| Artifact::new(source.clone(), value).map(|artifact| artifact.sha256))
        .transpose()
}

pub fn install(
    env: &Environment,
    store: &mut Store,
    args: Install,
    before_run: impl FnOnce(&Plan) -> Result<()>,
) -> Result<Plan> {
    ensure!(
        args.dry_run || args.installer.approve_script,
        "Review the script with --script --inspect, then pass its SHA-256 and --approve-script to run it"
    );
    let name = args.name.context("Missing --name")?;
    let path = install_path(store, &name)?;
    let source = Source::parse(&args.source, env)?;
    let script_sha256 = normalize_digest(&source, args.sha256.as_deref())?;
    ensure!(script_sha256.is_some(), "Missing script --sha256");
    let output = args
        .installer
        .output
        .unwrap_or_else(|| Path::new("bin").join(&name));
    validate_installer_output(&output)?;
    let plan = Plan {
        operation: "install_script",
        status: "planned",
        name,
        path,
        version: args.version,
        script_sha256,
        expected_output_sha256: normalize_digest(&source, args.installer.output_sha256.as_deref())?,
        installed_sha256: None,
        source,
        output: Some(output),
        shell: Some(args.installer.shell.unwrap_or(InstallerShell::Sh)),
        args: args.installer.script_arg,
        allow_network: args.installer.allow_network,
        profile: None,
    };
    if args.dry_run {
        return Ok(plan);
    }
    require_sandbox()?;
    let inspected = read_script(plan.source.clone(), plan.script_sha256.as_deref())?;
    let workspace = Workspace::new(&store.staging()?, &inspected.contents)?;

    before_run(&plan)?;
    workspace.run_plan(&plan, &inspected.contents)?;
    import_output(store, &workspace.work, plan)
}

fn require_sandbox() -> Result<()> {
    sandbox::require()
}

struct Workspace {
    _temporary: TempDir,
    work: PathBuf,
    script: PathBuf,
}

impl Workspace {
    fn new(staging: &Path, contents: &str) -> Result<Self> {
        let temporary = TempDir::new_in(staging)?;
        let directory = temporary.path().canonicalize()?;
        let script = directory.join("install.sh");
        fs::write(&script, contents)?;
        let work = directory.join("work");
        fs::create_dir(&work)?;
        fs::create_dir(work.join("bin"))?;
        fs::create_dir(work.join("tmp"))?;
        Ok(Self {
            _temporary: temporary,
            work,
            script,
        })
    }

    fn run_plan(&self, plan: &Plan, contents: &str) -> Result<()> {
        let (shell, shell_args) = match plan.shell {
            Some(shell) => (shell, Vec::new()),
            None => guided::interpreter(contents)?,
        };
        self.run(
            shell,
            &shell_args,
            &plan.args,
            plan.allow_network,
            plan.profile,
        )
    }

    fn run(
        &self,
        shell: InstallerShell,
        shell_args: &[&str],
        args: &[String],
        network: bool,
        profile: Option<SandboxProfile>,
    ) -> Result<()> {
        let mut launch = sandbox::launch(&self.work, &self.script, network)?;
        launch
            .command
            .arg(shell.path())
            .args(shell_args)
            .arg(&launch.script)
            .args(args)
            .env_clear()
            .env("HOME", &launch.home)
            .env("TMPDIR", launch.home.join("tmp"))
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("CPM_INSTALL_DIR", launch.home.join("bin"))
            .env("CI", "1")
            .env("LC_ALL", "C")
            .current_dir(&self.work);
        if let Some(profile) = profile {
            profile.configure(&mut launch.command, &launch.home);
        }
        let (status, log) = run_bounded(launch.command)?;
        if !status.success() {
            let log = log.trim();
            if log.is_empty() {
                bail!("Sandboxed installer failed ({status})");
            }
            bail!("Sandboxed installer failed ({status}): {log}");
        }
        Ok(())
    }
}

fn import_output(store: &mut Store, work: &Path, plan: Plan) -> Result<Plan> {
    let (artifact, staged) = stage_output(store, work, &plan)?;
    publish_output(store, plan, artifact, staged)
}

fn publish_output(
    store: &mut Store,
    mut plan: Plan,
    artifact: Artifact,
    staged: (NamedTempFile, Fingerprint),
) -> Result<Plan> {
    plan.installed_sha256 = Some(artifact.sha256.clone());
    publish_install(
        store,
        plan.path.clone(),
        plan.version.clone(),
        artifact,
        staged,
    )?;
    plan.status = "completed";
    Ok(plan)
}

fn stage_output(
    store: &Store,
    work: &Path,
    plan: &Plan,
) -> Result<(Artifact, (NamedTempFile, Fingerprint))> {
    let output = plan
        .output
        .as_ref()
        .context("Missing installer output path")?;
    let expected = work.join(output);
    let produced = fs::canonicalize(&expected)
        .with_context(|| format!("Installer did not produce the expected file {:?}", output))?;
    ensure!(
        produced.starts_with(work),
        "Installer output points outside its sandbox"
    );
    let input = open_regular(&produced).context("Installer output must be a regular file")?;
    let staged = stage_executable(
        input,
        &store.staging()?,
        plan.expected_output_sha256.as_deref(),
    )?;
    let mut artifact = Artifact::new(plan.source.clone(), &staged.1.sha256)?;
    artifact.installer_sha256 = plan.script_sha256.clone();
    artifact.installer = Some(InstallerRecipe {
        output: output.clone(),
        shell: plan.shell,
        args: plan.args.clone(),
        allow_network: plan.allow_network,
        profile: plan.profile,
    });
    Ok((artifact, staged))
}

fn run_bounded(mut command: Command) -> Result<(ExitStatus, String)> {
    let (mut reader, writer) = io::pipe()?;
    let fd = reader.as_raw_fd();
    // SAFETY: fd is an open pipe owned by reader and fcntl changes only its read flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .process_group(0)
        .spawn()
        .context("Cannot start the installer sandbox")?;
    drop(command);
    let deadline = Instant::now() + RUN_LIMIT;
    let mut log = Vec::new();
    let result = (|| loop {
        drain_log(&mut reader, &mut log)?;
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        ensure!(
            Instant::now() < deadline,
            "Installer exceeded its three-minute time limit"
        );
        thread::sleep(Duration::from_millis(20));
    })();

    // SAFETY: the child was spawned as a new process-group leader, and Unix PIDs fit pid_t.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    if result.is_err() {
        let _ = child.kill();
    }
    child.wait()?;
    drain_log(&mut reader, &mut log)?;
    Ok((result?, String::from_utf8_lossy(&log).into_owned()))
}

fn drain_log(reader: &mut impl Read, log: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0; 4096];
    for _ in 0..16 {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        };
        let overflow = (log.len() + count).saturating_sub(LOG_LIMIT);
        log.drain(..overflow);
        log.extend_from_slice(&buffer[..count]);
    }
    Ok(())
}
