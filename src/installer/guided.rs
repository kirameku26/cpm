use std::collections::HashSet;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::native::NativeInstall;
use super::profiles::{self, Profile, SandboxProfile};
use super::{
    Inspection, Plan, Workspace, publish_output, read_script, require_sandbox, stage_output,
};
use crate::artifact::{Source, check_native};
use crate::cli::InstallerShell;
use crate::environment::Environment;
use crate::fsutil::{children, open_regular, path_serde, safe_display};
use crate::operations::{install_path, verify_owned};
use crate::registry::{Access, Store, valid_managed_name};
use crate::scan::executable;

const BIN_DIRECTORIES: &[&str] = &["bin", ".local/bin", ".bun/bin", ".deno/bin", ".cargo/bin"];

pub fn url_source(env: &Environment, path: &Path) -> Result<Source> {
    let source = Source::parse(path, env)?;
    ensure!(
        matches!(source, Source::Https { .. }),
        "Supply --name and --sha256 when installing a local file"
    );
    Ok(source)
}

pub fn install_url(
    env: &Environment,
    source: Source,
    version: Option<String>,
    json: bool,
) -> Result<Vec<Plan>> {
    let profile = profiles::lookup(&source);
    let interactive = !json && io::stdin().is_terminal() && io::stderr().is_terminal();
    if let Some(Profile::Native(native)) = profile {
        ensure!(
            interactive,
            "Native installation requires an interactive terminal"
        );
        ensure!(
            version.is_none(),
            "--version records a cpm-managed version and is unavailable for native installers; choose a versioned installer URL if the publisher supplies one"
        );
        native.plan(env)?.run(env, source)?;
        return Ok(Vec::new());
    }
    ensure!(
        interactive,
        "URL-only installation requires an interactive terminal. For automation, use --script, --name, --sha256 and --approve-script after reviewing the script"
    );
    let profile = match profile {
        Some(Profile::Sandbox(profile)) => Some(profile),
        _ => None,
    };
    require_sandbox()?;
    if let Some(profile) = profile {
        let store = Store::open(&env.data_dir()?, Access::Read)?;
        let mut missing = false;
        for output in profile.outputs() {
            missing |=
                pending_path(env, &store, &source, Some(profile), Path::new(output))?.is_some();
        }
        ensure!(
            missing,
            "These commands are already installed; use cpm upgrade"
        );
    }
    let inspection = read_script(source, None)?;
    run(
        env,
        inspection,
        version,
        profile,
        &mut io::stdin().lock(),
        &mut io::stderr().lock(),
    )
}

#[derive(Serialize)]
pub struct UrlPlan {
    operation: &'static str,
    status: &'static str,
    source: Source,
    requires_confirmation: bool,
    allow_network: bool,
    sandboxed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "path_serde::optional")]
    destination: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effects: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outputs: Option<&'static [&'static str]>,
}

impl UrlPlan {
    pub fn new(env: &Environment, source: Source, version: Option<&str>) -> Result<Self> {
        let mut plan = Self {
            operation: "install_script",
            status: "planned",
            source,
            requires_confirmation: true,
            allow_network: true,
            sandboxed: true,
            profile: None,
            destination: None,
            effects: None,
            outputs: None,
        };
        match profiles::lookup(&plan.source) {
            Some(Profile::Native(profile)) => {
                ensure!(
                    version.is_none(),
                    "--version is unavailable for native installers"
                );
                let native: NativeInstall = profile.plan(env)?;
                plan.operation = "install_native";
                plan.sandboxed = false;
                plan.profile = Some(profile.name());
                plan.destination = Some(native.destination().to_owned());
                plan.effects = Some(native.effects());
            }
            Some(Profile::Sandbox(profile)) => {
                plan.profile = Some(profile.name());
                plan.outputs = Some(profile.outputs());
            }
            None => {}
        }
        Ok(plan)
    }

    pub fn write(&self, terminal: &mut impl Write) -> io::Result<()> {
        writeln!(
            terminal,
            "Planned interactive installer from {}",
            safe_display(&self.source.label())
        )?;
        if let Some(destination) = &self.destination {
            writeln!(
                terminal,
                "  After review and explicit approval, the installer runs outside the sandbox."
            )?;
            writeln!(terminal, "  Destination {destination:?}")?;
            if let Some(effects) = self.effects {
                writeln!(terminal, "  {effects}")?;
            }
        } else {
            writeln!(
                terminal,
                "  After review and approval, the installer runs in a temporary home with outbound network enabled."
            )?;
            write_imports(terminal, self.outputs)?;
        }
        Ok(())
    }
}

fn write_imports(terminal: &mut impl Write, outputs: Option<&[&str]>) -> io::Result<()> {
    if let Some(outputs) = outputs {
        writeln!(
            terminal,
            "  cpm will import {outputs:?} from the temporary home and record each SHA-256."
        )
    } else {
        writeln!(
            terminal,
            "  cpm will import one native executable and record its SHA-256."
        )
    }
}

fn run(
    env: &Environment,
    inspection: Inspection,
    version: Option<String>,
    profile: Option<SandboxProfile>,
    input: &mut impl BufRead,
    terminal: &mut impl Write,
) -> Result<Vec<Plan>> {
    let (shell, shell_args) = interpreter(&inspection.contents)?;
    let script_args: Vec<_> = profile
        .map_or(&[][..], SandboxProfile::args)
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
    inspection.write(terminal)?;
    writeln!(terminal, "Shell {} {:?}", shell.path(), shell_args)?;
    if !script_args.is_empty() {
        writeln!(terminal, "Script arguments {script_args:?}")?;
    }
    writeln!(
        terminal,
        "The installer will run in a temporary home with outbound network enabled."
    )?;
    write_imports(terminal, profile.map(SandboxProfile::outputs))?;
    if prompt(input, terminal, "Run this script? Type yes to approve: ")?.trim() != "yes" {
        writeln!(terminal, "Installation cancelled.")?;
        return Ok(Vec::new());
    }

    let workspace = Workspace::new(&std::env::temp_dir(), &inspection.contents)?;
    workspace.run(shell, &shell_args, &script_args, true, profile)?;
    let outputs = match profile {
        Some(profile) => profile.outputs().iter().map(PathBuf::from).collect(),
        None => match choose_output(&workspace.work, input, terminal)? {
            Some(output) => vec![output],
            None => {
                writeln!(terminal, "Installation cancelled.")?;
                return Ok(Vec::new());
            }
        },
    };

    install_outputs(
        env,
        &workspace.work,
        inspection,
        version,
        profile,
        script_args,
        outputs,
    )
}

fn install_outputs(
    env: &Environment,
    work: &Path,
    inspection: Inspection,
    version: Option<String>,
    profile: Option<SandboxProfile>,
    script_args: Vec<String>,
    outputs: Vec<PathBuf>,
) -> Result<Vec<Plan>> {
    let mut store = Store::open(&env.data_dir()?, Access::Write)?;
    let mut staged = Vec::new();
    for output in outputs {
        let name = output_name(&output)?;
        let Some(path) = pending_path(env, &store, &inspection.source, profile, &output)? else {
            continue;
        };
        let plan = Plan {
            operation: "install_script",
            status: "planned",
            name: name.to_owned(),
            path,
            version: version.clone(),
            source: inspection.source.clone(),
            script_sha256: Some(inspection.sha256.clone()),
            expected_output_sha256: None,
            installed_sha256: None,
            output: Some(output),
            shell: None,
            args: script_args.clone(),
            allow_network: true,
            profile,
        };
        let (artifact, file) = stage_output(&store, work, &plan)?;
        staged.push((plan, artifact, file));
    }
    ensure!(
        !staged.is_empty(),
        "These commands are already installed; use cpm upgrade"
    );
    staged
        .into_iter()
        .map(|(plan, artifact, file)| publish_output(&mut store, plan, artifact, file))
        .collect()
}

fn pending_path(
    env: &Environment,
    store: &Store,
    source: &Source,
    profile: Option<SandboxProfile>,
    output: &Path,
) -> Result<Option<PathBuf>> {
    let name = output_name(output)?;
    if let Some(profile) = profile {
        let path = store.bin(false)?.join(name);
        if let Some(record) = store
            .registry
            .records
            .iter()
            .find(|record| record.path == path)
            && record.managed().is_some_and(|(artifact, _)| {
                artifact.source == *source
                    && artifact.installer.as_ref().is_some_and(|recipe| {
                        recipe.profile == Some(profile) && recipe.output == output
                    })
            })
        {
            verify_owned(env, store, record)?;
            return Ok(None);
        }
    }
    install_path(store, name).map(Some)
}

fn output_name(output: &Path) -> Result<&str> {
    output
        .file_name()
        .and_then(|name| name.to_str())
        .context("Invalid installer output name")
}

pub(super) fn interpreter(script: &str) -> Result<(InstallerShell, Vec<&str>)> {
    let mut words = script.lines().next()
        .and_then(|line| line.strip_prefix("#!"))
        .context("Expected a sh or Bash installer with a shebang; use --script --inspect to review the source")?
        .split_ascii_whitespace();
    let shell = match words.next() {
        Some("/usr/bin/env") => match words.next() {
            Some("-S") => words.next(),
            word => word,
        },
        word => word,
    };
    let shell = match shell {
        Some("/bin/sh" | "/usr/bin/sh" | "sh") => InstallerShell::Sh,
        Some("/bin/bash" | "/usr/bin/bash" | "bash") => InstallerShell::Bash,
        _ => bail!(
            "URL-only installation supports sh and Bash installers; use --script --inspect to review the source"
        ),
    };
    let flags: Vec<_> = words.collect();
    ensure!(
        flags
            .iter()
            .all(|flag| matches!(*flag, "-e" | "-u" | "-eu" | "-ue")),
        "These shebang options require manual review; use --script --inspect"
    );
    Ok((shell, flags))
}

pub(super) fn prompt(
    input: &mut impl BufRead,
    terminal: &mut impl Write,
    question: &str,
) -> io::Result<String> {
    write!(terminal, "{question}")?;
    terminal.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(answer)
}

fn choose_output(
    work: &Path,
    input: &mut impl BufRead,
    terminal: &mut impl Write,
) -> Result<Option<PathBuf>> {
    let outputs = discover_outputs(work, None);
    match outputs.as_slice() {
        [] => bail!(
            "No standalone executable found in the installer bin directories. Specify its location with --script --output"
        ),
        [output] => return Ok(Some(output.clone())),
        _ => {}
    }
    writeln!(terminal, "Choose the executable to import:")?;
    for (i, output) in outputs.iter().enumerate() {
        writeln!(terminal, "  {}  {output:?}", i + 1)?;
    }
    loop {
        let choice = prompt(
            input,
            terminal,
            "Enter a number or press Return to cancel: ",
        )?;
        let choice = choice.trim();
        if choice.is_empty() {
            return Ok(None);
        }
        if let Some(output) = choice
            .parse::<usize>()
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| outputs.get(index))
        {
            return Ok(Some(output.clone()));
        }
        writeln!(terminal, "Choose a number from 1 to {}.", outputs.len())?;
    }
}

pub(super) fn discover_outputs(work: &Path, expected_name: Option<&str>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut outputs = Vec::new();
    for bin in BIN_DIRECTORIES {
        let directory = work.join(bin);
        if !directory
            .canonicalize()
            .is_ok_and(|path| path.starts_with(work))
        {
            continue;
        }
        let mut entries: Vec<_> = children(&directory).collect();
        entries.sort_unstable();
        for path in entries {
            let Some(name) = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| {
                    valid_managed_name(name)
                        && expected_name.is_none_or(|expected| *name == expected)
                })
            else {
                continue;
            };
            let Ok(target) = path.canonicalize() else {
                continue;
            };
            if !target.starts_with(work) || seen.contains(&target) {
                continue;
            }
            let Ok(mut file) = open_regular(&target) else {
                continue;
            };
            if !file.metadata().is_ok_and(|metadata| executable(&metadata))
                || check_native(&mut file).is_err()
            {
                continue;
            }
            seen.insert(target);
            outputs.push(Path::new(bin).join(name));
        }
    }
    outputs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn validates_both_uv_outputs_before_install_and_can_resume() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let home = temporary.path().canonicalize()?;
        let env = Environment::test_home(&home);
        let work = home.join("work");
        fs::create_dir_all(work.join("bin"))?;
        fs::copy(std::env::current_exe()?, work.join("bin/uv"))?;
        let source = Source::Https {
            url: "https://astral.sh/uv/install.sh".into(),
        };
        let install = |outputs: &[&str]| {
            install_outputs(
                &env,
                &work,
                Inspection {
                    source: source.clone(),
                    sha256: "a".repeat(64),
                    contents: String::new(),
                },
                None,
                Some(SandboxProfile::Uv),
                Vec::new(),
                outputs.iter().map(PathBuf::from).collect(),
            )
        };
        let outputs = SandboxProfile::Uv.outputs();
        assert!(install(outputs).is_err());
        assert!(!env.data_dir()?.join("bin/uv").exists());

        install(&["bin/uv"])?;
        fs::copy(work.join("bin/uv"), work.join("bin/uvx"))?;
        let completed = install(outputs)?;
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].name, "uvx");
        let store = Store::open(&env.data_dir()?, Access::Read)?;
        for record in &store.registry.records {
            let (artifact, _) = record.managed().context("Expected a managed artifact")?;
            assert_eq!(
                artifact.installer.as_ref().unwrap().profile,
                Some(SandboxProfile::Uv)
            );
        }
        Ok(())
    }

    #[test]
    fn detects_supported_script_interpreters() -> Result<()> {
        let (shell, flags) = interpreter("#!/bin/sh -eu\ntrue")?;
        assert!(matches!(shell, InstallerShell::Sh));
        assert_eq!(flags, ["-eu"]);
        let (shell, flags) = interpreter("#!/usr/bin/env bash\ntrue")?;
        assert!(matches!(shell, InstallerShell::Bash));
        assert!(flags.is_empty());
        assert!(interpreter("<!doctype html>").is_err());
        assert!(interpreter("#!/bin/sh -c\ntrue").is_err());
        Ok(())
    }

    #[test]
    fn chooses_a_single_native_output_and_rejects_external_links() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let work = root.join("work");
        fs::create_dir_all(work.join("bin"))?;
        fs::create_dir_all(work.join(".local/bin"))?;
        fs::copy(std::env::current_exe()?, root.join("outside"))?;
        fs::copy(root.join("outside"), work.join("bin/first"))?;
        fs::copy(root.join("outside"), work.join(".local/bin/second"))?;
        fs::write(work.join("bin/script"), "#!/bin/sh")?;
        std::os::unix::fs::symlink(root.join("outside"), work.join("bin/escape"))?;
        std::os::unix::fs::symlink(work.join("bin/first"), work.join(".local/bin/duplicate"))?;

        let mut terminal = Vec::new();
        let selected = choose_output(&work, &mut &b"9\n2\n"[..], &mut terminal)?;
        assert_eq!(selected, Some(PathBuf::from(".local/bin/second")));
        assert_eq!(
            discover_outputs(&work, None),
            ["bin/first", ".local/bin/second"].map(PathBuf::from)
        );
        assert!(String::from_utf8(terminal)?.contains("Choose a number from 1 to 2."));
        assert!(choose_output(&work, &mut &b"\n"[..], &mut io::sink())?.is_none());
        Ok(())
    }
}
