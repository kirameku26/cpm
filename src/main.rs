mod artifact;
mod cli;
mod environment;
mod fsutil;
mod installer;
mod management;
mod operations;
mod owners;
mod registry;
mod scan;
mod updates;

use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use serde::Serialize;

use cli::{Cli, Command, SelfAction};
use environment::Environment;
use fsutil::safe_display;
use operations::{Action, Info, InstallAction};
use owners::Owners;
use registry::{Access, Record, Registration, Store};
use scan::{Discovery, ScanResult};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if operations::is_broken_pipe(&error) => ExitCode::SUCCESS,
        Err(error) => {
            if json {
                let _ = show_json(
                    &mut io::stderr().lock(),
                    &serde_json::json!({ "error": format!("{error:#}") }),
                );
            } else {
                eprintln!("Error: {}", safe_display(&format!("{error:#}")));
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let env = Environment::current()?;
    let mut output = Output {
        json: cli.json,
        stream: io::stdout().lock(),
    };
    if let Command::Install(args) = &cli.command {
        if args.installer.inspect {
            return output.inspection(&installer::inspect(&env, args)?);
        }
        if !args.installer.script && args.name.is_none() && args.sha256.is_none() {
            let source = installer::url_source(&env, &args.source)?;
            if args.dry_run {
                return output.installer_url_preview(&source);
            }
            if let Some(plan) =
                installer::install_url(&env, source, args.version.clone(), cli.json)?
            {
                output.installer(&plan)?;
            }
            return Ok(());
        }
    }
    if let Command::Upgrade(args) = &cli.command
        && let Some(record) = installer::find_upgrade(&env, args)?
    {
        return match installer::upgrade(&env, record, args, cli.json)? {
            installer::UpgradeResult::Inspection(inspection) => output.inspection(&inspection),
            installer::UpgradeResult::Plan(plan) if cli.json => {
                show_json(&mut output.stream, &[plan])
            }
            installer::UpgradeResult::Plan(plan) => output.installer(&plan),
            installer::UpgradeResult::Cancelled => Ok(()),
        };
    }
    match &cli.command {
        Command::Outdated(selection) => {
            return output.outdated(&updates::outdated(&env, selection)?);
        }
        Command::Downgrade(args) => return output.action(&updates::downgrade(&env, args)?),
        Command::Upgrade(args) if args.checks_for_updates() => {
            return output.upgrades(&updates::upgrade(&env, args)?);
        }
        _ => {}
    }
    let access = if cli.command.writes() {
        Access::Write
    } else {
        Access::Read
    };
    let mut store = Store::open(&env.data_dir()?, access)?;
    match cli.command {
        Command::Scan {
            all,
            include_system,
        } => {
            let owners = Owners::new(&env, &store.root, &store.registry);
            let mut discovered = scan::scan(&env, &owners, include_system, None);
            let detailed = all || include_system;
            if !detailed {
                discovered.retain_unregistered_candidates(&store.registry);
            }
            output.scan(discovered, detailed)
        }
        Command::List { unmanaged: true } => {
            let owners = Owners::new(&env, &store.root, &store.registry);
            let mut discovered = scan::scan(&env, &owners, false, None);
            discovered.retain_unregistered_candidates(&store.registry);
            output.scan(discovered, false)
        }
        Command::List { unmanaged: false } => output.records(&store.registry.records),
        Command::Info(selection) => output.info(&operations::info(&env, &store, &selection)?),
        Command::Graph => output.graph(&management::graph(&env, &store)),
        Command::Outdated(_) | Command::Downgrade(_) => {
            unreachable!("Release checks run before opening the shared store")
        }
        Command::Adopt {
            selection,
            version,
            source,
            dry_run,
        } => output.action(&operations::adopt(
            &env, &mut store, &selection, version, source, dry_run,
        )?),
        Command::Untrack { selection, dry_run } => {
            output.action(&operations::untrack(&env, &mut store, &selection, dry_run)?)
        }
        Command::Install(args) if args.installer.script => {
            let plan = installer::install(&env, &mut store, args, |plan| {
                if !cli.json {
                    plan.write(&mut io::stderr().lock())?;
                }
                Ok(())
            })?;
            output.installer(&plan)
        }
        Command::Install(args) => output.install(&operations::install(
            &env,
            &mut store,
            args.name.context("Missing --name for a pinned install")?,
            &args.source,
            &args
                .sha256
                .context("Missing --sha256 for a pinned install")?,
            args.version,
            args.dry_run,
        )?),
        Command::SelfManagement {
            action: SelfAction::Install { dry_run },
        } => output.install(&operations::self_install(&env, &mut store, dry_run)?),
        Command::SelfManagement {
            action:
                SelfAction::Update {
                    source,
                    sha256,
                    version,
                    dry_run,
                },
        } => {
            let path = store.bin(false)?.join("cpm");
            output.upgrades(&operations::upgrade(
                &env,
                &mut store,
                cli::Upgrade {
                    name: Some("cpm".into()),
                    path: Some(path),
                    source: Some(source),
                    sha256: Some(sha256),
                    version,
                    manifest: None,
                    dry_run,
                    installer: cli::ScriptOptions::default(),
                },
            )?)
        }
        Command::Upgrade(args) => output.upgrades(&operations::upgrade(&env, &mut store, args)?),
        Command::Uninstall {
            selection,
            dry_run,
            keep_dependents,
        } => output.action(&operations::uninstall(
            &env,
            &mut store,
            &selection,
            dry_run,
            keep_dependents,
        )?),
    }
}

fn show_json(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *output, value)?;
    writeln!(output)?;
    Ok(())
}

struct Output<W> {
    json: bool,
    stream: W,
}

impl<W: Write> Output<W> {
    fn graph(&mut self, graph: &management::Graph) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, graph);
        }
        for edge in &graph.edges {
            writeln!(
                self.stream,
                "{} --{}--> {}",
                graph.nodes[edge.from].label(),
                edge.relationship,
                graph.nodes[edge.to].label()
            )?;
        }
        Ok(())
    }

    fn scan(&mut self, result: ScanResult, detailed: bool) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, &result);
        }
        for command in &result.commands {
            self.discovery(command, false)?;
        }
        if detailed {
            for issue in &result.issues {
                writeln!(self.stream, "Warning: {}", issue.text())?;
            }
        } else if !result.issues.is_empty() {
            writeln!(
                self.stream,
                "Scan warnings: {}. Run cpm scan --all for details.",
                result.issues.len()
            )?;
        }
        if result.commands.is_empty() {
            let message = if detailed {
                "No matching PATH commands."
            } else {
                "No unregistered candidates found on PATH."
            };
            writeln!(self.stream, "{message}")?;
        }
        Ok(())
    }

    fn discovery(&mut self, command: &Discovery, details: bool) -> Result<()> {
        writeln!(
            self.stream,
            "{}  {}  {:?}",
            safe_display(&command.name),
            command.classification.label(),
            command.path
        )?;
        if command.kind == scan::CommandKind::ShellFunction {
            writeln!(self.stream, "  Shell function definition")?;
        }
        if let Some(diagnostic) = &command.diagnostic
            && (details || command.classification == scan::Classification::Unknown)
        {
            writeln!(self.stream, "  {}", safe_display(diagnostic))?;
        }
        if details {
            if let Some(index) = command.path_index {
                writeln!(self.stream, "  PATH position {}", index + 1)?;
            }
            if let Some(target) = command.resolved_path.as_ref().filter(|_| command.symlink) {
                writeln!(self.stream, "  Resolves to {target:?}")?;
            }
        }
        for item in &command.evidence {
            let confidence = if item.confirmed {
                "confirmed"
            } else {
                "unverified"
            };
            writeln!(
                self.stream,
                "  {} ({confidence}): {} [{:?}]",
                item.owner,
                safe_display(&item.reason),
                item.metadata
            )?;
        }
        Ok(())
    }

    fn records(&mut self, records: &[Record]) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, &records);
        }
        if records.is_empty() {
            writeln!(self.stream, "No registered commands.")?;
        }
        for record in records {
            self.record(record, false)?;
        }
        Ok(())
    }

    fn record(&mut self, record: &Record, details: bool) -> Result<()> {
        let mode = match record.registration {
            Registration::Tracking { .. } => "tracking",
            Registration::Managed { .. } => "managed",
        };
        let version = record.version.as_deref().map(safe_display);
        writeln!(
            self.stream,
            "{}  {}  {:?}{}",
            safe_display(&record.name),
            mode,
            record.path,
            version.map_or_else(String::new, |version| format!("  {version}"))
        )?;
        if details {
            match &record.registration {
                Registration::Tracking { candidate_source } => {
                    if let Some(source) = candidate_source {
                        writeln!(self.stream, "  Candidate source {}", safe_display(source))?;
                    }
                    if let Some(path) = record
                        .resolved_path
                        .as_ref()
                        .filter(|path| **path != record.path)
                    {
                        writeln!(self.stream, "  Resolved at registration {path:?}")?;
                    }
                }
                Registration::Managed { artifact, .. } => self.artifact(artifact)?,
            }
        }
        Ok(())
    }

    fn info(&mut self, entries: &[Info<'_>]) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, &entries);
        }
        for entry in entries {
            if let Some(discovery) = &entry.discovery {
                self.discovery(discovery, true)?;
            } else {
                writeln!(self.stream, "{:?}", entry.path)?;
            }
            if let Some(diagnostic) = &entry.diagnostic {
                writeln!(self.stream, "  {}", safe_display(diagnostic))?;
            }
            if let Some(record) = &entry.registration {
                self.record(record, true)?;
            }
        }
        Ok(())
    }

    fn action(&mut self, action: &Action) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, action);
        }
        self.action_text(action)
    }

    fn action_text(&mut self, action: &Action) -> Result<()> {
        writeln!(
            self.stream,
            "{} {}  {:?}",
            action.status, action.operation, action.record.path
        )?;
        if let Some(artifact) = &action.artifact {
            self.artifact(artifact)?;
        }
        if let Some(version) = &action.version {
            writeln!(self.stream, "  Version {}", safe_display(version))?;
        }
        if let Some(reason) = &action.reason {
            writeln!(self.stream, "  {}", safe_display(reason))?;
        }
        if let Some(impact) = &action.impact {
            if !impact.launcher_verified {
                writeln!(
                    self.stream,
                    "  The launcher matches a manager name. Its identity is unverified."
                )?;
            }
            writeln!(
                self.stream,
                "  {} entries found in the {} inventory",
                impact.dependents.len(),
                impact.manager
            )?;
            if !impact.inventory_complete {
                writeln!(
                    self.stream,
                    "  The inventory may omit tools outside the known installation directories."
                )?;
            }
            for dependent in &impact.dependents {
                writeln!(self.stream, "  {:?}", dependent.path)?;
            }
        }
        Ok(())
    }

    fn install(&mut self, action: &InstallAction) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, action);
        }
        writeln!(self.stream, "{} install  {:?}", action.status, action.path)?;
        self.artifact(&action.artifact)?;
        if let Some(version) = &action.version {
            writeln!(self.stream, "  Version {}", safe_display(version))?;
        }
        if action.status == "planned" {
            writeln!(self.stream, "  {}", action.verification)?;
        }
        Ok(())
    }

    fn artifact(&mut self, artifact: &artifact::Artifact) -> Result<()> {
        writeln!(
            self.stream,
            "  Source {}",
            safe_display(&artifact.source.label())
        )?;
        writeln!(self.stream, "  SHA-256 {}", artifact.sha256)?;
        if let Some(installer) = &artifact.installer_sha256 {
            writeln!(self.stream, "  Installer SHA-256 {installer}")?;
        }
        Ok(())
    }

    fn inspection(&mut self, inspection: &installer::Inspection) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, inspection);
        }
        inspection.write(&mut self.stream)?;
        Ok(())
    }

    fn installer(&mut self, plan: &installer::Plan) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, plan);
        }
        plan.write(&mut self.stream)?;
        Ok(())
    }

    fn installer_url_preview(&mut self, source: &artifact::Source) -> Result<()> {
        if self.json {
            return show_json(
                &mut self.stream,
                &serde_json::json!({
                    "operation": "install_script",
                    "status": "planned",
                    "source": source,
                    "requires_confirmation": true,
                    "allow_network": true
                }),
            );
        }
        writeln!(
            self.stream,
            "Planned interactive installer from {}",
            safe_display(&source.label())
        )?;
        writeln!(
            self.stream,
            "  After you review and approve the script, cpm will run it in a temporary home with outbound network enabled."
        )?;
        writeln!(
            self.stream,
            "  cpm will import one native executable from the installer bin directories."
        )?;
        Ok(())
    }

    fn upgrades(&mut self, actions: &[Action]) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, &actions);
        }
        if actions.is_empty() {
            writeln!(self.stream, "No upgrades to process.")?;
        }
        for action in actions {
            self.action_text(action)?;
        }
        Ok(())
    }

    fn outdated(&mut self, checks: &[updates::Check]) -> Result<()> {
        if self.json {
            return show_json(&mut self.stream, &checks);
        }
        if checks.is_empty() {
            writeln!(self.stream, "No registrations to check.")?;
        }
        for check in checks {
            write!(
                self.stream,
                "{}  {}",
                safe_display(&check.name),
                check.status
            )?;
            if let Some(latest) = &check.latest_version {
                let current = check.current_version.as_deref().unwrap_or("unknown");
                write!(
                    self.stream,
                    "  {} -> {}",
                    safe_display(current),
                    safe_display(latest)
                )?;
            }
            writeln!(self.stream, "  {:?}", check.path)?;
            writeln!(self.stream, "  {}", safe_display(&check.reason))?;
        }
        Ok(())
    }
}
