use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result, bail, ensure};

use super::{
    Inspection, Plan, Workspace, guided, normalize_digest, read_script, require_sandbox,
    stage_output,
};
use crate::artifact::{Source, validate_installer_output};
use crate::cli::{Selection, Upgrade};
use crate::environment::Environment;
use crate::operations::{replace_executable, select_record, verify_owned};
use crate::registry::{Access, Record, Registration, Store};

pub enum UpgradeResult {
    Inspection(Inspection),
    Plan(Plan),
    Cancelled,
}

pub fn find_upgrade(env: &Environment, args: &Upgrade) -> Result<Option<Record>> {
    let Some(name) = args.name.as_ref() else {
        ensure!(
            !args.installer.script,
            "Provide a command name for an installer upgrade"
        );
        return Ok(None);
    };
    if !args.installer.script && (args.sha256.is_some() || args.source.is_some()) {
        return Ok(None);
    }

    let store = Store::open(&env.data_dir()?, Access::Read)?;
    let selection = Selection {
        name: name.clone(),
        path: args.path.clone(),
    };
    let record = select_record(env, &store, &selection)?;
    if record
        .managed()
        .is_some_and(|(artifact, _)| artifact.installer_sha256.is_some())
    {
        if !args.installer.inspect {
            verify_owned(env, &store, record)?;
        }
        Ok(Some(record.clone()))
    } else {
        ensure!(
            !args.installer.script,
            "The selected record was not installed from a shell installer"
        );
        Ok(None)
    }
}

pub fn upgrade(
    env: &Environment,
    before: Record,
    args: &Upgrade,
    json: bool,
) -> Result<UpgradeResult> {
    let (current, fingerprint) = before
        .managed()
        .context("Expected a managed installer record")?;
    let source = match args.source.as_deref() {
        Some(path) => Source::parse(path, env)?,
        None => current.source.clone(),
    };
    let script_sha256 = normalize_digest(&source, args.sha256.as_deref())?;
    if args.installer.inspect {
        return read_script(source, script_sha256.as_deref()).map(UpgradeResult::Inspection);
    }
    let approved = args.installer.approve_script;
    ensure!(
        !approved || script_sha256.is_some(),
        "Supply the reviewed script SHA-256 with --approve-script"
    );

    let recipe = current.installer.as_ref();
    let output = args
        .installer
        .output
        .clone()
        .or_else(|| recipe.map(|recipe| recipe.output.clone()));
    if let Some(output) = &output {
        validate_installer_output(output)?;
    }
    let mut plan = Plan {
        operation: "upgrade_script",
        status: "planned",
        name: before.name.clone(),
        path: before.path.clone(),
        version: args.version.clone(),
        expected_output_sha256: normalize_digest(&source, args.installer.output_sha256.as_deref())?,
        script_sha256,
        installed_sha256: None,
        source,
        output,
        shell: args
            .installer
            .shell
            .or_else(|| recipe.and_then(|recipe| recipe.shell)),
        args: if args.installer.script_arg.is_empty() {
            recipe.map_or_else(Vec::new, |recipe| recipe.args.clone())
        } else {
            args.installer.script_arg.clone()
        },
        allow_network: args.installer.allow_network
            || recipe.map_or(!approved, |recipe| recipe.allow_network),
        profile: recipe.and_then(|recipe| recipe.profile),
    };
    if args.dry_run {
        return Ok(UpgradeResult::Plan(plan));
    }
    ensure!(
        approved || (!json && io::stdin().is_terminal() && io::stderr().is_terminal()),
        "Installer upgrades require an interactive terminal, or --script, --sha256 and --approve-script after review"
    );
    require_sandbox()?;

    let inspection = read_script(plan.source.clone(), plan.script_sha256.as_deref())?;
    plan.script_sha256 = Some(inspection.sha256.clone());
    if plan.shell.is_none() {
        guided::interpreter(&inspection.contents)?;
    }
    if !json {
        let mut terminal = io::stderr().lock();
        if !approved {
            inspection.write(&mut terminal)?;
        }
        plan.write(&mut terminal)?;
        if !approved
            && guided::prompt(
                &mut io::stdin().lock(),
                &mut terminal,
                "Run this installer to update the command? Type yes to approve: ",
            )?
            .trim()
                != "yes"
        {
            writeln!(terminal, "Upgrade cancelled.")?;
            return Ok(UpgradeResult::Cancelled);
        }
    }

    let workspace = Workspace::new(&std::env::temp_dir(), &inspection.contents)?;
    workspace.run_plan(&plan, &inspection.contents)?;
    if plan.output.is_none() {
        let outputs = guided::discover_outputs(&workspace.work, Some(&plan.name));
        match outputs.as_slice() {
            [path] => plan.output = Some(path.clone()),
            [] => bail!(
                "Installer did not produce {:?} in its bin directories; specify --script --output to select the executable",
                plan.name
            ),
            _ => bail!(
                "Installer produced multiple outputs named {:?}; specify --script --output: {outputs:?}",
                plan.name
            ),
        }
    }

    let mut store = Store::open(&env.data_dir()?, Access::Write)?;
    ensure!(
        store.registry.records.contains(&before),
        "The registration changed during installer review; run the upgrade again"
    );
    verify_owned(env, &store, &before)?;
    let (artifact, staged) = stage_output(&store, &workspace.work, &plan)?;
    plan.installed_sha256 = Some(artifact.sha256.clone());
    if artifact.sha256 == current.sha256 {
        let record = Record {
            version: plan.version.clone().or_else(|| before.version.clone()),
            registration: Registration::Managed {
                artifact,
                fingerprint: fingerprint.clone(),
            },
            ..before.clone()
        };
        if record != before {
            store.save(&plan.path, Some(record))?;
        }
        plan.status = "unchanged";
    } else {
        replace_executable(
            env,
            &mut store,
            before,
            artifact,
            plan.version.clone(),
            staged,
        )?;
        plan.status = "completed";
    }
    Ok(UpgradeResult::Plan(plan))
}
