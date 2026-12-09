use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::artifact::{Artifact, Fingerprint, Source, hash};
use crate::cli::{Selection, Upgrade};
use crate::environment::Environment;
use crate::fsutil::{canonical_entry, command_name, open_regular, path_serde, read_json};
use crate::management::{Impact, impact};
use crate::owners::Owners;
use crate::registry::{Record, Registration, Store, path_is_absent, valid_managed_name};
use crate::scan::{Classification, CommandKind, Discovery, inspect_named, scan};

#[derive(Serialize)]
pub struct Info<'a> {
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub discovery: Option<Discovery>,
    pub registration: Option<&'a Record>,
    pub diagnostic: Option<String>,
}

pub fn info<'a>(
    env: &Environment,
    store: &'a Store,
    selection: &Selection,
) -> Result<Vec<Info<'a>>> {
    let path = selection_path(env, selection);
    let owners = Owners::new(env, &store.root, &store.registry);
    let mut paths = Vec::new();
    let mut result = Vec::new();
    for discovery in scan(env, &owners, true, Some(&selection.name)).commands {
        if path.as_ref().is_some_and(|p| p != &discovery.path) {
            continue;
        }
        paths.push(discovery.path.clone());
        result.push(Info {
            path: discovery.path.clone(),
            registration: store
                .registry
                .records
                .iter()
                .find(|record| record.path == discovery.path),
            discovery: Some(discovery),
            diagnostic: None,
        });
    }
    for record in matching_records(env, store, selection) {
        if !paths.contains(&record.path) {
            paths.push(record.path.clone());
            result.push(inspect_info(
                env,
                record.path.clone(),
                &record.name,
                &owners,
                Some(record),
            ));
        }
    }
    if let Some(path) = path.filter(|path| !paths.contains(path)) {
        let info = inspect_info(env, path, &selection.name, &owners, None);
        if let Some(discovery) = &info.discovery {
            ensure!(
                discovery.name == selection.name,
                "Command name does not match {:?}",
                info.path
            );
        }
        result.push(info);
    }
    ensure!(
        !result.is_empty(),
        "No executable or registration named {:?}",
        selection.name
    );
    Ok(result)
}

fn inspect_info<'a>(
    env: &Environment,
    path: PathBuf,
    name: &str,
    owners: &Owners,
    registration: Option<&'a Record>,
) -> Info<'a> {
    let (discovery, diagnostic) = match inspect_named(env, path.clone(), name, owners) {
        Ok(Some(discovery)) => (Some(discovery), None),
        Ok(None) => (
            None,
            Some("Path does not contain an executable or a symbolic link".into()),
        ),
        Err(error) => (None, Some(format!("Cannot inspect the path: {error}"))),
    };
    Info {
        path,
        discovery,
        registration,
        diagnostic,
    }
}

#[derive(Serialize)]
pub struct Action {
    pub operation: &'static str,
    pub status: &'static str,
    pub record: Record,
    pub artifact: Option<Artifact>,
    pub version: Option<String>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<Impact>,
}

impl Action {
    pub(crate) fn new(operation: &'static str, dry_run: bool, record: Record) -> Self {
        Self {
            operation,
            status: if dry_run { "planned" } else { "completed" },
            record,
            artifact: None,
            version: None,
            reason: None,
            impact: None,
        }
    }

    pub(crate) fn skipped(record: Record, reason: &str) -> Self {
        let mut action = Self::new("upgrade", false, record);
        action.status = "skipped";
        action.reason = Some(reason.into());
        action
    }
}

pub fn adopt(
    env: &Environment,
    store: &mut Store,
    selection: &Selection,
    version: Option<String>,
    source: Option<String>,
    dry_run: bool,
) -> Result<Action> {
    let mut candidates = {
        let owners = Owners::new(env, &store.root, &store.registry);
        match selection_path(env, selection) {
            Some(path) => inspect_named(env, path, &selection.name, &owners)?
                .into_iter()
                .collect(),
            None => scan(env, &owners, true, Some(&selection.name)).commands,
        }
    };
    ensure!(
        candidates.len() <= 1,
        "Multiple executable paths match {:?}; pass --path to select one: {}",
        selection.name,
        candidates
            .iter()
            .map(|item| format!("{:?}", item.path))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let candidate = candidates
        .pop()
        .with_context(|| format!("No executable named {:?}", selection.name))?;
    ensure!(
        candidate.name == selection.name,
        "Command name does not match {:?}",
        candidate.path
    );
    ensure!(
        candidate.classification == Classification::UnmanagedCandidate,
        "{:?} is classified as {}; run cpm info for ownership evidence",
        candidate.path,
        candidate.classification.label()
    );
    ensure!(
        store
            .registry
            .records
            .iter()
            .all(|record| record.path != candidate.path),
        "An executable is already registered at {:?}",
        candidate.path
    );
    let record = Record {
        name: candidate.name,
        kind: candidate.kind,
        path: candidate.path,
        resolved_path: candidate.resolved_path,
        version,
        registration: Registration::Tracking {
            candidate_source: source,
        },
    };
    if !dry_run {
        store.save(&record.path, Some(record.clone()))?;
    }
    Ok(Action::new("adopt", dry_run, record))
}

pub fn untrack(
    env: &Environment,
    store: &mut Store,
    selection: &Selection,
    dry_run: bool,
) -> Result<Action> {
    let record = select_record(env, store, selection)?.clone();
    if !dry_run {
        store.save(&record.path, None)?;
    }
    let mut action = Action::new("untrack", dry_run, record);
    action.reason = Some("Keep the executable and remove its registration".into());
    Ok(action)
}

#[derive(Serialize)]
pub struct InstallAction {
    pub operation: &'static str,
    pub status: &'static str,
    pub name: String,
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub version: Option<String>,
    pub artifact: Artifact,
    pub verification: &'static str,
}

pub fn install(
    env: &Environment,
    store: &mut Store,
    name: String,
    source: &Path,
    sha256: &str,
    version: Option<String>,
    dry_run: bool,
) -> Result<InstallAction> {
    let artifact = Artifact::new(Source::parse(source, env)?, sha256)?;
    let path = install_path(store, &name)?;
    if !dry_run {
        let staged = artifact.stage(&store.staging()?)?;
        publish_install(
            store,
            path.clone(),
            version.clone(),
            artifact.clone(),
            staged,
        )?;
    }
    Ok(InstallAction {
        operation: "install",
        status: if dry_run { "planned" } else { "completed" },
        name,
        path,
        version,
        artifact,
        verification: "Compare the SHA-256 pin with a checksum from the publisher using a trusted channel.",
    })
}

pub(crate) fn install_path(store: &Store, name: &str) -> Result<PathBuf> {
    ensure!(
        valid_managed_name(name),
        "Use a name of up to 128 ASCII letters, digits, dots, dashes or underscores starting with a letter or digit"
    );
    let path = store.bin(false)?.join(name);
    ensure!(
        path_is_absent(&path)?
            && store
                .registry
                .records
                .iter()
                .all(|record| record.path != path),
        "Refusing to replace an existing file or registration at {:?}",
        path
    );
    Ok(path)
}

pub fn self_install(env: &Environment, store: &mut Store, dry_run: bool) -> Result<InstallAction> {
    let running = std::env::current_exe()?.canonicalize()?;
    let digest = hash(open_regular(&running)?, &mut io::sink())?;
    install(
        env,
        store,
        "cpm".into(),
        &running,
        &digest,
        Some(env!("CARGO_PKG_VERSION").into()),
        dry_run,
    )
}

pub(crate) fn publish_install(
    store: &mut Store,
    path: PathBuf,
    version: Option<String>,
    artifact: Artifact,
    (file, fingerprint): (NamedTempFile, Fingerprint),
) -> Result<()> {
    store.bin(true)?;
    let record = Record {
        name: command_name(&path),
        kind: CommandKind::Executable,
        resolved_path: Some(path.clone()),
        path,
        version,
        registration: Registration::Managed {
            artifact,
            fingerprint,
        },
    };
    store.change_file(None, Some(record), move |path| {
        file.persist_noclobber(path)
            .with_context(|| format!("Cannot install at {path:?}"))?;
        Ok(())
    })
}

pub fn uninstall(
    env: &Environment,
    store: &mut Store,
    selection: &Selection,
    dry_run: bool,
    keep_dependents: bool,
) -> Result<Action> {
    let record = select_record(env, store, selection)?.clone();
    verify_owned(env, store, &record)?;
    let impact = impact(env, store, &record.name, &record.path);
    let blocked = impact
        .as_ref()
        .is_some_and(|impact| impact.acknowledgement_required)
        && !keep_dependents;
    let reason = "Review the dependent tools with --dry-run; use --keep-dependents to remove only this launcher";
    if !dry_run {
        ensure!(!blocked, "{reason}");
        store.change_file(Some(record.clone()), None, |path| {
            fs::remove_file(path)
                .with_context(|| format!("Cannot remove managed executable {path:?}"))
        })?;
    }
    let mut action = Action::new("uninstall", dry_run, record);
    if blocked {
        action.status = "blocked";
        action.reason = Some(reason.into());
    } else if impact.is_some() {
        action.reason = Some("Only the registered launcher is removed. Dependent files and their registrations are kept.".into());
    }
    action.impact = impact;
    Ok(action)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradePin {
    name: String,
    source: Option<PathBuf>,
    sha256: String,
    version: Option<String>,
}

pub fn upgrade(env: &Environment, store: &mut Store, args: Upgrade) -> Result<Vec<Action>> {
    ensure!(
        args.sha256.is_some() || (args.source.is_none() && args.version.is_none()),
        "Supply --sha256 for a standalone replacement, or use --script for an installer"
    );
    let selection = args.name.map(|name| Selection {
        name,
        path: args.path,
    });
    let pins: Vec<(Record, UpgradePin)> = if let Some(manifest) = args.manifest {
        let pins: Vec<UpgradePin> = read_json(&manifest)
            .with_context(|| format!("Cannot read upgrade manifest {manifest:?}"))?;
        let mut seen = HashSet::new();
        pins.into_iter()
            .map(|pin| {
                ensure!(
                    seen.insert(pin.name.clone()),
                    "Duplicate upgrade pin for {:?}",
                    pin.name
                );
                let record = store
                    .registry
                    .records
                    .iter()
                    .find(|record| record.name == pin.name && record.managed().is_some())
                    .with_context(|| format!("No Managed registration for {:?}", pin.name))?;
                Ok((record.clone(), pin))
            })
            .collect::<Result<_>>()?
    } else if let (Some(selection), Some(sha256)) = (&selection, args.sha256) {
        let record = select_record(env, store, selection)?.clone();
        vec![(
            record,
            UpgradePin {
                name: selection.name.clone(),
                source: args.source,
                sha256,
                version: args.version,
            },
        )]
    } else {
        bail!("Supply --sha256 for the replacement executable or use --manifest");
    };

    let plans = pins
        .into_iter()
        .map(|(record, pin)| {
            let (current, _) = record
                .managed()
                .context("Tracking registrations have no update rights")?;
            verify_owned(env, store, &record)?;
            let source = match pin.source.as_deref() {
                Some(source) => Source::parse(source, env)?,
                None => {
                    ensure!(current.installer_sha256.is_none(),
                        "Supply a standalone replacement executable with --source for script-installed command {:?}", record.name);
                    current.source.clone()
                }
            };
            let replacement = Artifact::new(source, &pin.sha256)?;
            let unchanged = replacement.sha256 == current.sha256;
            Ok((record, replacement, pin.version, unchanged))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut actions = Vec::new();
    for (record, artifact, version, unchanged) in plans {
        if unchanged {
            actions.push(Action::skipped(
                record,
                "The installed executable already matches the replacement SHA-256",
            ));
            continue;
        }
        let mut action = Action::new("upgrade", args.dry_run, record.clone());
        action.artifact = Some(artifact.clone());
        action.version = version.clone();
        if !args.dry_run {
            let staged = artifact.stage(&store.staging()?)?;
            action.record = replace_executable(env, store, record, artifact, version, staged)?;
        }
        actions.push(action);
    }
    Ok(actions)
}

pub(crate) fn replace_executable(
    env: &Environment,
    store: &mut Store,
    record: Record,
    artifact: Artifact,
    version: Option<String>,
    (file, fingerprint): (NamedTempFile, Fingerprint),
) -> Result<Record> {
    verify_owned(env, store, &record)?;
    let after = Record {
        version,
        registration: Registration::Managed {
            artifact,
            fingerprint,
        },
        ..record.clone()
    };
    store.change_file(Some(record), Some(after.clone()), move |path| {
        file.persist(path)
            .with_context(|| format!("Cannot replace managed executable {path:?}"))?;
        Ok(())
    })?;
    Ok(after)
}

pub(crate) fn verify_owned(env: &Environment, store: &Store, record: &Record) -> Result<()> {
    store.bin(false)?;
    record.verify_file()?;
    let owners = Owners::new(env, &store.root, &store.registry);
    if let Some(evidence) = owners
        .detect(&record.path, Some(&record.path))
        .into_iter()
        .find(|e| e.owner != "cpm")
    {
        bail!(
            "Refusing to modify {:?} because {} reported: {}",
            record.path,
            evidence.owner,
            evidence.reason
        );
    }
    Ok(())
}

fn selection_path(env: &Environment, selection: &Selection) -> Option<PathBuf> {
    selection.path.as_deref().map(|path| {
        let path = env.absolute(path);
        canonical_entry(&path).unwrap_or(path)
    })
}

fn matching_records<'a>(
    env: &Environment,
    store: &'a Store,
    selection: &Selection,
) -> Vec<&'a Record> {
    let path = selection_path(env, selection);
    store
        .registry
        .records
        .iter()
        .filter(|record| {
            record.name == selection.name && path.as_ref().is_none_or(|path| path == &record.path)
        })
        .collect()
}

pub(crate) fn select_record<'a>(
    env: &Environment,
    store: &'a Store,
    selection: &Selection,
) -> Result<&'a Record> {
    let matches = matching_records(env, store, selection);
    match matches.as_slice() {
        [record] => Ok(record),
        [] => bail!("No registration matches {:?}", selection.name),
        _ => bail!(
            "Multiple registrations match {:?}; pass --path to select one: {}",
            selection.name,
            matches
                .iter()
                .map(|record| format!("{:?}", record.path))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

pub fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error.chain().any(|error| {
        error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
    })
}
