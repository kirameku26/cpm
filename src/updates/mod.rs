mod github;
mod self_update;

pub(crate) use self_update::{self_check, self_update};

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde::Serialize;

use crate::artifact::{Artifact, Source};
use crate::cli::{Downgrade, Selection, UpdateSelection, Upgrade};
use crate::environment::Environment;
use crate::fsutil::path_serde;
use crate::installer;
use crate::operations::{Action, replace_executable, select_record, verify_owned};
use crate::registry::{Access, Record, Store};

#[derive(Serialize)]
pub(crate) struct Check {
    pub name: String,
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    pub status: &'static str,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<Artifact>,
}

impl Check {
    fn new(record: &Record) -> Self {
        Self {
            name: record.name.clone(),
            path: record.path.clone(),
            current_version: record.version.clone(),
            latest_version: None,
            status: "skipped",
            reason: String::new(),
            replacement: None,
        }
    }

    fn report(mut self, status: &'static str, reason: impl Into<String>) -> Self {
        self.status = status;
        self.reason = reason.into();
        self
    }
}

fn records(env: &Environment, selection: Option<Selection>) -> Result<Vec<Record>> {
    let store = Store::open(&env.data_dir()?, Access::Read)?;
    match selection {
        Some(selection) => Ok(vec![select_record(env, &store, &selection)?.clone()]),
        None => Ok(store.registry.records),
    }
}

pub(crate) fn outdated(env: &Environment, selection: &UpdateSelection) -> Result<Vec<Check>> {
    let mut checker = Checker::new(github::fetch_latest);
    Ok(records(env, selection.selected())?
        .iter()
        .map(|record| checker.check(record, true))
        .collect())
}

pub(crate) fn upgrade(env: &Environment, args: &Upgrade) -> Result<Vec<Action>> {
    let selection = args.name.clone().map(|name| Selection {
        name,
        path: args.path.clone(),
    });
    let records = records(env, selection)?;
    let mut checker = Checker::new(github::fetch_latest);
    records
        .into_iter()
        .map(|record| {
            let check = checker.check(&record, false);
            match check.replacement {
                Some(replacement) => apply(
                    env,
                    record,
                    "upgrade",
                    replacement,
                    check.latest_version,
                    args.dry_run,
                ),
                None => {
                    let mut action = Action::skipped(record, &check.reason);
                    if check.status == "check_failed" || check.status == "review_required" {
                        action.status = check.status;
                    }
                    Ok(action)
                }
            }
        })
        .collect()
}

pub(crate) fn downgrade(env: &Environment, args: &Downgrade) -> Result<Action> {
    let (record, url) = {
        let store = Store::open(&env.data_dir()?, Access::Read)?;
        let record = select_record(env, &store, &args.selection)?;
        let (artifact, _) = record
            .managed()
            .context("Downgrades require a Managed registration")?;
        ensure!(
            artifact.installer_sha256.is_none(),
            "Downgrades require a standalone binary downloaded from GitHub Releases"
        );
        let Source::Https { url } = &artifact.source else {
            anyhow::bail!("Downgrades require a direct GitHub Releases asset URL");
        };
        verify_owned(env, &store, record)?;
        (
            record.clone(),
            Url::parse(url).context("Invalid registered URL")?,
        )
    };
    let source = github::ReleaseSource::parse(&url)
        .context("Downgrades require a direct GitHub Releases asset URL")?;
    let replacement = downgrade_asset(
        &source,
        record.version.as_deref(),
        &args.tag,
        github::fetch_tag,
    )?;
    apply(
        env,
        record,
        "downgrade",
        replacement,
        Some(args.tag.clone()),
        args.dry_run,
    )
}

fn downgrade_asset(
    source: &github::ReleaseSource<'_>,
    version: Option<&str>,
    tag: &str,
    fetch: impl FnOnce(&str, &str, &str) -> Result<github::Release>,
) -> Result<Artifact> {
    let current_tag = source.tag.or(version);
    let current = current_tag.and_then(github::stable_version).context(
        "The installed version needs a comparable numeric release tag or a recorded version",
    )?;
    let target =
        github::stable_version(tag).context("Supply the exact numeric tag of a stable release")?;
    ensure!(
        target < current,
        "The requested release must be older than the installed version"
    );
    let release = fetch(source.owner, source.repo, tag)?;
    ensure!(
        release.tag_name == tag,
        "GitHub returned a different release tag"
    );
    ensure!(
        !release.draft && !release.prerelease,
        "Downgrades require a published stable release"
    );
    source.asset(&release, current_tag)
}

fn apply(
    env: &Environment,
    record: Record,
    operation: &'static str,
    replacement: Artifact,
    version: Option<String>,
    dry_run: bool,
) -> Result<Action> {
    let data = env.data_dir()?;
    let mut action = Action::new(operation, dry_run, record.clone());
    action.artifact = Some(replacement.clone());
    action.version = version.clone();
    let store = Store::open(&data, Access::Read)?;
    ensure!(
        store.registry.records.contains(&record),
        "The registration changed during the update check"
    );
    verify_owned(env, &store, &record)?;
    drop(store);
    if !dry_run {
        let staging = Store::open(&data, Access::Write)?.staging()?;
        let staged = replacement.stage(&staging)?;
        let mut store = Store::open(&data, Access::Write)?;
        ensure!(
            store.registry.records.contains(&record),
            "The registration changed during the update download"
        );
        action.record = replace_executable(env, &mut store, record, replacement, version, staged)?;
    }
    Ok(action)
}

struct Checker<F> {
    latest: HashMap<(String, String), Result<github::Release>>,
    fetch: F,
}

impl<F: Fn(&str, &str) -> Result<github::Release>> Checker<F> {
    fn new(fetch: F) -> Self {
        Self {
            latest: HashMap::new(),
            fetch,
        }
    }

    fn check(&mut self, record: &Record, compare_scripts: bool) -> Check {
        let check = Check::new(record);
        let Some((artifact, _)) = record.managed() else {
            return check.report("skipped", "Tracking registrations have no update rights");
        };
        if let Some(installed_sha256) = &artifact.installer_sha256 {
            if !compare_scripts {
                return check.report(
                    "skipped",
                    "Run cpm upgrade with this command's name to review its installer",
                );
            }
            return match record.verify_file().and_then(|()| installer::read_script(artifact.source.clone(), None)) {
                Ok(inspection) if &inspection.sha256 != installed_sha256 => check.report(
                    "installer_changed", "The installer contents changed. Run cpm upgrade with this command's name to review it",
                ),
                Ok(_) => check.report("installer_unchanged", "The installer contents match the recorded SHA-256. The version it downloads is unknown"),
                Err(error) => check.report("check_failed", format!("{error:#}")),
            };
        }
        let Source::Https { url } = &artifact.source else {
            return check.report(
                "skipped",
                "Local binary sources need an explicit replacement SHA-256",
            );
        };
        let Some(url) = Url::parse(url).ok() else {
            return check.report("check_failed", "Invalid registered URL");
        };
        let Some(source) = github::ReleaseSource::parse(&url) else {
            return check.report(
                "skipped",
                "No verified update method for this URL. Supply an explicit replacement SHA-256",
            );
        };
        if let Err(error) = record.verify_file() {
            return check.report("check_failed", format!("{error:#}"));
        }
        let mut check = check;
        if let Some(tag) = source.tag {
            check.current_version = Some(tag.to_owned());
        }
        let key = (
            source.owner.to_ascii_lowercase(),
            source.repo.to_ascii_lowercase(),
        );
        let release = self
            .latest
            .entry(key)
            .or_insert_with(|| (self.fetch)(source.owner, source.repo));
        let release = match release {
            Ok(release) => release,
            Err(error) => return check.report("check_failed", format!("{error:#}")),
        };
        assess(check, &source, artifact, release)
    }
}

fn assess(
    mut check: Check,
    source: &github::ReleaseSource<'_>,
    installed: &Artifact,
    release: &github::Release,
) -> Check {
    check.latest_version = Some(release.tag_name.clone());
    if release.prerelease || release.draft {
        return check.report(
            "review_required",
            "Automatic updates require a published stable release",
        );
    }
    let replacement = match source.asset(release, check.current_version.as_deref()) {
        Ok(replacement) => replacement,
        Err(error) => return check.report("review_required", format!("{error:#}")),
    };
    if replacement.sha256 == installed.sha256 {
        return check.report(
            "up_to_date",
            "The installed executable matches the latest release SHA-256",
        );
    }
    let current = check
        .current_version
        .as_deref()
        .and_then(github::stable_version);
    let latest = github::stable_version(&release.tag_name);
    match current.zip(latest) {
        Some((current, latest)) if latest > current => {
            check.replacement = Some(replacement);
            check.report("update_available", "A newer release provides a SHA-256 for this asset")
        }
        Some((current, latest)) if latest == current => check.report("review_required", "The same version now has a different SHA-256. Review an explicit replacement"),
        Some(_) => check.report("review_required", "The latest release is older than the installed version"),
        None => check.report("review_required", "The installed and latest versions need comparable numeric release tags or a recorded version"),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::artifact::hash;
    use crate::operations::install;
    use crate::registry::Registration;
    use crate::scan::CommandKind;

    const PIN: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const NEW_PIN: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn asset(tag: &str, name: &str, digest: Option<&str>) -> serde_json::Value {
        json!({
            "name": name,
            "state": "uploaded",
            "browser_download_url": format!("https://github.com/example/tool/releases/download/{tag}/{name}"),
            "digest": digest.map(|digest| format!("sha256:{digest}")),
        })
    }

    fn release(tag: &str, prerelease: bool, assets: Vec<serde_json::Value>) -> github::Release {
        serde_json::from_value(
            json!({"tag_name": tag, "draft": false, "prerelease": prerelease, "assets": assets}),
        )
        .unwrap()
    }

    fn status(url: &str, version: Option<&str>, release: github::Release) -> Check {
        let parsed = Url::parse(url).unwrap();
        let source = github::ReleaseSource::parse(&parsed).unwrap();
        let installed = Artifact::new(Source::Https { url: url.into() }, PIN).unwrap();
        let check = Check {
            name: "tool".into(),
            path: PathBuf::from("/test/bin/tool"),
            current_version: source.tag.or(version).map(str::to_owned),
            latest_version: None,
            status: "skipped",
            reason: String::new(),
            replacement: None,
        };
        assess(check, &source, &installed, &release)
    }

    #[test]
    fn matches_only_the_same_platform_asset_and_a_newer_stable_release() {
        let url =
            "https://github.com/example/tool/releases/download/v1.9.0/tool-v1.9.0-linux-arm64";
        let new = "tool-v1.10.0-linux-arm64";
        let other = "tool-v1.10.0-macos-arm64";
        let good = asset("v1.10.0", new, Some(NEW_PIN));
        let result = status(
            url,
            None,
            release(
                "v1.10.0",
                false,
                vec![asset("v1.10.0", other, Some(PIN)), good.clone()],
            ),
        );
        assert_eq!(result.status, "update_available");
        assert_eq!(result.replacement.unwrap().sha256, NEW_PIN);
        for release in [
            release(
                "v1.10.0",
                false,
                vec![asset("v1.10.0", other, Some(NEW_PIN))],
            ),
            release("v1.10.0", false, vec![asset("v1.10.0", new, None)]),
            release("v1.10.0", true, vec![good.clone()]),
            release("v1.10.0", false, vec![good.clone(), good.clone()]),
            release(
                "v1.8.0",
                false,
                vec![asset("v1.8.0", "tool-v1.8.0-linux-arm64", Some(NEW_PIN))],
            ),
            release(
                "v1.9.0",
                false,
                vec![asset("v1.9.0", "tool-v1.9.0-linux-arm64", Some(NEW_PIN))],
            ),
        ] {
            let result = status(url, None, release);
            assert_eq!(result.status, "review_required");
            assert!(result.replacement.is_none());
        }
        let mut foreign = good;
        foreign["browser_download_url"] = json!(
            "https://github.com/other/tool/releases/download/v1.10.0/tool-v1.10.0-linux-arm64"
        );
        assert_eq!(
            status(url, None, release("v1.10.0", false, vec![foreign])).status,
            "review_required"
        );
    }

    #[test]
    fn latest_alias_uses_a_recorded_version_or_reports_a_matching_digest() {
        let url = "https://github.com/example/tool/releases/latest/download/tool-linux";
        let check = |version, digest| {
            status(
                url,
                version,
                release(
                    "2026.12.09",
                    false,
                    vec![asset("2026.12.09", "tool-linux", Some(digest))],
                ),
            )
        };
        assert_eq!(check(None, PIN).status, "up_to_date");
        assert_eq!(check(None, NEW_PIN).status, "review_required");
        assert_eq!(
            check(Some("2026.12.08"), NEW_PIN).status,
            "update_available"
        );
        assert_eq!(check(Some("2026.12.10"), NEW_PIN).status, "review_required");
    }

    fn native_fixture(marker: u8) -> [u8; 64] {
        let mut bytes = [0; 64];
        let architecture = std::env::consts::ARCH;
        if cfg!(target_os = "macos") {
            bytes[..4].copy_from_slice(&0xfeedfacf_u32.to_le_bytes());
            let cpu: u32 = if architecture == "aarch64" {
                0x0100000c
            } else {
                0x01000007
            };
            bytes[4..8].copy_from_slice(&cpu.to_le_bytes());
            bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        } else {
            bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
            let machine: u16 = if architecture == "aarch64" { 183 } else { 62 };
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            bytes[24] = 1;
        }
        bytes[63] = marker;
        bytes
    }

    #[test]
    fn caches_release_checks_and_applies_only_verified_replacements() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let env = Environment::test_home(dir.path());
        let mut store = Store::open(&env.data_dir()?, Access::Write)?;
        let old = native_fixture(1);
        let original = dir.path().join("source");
        fs::write(&original, old)?;
        let pin = hash(&old[..], &mut std::io::sink())?;
        for name in ["tool", "other"] {
            install(&env, &mut store, name.into(), &original, &pin, None, false)?;
        }
        let remote = Artifact::new(
            Source::Https {
                url: "https://github.com/example/tool/releases/download/v1.0.0/tool-linux".into(),
            },
            &pin,
        )?;
        let saved = store.registry.records.clone();
        let mut records = Vec::new();
        for before in saved {
            let fingerprint = before.managed().unwrap().1.clone();
            let path = before.path.clone();
            let record = Record {
                registration: Registration::Managed {
                    artifact: remote.clone(),
                    fingerprint,
                },
                ..before
            };
            store.save(&path, Some(record.clone()))?;
            records.push(record);
        }
        drop(store);
        let requests = Cell::new(0);
        let mut checker = Checker::new(|owner: &str, repo: &str| {
            assert_eq!((owner, repo), ("example", "tool"));
            requests.set(requests.get() + 1);
            Ok(release(
                "v2.0.0",
                false,
                vec![asset("v2.0.0", "tool-linux", Some(NEW_PIN))],
            ))
        });
        for record in &records {
            assert_eq!(checker.check(record, false).status, "update_available");
        }
        assert_eq!(requests.get(), 1);

        let record = records
            .into_iter()
            .find(|record| record.name == "tool")
            .unwrap();
        let path = &record.path;
        let new = native_fixture(2);
        let source = Source::Local {
            path: original.clone(),
        };
        let new_hash = hash(&new[..], &mut std::io::sink())?;
        let replacement = Artifact::new(source, &new_hash)?;
        assert_eq!(
            apply(
                &env,
                record.clone(),
                "upgrade",
                replacement.clone(),
                Some("v2.0.0".into()),
                true
            )?
            .status,
            "planned"
        );
        assert!(
            apply(
                &env,
                record.clone(),
                "upgrade",
                replacement.clone(),
                Some("v2.0.0".into()),
                false
            )
            .is_err()
        );
        assert_eq!(fs::read(path)?, old);
        fs::write(&original, new)?;
        let action = apply(
            &env,
            record.clone(),
            "upgrade",
            replacement.clone(),
            Some("v2.0.0".into()),
            false,
        )?;
        assert_eq!(action.status, "completed");
        assert_eq!(action.record.version.as_deref(), Some("v2.0.0"));
        assert_eq!(fs::read(path)?, new);
        assert!(apply(&env, record, "upgrade", replacement, None, false).is_err());
        Ok(())
    }

    #[test]
    fn downgrade_requires_an_exact_older_stable_tag_and_a_matching_digest() -> Result<()> {
        let url = Url::parse(
            "https://github.com/example/tool/releases/download/v2.1.0/tool-v2.1.0-linux-arm64",
        )?;
        let source = github::ReleaseSource::parse(&url).unwrap();
        let older = asset("v2.0.0", "tool-v2.0.0-linux-arm64", Some(PIN));
        let plan = downgrade_asset(&source, None, "v2.0.0", |owner, repo, tag| {
            assert_eq!((owner, repo, tag), ("example", "tool", "v2.0.0"));
            Ok(release(tag, false, vec![older.clone()]))
        })?;
        assert_eq!(plan.sha256, PIN);
        assert!(
            plan.source
                .label()
                .ends_with("/v2.0.0/tool-v2.0.0-linux-arm64")
        );
        for invalid in ["v2.1.0", "v2.2.0", "v2.0.0-rc.1"] {
            assert!(
                downgrade_asset(&source, None, invalid, |_, _, _| panic!(
                    "An invalid tag must not be queried"
                ))
                .is_err()
            );
        }
        for denied in [
            release("v1.0.0", false, vec![older.clone()]),
            release("v2.0.0", true, vec![older]),
            release(
                "v2.0.0",
                false,
                vec![asset("v2.0.0", "tool-v2.0.0-linux-arm64", None)],
            ),
            release(
                "v2.0.0",
                false,
                vec![asset("v2.0.0", "tool-v2.0.0-macos-arm64", Some(PIN))],
            ),
        ] {
            assert!(downgrade_asset(&source, None, "v2.0.0", |_, _, _| Ok(denied)).is_err());
        }

        let url = Url::parse(
            "https://github.com/example/tool/releases/latest/download/tool-v2.1.0-linux-arm64",
        )?;
        let source = github::ReleaseSource::parse(&url).unwrap();
        assert!(
            downgrade_asset(&source, None, "v2.0.0", |_, _, _| panic!(
                "The installed version is unknown"
            ))
            .is_err()
        );
        assert!(
            downgrade_asset(&source, Some("v2.1.0"), "v2.0.0", |_, _, tag| {
                Ok(release(
                    tag,
                    false,
                    vec![asset(tag, "tool-v2.0.0-linux-arm64", Some(PIN))],
                ))
            })
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn unaffiliated_sources_are_not_inferred_from_command_names() {
        let record = Record {
            name: "tool".into(),
            kind: CommandKind::Executable,
            path: Path::new("/test/bin/tool").into(),
            resolved_path: None,
            version: None,
            registration: Registration::Tracking {
                candidate_source: Some("https://github.com/example/tool/releases".into()),
            },
        };
        let mut checker =
            Checker::new(|_: &str, _: &str| panic!("Tracking entry must not be looked up"));
        assert_eq!(checker.check(&record, true).status, "skipped");
        for url in [
            "https://github.com/example/tool/releases",
            "https://github.com.evil.test/example/tool/releases/download/v1.0/tool",
            "https://github.com/example/tool/releases/download/v1.0/tool?other=1",
        ] {
            assert!(github::ReleaseSource::parse(&Url::parse(url).unwrap()).is_none());
        }
    }
}
