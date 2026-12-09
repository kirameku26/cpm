use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;

use super::{Check, apply, assess, github};
use crate::artifact::Source;
use crate::environment::Environment;
use crate::operations::{Action, verify_owned};
use crate::registry::{Access, Record, Store};

const OWNER: &str = "kirameku26";
const REPO: &str = "cpm";

pub(crate) fn self_check(env: &Environment) -> Result<Check> {
    check(env, github::fetch_latest).map(|(_, check)| check)
}

pub(crate) fn self_update(env: &Environment, dry_run: bool) -> Result<Action> {
    let (record, check) = check(env, github::fetch_latest)?;
    if let Some(replacement) = check.replacement {
        return apply(
            env,
            record,
            "self_update",
            replacement,
            check.latest_version,
            dry_run,
        );
    }
    if check.status == "up_to_date" {
        let mut action = Action::new("self_update", dry_run, record);
        action.status = "up_to_date";
        action.reason = Some(check.reason);
        return Ok(action);
    }
    bail!("{}", check.reason)
}

fn check(
    env: &Environment,
    fetch: impl FnOnce(&str, &str) -> Result<github::Release>,
) -> Result<(Record, Check)> {
    let record = {
        let store = Store::open(&env.data_dir()?, Access::Read)?;
        let path = store.bin(false)?.join("cpm");
        let record = store
            .registry
            .records
            .iter()
            .find(|record| record.path == path)
            .context("No managed cpm copy. Run cpm self install first")?;
        verify_owned(env, &store, record)?;
        record.clone()
    };
    let (artifact, _) = record.managed().context("Expected a managed cpm binary")?;
    ensure!(
        artifact.installer_sha256.is_none(),
        "The managed cpm copy must be a standalone binary"
    );
    let release = fetch(OWNER, REPO).context("Cannot check the official cpm releases")?;
    let check = assess_release(
        &record,
        &release,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )?;
    Ok((record, check))
}

fn assess_release(
    record: &Record,
    release: &github::Release,
    os: &str,
    arch: &str,
) -> Result<Check> {
    let (artifact, _) = record.managed().context("Expected a managed cpm binary")?;
    ensure!(
        matches!(os, "macos" | "linux") && matches!(arch, "aarch64" | "x86_64"),
        "Official cpm binaries are available for macOS and Linux on aarch64 and x86-64"
    );
    let url = Url::parse(&format!(
        "https://github.com/{OWNER}/{REPO}/releases/latest/download/cpm-{arch}-{os}"
    ))?;
    let source = github::ReleaseSource::parse(&url).context("Invalid official cpm asset URL")?;
    let mut check = Check::new(record);
    if let Source::Https { url } = &artifact.source
        && let Ok(url) = Url::parse(url)
        && let Some(installed) = github::ReleaseSource::parse(&url)
        && installed.owner.eq_ignore_ascii_case(OWNER)
        && installed.repo.eq_ignore_ascii_case(REPO)
        && let Some(tag) = installed.tag
    {
        check.current_version = Some(tag.to_owned());
    }
    Ok(assess(check, &source, artifact, release))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::*;
    use crate::artifact::{Artifact, stage_executable};
    use crate::operations::publish_install;

    #[test]
    fn a_private_copy_uses_only_its_platform_asset_from_the_official_repository() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let env = Environment::test_home(temporary.path());
        let running = std::env::current_exe()?;
        let mut store = Store::open(&env.data_dir()?, Access::Write)?;
        let path = store.bin(false)?.join("cpm");
        let registry_path = store.root.join("registry.json");
        let (file, fingerprint) =
            stage_executable(fs::File::open(&running)?, &store.staging()?, None)?;
        let artifact = Artifact::new(Source::Local { path: running }, &fingerprint.sha256)?;
        publish_install(
            &mut store,
            path.clone(),
            Some("0.1.0".into()),
            artifact,
            (file, fingerprint),
        )?;
        let registry = fs::read(&registry_path)?;
        drop(store);

        let asset = format!("cpm-{}-{}", std::env::consts::ARCH, std::env::consts::OS);
        let pin = "1111111111111111111111111111111111111111111111111111111111111111";
        let release = |owner: &str| {
            serde_json::from_value(json!({
            "tag_name": "v0.2.0", "draft": false, "prerelease": false,
            "assets": [{
                "name": "cpm-unknown-platform", "state": "uploaded",
                "browser_download_url": "https://github.com/another/cpm/releases/download/v0.2.0/cpm-unknown-platform"
            }, {
                "name": asset, "state": "uploaded", "digest": format!("sha256:{pin}"),
                "browser_download_url": format!("https://github.com/{owner}/cpm/releases/download/v0.2.0/{asset}")
            }]
        })).map_err(anyhow::Error::from)
        };
        let (record, plan) = check(&env, |owner, repo| {
            assert_eq!((owner, repo), ("kirameku26", "cpm"));
            release(owner)
        })?;
        assert_eq!(plan.status, "update_available");
        let replacement = plan.replacement.unwrap();
        assert_eq!(replacement.sha256, pin);
        assert!(replacement.source.label().ends_with(&asset));
        let action = apply(
            &env,
            record.clone(),
            "self_update",
            replacement,
            plan.latest_version,
            true,
        )?;
        assert_eq!(action.operation, "self_update");
        assert_eq!(action.status, "planned");
        record.verify_file()?;
        assert_eq!(fs::read(registry_path)?, registry);
        let (_, plan) = check(&env, |_, _| release("another"))?;
        assert_eq!(plan.status, "review_required");
        assert!(plan.replacement.is_none());
        Ok(())
    }
}
