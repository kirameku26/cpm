use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde::Deserialize;

use crate::artifact::{Artifact, Source};
use crate::fsutil::METADATA_LIMIT;

pub(super) struct ReleaseSource<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub tag: Option<&'a str>,
    asset: &'a str,
}

impl<'a> ReleaseSource<'a> {
    pub(super) fn parse(url: &'a Url) -> Option<Self> {
        if url.scheme() != "https"
            || url.host_str() != Some("github.com")
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let parts: Vec<_> = url.path_segments()?.collect();
        let (owner, repo, tag, asset) = match parts.as_slice() {
            [owner, repo, "releases", "download", tag, asset] => {
                (*owner, *repo, Some(*tag), *asset)
            }
            [owner, repo, "releases", "latest", "download", asset] => (*owner, *repo, None, *asset),
            _ => return None,
        };
        [Some(owner), Some(repo), tag, Some(asset)]
            .into_iter()
            .flatten()
            .all(simple_segment)
            .then_some(Self {
                owner,
                repo,
                tag,
                asset,
            })
    }

    pub(super) fn asset(
        &self,
        release: &Release,
        current_version: Option<&str>,
    ) -> Result<Artifact> {
        let mut names = vec![self.asset.to_owned()];
        if let Some(tag) = self.tag.or(current_version) {
            let patterns = [
                (tag, release.tag_name.as_str()),
                (untag(tag), untag(&release.tag_name)),
            ];
            names.extend(
                patterns
                    .into_iter()
                    .filter_map(|(old, new)| substitute_version(self.asset, old, new)),
            );
        }
        let mut matches = release
            .assets
            .iter()
            .filter(|asset| names.contains(&asset.name));
        let asset = matches
            .next()
            .context("The release has no matching asset")?;
        ensure!(
            matches.next().is_none(),
            "The release has multiple matching assets"
        );
        ensure!(
            asset.state == "uploaded",
            "The matching asset is not ready to download"
        );
        let url = Url::parse(&asset.browser_download_url).context("Invalid GitHub asset URL")?;
        let path = ReleaseSource::parse(&url).context("Expected a versioned GitHub asset URL")?;
        ensure!(
            self.owner.eq_ignore_ascii_case(path.owner)
                && self.repo.eq_ignore_ascii_case(path.repo)
                && path.tag == Some(release.tag_name.as_str())
                && path.asset == asset.name,
            "The asset URL does not match the registered repository and release"
        );
        let digest = asset
            .digest
            .as_deref()
            .and_then(|digest| digest.strip_prefix("sha256:"))
            .context("GitHub did not provide a SHA-256 for the matching asset")?;
        Artifact::new(Source::Https { url: url.into() }, digest)
    }
}

fn simple_segment(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

fn substitute_version(asset: &str, old: &str, new: &str) -> Option<String> {
    if old.is_empty() || old == new {
        return None;
    }
    let bounded = |prefix: &str, suffix: &str| {
        prefix.bytes().last().is_none_or(|b| b"._-".contains(&b))
            && suffix.bytes().next().is_none_or(|b| b"._-".contains(&b))
    };
    let mut occurrences = asset.match_indices(old).filter(|(index, _)| {
        let (prefix, remainder) = asset.split_at(*index);
        bounded(prefix, &remainder[old.len()..])
    });
    let (index, _) = occurrences.next()?;
    (occurrences.next().is_none())
        .then(|| format!("{}{new}{}", &asset[..index], &asset[index + old.len()..]))
}

fn untag(version: &str) -> &str {
    version.strip_prefix(['v', 'V']).unwrap_or(version)
}

pub(super) fn stable_version(text: &str) -> Option<[u64; 4]> {
    let mut numeric = [0; 4];
    let mut parts = untag(text).split('.').peekable();
    numeric[0] = number(parts.next()?)?;
    parts.peek()?;
    for (index, part) in parts.enumerate() {
        *numeric.get_mut(index + 1)? = number(part)?;
    }
    Some(numeric)
}

fn number(digits: &str) -> Option<u64> {
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse().ok())
        .flatten()
}

#[derive(Deserialize)]
pub(super) struct Release {
    pub tag_name: String,
    pub draft: bool,
    pub prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    browser_download_url: String,
    digest: Option<String>,
}

pub(super) fn fetch_latest(owner: &str, repo: &str) -> Result<Release> {
    fetch_release(owner, repo, &["latest"])
}

pub(super) fn fetch_tag(owner: &str, repo: &str, tag: &str) -> Result<Release> {
    fetch_release(owner, repo, &["tags", tag])
}

fn fetch_release(owner: &str, repo: &str, selector: &[&str]) -> Result<Release> {
    let mut url = Url::parse("https://api.github.com/repos/")?;
    url.path_segments_mut()
        .expect("GitHub API has a hierarchical URL")
        .pop_if_empty()
        .extend([owner, repo, "releases"])
        .extend(selector);
    let response = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .user_agent(concat!("cpm/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build()?
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .context("Cannot query GitHub Releases")?
        .error_for_status()?;
    ensure!(
        response.status().is_success(),
        "Unexpected redirect from GitHub Releases"
    );
    let mut body = Vec::new();
    response.take(METADATA_LIMIT + 1).read_to_end(&mut body)?;
    ensure!(
        body.len() as u64 <= METADATA_LIMIT,
        "GitHub release metadata exceeds the size limit"
    );
    serde_json::from_slice(&body).context("Cannot read GitHub release metadata")
}
