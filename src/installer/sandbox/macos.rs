use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::Launch;

const SANDBOX: &str = "/usr/bin/sandbox-exec";
const MACOS_POLICY: &str = include_str!("../macos.sb");
const NETWORK_POLICY: &str = r#"
(allow network-outbound (remote tcp) (remote udp))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
(allow mach-lookup
  (global-name "com.apple.mDNSResponder")
  (global-name "com.apple.SystemConfiguration.configd")
  (global-name "com.apple.TrustEvaluationAgent")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent"))
"#;

pub(in crate::installer) fn require() -> Result<()> {
    ensure!(
        Path::new(SANDBOX).is_file(),
        "Installer script execution requires the macOS sandbox"
    );
    Ok(())
}

pub(in crate::installer) fn launch(work: &Path, script: &Path, network: bool) -> Result<Launch> {
    let mut profile = MACOS_POLICY.to_owned();
    if network {
        profile.push_str(NETWORK_POLICY);
    }
    let mut command = Command::new(SANDBOX);
    command
        .args(["-p", &profile, "-D"])
        .arg(sandbox_param("WORK=", work)?)
        .arg("-D")
        .arg(sandbox_param("SCRIPT=", script)?);

    Ok(Launch {
        command,
        home: work.to_owned(),
        script: script.to_owned(),
    })
}

fn sandbox_param(prefix: &str, path: &Path) -> Result<String> {
    let value = path
        .to_str()
        .context("The macOS installer sandbox requires UTF-8 staging paths")?;
    Ok(format!("{prefix}{value}"))
}
