use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use tempfile::NamedTempFile;

use super::{guided, read_script_with_redirects};
use crate::artifact::Source;
use crate::environment::Environment;
use crate::fsutil::safe_display;
use crate::registry::path_is_absent;

#[derive(Clone, Copy)]
pub(super) enum NativeProfile {
    Homebrew,
    Rustup,
    Nvm,
}

pub(super) struct NativeInstall {
    profile: NativeProfile,
    home: PathBuf,
    destination: PathBuf,
}

impl NativeProfile {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Homebrew => "Homebrew",
            Self::Rustup => "Rustup",
            Self::Nvm => "NVM",
        }
    }

    pub(super) fn plan(self, env: &Environment) -> Result<NativeInstall> {
        let home = env
            .home()
            .context("Set HOME to an absolute path for a native installer")?
            .canonicalize()?;
        ensure!(home.is_dir(), "HOME must be a directory");
        let destination = match self {
            Self::Homebrew => PathBuf::from(brew_prefix()?),
            Self::Rustup => home.join(".cargo"),
            Self::Nvm => home.join(".nvm"),
        };
        Ok(NativeInstall {
            profile: self,
            home,
            destination,
        })
    }
}

fn brew_prefix() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("/opt/homebrew"),
        ("linux", "aarch64" | "x86_64") => Ok("/home/linuxbrew/.linuxbrew"),
        _ => anyhow::bail!(
            "The official Homebrew installer requires Apple Silicon macOS or x86-64 or arm64 Linux"
        ),
    }
}

impl NativeInstall {
    pub(super) fn destination(&self) -> &Path {
        &self.destination
    }

    pub(super) fn effects(&self) -> &'static str {
        match self.profile {
            NativeProfile::Homebrew => {
                "Homebrew installs into its system prefix and may request sudo or install developer tools."
            }
            NativeProfile::Rustup => {
                "Rustup installs shims in ~/.cargo/bin and the default Rust toolchain under ~/.rustup. Shell profiles are left alone."
            }
            NativeProfile::Nvm => {
                "NVM installs shell files under ~/.nvm. Shell profiles and installed Node versions are left alone."
            }
        }
    }

    fn check_fresh(&self, env: &Environment) -> Result<()> {
        let (paths, commands): (Vec<PathBuf>, &[_]) = match self.profile {
            NativeProfile::Homebrew => {
                let mut paths = ["bin/brew", "Homebrew", "Cellar", "Caskroom", ".git"]
                    .map(|entry| self.destination.join(entry))
                    .to_vec();
                paths.extend(
                    env.directory("HOMEBREW_PREFIX")
                        .map(|prefix| prefix.join("bin/brew")),
                );
                (paths, &["brew"])
            }
            NativeProfile::Rustup => {
                let mut paths = vec![self.destination.clone(), self.home.join(".rustup")];
                paths.extend(env.directory("CARGO_HOME"));
                paths.extend(env.directory("RUSTUP_HOME"));
                (paths, &["rustup", "rustc", "cargo"])
            }
            NativeProfile::Nvm => {
                let paths = std::iter::once(self.destination.clone())
                    .chain(env.directory("NVM_DIR"))
                    .chain(
                        env.directory("XDG_CONFIG_HOME")
                            .map(|root| root.join("nvm")),
                    )
                    .collect();
                (paths, &["nvm"])
            }
        };
        for path in paths.into_iter().chain(
            env.search_path()
                .flat_map(|dir| commands.iter().map(move |name| dir.join(name))),
        ) {
            ensure!(
                path_is_absent(&path)?,
                "{} installation stopped because {path:?} already exists; use the existing installation",
                self.profile.name()
            );
        }
        Ok(())
    }

    fn command(&self, script: &Path, env: &Environment) -> Command {
        let mut command = match self.profile {
            NativeProfile::Rustup => Command::new("/bin/sh"),
            NativeProfile::Homebrew | NativeProfile::Nvm => Command::new("/bin/bash"),
        };
        command
            .arg(script)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &self.home)
            .current_dir(&self.home)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(term) = env.var("TERM") {
            command.env("TERM", term);
        }
        match self.profile {
            NativeProfile::Homebrew => {}
            NativeProfile::Rustup => {
                command.args(["-y", "--no-modify-path"]);
            }
            NativeProfile::Nvm => {
                command.env("PROFILE", "/dev/null").env("METHOD", "script");
            }
        }
        command
    }

    pub(super) fn run(self, env: &Environment, source: Source) -> Result<()> {
        ensure!(
            cfg!(any(target_os = "macos", target_os = "linux")),
            "Native installers require macOS or Linux"
        );
        // SAFETY: geteuid takes no arguments and has no side effects.
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "Run cpm as your normal user"
        );
        self.check_fresh(env)?;
        let inspection = read_script_with_redirects(source, None, false)?;
        let mut script = NamedTempFile::new()?;
        script.write_all(inspection.contents.as_bytes())?;
        script.flush()?;
        {
            let mut terminal = io::stderr().lock();
            inspection.write(&mut terminal)?;
            if !confirm_native(
                self.effects(),
                &self.destination,
                &mut io::stdin().lock(),
                &mut terminal,
            )? {
                writeln!(terminal, "Installation cancelled.")?;
                return Ok(());
            }
        }

        self.check_fresh(env)?;
        let status = self.command(script.path(), env).status()?;
        ensure!(
            status.success(),
            "{} installer failed ({status})",
            self.profile.name()
        );
        let output = self.destination.join(match self.profile {
            NativeProfile::Homebrew => "bin/brew",
            NativeProfile::Rustup => "bin/rustup",
            NativeProfile::Nvm => "nvm.sh",
        });
        ensure!(output.is_file(), "Installer did not create {output:?}");
        println!(
            "Installed {} at {output:?}. Use its own tools for updates and removal.",
            self.profile.name()
        );
        match self.profile {
            NativeProfile::Homebrew => {
                println!("Follow Homebrew's shellenv instructions to add brew to PATH.");
            }
            NativeProfile::Rustup => {
                println!("Add ~/.cargo/bin to PATH to use Rustup and the toolchain.");
            }
            NativeProfile::Nvm => {
                println!("Load NVM in sh, Bash, or Zsh with:");
                println!("  export NVM_DIR=\"$HOME/.nvm\"");
                println!("  . \"$NVM_DIR/nvm.sh\"");
            }
        }
        Ok(())
    }
}

fn confirm_native(
    effects: &str,
    destination: &Path,
    input: &mut impl BufRead,
    terminal: &mut impl Write,
) -> Result<bool> {
    writeln!(terminal, "{effects}")?;
    writeln!(
        terminal,
        "The installer will run outside the sandbox and change {}. Use the publisher's tools for updates and removal.",
        safe_display(&destination.display().to_string())
    )?;
    Ok(guided::prompt(
        input,
        terminal,
        "Run this script on this computer? Type install on host to approve: ",
    )?
    .trim()
        == "install on host")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;

    use super::*;

    #[test]
    fn native_profiles_require_distinct_approval_and_protect_existing_installs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let env = Environment::test_home(temp.path());
        let nvm = NativeProfile::Nvm.plan(&env)?;
        nvm.check_fresh(&env)?;
        assert!(!confirm_native(
            nvm.effects(),
            nvm.destination(),
            &mut &b"yes\n"[..],
            &mut io::sink()
        )?);
        assert!(confirm_native(
            nvm.effects(),
            nvm.destination(),
            &mut &b"install on host\n"[..],
            &mut io::sink()
        )?);
        let prepared = nvm.command(Path::new("install.sh"), &env);
        assert!(
            prepared
                .get_envs()
                .any(|(name, value)| name == "PROFILE" && value == Some(OsStr::new("/dev/null")))
        );
        std::os::unix::fs::symlink(nvm.home.join("missing"), nvm.destination())?;
        assert!(nvm.check_fresh(&env).is_err());

        let rustup = NativeProfile::Rustup.plan(&env)?;
        let prepared = rustup.command(Path::new("install.sh"), &env);
        assert!(prepared.get_args().any(|arg| arg == "--no-modify-path"));
        fs::create_dir(rustup.home.join(".rustup"))?;
        assert!(rustup.check_fresh(&env).is_err());
        Ok(())
    }
}
